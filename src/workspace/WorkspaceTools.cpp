#include "workspace/WorkspaceTools.h"

#include "core/Version.h"
#include "lab/LabCommon.h"
#include "projects/ProjectStore.h"
#include "research/CorpusIndex.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>
#include <QRegularExpression>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

inline constexpr const char *kWorkspaceBackupSchema = "firmwarescope.workspace-backup.v1";
inline constexpr int kWorkspaceBackupFormat = 1;
inline constexpr qint64 kMaxDatabaseBackupBytes = 512LL * 1024 * 1024;
inline constexpr qint64 kMaxManifestBytes = 1024 * 1024;
inline constexpr qint64 kMaxSettingsBytes = 64 * 1024;
inline constexpr qint64 kMaxHashFileBytes = 4LL * 1024 * 1024 * 1024;

std::atomic<quint64> gWorkspaceConnectionCounter{0};
std::atomic<quint64> gWorkspaceTempCounter{0};

QString trWorkspace(const char *text)
{
    return QCoreApplication::translate("WorkspaceTools", text);
}

void setErr(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

bool fail(QString *error, const QString &message)
{
    setErr(error, message);
    return false;
}

QString nowIso()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

bool isSha256Hex(const QString &value)
{
    if (value.size() != 64)
        return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f')))
            return false;
    }
    return true;
}

QJsonObject objectError(const QString &message)
{
    return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message}};
}

// Safe bounded regular-file SHA-256. Never follows symlinks and never writes the source.
bool sha256RegularFile(const QString &path, qint64 maxBytes, QString &shaOut, qint64 *sizeOut,
                       QByteArray *bytesOut, QString *error)
{
    shaOut.clear();
    if (sizeOut)
        *sizeOut = 0;
    if (bytesOut)
        bytesOut->clear();
    if (path.isEmpty() || path.contains(QChar('\0')))
        return fail(error, trWorkspace("File path is empty or invalid."));
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return fail(error, trWorkspace("Cannot open regular file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return fail(error, trWorkspace("Path is not a regular file: %1").arg(path));
    }
    const qint64 total = static_cast<qint64>(st.st_size);
    if (total < 0 || (maxBytes > 0 && total > maxBytes)) {
        ::close(fd);
        return fail(error, trWorkspace("File '%1' exceeds the bounded size limit.").arg(path));
    }
    if (bytesOut && total > 16LL * 1024 * 1024) {
        ::close(fd);
        return fail(error, trWorkspace("File '%1' exceeds the in-memory read bound.").arg(path));
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QByteArray acc;
    if (bytesOut)
        acc.reserve(static_cast<qsizetype>(total));
    QByteArray buffer(1024 * 1024, Qt::Uninitialized);
    qint64 done = 0;
    while (true) {
        const ssize_t got = ::read(fd, buffer.data(), static_cast<size_t>(buffer.size()));
        if (got == 0)
            break;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            return fail(error, trWorkspace("Cannot read '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved))));
        }
        hash.addData(QByteArrayView(buffer.constData(), got));
        if (bytesOut)
            acc.append(buffer.constData(), got);
        done += got;
        if (maxBytes > 0 && done > maxBytes) {
            ::close(fd);
            return fail(error, trWorkspace("File '%1' exceeded the bounded size limit while reading.").arg(path));
        }
    }
    ::close(fd);
    shaOut = QString::fromLatin1(hash.result().toHex());
    if (sizeOut)
        *sizeOut = done;
    if (bytesOut)
        *bytesOut = acc;
    if (error)
        error->clear();
    return true;
}

bool writeNewFile(const QString &path, const QByteArray &bytes, QString *error)
{
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return fail(error, trWorkspace("Cannot create file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
    size_t done = 0;
    while (done < static_cast<size_t>(bytes.size())) {
        const ssize_t n = ::write(fd, bytes.constData() + done, static_cast<size_t>(bytes.size()) - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            ::unlink(encoded.constData());
            return fail(error, trWorkspace("Cannot write '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved))));
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        const int saved = errno;
        ::close(fd);
        ::unlink(encoded.constData());
        return fail(error, trWorkspace("Cannot flush '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved))));
    }
    if (::close(fd) != 0)
        return fail(error, trWorkspace("Cannot close '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
    if (error)
        error->clear();
    return true;
}

bool copyRegularNoClobber(const QString &source, const QString &dest, qint64 maxBytes, QString *error)
{
    const QByteArray encodedSrc = QFile::encodeName(source);
    const int in = ::open(encodedSrc.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (in < 0)
        return fail(error, trWorkspace("Cannot open source file '%1': %2").arg(source, QString::fromLocal8Bit(std::strerror(errno))));
    struct stat st {};
    if (::fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(in);
        return fail(error, trWorkspace("Source is not a regular file: %1").arg(source));
    }
    if (st.st_size < 0 || static_cast<qint64>(st.st_size) > maxBytes) {
        ::close(in);
        return fail(error, trWorkspace("Source file exceeds the bounded copy limit: %1").arg(source));
    }
    const QByteArray encodedDst = QFile::encodeName(dest);
    const int out = ::open(encodedDst.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (out < 0) {
        const int saved = errno;
        ::close(in);
        return fail(error, trWorkspace("Cannot create target '%1': %2").arg(dest, QString::fromLocal8Bit(std::strerror(saved))));
    }
    auto cleanup = [&]() {
        ::close(out);
        ::unlink(encodedDst.constData());
    };
    QByteArray buffer(1024 * 1024, Qt::Uninitialized);
    qint64 done = 0;
    while (true) {
        const ssize_t got = ::read(in, buffer.data(), static_cast<size_t>(buffer.size()));
        if (got == 0)
            break;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(in);
            cleanup();
            return fail(error, trWorkspace("Cannot read source '%1': %2").arg(source, QString::fromLocal8Bit(std::strerror(saved))));
        }
        done += got;
        if (done > maxBytes) {
            ::close(in);
            cleanup();
            return fail(error, trWorkspace("Source exceeded the bounded copy limit: %1").arg(source));
        }
        size_t written = 0;
        while (written < static_cast<size_t>(got)) {
            const ssize_t n = ::write(out, buffer.constData() + written, static_cast<size_t>(got) - written);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                const int saved = errno;
                ::close(in);
                cleanup();
                return fail(error, trWorkspace("Cannot write target '%1': %2").arg(dest, QString::fromLocal8Bit(std::strerror(saved))));
            }
            written += static_cast<size_t>(n);
        }
    }
    ::close(in);
    if (::fsync(out) != 0) {
        const int saved = errno;
        cleanup();
        return fail(error, trWorkspace("Cannot flush target '%1': %2").arg(dest, QString::fromLocal8Bit(std::strerror(saved))));
    }
    if (::close(out) != 0) {
        ::unlink(encodedDst.constData());
        return fail(error, trWorkspace("Cannot close target '%1': %2").arg(dest, QString::fromLocal8Bit(std::strerror(errno))));
    }
    if (error)
        error->clear();
    return true;
}

bool realParentDirectory(const QString &path, QString &parentOut, QString *error)
{
    const QFileInfo info(path);
    const QFileInfo parent(info.absolutePath());
    if (!parent.exists() || !parent.isDir() || parent.isSymLink())
        return fail(error, trWorkspace("Parent directory does not exist, is not a directory or is a symbolic link: %1").arg(info.absolutePath()));
    parentOut = parent.absoluteFilePath();
    return true;
}

bool makeNewDirectory(const QString &path, QString *error)
{
    if (path.isEmpty() || path.contains(QChar('\0')))
        return fail(error, trWorkspace("Directory path is empty or invalid."));
    const QFileInfo info(path);
    if (info.exists() || info.isSymLink())
        return fail(error, trWorkspace("Refusing to overwrite existing path: %1").arg(path));
    QString parent;
    if (!realParentDirectory(path, parent, error))
        return false;
    const QByteArray encoded = QFile::encodeName(info.absoluteFilePath());
    if (::mkdir(encoded.constData(), 0700) != 0)
        return fail(error, trWorkspace("Cannot create directory '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
    if (error)
        error->clear();
    return true;
}

QString tempSibling(const QString &base, const QString &tag)
{
    return base + QStringLiteral(".%1-%2-%3").arg(tag).arg(static_cast<qulonglong>(::getpid())).arg(static_cast<qulonglong>(++gWorkspaceTempCounter));
}

void removeOwnedDirectory(const QString &path)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isDir())
        return;
    QDir(path).removeRecursively();
}

// Open a SQLite database read-only and take a consistent snapshot with VACUUM INTO. The source
// database bytes are not modified (no WAL switch or migrations are applied).
bool snapshotSqliteReadOnly(const QString &sourcePath, const QString &destPath, int *schemaOut, QString *error)
{
    const QFileInfo srcInfo(sourcePath);
    if (!srcInfo.exists() || srcInfo.isSymLink() || !srcInfo.isFile())
        return fail(error, trWorkspace("Database source is missing, not a regular file or is a symbolic link: %1").arg(sourcePath));
    if (srcInfo.size() <= 0 || srcInfo.size() > kMaxDatabaseBackupBytes)
        return fail(error, trWorkspace("Database source is empty or exceeds the 512 MiB backup snapshot bound: %1").arg(sourcePath));
    const QFileInfo dstInfo(destPath);
    if (dstInfo.exists() || dstInfo.isSymLink())
        return fail(error, trWorkspace("Refusing to overwrite snapshot destination: %1").arg(destPath));
    const QString conn = QStringLiteral("firmwarescope_workspace_ro_%1").arg(++gWorkspaceConnectionCounter);
    int version = 0;
    bool ok = false;
    QString failure;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
        db.setDatabaseName(srcInfo.absoluteFilePath());
        if (!db.open()) {
            failure = trWorkspace("Cannot open database '%1' read-only: %2").arg(srcInfo.fileName(), db.lastError().text());
        } else {
            {
                QSqlQuery vq(db);
                if (!vq.exec(QStringLiteral("PRAGMA user_version")) || !vq.next())
                    failure = trWorkspace("Cannot read database schema version: %1").arg(vq.lastError().text());
                else
                    version = vq.value(0).toInt();
            }
            if (failure.isEmpty()) {
                QString escaped = dstInfo.absoluteFilePath();
                escaped.replace(QLatin1Char('\''), QStringLiteral("''"));
                QSqlQuery q(db);
                if (!q.exec(QStringLiteral("VACUUM INTO '%1'").arg(escaped)))
                    failure = trWorkspace("Consistent database snapshot failed: %1").arg(q.lastError().text());
            }
            db.close();
        }
        db = QSqlDatabase();
    }
    QSqlDatabase::removeDatabase(conn);
    if (!failure.isEmpty()) {
        QFile::remove(dstInfo.absoluteFilePath());
        return fail(error, failure);
    }
    const QFileInfo written(dstInfo.absoluteFilePath());
    if (!written.exists() || !written.isFile() || written.isSymLink() || written.size() <= 0) {
        QFile::remove(dstInfo.absoluteFilePath());
        return fail(error, trWorkspace("Database snapshot did not produce a regular non-empty file."));
    }
    if (::chmod(QFile::encodeName(written.absoluteFilePath()).constData(), 0600) != 0) {
        QFile::remove(dstInfo.absoluteFilePath());
        return fail(error, trWorkspace("Cannot restrict snapshot file permissions."));
    }
    if (schemaOut)
        *schemaOut = version;
    ok = true;
    if (ok && error)
        error->clear();
    return ok;
}

QJsonObject readOnlySqliteHealth(const QString &path, const QString &kind, QString *error)
{
    const QFileInfo fi(path);
    QJsonObject out;
    if (!fi.exists() || fi.isSymLink() || !fi.isFile())
        return out;
    const QString conn = QStringLiteral("firmwarescope_workspace_health_%1").arg(++gWorkspaceConnectionCounter);
    bool quickOk = false, foreignKeysOk = false;
    int version = 0;
    QString schemaId;
    QString failure;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
        db.setDatabaseName(fi.absoluteFilePath());
        if (!db.open()) {
            failure = db.lastError().text();
        } else {
            {
                QSqlQuery q(db);
                if (!q.exec(QStringLiteral("PRAGMA quick_check")) || !q.next())
                    failure = q.lastError().text();
                else {
                    quickOk = q.value(0).toString() == QStringLiteral("ok");
                    if (!quickOk)
                        failure = trWorkspace("SQLite quick_check reported: %1").arg(q.value(0).toString().left(160));
                }
            }
            if (failure.isEmpty()) {
                QSqlQuery fq(db);
                foreignKeysOk = fq.exec(QStringLiteral("PRAGMA foreign_key_check")) && !fq.next();
                if (!foreignKeysOk && fq.lastError().isValid())
                    failure = fq.lastError().text();
            }
            {
                QSqlQuery vq(db);
                if (vq.exec(QStringLiteral("PRAGMA user_version")) && vq.next())
                    version = vq.value(0).toInt();
                else if (failure.isEmpty())
                    failure = vq.lastError().text();
            }
            if (kind == QStringLiteral("corpus") && failure.isEmpty()) {
                QSqlQuery mq(db);
                if (mq.exec(QStringLiteral("SELECT value FROM corpus_meta WHERE key='schema_id'")) && mq.next())
                    schemaId = mq.value(0).toString();
                else
                    failure = trWorkspace("Missing corpus schema identifier.");
            }
            db.close();
        }
        db = QSqlDatabase();
    }
    QSqlDatabase::removeDatabase(conn);
    out.insert(QStringLiteral("kind"), kind);
    out.insert(QStringLiteral("fileName"), fi.fileName());
    out.insert(QStringLiteral("bytes"), static_cast<double>(fi.size()));
    out.insert(QStringLiteral("schemaVersion"), version);
    out.insert(QStringLiteral("quickCheckOk"), quickOk);
    out.insert(QStringLiteral("foreignKeysOk"), foreignKeysOk);
    if (!schemaId.isEmpty())
        out.insert(QStringLiteral("schemaId"), schemaId);
    if (!failure.isEmpty()) {
        out.insert(QStringLiteral("ok"), false);
        out.insert(QStringLiteral("error"), failure);
        if (error)
            *error = failure;
        return out;
    }
    if (error)
        error->clear();
    out.insert(QStringLiteral("ok"), true);
    return out;
}

bool validateBackupManifest(const QJsonObject &manifest, QJsonObject &normalized, QStringList &errors)
{
    errors.clear();
    if (manifest.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kWorkspaceBackupSchema))
        errors.append(trWorkspace("Unsupported workspace backup schema."));
    if (manifest.value(QStringLiteral("formatVersion")).toInt(-1) != kWorkspaceBackupFormat)
        errors.append(trWorkspace("Unsupported workspace backup format version."));
    if (manifest.value(QStringLiteral("containsFirmwareBytes")).toBool(true))
        errors.append(trWorkspace("Workspace backup manifest must declare containsFirmwareBytes=false."));
    if (manifest.value(QStringLiteral("containsPrivateKeys")).toBool(true))
        errors.append(trWorkspace("Workspace backup manifest must declare containsPrivateKeys=false."));
    auto checkComponent = [&](const QString &key, const QString &fallbackFile, bool required) {
        const QJsonValue v = manifest.value(key);
        if (v.isUndefined() || v.isNull()) {
            if (required)
                errors.append(trWorkspace("Manifest is missing required component '%1'.").arg(key));
            return;
        }
        if (!v.isObject()) {
            errors.append(trWorkspace("Manifest component '%1' must be an object.").arg(key));
            return;
        }
        const QJsonObject o = v.toObject();
        const QString file = o.value(key == QStringLiteral("corpus") ? QStringLiteral("dir") : QStringLiteral("file")).toString();
        if (file.isEmpty() || file.contains(QLatin1Char('/')) || file.contains(QLatin1Char('\\')) || file == QStringLiteral(".") || file == QStringLiteral(".."))
            errors.append(trWorkspace("Manifest component '%1' has an unsafe or missing path.").arg(key));
        if (!o.value(QStringLiteral("sha256")).isString() || !isSha256Hex(o.value(QStringLiteral("sha256")).toString()))
            errors.append(trWorkspace("Manifest component '%1' has a missing or invalid SHA-256.").arg(key));
        if (!o.value(QStringLiteral("bytes")).isDouble() || o.value(QStringLiteral("bytes")).toDouble() < 0 || o.value(QStringLiteral("bytes")).toDouble() > kMaxDatabaseBackupBytes)
            errors.append(trWorkspace("Manifest component '%1' has an invalid size.").arg(key));
        if (!o.value(QStringLiteral("schemaVersion")).isDouble())
            errors.append(trWorkspace("Manifest component '%1' is missing its schema version.").arg(key));
        if (key == QStringLiteral("corpus") && o.value(QStringLiteral("database")).toString() != QString::fromLatin1(CorpusIndex::kDatabaseFileName))
            errors.append(trWorkspace("Corpus component database name is missing or unsupported."));
        Q_UNUSED(fallbackFile);
    };
    checkComponent(QStringLiteral("project"), QStringLiteral("project.fsproj"), false);
    checkComponent(QStringLiteral("corpus"), QStringLiteral("corpus.sqlite"), false);
    if (!manifest.contains(QStringLiteral("project")) && !manifest.contains(QStringLiteral("corpus")))
        errors.append(trWorkspace("Workspace backup contains neither a project nor a corpus."));
    if (manifest.contains(QStringLiteral("settings"))) {
        const QJsonObject s = manifest.value(QStringLiteral("settings")).toObject();
        if (s.value(QStringLiteral("file")).toString() != QStringLiteral("settings.json"))
            errors.append(trWorkspace("Settings component has an invalid file name."));
        if (!isSha256Hex(s.value(QStringLiteral("sha256")).toString()))
            errors.append(trWorkspace("Settings component has an invalid SHA-256."));
        if (!s.value(QStringLiteral("bytes")).isDouble())
            errors.append(trWorkspace("Settings component has an invalid size."));
    }
    normalized = manifest;
    return errors.isEmpty();
}

QJsonObject verifyBackupInternal(const QString &backupDir, QString *error, QStringList *errorsOut)
{
    const QFileInfo dirInfo(backupDir);
    if (!dirInfo.exists() || dirInfo.isSymLink() || !dirInfo.isDir()) {
        setErr(error, trWorkspace("Backup directory is missing, not a directory or is a symbolic link: %1").arg(backupDir));
        return objectError(trWorkspace("Backup directory is missing or unsafe."));
    }
    QStringList errors;
    QStringList warnings;
    const QString manifestPath = QDir(dirInfo.absoluteFilePath()).filePath(QStringLiteral("manifest.json"));
    QString sha;
    qint64 bytes = 0;
    QByteArray manifestBytes;
    QString readErr;
    if (!sha256RegularFile(manifestPath, kMaxManifestBytes, sha, &bytes, &manifestBytes, &readErr)) {
        setErr(error, readErr);
        return objectError(readErr);
    }
    QJsonParseError pe;
    const QJsonDocument jd = QJsonDocument::fromJson(manifestBytes, &pe);
    if (pe.error != QJsonParseError::NoError || !jd.isObject()) {
        const QString msg = trWorkspace("Backup manifest is not valid JSON: %1").arg(pe.errorString());
        setErr(error, msg);
        return objectError(msg);
    }
    const QJsonObject manifest = jd.object();
    QJsonObject normalized;
    if (!validateBackupManifest(manifest, normalized, errors)) {
        const QString msg = errors.join(QStringLiteral(" "));
        if (errorsOut)
            *errorsOut = errors;
        setErr(error, msg);
        QJsonObject o = objectError(msg);
        o.insert(QStringLiteral("valid"), false);
        o.insert(QStringLiteral("errors"), QJsonArray::fromStringList(errors));
        return o;
    }
    QJsonObject components;
    auto verifyComponent = [&](const QString &key, const QString &relPath, const QString &kind, bool isDirComponent, int maxSchema) {
        const QJsonObject comp = manifest.value(key).toObject();
        if (isDirComponent) {
            const QFileInfo d(QDir(dirInfo.absoluteFilePath()).filePath(relPath));
            if (!d.exists() || d.isSymLink() || !d.isDir()) {
                errors.append(trWorkspace("%1 component directory is missing or unsafe.").arg(key));
                return;
            }
        }
        const QString path = isDirComponent ? QDir(dirInfo.absoluteFilePath()).filePath(relPath + QLatin1Char('/') + comp.value(QStringLiteral("database")).toString())
                                            : QDir(dirInfo.absoluteFilePath()).filePath(relPath);
        QString fileSha;
        qint64 fileBytes = 0;
        QString e;
        if (!sha256RegularFile(path, kMaxDatabaseBackupBytes, fileSha, &fileBytes, nullptr, &e)) {
            errors.append(trWorkspace("%1 component: %2").arg(key, e));
            return;
        }
        if (fileBytes != static_cast<qint64>(comp.value(QStringLiteral("bytes")).toDouble(-1))) {
            errors.append(trWorkspace("%1 component size does not match the manifest.").arg(key));
            return;
        }
        if (fileSha != comp.value(QStringLiteral("sha256")).toString()) {
            errors.append(trWorkspace("%1 component SHA-256 does not match the manifest (backup was modified or corrupted).").arg(key));
            return;
        }
        QString sqlErr;
        const QJsonObject health = readOnlySqliteHealth(path, kind, &sqlErr);
        if (!health.value(QStringLiteral("ok")).toBool() || !sqlErr.isEmpty()) {
            errors.append(trWorkspace("%1 component database validation failed: %2").arg(key, sqlErr));
            return;
        }
        const int manifestSchema = comp.value(QStringLiteral("schemaVersion")).toInt(-1);
        const int actualSchema = health.value(QStringLiteral("schemaVersion")).toInt(-1);
        if (manifestSchema != actualSchema)
            errors.append(trWorkspace("%1 component schema version differs from the manifest.").arg(key));
        if (actualSchema < 1 || actualSchema > maxSchema)
            errors.append(trWorkspace("%1 component schema version %2 is not supported.").arg(key).arg(actualSchema));
        if (kind == QStringLiteral("corpus") && health.value(QStringLiteral("schemaId")).toString() != QString::fromLatin1(CorpusIndex::kSchemaId))
            errors.append(trWorkspace("Corpus component has an unexpected schema identifier."));
        QJsonObject c = health;
        c.insert(QStringLiteral("sha256"), fileSha);
        c.insert(QStringLiteral("bytes"), static_cast<double>(fileBytes));
        c.insert(QStringLiteral("integrityVerified"), true);
        components.insert(key, c);
    };
    if (manifest.contains(QStringLiteral("project")))
        verifyComponent(QStringLiteral("project"), manifest.value(QStringLiteral("project")).toObject().value(QStringLiteral("file")).toString(),
                        QStringLiteral("project"), false, ProjectStore::kSchemaVersion);
    if (manifest.contains(QStringLiteral("corpus"))) {
        const QJsonObject c = manifest.value(QStringLiteral("corpus")).toObject();
        const QString dir = c.value(QStringLiteral("dir")).toString();
        if (dir.contains(QLatin1Char('/')) || dir.contains(QLatin1Char('\\')) || dir == QStringLiteral(".") || dir == QStringLiteral("..")) {
            errors.append(trWorkspace("Corpus component directory is unsafe."));
        } else {
            const QJsonObject c2 = c;
            Q_UNUSED(c2);
            // verifyComponent expects relPath directory and uses database member.
            verifyComponent(QStringLiteral("corpus"), dir, QStringLiteral("corpus"), true, CorpusIndex::kSchemaVersion);
        }
    }
    if (manifest.contains(QStringLiteral("settings"))) {
        const QJsonObject s = manifest.value(QStringLiteral("settings")).toObject();
        QString ssha;
        qint64 sbytes = 0;
        QByteArray sbytesRaw;
        QString e;
        if (!sha256RegularFile(QDir(dirInfo.absoluteFilePath()).filePath(QStringLiteral("settings.json")), kMaxSettingsBytes, ssha, &sbytes, &sbytesRaw, &e)) {
            errors.append(trWorkspace("settings component: %1").arg(e));
        } else {
            if (sbytes != static_cast<qint64>(s.value(QStringLiteral("bytes")).toDouble(-1)))
                errors.append(trWorkspace("settings component size does not match the manifest."));
            if (ssha != s.value(QStringLiteral("sha256")).toString())
                errors.append(trWorkspace("settings component SHA-256 does not match the manifest."));
            QJsonParseError spe;
            const QJsonDocument sj = QJsonDocument::fromJson(sbytesRaw, &spe);
            QJsonObject sanitized;
            QString serr;
            if (spe.error != QJsonParseError::NoError || !sj.isObject() || !sanitizeWorkspaceSettings(sj.object(), sanitized, &serr))
                errors.append(trWorkspace("settings component is not valid sanitized settings JSON: %1").arg(serr.isEmpty() ? spe.errorString() : serr));
            components.insert(QStringLiteral("settings"), QJsonObject{{QStringLiteral("fileName"), QStringLiteral("settings.json")},
                                                                      {QStringLiteral("bytes"), static_cast<double>(sbytes)},
                                                                      {QStringLiteral("sha256"), ssha},
                                                                      {QStringLiteral("integrityVerified"), errors.isEmpty()}});
        }
    }
    const bool valid = errors.isEmpty();
    if (!valid) {
        const QString msg = errors.join(QStringLiteral(" "));
        setErr(error, msg);
        if (errorsOut)
            *errorsOut = errors;
        QJsonObject o = objectError(msg);
        o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-backup-verification.v1"));
        o.insert(QStringLiteral("valid"), false);
        o.insert(QStringLiteral("errors"), QJsonArray::fromStringList(errors));
        o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(warnings));
        o.insert(QStringLiteral("components"), components);
        o.insert(QStringLiteral("metadataOnly"), manifest.value(QStringLiteral("containsFirmwareBytes")).toBool(true) == false);
        return o;
    }
    if (errorsOut)
        errorsOut->clear();
    if (error)
        error->clear();
    return QJsonObject{{QStringLiteral("ok"), true},
                       {QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-backup-verification.v1")},
                       {QStringLiteral("valid"), true},
                       {QStringLiteral("metadataOnly"), true},
                       {QStringLiteral("manifestSha256"), sha},
                       {QStringLiteral("manifest"), manifest},
                       {QStringLiteral("components"), components},
                       {QStringLiteral("errors"), QJsonArray{}},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
                       {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Backup verification proves manifest/file digest consistency and SQLite structural integrity only; it is not an authenticity, signature-trust or factual-correctness verdict."),
                                                                  QStringLiteral("Firmware artifact payloads and analysis caches are not included; original read-only images remain external and must be relinked after restore if their paths change.")}}};
}

bool settingsKeyForbidden(const QString &key)
{
    const QString lower = key.toLower();
    static const QStringList forbiddenExact = {QStringLiteral("password"), QStringLiteral("passwd"), QStringLiteral("secret"), QStringLiteral("token"),
                                               QStringLiteral("credential"), QStringLiteral("credential"), QStringLiteral("privatekey"), QStringLiteral("private_key"),
                                               QStringLiteral("api_key"), QStringLiteral("apikey"), QStringLiteral("authorization"),
                                               QStringLiteral("cookie"), QStringLiteral("sessionkey"), QStringLiteral("session_key")};
    static const QStringList forbiddenSuffixes = {QStringLiteral("password"), QStringLiteral("passwd"), QStringLiteral("secret"),
                                                  QStringLiteral("credential"), QStringLiteral("apikey"), QStringLiteral("api_key"),
                                                  QStringLiteral("privatekey"), QStringLiteral("private_key"), QStringLiteral("authorization"),
                                                  QStringLiteral("cookie"), QStringLiteral("sessionkey"), QStringLiteral("accesskey"),
                                                  QStringLiteral("secretkey")};
    const QStringList parts = lower.split(QRegularExpression(QStringLiteral("[^a-z0-9]+")), Qt::SkipEmptyParts);
    for (const QString &part : parts) {
        if (forbiddenExact.contains(part))
            return true;
        for (const QString &suffix : forbiddenSuffixes) {
            if (part.endsWith(suffix))
                return true;
        }
        if (part == QStringLiteral("token") || (part.endsWith(QStringLiteral("token")) && !part.endsWith(QStringLiteral("tokens"))))
            return true;
    }
    // `ai/maxTokens` and `contextTokens` are bounded numeric limits, not authentication tokens.
    if (lower.contains(QStringLiteral("token")) && !lower.contains(QStringLiteral("maxtoken")) && !lower.contains(QStringLiteral("contexttoken")) && !lower.contains(QStringLiteral("totaltoken")) && !lower.contains(QStringLiteral("tokencount")))
        return true;
    return false;
}

bool sanitizeValue(const QJsonValue &v, QJsonValue &out, int depth, int &nodes, QString *error)
{
    if (++nodes > 4000)
        return fail(error, trWorkspace("Workspace settings exceed the bounded JSON node limit."));
    if (depth > 12)
        return fail(error, trWorkspace("Workspace settings exceed the bounded JSON depth."));
    if (v.isString()) {
        if (v.toString().size() > 8192)
            return fail(error, trWorkspace("Workspace settings string exceeds its bound."));
        out = v;
        return true;
    }
    if (v.isDouble() || v.isBool() || v.isNull()) {
        out = v;
        return true;
    }
    if (v.isArray()) {
        QJsonArray arr;
        for (const QJsonValue &item : v.toArray()) {
            QJsonValue sv;
            if (!sanitizeValue(item, sv, depth + 1, nodes, error))
                return false;
            arr.append(sv);
        }
        out = arr;
        return true;
    }
    if (v.isObject()) {
        QJsonObject obj;
        const QJsonObject src = v.toObject();
        if (src.size() > 256)
            return fail(error, trWorkspace("Workspace settings object has too many keys."));
        for (auto it = src.begin(); it != src.end(); ++it) {
            if (it.key().size() > 128 || settingsKeyForbidden(it.key()))
                return fail(error, trWorkspace("Workspace settings contain a forbidden or oversized key: '%1'.").arg(it.key().left(64)));
            QJsonValue sv;
            if (!sanitizeValue(it.value(), sv, depth + 1, nodes, error))
                return false;
            obj.insert(it.key(), sv);
        }
        out = obj;
        return true;
    }
    return fail(error, trWorkspace("Workspace settings contain an unsupported value type."));
}

QJsonObject inspectProjectDetails(const QString &projectPath, bool verifyDigests, QStringList &errors, QStringList &warnings)
{
    QJsonObject p;
    const QFileInfo fi(projectPath);
    p.insert(QStringLiteral("fileName"), fi.fileName());
    p.insert(QStringLiteral("bytes"), fi.exists() ? static_cast<double>(fi.size()) : 0.0);
    QString sqlErr;
    QJsonObject dbHealth = readOnlySqliteHealth(projectPath, QStringLiteral("project"), &sqlErr);
    p.insert(QStringLiteral("database"), dbHealth);
    if (!dbHealth.value(QStringLiteral("ok")).toBool()) {
        errors.append(trWorkspace("Project database health check failed: %1").arg(sqlErr));
        return p;
    }
    const int version = dbHealth.value(QStringLiteral("schemaVersion")).toInt();
    if (version < 1 || version > ProjectStore::kSchemaVersion) {
        errors.append(trWorkspace("Project schema version %1 is unsupported (current %2).").arg(version).arg(ProjectStore::kSchemaVersion));
        return p;
    }
    p.insert(QStringLiteral("schemaVersion"), version);
    p.insert(QStringLiteral("migrationRequired"), version < ProjectStore::kSchemaVersion);
    if (version < ProjectStore::kSchemaVersion)
        warnings.append(trWorkspace("Project uses schema v%1; a writable open/restore will migrate it to v%2.").arg(version).arg(ProjectStore::kSchemaVersion));
    const QString conn = QStringLiteral("firmwarescope_workspace_project_%1").arg(++gWorkspaceConnectionCounter);
    QJsonObject counts;
    QJsonObject refs;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
        db.setDatabaseName(fi.absoluteFilePath());
        if (!db.open()) {
            errors.append(trWorkspace("Cannot inspect project tables: %1").arg(db.lastError().text()));
        } else {
            auto count = [&](const QString &table) -> qint64 {
                QSqlQuery q(db);
                if (!q.exec(QStringLiteral("SELECT COUNT(*) FROM %1").arg(table)) || !q.next())
                    return -1;
                return q.value(0).toLongLong();
            };
            for (const QString &table : {QStringLiteral("images"), QStringLiteral("bookmarks"), QStringLiteral("notes"),
                                         QStringLiteral("guid_labels"), QStringLiteral("saved_searches"), QStringLiteral("knowledge"),
                                         QStringLiteral("artifact_versions"), QStringLiteral("comparison_history")})
                counts.insert(table, static_cast<double>(count(table)));
            QJsonArray missing, changed, unverified;
            int existing = 0;
            int checkedDigests = 0;
            if (version >= 1 && count(QStringLiteral("images")) > 0) {
                QSqlQuery q(db);
                if (q.exec(QStringLiteral("SELECT id, path, sha256, size, mtime_ms FROM images ORDER BY id LIMIT 2000"))) {
                    while (q.next()) {
                        const QString path = q.value(1).toString();
                        const QString expected = q.value(2).toString();
                        const qint64 expectedSize = q.value(3).toLongLong();
                        const QFileInfo image(path);
                        if (path.isEmpty() || !image.exists() || image.isSymLink() || !image.isFile()) {
                            missing.append(QJsonObject{{QStringLiteral("imageId"), q.value(0).toLongLong()}, {QStringLiteral("path"), path}, {QStringLiteral("reason"), QStringLiteral("missing_or_unsafe")}});
                            continue;
                        }
                        ++existing;
                        if (verifyDigests) {
                            QString actualSha;
                            qint64 actualSize = 0;
                            QString hErr;
                            if (!sha256RegularFile(path, kMaxHashFileBytes, actualSha, &actualSize, nullptr, &hErr)) {
                                unverified.append(QJsonObject{{QStringLiteral("imageId"), q.value(0).toLongLong()}, {QStringLiteral("path"), path}, {QStringLiteral("reason"), hErr}});
                            } else {
                                ++checkedDigests;
                                if (actualSha != expected || (expectedSize > 0 && actualSize != expectedSize))
                                    changed.append(QJsonObject{{QStringLiteral("imageId"), q.value(0).toLongLong()}, {QStringLiteral("path"), path}});
                            }
                        } else if (image.size() != expectedSize) {
                            changed.append(QJsonObject{{QStringLiteral("imageId"), q.value(0).toLongLong()}, {QStringLiteral("path"), path}, {QStringLiteral("reason"), QStringLiteral("size_changed")}});
                        }
                    }
                }
            }
            refs.insert(QStringLiteral("total"), counts.value(QStringLiteral("images")));
            refs.insert(QStringLiteral("existing"), existing);
            refs.insert(QStringLiteral("missing"), missing);
            refs.insert(QStringLiteral("changed"), changed);
            refs.insert(QStringLiteral("digestMismatches"), checkedDigests > 0 ? changed.size() : 0);
            refs.insert(QStringLiteral("digestVerified"), verifyDigests);
            refs.insert(QStringLiteral("unverified"), unverified);
            if (!missing.isEmpty())
                warnings.append(trWorkspace("%1 indexed firmware source path(s) are missing or unavailable.").arg(missing.size()));
            if (!changed.isEmpty())
                warnings.append(trWorkspace("%1 indexed firmware source path(s) changed size/digest.").arg(changed.size()));
            if (!unverified.isEmpty())
                warnings.append(trWorkspace("%1 indexed firmware source file(s) could not be hashed (size/read limit).").arg(unverified.size()));
            db.close();
        }
        db = QSqlDatabase();
    }
    QSqlDatabase::removeDatabase(conn);
    p.insert(QStringLiteral("counts"), counts);
    p.insert(QStringLiteral("artifactReferences"), refs);
    return p;
}

QJsonObject inspectCorpusDetails(const QString &corpusDir, QStringList &errors, QStringList &warnings)
{
    QJsonObject c;
    const QFileInfo root(corpusDir);
    c.insert(QStringLiteral("directoryName"), root.fileName());
    if (!root.exists() || root.isSymLink() || !root.isDir()) {
        errors.append(trWorkspace("Corpus directory is missing, not a directory or a symbolic link."));
        return c;
    }
    const QString dbPath = QDir(root.absoluteFilePath()).filePath(QString::fromLatin1(CorpusIndex::kDatabaseFileName));
    const QFileInfo dbInfo(dbPath);
    if (!dbInfo.exists() || dbInfo.isSymLink() || !dbInfo.isFile()) {
        errors.append(trWorkspace("Corpus database corpus.sqlite is missing, not a regular file or a symbolic link."));
        return c;
    }
    QString sqlErr;
    QJsonObject dbHealth = readOnlySqliteHealth(dbPath, QStringLiteral("corpus"), &sqlErr);
    c.insert(QStringLiteral("database"), dbHealth);
    c.insert(QStringLiteral("bytes"), static_cast<double>(dbInfo.size()));
    if (!dbHealth.value(QStringLiteral("ok")).toBool()) {
        errors.append(trWorkspace("Corpus database health check failed: %1").arg(sqlErr));
        return c;
    }
    const int version = dbHealth.value(QStringLiteral("schemaVersion")).toInt();
    c.insert(QStringLiteral("schemaVersion"), version);
    c.insert(QStringLiteral("schemaId"), dbHealth.value(QStringLiteral("schemaId")).toString());
    if (dbHealth.value(QStringLiteral("schemaId")).toString() != QString::fromLatin1(CorpusIndex::kSchemaId))
        errors.append(trWorkspace("Corpus schema identifier does not match FirmwareScope research corpus v%1.").arg(CorpusIndex::kSchemaVersion));
    if (version < 1 || version > CorpusIndex::kSchemaVersion) {
        errors.append(trWorkspace("Corpus schema version %1 is unsupported (current %2).").arg(version).arg(CorpusIndex::kSchemaVersion));
        return c;
    }
    c.insert(QStringLiteral("migrationRequired"), version < CorpusIndex::kSchemaVersion);
    if (version < CorpusIndex::kSchemaVersion)
        warnings.append(trWorkspace("Corpus uses schema v%1; a writable open/restore will migrate it to v%2.").arg(version).arg(CorpusIndex::kSchemaVersion));
    const QString conn = QStringLiteral("firmwarescope_workspace_corpus_%1").arg(++gWorkspaceConnectionCounter);
    QJsonObject counts;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
        db.setDatabaseName(dbInfo.absoluteFilePath());
        if (db.open()) {
            auto count = [&](const QString &table) -> qint64 {
                QSqlQuery q(db);
                if (!q.exec(QStringLiteral("SELECT COUNT(*) FROM %1").arg(table)) || !q.next())
                    return -1;
                return q.value(0).toLongLong();
            };
            const QStringList tables = version >= 3
                                           ? QStringList{QStringLiteral("firmwares"), QStringLiteral("artifact_contents"), QStringLiteral("artifact_occurrences"),
                                                         QStringLiteral("lab_records"), QStringLiteral("hardware_observations"), QStringLiteral("investigation_cases"),
                                                         QStringLiteral("case_evidence"), QStringLiteral("case_hypotheses"), QStringLiteral("case_findings"),
                                                         QStringLiteral("case_evidence_links"), QStringLiteral("experiment_campaigns"), QStringLiteral("bundle_verifications")}
                                           : (version >= 2 ? QStringList{QStringLiteral("firmwares"), QStringLiteral("artifact_contents"), QStringLiteral("lab_records")}
                                                           : QStringList{QStringLiteral("firmwares"), QStringLiteral("artifact_contents")});
            for (const QString &table : tables)
                counts.insert(table, static_cast<double>(count(table)));
            db.close();
        } else {
            errors.append(trWorkspace("Cannot inspect corpus tables: %1").arg(db.lastError().text()));
        }
        db = QSqlDatabase();
    }
    QSqlDatabase::removeDatabase(conn);
    c.insert(QStringLiteral("counts"), counts);
    return c;
}

} // namespace

bool sanitizeWorkspaceSettings(const QJsonObject &input, QJsonObject &out, QString *error)
{
    int nodes = 0;
    QJsonValue sanitized;
    if (!sanitizeValue(input, sanitized, 0, nodes, error) || !sanitized.isObject())
        return false;
    out = sanitized.toObject();
    if (out.value(QStringLiteral("schema")).toString().isEmpty())
        out.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-settings.v1"));
    const QByteArray compact = QJsonDocument(out).toJson(QJsonDocument::Compact);
    if (compact.size() > kMaxSettingsBytes)
        return fail(error, trWorkspace("Workspace settings exceed the 64 KiB bound."));
    if (error)
        error->clear();
    return true;
}

QJsonObject inspectWorkspaceHealth(const QString &projectPath, const QString &corpusDir, bool verifyDigests, QString *error)
{
    if (projectPath.trimmed().isEmpty() && corpusDir.trimmed().isEmpty()) {
        setErr(error, trWorkspace("Specify at least one project or corpus path for health inspection."));
        return objectError(trWorkspace("No workspace source was specified."));
    }
    QStringList errors, warnings;
    QJsonObject report;
    report.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-health.v1"));
    report.insert(QStringLiteral("generatedAt"), nowIso());
    report.insert(QStringLiteral("tool"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}});
    report.insert(QStringLiteral("readOnlyInspection"), true);
    if (!projectPath.trimmed().isEmpty()) {
        const QFileInfo fi(projectPath);
        if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
            errors.append(trWorkspace("Project path is missing, not a regular file or a symbolic link: %1").arg(projectPath));
            report.insert(QStringLiteral("project"), QJsonObject{{QStringLiteral("fileName"), fi.fileName()}, {QStringLiteral("database"), QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trWorkspace("Unsafe or missing project file.")}}}});
        } else {
            report.insert(QStringLiteral("project"), inspectProjectDetails(fi.absoluteFilePath(), verifyDigests, errors, warnings));
        }
    }
    if (!corpusDir.trimmed().isEmpty()) {
        const QFileInfo ci(corpusDir);
        if (ci.exists() && !ci.isSymLink() && ci.isDir())
            report.insert(QStringLiteral("corpus"), inspectCorpusDetails(ci.absoluteFilePath(), errors, warnings));
        else {
            errors.append(trWorkspace("Corpus directory is missing, not a directory or a symbolic link: %1").arg(corpusDir));
            report.insert(QStringLiteral("corpus"), QJsonObject{{QStringLiteral("directoryName"), ci.fileName()}, {QStringLiteral("database"), QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trWorkspace("Unsafe or missing corpus directory.")}}}});
        }
    }
    const bool healthy = errors.isEmpty();
    report.insert(QStringLiteral("healthy"), healthy);
    report.insert(QStringLiteral("errors"), QJsonArray::fromStringList(errors));
    report.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(warnings));
    report.insert(QStringLiteral("ok"), true);
    report.insert(QStringLiteral("limitations"), QJsonArray{QStringLiteral("Health inspection is read-only and does not repair, migrate or discard any records. It verifies SQLite structural integrity, schema identity and indexed source path availability/sizes; digest verification is performed only when explicitly requested and bounded by file size limits."),
                                                            QStringLiteral("Absence of reported issues is not proof of data authenticity, factual correctness or absence of external missing firmware files not indexed by the workspace.")});
    if (error)
        error->clear();
    return report;
}

QJsonObject createWorkspaceBackup(const QString &backupDir, const WorkspaceBackupOptions &options, QString *error)
{
    const QString projectPath = options.projectPath.trimmed();
    const QString corpusDir = options.corpusDir.trimmed();
    if (projectPath.isEmpty() && corpusDir.isEmpty()) {
        const QString msg = trWorkspace("Workspace backup requires a project file or a corpus directory.");
        setErr(error, msg);
        return objectError(msg);
    }
    if (backupDir.trimmed().isEmpty()) {
        const QString msg = trWorkspace("Workspace backup destination directory is empty.");
        setErr(error, msg);
        return objectError(msg);
    }
    const QFileInfo backupInfo(backupDir);
    if (backupInfo.exists() || backupInfo.isSymLink()) {
        const QString msg = trWorkspace("Refusing to overwrite existing workspace backup path: %1").arg(backupDir);
        setErr(error, msg);
        return objectError(msg);
    }
    QJsonObject settings;
    if (!options.settings.isEmpty()) {
        QString serr;
        if (!sanitizeWorkspaceSettings(options.settings, settings, &serr)) {
            setErr(error, serr);
            return objectError(serr);
        }
    }
    QString parent;
    if (!realParentDirectory(backupDir, parent, error))
        return objectError(error ? *error : trWorkspace("Backup parent directory is invalid."));
    const QString staging = tempSibling(backupInfo.absoluteFilePath(), QStringLiteral("backup-tmp"));
    if (!makeNewDirectory(staging, error))
        return objectError(error ? *error : trWorkspace("Cannot create backup staging directory."));
    auto cleanup = [&]() { removeOwnedDirectory(staging); };
    QJsonObject manifest{{QStringLiteral("schema"), QString::fromLatin1(kWorkspaceBackupSchema)},
                         {QStringLiteral("formatVersion"), kWorkspaceBackupFormat},
                         {QStringLiteral("createdAt"), nowIso()},
                         {QStringLiteral("createdBy"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}}},
                         {QStringLiteral("containsFirmwareBytes"), false},
                         {QStringLiteral("containsRawSerialLogs"), false},
                         {QStringLiteral("containsPrivateKeys"), false},
                         {QStringLiteral("metadataOnly"), true}};
    if (!options.note.trimmed().isEmpty()) {
        if (options.note.size() > 2048) {
            cleanup();
            const QString msg = trWorkspace("Backup note exceeds 2048 characters.");
            setErr(error, msg);
            return objectError(msg);
        }
        manifest.insert(QStringLiteral("note"), options.note.left(2048));
    }
    QString err;
    if (!projectPath.isEmpty()) {
        const QFileInfo pfi(projectPath);
        if (!pfi.exists() || pfi.isSymLink() || !pfi.isFile()) {
            cleanup();
            const QString msg = trWorkspace("Project path is missing, not a regular file or a symbolic link.");
            setErr(error, msg);
            return objectError(msg);
        }
        int schemaVersion = 0;
        const QString dest = QDir(staging).filePath(QStringLiteral("project.fsproj"));
        if (!snapshotSqliteReadOnly(pfi.absoluteFilePath(), dest, &schemaVersion, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        QString sha;
        qint64 bytes = 0;
        if (!sha256RegularFile(dest, kMaxDatabaseBackupBytes, sha, &bytes, nullptr, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        manifest.insert(QStringLiteral("project"), QJsonObject{{QStringLiteral("file"), QStringLiteral("project.fsproj")},
                                                               {QStringLiteral("schemaVersion"), schemaVersion},
                                                               {QStringLiteral("bytes"), static_cast<double>(bytes)},
                                                               {QStringLiteral("sha256"), sha}});
    }
    if (!corpusDir.isEmpty()) {
        const QFileInfo cfi(corpusDir);
        if (!cfi.exists() || cfi.isSymLink() || !cfi.isDir()) {
            cleanup();
            const QString msg = trWorkspace("Corpus directory is missing, not a directory or a symbolic link.");
            setErr(error, msg);
            return objectError(msg);
        }
        const QString dbSource = QDir(cfi.absoluteFilePath()).filePath(QString::fromLatin1(CorpusIndex::kDatabaseFileName));
        const QFileInfo dbfi(dbSource);
        if (!dbfi.exists() || dbfi.isSymLink() || !dbfi.isFile()) {
            cleanup();
            const QString msg = trWorkspace("Corpus database corpus.sqlite is missing, not a regular file or a symbolic link.");
            setErr(error, msg);
            return objectError(msg);
        }
        const QString corpusOut = QDir(staging).filePath(QStringLiteral("corpus"));
        if (!makeNewDirectory(corpusOut, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        const QString dbDest = QDir(corpusOut).filePath(QString::fromLatin1(CorpusIndex::kDatabaseFileName));
        int schemaVersion = 0;
        if (!snapshotSqliteReadOnly(dbfi.absoluteFilePath(), dbDest, &schemaVersion, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        QString sha;
        qint64 bytes = 0;
        if (!sha256RegularFile(dbDest, kMaxDatabaseBackupBytes, sha, &bytes, nullptr, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        manifest.insert(QStringLiteral("corpus"), QJsonObject{{QStringLiteral("dir"), QStringLiteral("corpus")},
                                                              {QStringLiteral("database"), QString::fromLatin1(CorpusIndex::kDatabaseFileName)},
                                                              {QStringLiteral("schemaVersion"), schemaVersion},
                                                              {QStringLiteral("bytes"), static_cast<double>(bytes)},
                                                              {QStringLiteral("sha256"), sha}});
    }
    if (!options.settings.isEmpty()) {
        const QString settingsData = QDir(staging).filePath(QStringLiteral("settings.json"));
        const QByteArray bytes = QJsonDocument(settings).toJson(QJsonDocument::Indented);
        if (bytes.size() > kMaxSettingsBytes || !writeNewFile(settingsData, bytes, &err)) {
            cleanup();
            const QString msg = err.isEmpty() ? trWorkspace("Sanitized workspace settings exceed the 64 KiB bound.") : err;
            setErr(error, msg);
            return objectError(msg);
        }
        QString sha;
        qint64 size = 0;
        if (!sha256RegularFile(settingsData, kMaxSettingsBytes, sha, &size, nullptr, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        manifest.insert(QStringLiteral("settings"), QJsonObject{{QStringLiteral("file"), QStringLiteral("settings.json")},
                                                                {QStringLiteral("bytes"), static_cast<double>(size)},
                                                                {QStringLiteral("sha256"), sha}});
    }
    manifest.insert(QStringLiteral("excludes"), QJsonArray{QStringLiteral("firmware artifact payloads"), QStringLiteral("raw serial logs"),
                                                           QStringLiteral("NVRAM values"), QStringLiteral("private keys"), QStringLiteral("external tool caches")});
    manifest.insert(QStringLiteral("limitations"), QJsonArray{QStringLiteral("Backup contains metadata-only SQLite snapshots, manifest digests and optional non-secret settings; firmware images remain external read-only inputs and are never copied."),
                                                              QStringLiteral("Backup integrity is verified by SHA-256 digests and SQLite checks only; no authenticity or owner-signature claim is made.")});
    const QByteArray manifestBytes = QJsonDocument(manifest).toJson(QJsonDocument::Indented);
    if (!writeNewFile(QDir(staging).filePath(QStringLiteral("manifest.json")), manifestBytes, &err)) {
        cleanup();
        setErr(error, err);
        return objectError(err);
    }
    if (::rename(QFile::encodeName(staging).constData(), QFile::encodeName(backupInfo.absoluteFilePath()).constData()) != 0) {
        const int saved = errno;
        cleanup();
        const QString msg = trWorkspace("Cannot publish workspace backup atomically: %1").arg(QString::fromLocal8Bit(std::strerror(saved)));
        setErr(error, msg);
        return objectError(msg);
    }
    if (error)
        error->clear();
    return QJsonObject{{QStringLiteral("ok"), true},
                       {QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-backup-result.v1")},
                       {QStringLiteral("backupDir"), backupInfo.absoluteFilePath()},
                       {QStringLiteral("manifestSha256"), QString::fromLatin1(QCryptographicHash::hash(manifestBytes, QCryptographicHash::Sha256).toHex())},
                       {QStringLiteral("manifest"), manifest},
                       {QStringLiteral("metadataOnly"), true},
                       {QStringLiteral("containsFirmwareBytes"), false},
                       {QStringLiteral("limitations"), manifest.value(QStringLiteral("limitations"))}};
}

QJsonObject verifyWorkspaceBackup(const QString &backupDir, QString *error)
{
    return verifyBackupInternal(backupDir, error, nullptr);
}

QJsonObject restoreWorkspaceBackup(const QString &backupDir, const QString &targetDir, QString *error)
{
    QStringList verifyErrors;
    const QJsonObject verification = verifyBackupInternal(backupDir, error, &verifyErrors);
    if (!verification.value(QStringLiteral("ok")).toBool() || !verification.value(QStringLiteral("valid")).toBool()) {
        QJsonObject o = verification;
        o.insert(QStringLiteral("restored"), false);
        o.insert(QStringLiteral("ok"), false);
        return o;
    }
    const QJsonObject manifest = verification.value(QStringLiteral("manifest")).toObject();
    const QFileInfo targetInfo(targetDir);
    if (targetDir.trimmed().isEmpty())
        return objectError(trWorkspace("Restore target directory is empty."));
    if (targetInfo.exists() || targetInfo.isSymLink()) {
        const QString msg = trWorkspace("Refusing to overwrite existing restore target: %1").arg(targetDir);
        setErr(error, msg);
        return objectError(msg);
    }
    QString parent;
    if (!realParentDirectory(targetDir, parent, error))
        return objectError(error ? *error : trWorkspace("Restore target parent is unsafe."));
    const QString staging = tempSibling(targetInfo.absoluteFilePath(), QStringLiteral("restore-tmp"));
    if (!makeNewDirectory(staging, error))
        return objectError(error ? *error : trWorkspace("Cannot create restore staging directory."));
    auto cleanup = [&]() { removeOwnedDirectory(staging); };
    const QDir backupRoot(QFileInfo(backupDir).absoluteFilePath());
    QString err;
    QJsonObject result{{QStringLiteral("ok"), true},
                       {QStringLiteral("schema"), QStringLiteral("firmwarescope.workspace-restore-result.v1")},
                       {QStringLiteral("restored"), true},
                       {QStringLiteral("targetDir"), targetInfo.absoluteFilePath()},
                       {QStringLiteral("backupManifestSha256"), verification.value(QStringLiteral("manifestSha256"))},
                       {QStringLiteral("conflicts"), QJsonArray{}},
                       {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Restore creates a brand-new workspace copy; the original backup and original workspace are never deleted or modified."),
                                                                  QStringLiteral("Firmware artifact payloads are not in the backup; relink read-only source images after restore if their paths changed.")}}};
    if (manifest.contains(QStringLiteral("project"))) {
        const QJsonObject comp = manifest.value(QStringLiteral("project")).toObject();
        const QString destPath = QDir(staging).filePath(comp.value(QStringLiteral("file")).toString());
        if (!copyRegularNoClobber(backupRoot.filePath(comp.value(QStringLiteral("file")).toString()), destPath, kMaxDatabaseBackupBytes, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        // Migrate/validate the restored copy only. Original backup remains untouched.
        ProjectStore restored;
        if (!restored.open(destPath, &err)) {
            cleanup();
            const QString msg = trWorkspace("Restored project failed validation/migration: %1").arg(err);
            setErr(error, msg);
            return objectError(msg);
        }
        const int migratedSchema = restored.schemaVersion();
        restored.close();
        result.insert(QStringLiteral("restoredProjectPath"), destPath);
        result.insert(QStringLiteral("projectSchemaVersion"), migratedSchema);
        result.insert(QStringLiteral("projectBackupSchemaVersion"), comp.value(QStringLiteral("schemaVersion")).toInt());
        result.insert(QStringLiteral("projectMigratedOnRestore"), comp.value(QStringLiteral("schemaVersion")).toInt() < migratedSchema);
    }
    if (manifest.contains(QStringLiteral("corpus"))) {
        const QJsonObject comp = manifest.value(QStringLiteral("corpus")).toObject();
        const QString corpusDir = QDir(staging).filePath(comp.value(QStringLiteral("dir")).toString());
        if (!makeNewDirectory(corpusDir, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        const QString destDb = QDir(corpusDir).filePath(comp.value(QStringLiteral("database")).toString());
        const QString srcDir = backupRoot.filePath(comp.value(QStringLiteral("dir")).toString());
        if (!copyRegularNoClobber(QDir(srcDir).filePath(comp.value(QStringLiteral("database")).toString()), destDb, kMaxDatabaseBackupBytes, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        CorpusIndex restored;
        if (!restored.open(corpusDir, &err)) {
            cleanup();
            const QString msg = trWorkspace("Restored corpus failed validation/migration: %1").arg(err);
            setErr(error, msg);
            return objectError(msg);
        }
        const int migratedSchema = restored.schemaVersion();
        restored.close();
        result.insert(QStringLiteral("restoredCorpusDir"), corpusDir);
        result.insert(QStringLiteral("corpusSchemaVersion"), migratedSchema);
        result.insert(QStringLiteral("corpusBackupSchemaVersion"), comp.value(QStringLiteral("schemaVersion")).toInt());
        result.insert(QStringLiteral("corpusMigratedOnRestore"), comp.value(QStringLiteral("schemaVersion")).toInt() < migratedSchema);
    }
    if (manifest.contains(QStringLiteral("settings"))) {
        const QString destSettings = QDir(staging).filePath(QStringLiteral("settings.json"));
        if (!copyRegularNoClobber(backupRoot.filePath(QStringLiteral("settings.json")), destSettings, kMaxSettingsBytes, &err)) {
            cleanup();
            setErr(error, err);
            return objectError(err);
        }
        result.insert(QStringLiteral("restoredSettingsPath"), destSettings);
    }
    if (::rename(QFile::encodeName(staging).constData(), QFile::encodeName(targetInfo.absoluteFilePath()).constData()) != 0) {
        const int saved = errno;
        cleanup();
        const QString msg = trWorkspace("Cannot publish restored workspace atomically: %1").arg(QString::fromLocal8Bit(std::strerror(saved)));
        setErr(error, msg);
        return objectError(msg);
    }
    // Publish staging atomically then update returned paths to the final destination.
    const QString restoredProjectPathFinal = result.contains(QStringLiteral("restoredProjectPath"))
                                                 ? QDir(targetInfo.absoluteFilePath()).filePath(QFileInfo(result.value(QStringLiteral("restoredProjectPath")).toString()).fileName())
                                                 : QString();
    const QString restoredCorpusPathFinal = result.contains(QStringLiteral("restoredCorpusDir"))
                                                ? QDir(targetInfo.absoluteFilePath()).filePath(QFileInfo(result.value(QStringLiteral("restoredCorpusDir")).toString()).fileName())
                                                : QString();
    const QString restoredSettingsPathFinal = result.contains(QStringLiteral("restoredSettingsPath"))
                                                  ? QDir(targetInfo.absoluteFilePath()).filePath(QStringLiteral("settings.json"))
                                                  : QString();
    if (!restoredProjectPathFinal.isEmpty())
        result.insert(QStringLiteral("restoredProjectPath"), restoredProjectPathFinal);
    if (!restoredCorpusPathFinal.isEmpty())
        result.insert(QStringLiteral("restoredCorpusDir"), restoredCorpusPathFinal);
    if (!restoredSettingsPathFinal.isEmpty())
        result.insert(QStringLiteral("restoredSettingsPath"), restoredSettingsPathFinal);
    if (error)
        error->clear();
    return result;
}

} // namespace fs
