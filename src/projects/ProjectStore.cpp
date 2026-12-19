#include "projects/ProjectStore.h"

#include "binary/Binary.h"
#include "core/Guid.h"
#include "core/Hash.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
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

std::atomic<quint64> gConnectionCounter{0};

QString tr(const char *text)
{
    return QCoreApplication::translate("fs::ProjectStore", text);
}

QString nowIso()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

void setError(QString *error, const QString &text)
{
    if (error)
        *error = text;
}

bool validSha(const QString &sha)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-fA-F]{64}$"));
    return re.match(sha).hasMatch();
}

bool writeNewFile(const QString &path, const QByteArray &bytes, QString *error)
{
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        setError(error, tr("Cannot create file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    size_t done = 0;
    while (done < static_cast<size_t>(bytes.size())) {
        const ssize_t n = ::write(fd, bytes.constData() + done, static_cast<size_t>(bytes.size()) - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            ::unlink(encoded.constData());
            setError(error, tr("Cannot write file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved))));
            return false;
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        const int saved = errno;
        ::close(fd);
        ::unlink(encoded.constData());
        setError(error, tr("Cannot flush file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved))));
        return false;
    }
    ::close(fd);
    return true;
}

} // namespace

ProjectStore::ProjectStore() = default;

ProjectStore::~ProjectStore()
{
    close();
}

bool ProjectStore::openConnection(const QString &path, QString *error, bool readOnly)
{
    if (open_)
        close();
    connectionName_ = QStringLiteral("firmwarescope_project_%1").arg(++gConnectionCounter);
    db_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    if (readOnly)
        db_.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
    db_.setDatabaseName(path);
    if (!db_.open()) {
        const QString err = db_.lastError().text();
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
        setError(error, tr("Cannot open project database '%1': %2").arg(path, err));
        return false;
    }
    QSqlQuery q(db_);
    const QStringList pragmas = readOnly
                                    ? QStringList{QStringLiteral("PRAGMA foreign_keys = ON"), QStringLiteral("PRAGMA busy_timeout = 5000"), QStringLiteral("PRAGMA query_only = ON")}
                                    : QStringList{QStringLiteral("PRAGMA foreign_keys = ON"), QStringLiteral("PRAGMA busy_timeout = 5000"),
                                                  QStringLiteral("PRAGMA journal_mode = WAL"), QStringLiteral("PRAGMA synchronous = NORMAL")};
    for (const QString &p : pragmas) {
        if (!q.exec(p)) {
            setError(error, tr("Cannot configure project database: %1").arg(q.lastError().text()));
            close();
            return false;
        }
    }
    path_ = QFileInfo(path).absoluteFilePath();
    open_ = true;
    schemaVersion_ = 0;
    return true;
}

bool ProjectStore::exec(const QString &sql, QString *error, const QVariantList &binds) const
{
    QSqlQuery q(db_);
    if (!q.prepare(sql)) {
        setError(error, q.lastError().text());
        return false;
    }
    for (const QVariant &v : binds)
        q.addBindValue(v);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

bool ProjectStore::applyMigrations(QString *error, int targetVersion)
{
    int current = 0;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("PRAGMA user_version")) || !q.next()) {
            setError(error, tr("Cannot read project schema version: %1").arg(q.lastError().text()));
            return false;
        }
        current = q.value(0).toInt();
    }
    const int target = targetVersion;
    if (target < current) {
        setError(error, tr("Project schema version %1 cannot be downgraded to %2.").arg(current).arg(target));
        return false;
    }
    while (current < target) {
        const int next = current + 1;
        if (!db_.transaction()) {
            setError(error, tr("Cannot start project migration transaction: %1").arg(db_.lastError().text()));
            return false;
        }
        bool ok = true;
        QString err;
        if (next == 1) {
            const QStringList statements = {
                QStringLiteral("CREATE TABLE images ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "path TEXT NOT NULL, "
                               "sha256 TEXT NOT NULL UNIQUE, "
                               "size INTEGER NOT NULL, "
                               "mtime_ms INTEGER NOT NULL, "
                               "label TEXT NOT NULL DEFAULT '', "
                               "status TEXT NOT NULL DEFAULT 'unverified', "
                               "added_at TEXT NOT NULL)"),
                QStringLiteral("CREATE TABLE bookmarks ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "image_id INTEGER NOT NULL REFERENCES images(id) ON DELETE CASCADE, "
                               "node_key TEXT NOT NULL, "
                               "label TEXT NOT NULL DEFAULT '', "
                               "created_at TEXT NOT NULL, "
                               "UNIQUE(image_id, node_key))"),
                QStringLiteral("CREATE TABLE notes ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "image_id INTEGER NOT NULL REFERENCES images(id) ON DELETE CASCADE, "
                               "node_key TEXT NOT NULL DEFAULT '', "
                               "text TEXT NOT NULL, "
                               "created_at TEXT NOT NULL, "
                               "updated_at TEXT NOT NULL)"),
                QStringLiteral("CREATE TABLE guid_labels ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "guid TEXT NOT NULL, "
                               "label TEXT NOT NULL, "
                               "source TEXT NOT NULL DEFAULT '', "
                               "created_at TEXT NOT NULL, "
                               "UNIQUE(guid, label, source))"),
                QStringLiteral("CREATE TABLE saved_searches ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "name TEXT NOT NULL, "
                               "query TEXT NOT NULL, "
                               "mode TEXT NOT NULL, "
                               "created_at TEXT NOT NULL)"),
                QStringLiteral("CREATE TABLE ai_messages ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "image_sha TEXT NOT NULL DEFAULT '', "
                               "role TEXT NOT NULL, "
                               "content TEXT NOT NULL, "
                               "model TEXT NOT NULL DEFAULT '', "
                               "created_at TEXT NOT NULL)"),
                QStringLiteral("CREATE INDEX idx_bookmarks_image ON bookmarks(image_id)"),
                QStringLiteral("CREATE INDEX idx_notes_image ON notes(image_id)"),
            };
            for (const QString &sql : statements) {
                if (!exec(sql, &err)) {
                    ok = false;
                    break;
                }
            }
        } else if (next == 2) {
            if (!exec(QStringLiteral("CREATE TABLE export_history ("
                                     "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                                     "image_sha TEXT NOT NULL DEFAULT '', "
                                     "format TEXT NOT NULL, "
                                     "path TEXT NOT NULL, "
                                     "exported_at TEXT NOT NULL)"),
                      &err)) {
                ok = false;
            }
        } else if (next == 3) {
            const QStringList statements = {
                QStringLiteral("CREATE TABLE knowledge ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "image_sha TEXT NOT NULL, "
                               "kind TEXT NOT NULL, "
                               "stable_key TEXT NOT NULL, "
                               "name TEXT NOT NULL, "
                               "search_text TEXT NOT NULL DEFAULT '', "
                               "payload TEXT NOT NULL DEFAULT '{}', "
                               "created_at TEXT NOT NULL, "
                               "UNIQUE(image_sha, kind, stable_key))"),
                QStringLiteral("CREATE INDEX idx_knowledge_image ON knowledge(image_sha)"),
                QStringLiteral("CREATE INDEX idx_knowledge_kind ON knowledge(kind)"),
                QStringLiteral("CREATE INDEX idx_knowledge_name ON knowledge(name)"),
                QStringLiteral("CREATE TABLE analysis_history ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "image_sha TEXT NOT NULL, "
                               "analysis_kind TEXT NOT NULL, "
                               "status TEXT NOT NULL, "
                               "details TEXT NOT NULL DEFAULT '{}', "
                               "provenance TEXT NOT NULL DEFAULT '', "
                               "created_at TEXT NOT NULL)"),
                QStringLiteral("CREATE INDEX idx_analysis_history_image ON analysis_history(image_sha, id)"),
            };
            for (const QString &sql : statements) {
                if (!exec(sql, &err)) {
                    ok = false;
                    break;
                }
            }
        } else if (next == 4) {
            const QStringList statements = {
                QStringLiteral("CREATE TABLE artifact_versions ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "artifact_name TEXT NOT NULL, "
                               "sha256 TEXT NOT NULL, "
                               "size INTEGER NOT NULL DEFAULT 0, "
                               "note TEXT NOT NULL DEFAULT '', "
                               "created_at TEXT NOT NULL, "
                               "UNIQUE(artifact_name, sha256))"),
                QStringLiteral("CREATE INDEX idx_artifact_versions_name ON artifact_versions(artifact_name, id)"),
                QStringLiteral("CREATE TABLE analysis_cache ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "cache_key TEXT NOT NULL UNIQUE, "
                               "image_sha TEXT NOT NULL, "
                               "analysis_kind TEXT NOT NULL, "
                               "parameters_json TEXT NOT NULL DEFAULT '{}', "
                               "result_json TEXT NOT NULL, "
                               "bytes INTEGER NOT NULL, "
                               "created_at TEXT NOT NULL, "
                               "last_used_at TEXT NOT NULL)"),
                QStringLiteral("CREATE INDEX idx_analysis_cache_image ON analysis_cache(image_sha, analysis_kind)"),
                QStringLiteral("CREATE INDEX idx_analysis_cache_used ON analysis_cache(last_used_at, id)"),
                QStringLiteral("CREATE TABLE comparison_history ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "old_sha256 TEXT NOT NULL, "
                               "new_sha256 TEXT NOT NULL, "
                               "mode TEXT NOT NULL, "
                               "summary_json TEXT NOT NULL DEFAULT '{}', "
                               "created_at TEXT NOT NULL)"),
                QStringLiteral("CREATE INDEX idx_comparison_history_pair ON comparison_history(old_sha256, new_sha256, id)"),
                QStringLiteral("CREATE TABLE profiles ("
                               "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "name TEXT NOT NULL UNIQUE, "
                               "kind TEXT NOT NULL, "
                               "payload_json TEXT NOT NULL, "
                               "created_at TEXT NOT NULL, "
                               "updated_at TEXT NOT NULL)"),
            };
            for (const QString &sql : statements) {
                if (!exec(sql, &err)) {
                    ok = false;
                    break;
                }
            }
        }
        if (ok && !exec(QStringLiteral("PRAGMA user_version = %1").arg(next), &err))
            ok = false;
        if (ok && !db_.commit()) {
            ok = false;
            err = db_.lastError().text();
        }
        if (!ok) {
            db_.rollback();
            setError(error, tr("Project schema migration to version %1 failed: %2").arg(next).arg(err));
            return false;
        }
        current = next;
    }
    schemaVersion_ = current;
    return true;
}

bool ProjectStore::createDatabase(const QString &path, int schemaVersion, QString *error)
{
    if (schemaVersion < 1 || schemaVersion > kSchemaVersion) {
        setError(error, tr("Unsupported target schema version %1.").arg(schemaVersion));
        return false;
    }
    if (path.trimmed().isEmpty()) {
        setError(error, tr("No project path was provided."));
        return false;
    }
    const QFileInfo fi(path);
    if (fi.exists() || fi.isSymLink()) {
        setError(error, tr("Refusing to overwrite existing project path: %1").arg(path));
        return false;
    }
    if (!fi.absoluteDir().exists()) {
        setError(error, tr("Project directory does not exist: %1").arg(fi.absolutePath()));
        return false;
    }
    // Exclusively create the database file first so an existing path can never be overwritten.
    const QByteArray encoded = QFile::encodeName(fi.absoluteFilePath());
    const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        setError(error, tr("Cannot create project file '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    ::close(fd);

    if (!openConnection(fi.absoluteFilePath(), error)) {
        ::unlink(encoded.constData());
        return false;
    }
    QString err;
    if (!applyMigrations(&err, schemaVersion)) {
        setError(error, err);
        close();
        QFile::remove(fi.absoluteFilePath());
        QFile::remove(fi.absoluteFilePath() + QStringLiteral("-wal"));
        QFile::remove(fi.absoluteFilePath() + QStringLiteral("-shm"));
        return false;
    }
    return true;
}

bool ProjectStore::createNew(const QString &path, QString *error)
{
    return createDatabase(path, kSchemaVersion, error);
}

bool ProjectStore::open(const QString &path, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) {
        setError(error, tr("Project file does not exist or is not a regular file: %1").arg(path));
        return false;
    }
    if (!openConnection(fi.absoluteFilePath(), error))
        return false;
    int version = 0;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("PRAGMA user_version")) || !q.next()) {
            setError(error, tr("Cannot read project schema version: %1").arg(q.lastError().text()));
            close();
            return false;
        }
        version = q.value(0).toInt();
    }
    if (version <= 0) {
        setError(error, tr("This SQLite database is not a FirmwareScope project (schema version is missing)."));
        close();
        return false;
    }
    if (version > kSchemaVersion) {
        setError(error, tr("Project schema version %1 is newer than this build supports (%2).").arg(version).arg(kSchemaVersion));
        close();
        return false;
    }
    schemaVersion_ = version;
    if (!applyMigrations(error)) {
        close();
        return false;
    }
    return true;
}

bool ProjectStore::openReadOnly(const QString &path, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        setError(error, tr("Project file does not exist, is not a regular file or is a symbolic link: %1").arg(path));
        return false;
    }
    if (!openConnection(fi.absoluteFilePath(), error, true))
        return false;
    int version = 0;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("PRAGMA user_version")) || !q.next()) {
            setError(error, tr("Cannot read project schema version: %1").arg(q.lastError().text()));
            close();
            return false;
        }
        version = q.value(0).toInt();
    }
    if (version <= 0) {
        setError(error, tr("This SQLite database is not a FirmwareScope project (schema version is missing)."));
        close();
        return false;
    }
    if (version != kSchemaVersion) {
        setError(error, tr("Project schema version %1 requires a writable open/migration to version %2; read-only access was not granted.")
                            .arg(version)
                            .arg(kSchemaVersion));
        close();
        return false;
    }
    schemaVersion_ = version;
    path_ = fi.absoluteFilePath();
    return true;
}

void ProjectStore::close()
{
    if (!connectionName_.isEmpty()) {
        if (db_.isValid())
            db_.close();
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
    }
    open_ = false;
    schemaVersion_ = 0;
    path_.clear();
}

bool ProjectStore::insertImageInternal(const ProjectImage &image, QString *error, qint64 *idOut)
{
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO images(path, sha256, size, mtime_ms, label, status, added_at) VALUES(?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(image.path);
    q.addBindValue(image.sha256.toLower());
    q.addBindValue(image.size);
    q.addBindValue(image.mtimeMs);
    q.addBindValue(image.label);
    q.addBindValue(image.status.isEmpty() ? QStringLiteral("unverified") : image.status);
    q.addBindValue(image.addedAt.isEmpty() ? nowIso() : image.addedAt);
    if (!q.exec()) {
        setError(error, tr("Cannot store image in project: %1").arg(q.lastError().text()));
        return false;
    }
    if (idOut)
        *idOut = q.lastInsertId().toLongLong();
    return true;
}

bool ProjectStore::addImage(const QString &imagePath, const QString &sha256, qint64 size, qint64 mtimeMs,
                            const QString &label, QString *error, qint64 *idOut)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (imagePath.trimmed().isEmpty() || !validSha(sha256)) {
        setError(error, tr("Cannot add image: path is empty or SHA-256 is not a 64-digit hexadecimal value."));
        return false;
    }
    if (size < 0) {
        setError(error, tr("Cannot add image: negative size."));
        return false;
    }
    if (label.size() > 512) {
        setError(error, tr("Image label is too long (maximum 512 characters)."));
        return false;
    }
    ProjectImage img;
    img.path = QFileInfo(imagePath).absoluteFilePath();
    img.sha256 = sha256.toLower();
    img.size = size;
    img.mtimeMs = mtimeMs;
    img.label = label.trimmed();
    img.status = QStringLiteral("unverified");
    img.addedAt = nowIso();

    QSqlQuery exists(db_);
    exists.prepare(QStringLiteral("SELECT id FROM images WHERE sha256 = ?"));
    exists.addBindValue(img.sha256);
    if (exists.exec() && exists.next()) {
        setError(error, tr("An image with the same SHA-256 is already in this project (image id %1).").arg(exists.value(0).toLongLong()));
        return false;
    }
    if (!db_.transaction()) {
        setError(error, tr("Cannot start project transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    if (!insertImageInternal(img, error, idOut)) {
        db_.rollback();
        return false;
    }
    // Record artifact version history alongside the image reference. The logical artifact name
    // is the user label when present, otherwise the source file name.
    const QString artifactName = img.label.trimmed().isEmpty() ? QFileInfo(img.path).fileName() : img.label.trimmed();
    if (!artifactName.isEmpty() && artifactName.size() <= 512) {
        QSqlQuery ver(db_);
        ver.prepare(QStringLiteral("INSERT OR IGNORE INTO artifact_versions(artifact_name, sha256, size, note, created_at) VALUES(?, ?, ?, ?, ?)"));
        ver.addBindValue(artifactName);
        ver.addBindValue(img.sha256);
        ver.addBindValue(img.size);
        ver.addBindValue(QStringLiteral("Image added to project"));
        ver.addBindValue(img.addedAt);
        if (!ver.exec()) {
            setError(error, tr("Cannot record artifact version: %1").arg(ver.lastError().text()));
            db_.rollback();
            return false;
        }
    }
    if (!db_.commit()) {
        setError(error, tr("Cannot commit project transaction: %1").arg(db_.lastError().text()));
        db_.rollback();
        return false;
    }
    return true;
}

QVector<ProjectImage> ProjectStore::images(QString *error) const
{
    QVector<ProjectImage> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT id, path, sha256, size, mtime_ms, label, status, added_at FROM images ORDER BY id"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        ProjectImage img;
        img.id = q.value(0).toLongLong();
        img.path = q.value(1).toString();
        img.sha256 = q.value(2).toString();
        img.size = q.value(3).toLongLong();
        img.mtimeMs = q.value(4).toLongLong();
        img.label = q.value(5).toString();
        img.status = q.value(6).toString();
        img.addedAt = q.value(7).toString();
        out.push_back(std::move(img));
    }
    return out;
}

bool ProjectStore::removeImage(qint64 imageId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM images WHERE id = ?"));
    q.addBindValue(imageId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    if (q.numRowsAffected() == 0) {
        setError(error, tr("Image id %1 was not found in the project.").arg(imageId));
        return false;
    }
    return true;
}

bool ProjectStore::relinkImage(qint64 imageId, const QString &newPath, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT sha256 FROM images WHERE id = ?"));
    q.addBindValue(imageId);
    if (!q.exec() || !q.next()) {
        setError(error, tr("Image id %1 was not found in the project.").arg(imageId));
        return false;
    }
    const QString expected = q.value(0).toString();
    const QFileInfo fi(newPath);
    if (!fi.exists() || !fi.isFile()) {
        setError(error, tr("Replacement file does not exist or is not a regular file: %1").arg(newPath));
        return false;
    }
    QString actual;
    try {
        auto src = FileByteSource::open(fi.absoluteFilePath());
        actual = sha256Hex(*src);
    } catch (const std::exception &e) {
        setError(error, tr("Cannot read replacement file: %1").arg(QString::fromUtf8(e.what())));
        return false;
    }
    if (actual.compare(expected, Qt::CaseInsensitive) != 0) {
        setError(error, tr("Replacement file SHA-256 does not match the project record. Expected %1, found %2.").arg(expected, actual));
        return false;
    }
    QSqlQuery u(db_);
    u.prepare(QStringLiteral("UPDATE images SET path = ?, size = ?, mtime_ms = ?, status = 'relinked' WHERE id = ?"));
    u.addBindValue(fi.absoluteFilePath());
    u.addBindValue(fi.size());
    u.addBindValue(fi.lastModified().toMSecsSinceEpoch());
    u.addBindValue(imageId);
    if (!u.exec()) {
        setError(error, u.lastError().text());
        return false;
    }
    return true;
}

QString ProjectStore::verifyImage(qint64 imageId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return QStringLiteral("error");
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT path, sha256 FROM images WHERE id = ?"));
    q.addBindValue(imageId);
    if (!q.exec() || !q.next()) {
        setError(error, tr("Image id %1 was not found in the project.").arg(imageId));
        return QStringLiteral("error");
    }
    const QString storedPath = q.value(0).toString();
    const QString expected = q.value(1).toString();
    const QFileInfo fi(storedPath);
    auto updateStatus = [&](const QString &status) {
        QSqlQuery u(db_);
        u.prepare(QStringLiteral("UPDATE images SET status = ? WHERE id = ?"));
        u.addBindValue(status);
        u.addBindValue(imageId);
        return u.exec();
    };
    if (!fi.exists() || !fi.isFile()) {
        updateStatus(QStringLiteral("missing"));
        return QStringLiteral("missing");
    }
    try {
        auto src = FileByteSource::open(fi.absoluteFilePath());
        const QString actual = sha256Hex(*src);
        if (actual.compare(expected, Qt::CaseInsensitive) == 0) {
            updateStatus(QStringLiteral("ok"));
            return QStringLiteral("ok");
        }
        updateStatus(QStringLiteral("modified"));
        return QStringLiteral("modified");
    } catch (const std::exception &e) {
        setError(error, tr("Cannot verify image file: %1").arg(QString::fromUtf8(e.what())));
        return QStringLiteral("error");
    }
}

bool ProjectStore::insertBookmarkInternal(qint64 imageId, const QString &nodeKey, const QString &label,
                                          const QString &createdAt, QString *error)
{
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO bookmarks(image_id, node_key, label, created_at) VALUES(?, ?, ?, ?)"));
    q.addBindValue(imageId);
    q.addBindValue(nodeKey);
    q.addBindValue(label);
    q.addBindValue(createdAt);
    if (!q.exec()) {
        setError(error, tr("Cannot store bookmark: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

bool ProjectStore::addBookmark(qint64 imageId, const QString &nodeKey, const QString &label, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (nodeKey.isEmpty() || nodeKey.size() > 1024 || label.size() > 512) {
        setError(error, tr("Bookmark key or label is empty or exceeds its size limit."));
        return false;
    }
    return insertBookmarkInternal(imageId, nodeKey, label.trimmed(), nowIso(), error);
}

bool ProjectStore::removeBookmark(qint64 bookmarkId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM bookmarks WHERE id = ?"));
    q.addBindValue(bookmarkId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectBookmark> ProjectStore::bookmarks(qint64 imageId, QString *error) const
{
    QVector<ProjectBookmark> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, image_id, node_key, label, created_at FROM bookmarks WHERE image_id = ? ORDER BY id"));
    q.addBindValue(imageId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toLongLong(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString()});
    return out;
}

bool ProjectStore::insertNoteInternal(qint64 imageId, const QString &nodeKey, const QString &text,
                                      const QString &createdAt, QString *error)
{
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO notes(image_id, node_key, text, created_at, updated_at) VALUES(?, ?, ?, ?, ?)"));
    q.addBindValue(imageId);
    q.addBindValue(nodeKey);
    q.addBindValue(text);
    q.addBindValue(createdAt);
    q.addBindValue(createdAt);
    if (!q.exec()) {
        setError(error, tr("Cannot store note: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

bool ProjectStore::addNote(qint64 imageId, const QString &nodeKey, const QString &text, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (nodeKey.size() > 1024 || text.trimmed().isEmpty() || text.size() > 65536) {
        setError(error, tr("Note text is empty or exceeds the 65536-character limit."));
        return false;
    }
    return insertNoteInternal(imageId, nodeKey, text, nowIso(), error);
}

bool ProjectStore::removeNote(qint64 noteId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM notes WHERE id = ?"));
    q.addBindValue(noteId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectNote> ProjectStore::notes(qint64 imageId, QString *error) const
{
    QVector<ProjectNote> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, image_id, node_key, text, created_at, updated_at FROM notes WHERE image_id = ? ORDER BY id"));
    q.addBindValue(imageId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toLongLong(), q.value(2).toString(), q.value(3).toString(),
                       q.value(4).toString(), q.value(5).toString()});
    return out;
}

bool ProjectStore::insertGuidLabelInternal(const QString &guid, const QString &label, const QString &source,
                                           const QString &createdAt, QString *error)
{
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR IGNORE INTO guid_labels(guid, label, source, created_at) VALUES(?, ?, ?, ?)"));
    q.addBindValue(guid);
    q.addBindValue(label);
    q.addBindValue(source);
    q.addBindValue(createdAt);
    if (!q.exec()) {
        setError(error, tr("Cannot store GUID label: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

bool ProjectStore::addGuidLabel(const QString &guid, const QString &label, const QString &source, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const auto parsed = Guid::parse(guid.toStdString());
    if (!parsed) {
        setError(error, tr("GUID '%1' is not in canonical 8-4-4-4-12 form.").arg(guid));
        return false;
    }
    const QString canonical = QString::fromStdString(parsed->toString());
    const QString lbl = label.trimmed();
    if (lbl.isEmpty() || lbl.size() > 256) {
        setError(error, tr("GUID label is empty or longer than 256 characters."));
        return false;
    }
    QString src = source.trimmed();
    if (src.isEmpty())
        src = QStringLiteral("User-defined");
    if (src.size() > 256) {
        setError(error, tr("GUID label source is longer than 256 characters."));
        return false;
    }
    return insertGuidLabelInternal(canonical, lbl, src, nowIso(), error);
}

bool ProjectStore::removeGuidLabel(qint64 labelId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM guid_labels WHERE id = ?"));
    q.addBindValue(labelId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectGuidLabel> ProjectStore::guidLabels(QString *error) const
{
    QVector<ProjectGuidLabel> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT id, guid, label, source, created_at FROM guid_labels ORDER BY guid, id"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString()});
    return out;
}

bool ProjectStore::addSavedSearch(const QString &name, const QString &query, const QString &mode, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (name.trimmed().isEmpty() || name.size() > 200 || query.isEmpty() || query.size() > 2048 || mode.size() > 32) {
        setError(error, tr("Saved search fields are empty or exceed their size limits."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO saved_searches(name, query, mode, created_at) VALUES(?, ?, ?, ?)"));
    q.addBindValue(name.trimmed());
    q.addBindValue(query);
    q.addBindValue(mode);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

bool ProjectStore::removeSavedSearch(qint64 searchId, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM saved_searches WHERE id = ?"));
    q.addBindValue(searchId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectSavedSearch> ProjectStore::savedSearches(QString *error) const
{
    QVector<ProjectSavedSearch> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT id, name, query, mode, created_at FROM saved_searches ORDER BY id"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString()});
    return out;
}

bool ProjectStore::addExportRecord(const QString &imageSha, const QString &format, const QString &path, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO export_history(image_sha, format, path, exported_at) VALUES(?, ?, ?, ?)"));
    q.addBindValue(imageSha);
    q.addBindValue(format);
    q.addBindValue(path);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectExportRecord> ProjectStore::exportHistory(QString *error) const
{
    QVector<ProjectExportRecord> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT id, image_sha, format, path, exported_at FROM export_history ORDER BY id DESC LIMIT 500"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString()});
    return out;
}

bool ProjectStore::addAiMessage(const QString &imageSha, const QString &role, const QString &content, const QString &model,
                                QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if ((role != QStringLiteral("user") && role != QStringLiteral("assistant")) || content.isEmpty() || content.size() > 512 * 1024 || model.size() > 200 || imageSha.size() > 128) {
        setError(error, tr("AI message role, size or image identifier is invalid."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO ai_messages(image_sha, role, content, model, created_at) VALUES(?, ?, ?, ?, ?)"));
    q.addBindValue(imageSha);
    q.addBindValue(role);
    q.addBindValue(content);
    q.addBindValue(model);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

bool ProjectStore::clearAiMessages(const QString &imageSha, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM ai_messages WHERE image_sha = ?"));
    q.addBindValue(imageSha);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

QVector<ProjectAiMessage> ProjectStore::aiMessages(const QString &imageSha, QString *error) const
{
    QVector<ProjectAiMessage> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, image_sha, role, content, model, created_at FROM ai_messages WHERE image_sha = ? ORDER BY id LIMIT 10000"));
    q.addBindValue(imageSha);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                       q.value(4).toString(), q.value(5).toString()});
    return out;
}

bool ProjectStore::upsertKnowledgeEntities(const QVector<ProjectKnowledgeEntity> &entities, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (entities.size() > kMaxKnowledgeBatch) {
        setError(error, tr("Knowledge batch of %1 entities exceeds the %2-entity transaction bound.").arg(entities.size()).arg(kMaxKnowledgeBatch));
        return false;
    }
    if (entities.isEmpty())
        return true;
    if (!db_.transaction()) {
        setError(error, tr("Cannot start knowledge index transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral("INSERT INTO knowledge(image_sha, kind, stable_key, name, search_text, payload, created_at) "
                                  "VALUES(?, ?, ?, ?, ?, ?, ?) "
                                  "ON CONFLICT(image_sha, kind, stable_key) DO UPDATE SET "
                                  "name = excluded.name, search_text = excluded.search_text, payload = excluded.payload"))) {
        setError(error, tr("Cannot prepare knowledge index statement: %1").arg(q.lastError().text()));
        db_.rollback();
        return false;
    }
    const QString now = nowIso();
    for (const ProjectKnowledgeEntity &e : entities) {
        if (!validSha(e.imageSha) || e.kind.trimmed().isEmpty() || e.kind.size() > 64 || e.stableKey.isEmpty() ||
            e.stableKey.size() > 512 || e.name.size() > 1024 || e.searchText.size() > 8192 ||
            e.payloadJson.size() > 16 * 1024) {
            setError(error, tr("Knowledge entity fields are empty or exceed their size limits (kind, key, name, search text or payload)."));
            db_.rollback();
            return false;
        }
        const QString payload = e.payloadJson.isEmpty() ? QStringLiteral("{}") : e.payloadJson;
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(payload.toUtf8(), &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            setError(error, tr("Knowledge entity payload is not a JSON object."));
            db_.rollback();
            return false;
        }
        q.bindValue(0, e.imageSha.toLower());
        q.bindValue(1, e.kind);
        q.bindValue(2, e.stableKey);
        q.bindValue(3, e.name);
        q.bindValue(4, e.searchText);
        q.bindValue(5, payload);
        q.bindValue(6, e.createdAt.isEmpty() ? now : e.createdAt);
        if (!q.exec()) {
            setError(error, tr("Cannot store knowledge entity: %1").arg(q.lastError().text()));
            db_.rollback();
            return false;
        }
    }
    if (!db_.commit()) {
        setError(error, tr("Cannot commit knowledge index transaction: %1").arg(db_.lastError().text()));
        db_.rollback();
        return false;
    }
    return true;
}

ProjectKnowledgePage ProjectStore::searchKnowledge(const ProjectKnowledgeQuery &query, QString *error) const
{
    ProjectKnowledgePage page;
    page.limit = std::clamp(query.limit, 1, kMaxKnowledgePage);
    page.offset = std::max(0, query.offset);
    if (!open_) {
        setError(error, tr("No project is open."));
        return page;
    }
    if (query.text.size() > 256 || query.kind.size() > 64 || query.imageSha.size() > 128) {
        setError(error, tr("Knowledge search text, kind or image filter exceeds its bounded size."));
        return page;
    }
    QString where = QStringLiteral(" WHERE 1=1");
    QVariantList binds;
    if (!query.imageSha.trimmed().isEmpty()) {
        where += QStringLiteral(" AND image_sha = ?");
        binds.append(query.imageSha.trimmed().toLower());
    }
    if (!query.kind.trimmed().isEmpty() && query.kind.trimmed().compare(QStringLiteral("all"), Qt::CaseInsensitive) != 0) {
        where += QStringLiteral(" AND kind = ?");
        binds.append(query.kind.trimmed());
    }
    const QString needle = query.text.trimmed();
    if (!needle.isEmpty()) {
        QString escaped;
        escaped.reserve(needle.size() + 8);
        for (const QChar c : needle) {
            if (c == QLatin1Char('\\') || c == QLatin1Char('%') || c == QLatin1Char('_'))
                escaped.append(QLatin1Char('\\'));
            escaped.append(c);
        }
        const QString pattern = QLatin1Char('%') + escaped + QLatin1Char('%');
        where += QStringLiteral(" AND (search_text LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\')");
        binds.append(pattern);
        binds.append(pattern);
    }
    {
        QSqlQuery countQ(db_);
        if (!countQ.prepare(QStringLiteral("SELECT COUNT(*) FROM knowledge") + where)) {
            setError(error, countQ.lastError().text());
            return page;
        }
        for (const QVariant &b : binds)
            countQ.addBindValue(b);
        if (!countQ.exec() || !countQ.next()) {
            setError(error, countQ.lastError().text());
            return page;
        }
        page.total = countQ.value(0).toLongLong();
    }
    QSqlQuery q(db_);
    if (!q.prepare(QStringLiteral("SELECT id, image_sha, kind, stable_key, name, search_text, payload, created_at "
                                  "FROM knowledge") +
                   where +
                   QStringLiteral(" ORDER BY kind, name, id LIMIT ? OFFSET ?"))) {
        setError(error, q.lastError().text());
        return page;
    }
    for (const QVariant &b : binds)
        q.addBindValue(b);
    q.addBindValue(page.limit);
    q.addBindValue(page.offset);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return page;
    }
    while (q.next()) {
        ProjectKnowledgeEntity e;
        e.id = q.value(0).toLongLong();
        e.imageSha = q.value(1).toString();
        e.kind = q.value(2).toString();
        e.stableKey = q.value(3).toString();
        e.name = q.value(4).toString();
        e.searchText = q.value(5).toString();
        e.payloadJson = q.value(6).toString();
        e.createdAt = q.value(7).toString();
        page.items.push_back(std::move(e));
    }
    page.hasMore = qint64(page.offset) + page.items.size() < page.total;
    return page;
}

QVector<ProjectAnnotationHit> ProjectStore::searchAnnotations(const QString &text, int limit, int offset, QString *error) const
{
    QVector<ProjectAnnotationHit> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    const QString needle = text.trimmed();
    if (needle.size() > 200) {
        setError(error, tr("Annotation search text exceeds 200 characters."));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 100 : limit, 1, 500);
    const int off = std::clamp(offset, 0, 100000);
    QString escaped;
    escaped.reserve(needle.size() + 8);
    for (const QChar c : needle) {
        if (c == QLatin1Char('\\') || c == QLatin1Char('%') || c == QLatin1Char('_'))
            escaped.append(QLatin1Char('\\'));
        escaped.append(c);
    }
    const QString pattern = QLatin1Char('%') + escaped + QLatin1Char('%');
    struct Branch {
        QString select;
        QString haystack;
    };
    const QVector<Branch> branches = {
        {QStringLiteral("SELECT 'image', CAST(i.id AS TEXT), i.sha256, i.label, i.path FROM images i"),
         QStringLiteral("i.label || ' ' || i.path || ' ' || i.sha256 || ' ' || i.status")},
        {QStringLiteral("SELECT 'note', CAST(n.id AS TEXT), COALESCE(i.sha256, ''), n.node_key, n.text FROM notes n LEFT JOIN images i ON i.id = n.image_id"),
         QStringLiteral("n.node_key || ' ' || n.text")},
        {QStringLiteral("SELECT 'bookmark', CAST(b.id AS TEXT), COALESCE(i.sha256, ''), b.label, b.node_key FROM bookmarks b LEFT JOIN images i ON i.id = b.image_id"),
         QStringLiteral("b.label || ' ' || b.node_key")},
        {QStringLiteral("SELECT 'guid_label', CAST(g.id AS TEXT), '', g.guid, g.label || ' - ' || g.source FROM guid_labels g"),
         QStringLiteral("g.guid || ' ' || g.label || ' ' || g.source")},
        {QStringLiteral("SELECT 'saved_search', CAST(s.id AS TEXT), '', s.name, s.query || ' - ' || s.mode FROM saved_searches s"),
         QStringLiteral("s.name || ' ' || s.query || ' ' || s.mode")},
        {QStringLiteral("SELECT 'profile', CAST(p.id AS TEXT), '', p.name, p.kind || ' - ' || p.payload_json FROM profiles p"),
         QStringLiteral("p.name || ' ' || p.kind || ' ' || p.payload_json")},
        {QStringLiteral("SELECT 'artifact_version', CAST(v.id AS TEXT), v.sha256, v.artifact_name, v.note FROM artifact_versions v"),
         QStringLiteral("v.artifact_name || ' ' || v.sha256 || ' ' || v.note")},
        {QStringLiteral("SELECT 'comparison', CAST(c.id AS TEXT), c.old_sha256, c.mode, c.new_sha256 || ' - ' || c.summary_json FROM comparison_history c"),
         QStringLiteral("c.old_sha256 || ' ' || c.new_sha256 || ' ' || c.mode || ' ' || c.summary_json")},
    };
    QStringList selects;
    QVariantList binds;
    for (const Branch &b : branches) {
        QString q = b.select;
        if (!needle.isEmpty()) {
            q += QStringLiteral(" WHERE (") + b.haystack + QStringLiteral(") LIKE ? ESCAPE '\\'");
            binds.append(pattern);
        }
        selects.append(q);
    }
    const QString sql = selects.join(QStringLiteral(" UNION ALL ")) +
                        QStringLiteral(" ORDER BY 1, 2 LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    if (!q.prepare(sql)) {
        setError(error, q.lastError().text());
        return out;
    }
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        ProjectAnnotationHit h;
        h.kind = q.value(0).toString();
        h.id = q.value(1).toString();
        h.imageSha = q.value(2).toString();
        h.title = q.value(3).toString().left(512);
        h.snippet = q.value(4).toString().left(1024);
        out.append(h);
    }
    if (error)
        error->clear();
    return out;
}

QHash<QString, qint64> ProjectStore::knowledgeCounts(const QString &imageSha, QString *error) const
{
    QHash<QString, qint64> counts;
    if (!open_) {
        setError(error, tr("No project is open."));
        return counts;
    }
    QSqlQuery q(db_);
    if (imageSha.trimmed().isEmpty()) {
        if (!q.exec(QStringLiteral("SELECT kind, COUNT(*) FROM knowledge GROUP BY kind ORDER BY kind"))) {
            setError(error, q.lastError().text());
            return counts;
        }
    } else {
        if (!q.prepare(QStringLiteral("SELECT kind, COUNT(*) FROM knowledge WHERE image_sha = ? GROUP BY kind ORDER BY kind"))) {
            setError(error, q.lastError().text());
            return counts;
        }
        q.addBindValue(imageSha.trimmed().toLower());
        if (!q.exec()) {
            setError(error, q.lastError().text());
            return counts;
        }
    }
    while (q.next())
        counts.insert(q.value(0).toString(), q.value(1).toLongLong());
    return counts;
}

bool ProjectStore::clearKnowledge(const QString &imageSha, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (imageSha.trimmed().isEmpty()) {
        setError(error, tr("Clearing knowledge requires an explicit image SHA-256 scope."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM knowledge WHERE image_sha = ?"));
    q.addBindValue(imageSha.trimmed().toLower());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

bool ProjectStore::addAnalysisHistory(const QString &imageSha, const QString &analysisKind, const QString &status,
                                      const QString &detailsJson, const QString &provenance, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (!validSha(imageSha) || analysisKind.trimmed().isEmpty() || analysisKind.size() > 64 || status.trimmed().isEmpty() ||
        status.size() > 32 || provenance.size() > 1024 || detailsJson.size() > 32 * 1024) {
        setError(error, tr("Analysis history fields are invalid or exceed their size limits."));
        return false;
    }
    const QString details = detailsJson.isEmpty() ? QStringLiteral("{}") : detailsJson;
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(details.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        setError(error, tr("Analysis history details must be a JSON object."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO analysis_history(image_sha, analysis_kind, status, details, provenance, created_at) VALUES(?, ?, ?, ?, ?, ?)"));
    q.addBindValue(imageSha.toLower());
    q.addBindValue(analysisKind.trimmed());
    q.addBindValue(status.trimmed());
    q.addBindValue(details);
    q.addBindValue(provenance);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, tr("Cannot record analysis history: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

QVector<ProjectAnalysisHistory> ProjectStore::analysisHistory(const QString &imageSha, int limit, QString *error) const
{
    QVector<ProjectAnalysisHistory> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    const int bounded = std::clamp(limit, 1, 500);
    QSqlQuery q(db_);
    if (imageSha.trimmed().isEmpty()) {
        q.prepare(QStringLiteral("SELECT id, image_sha, analysis_kind, status, details, provenance, created_at FROM analysis_history ORDER BY id DESC LIMIT ?"));
        q.addBindValue(bounded);
    } else {
        q.prepare(QStringLiteral("SELECT id, image_sha, analysis_kind, status, details, provenance, created_at FROM analysis_history WHERE image_sha = ? ORDER BY id DESC LIMIT ?"));
        q.addBindValue(imageSha.trimmed().toLower());
        q.addBindValue(bounded);
    }
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                       q.value(4).toString(), q.value(5).toString(), q.value(6).toString()});
    return out;
}

bool ProjectStore::addArtifactVersion(const QString &artifactName, const QString &sha256, qint64 size,
                                      const QString &note, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const QString name = artifactName.trimmed();
    if (name.isEmpty() || name.size() > 512 || !validSha(sha256) || size < 0 || note.size() > 1024) {
        setError(error, tr("Artifact version name, SHA-256, size or note is invalid or exceeds its limit."));
        return false;
    }
    for (const QChar c : name) {
        if (c.unicode() < 0x20) {
            setError(error, tr("Artifact version name contains control characters."));
            return false;
        }
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR IGNORE INTO artifact_versions(artifact_name, sha256, size, note, created_at) VALUES(?, ?, ?, ?, ?)"));
    q.addBindValue(name);
    q.addBindValue(sha256.toLower());
    q.addBindValue(size);
    q.addBindValue(note);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, tr("Cannot record artifact version: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

QVector<ProjectArtifactVersion> ProjectStore::artifactVersions(const QString &artifactName, QString *error) const
{
    QVector<ProjectArtifactVersion> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (artifactName.trimmed().isEmpty()) {
        if (!q.exec(QStringLiteral("SELECT id, artifact_name, sha256, size, note, created_at FROM artifact_versions ORDER BY artifact_name, id LIMIT 5000"))) {
            setError(error, q.lastError().text());
            return out;
        }
    } else {
        if (!q.prepare(QStringLiteral("SELECT id, artifact_name, sha256, size, note, created_at FROM artifact_versions WHERE artifact_name = ? ORDER BY id LIMIT 5000"))) {
            setError(error, q.lastError().text());
            return out;
        }
        q.addBindValue(artifactName.trimmed());
        if (!q.exec()) {
            setError(error, q.lastError().text());
            return out;
        }
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toLongLong(),
                       q.value(4).toString(), q.value(5).toString()});
    return out;
}

bool ProjectStore::saveProfile(const QString &name, const QString &kind, const QString &payloadJson, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const QString n = name.trimmed();
    const QString k = kind.trimmed();
    if (n.isEmpty() || n.size() > 128 || k.isEmpty() || k.size() > 32 || payloadJson.isEmpty() || payloadJson.size() > 16 * 1024) {
        setError(error, tr("Profile name, kind or JSON payload is invalid or exceeds its limit."));
        return false;
    }
    for (const QChar c : n) {
        if (c.unicode() < 0x20) {
            setError(error, tr("Profile name contains control characters."));
            return false;
        }
    }
    const QJsonDocument payload = QJsonDocument::fromJson(payloadJson.toUtf8());
    if (payload.isNull() || !payload.isObject()) {
        setError(error, tr("Profile payload must be a JSON object."));
        return false;
    }
    const QString now = nowIso();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO profiles(name, kind, payload_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?) "
                             "ON CONFLICT(name) DO UPDATE SET kind = excluded.kind, payload_json = excluded.payload_json, updated_at = excluded.updated_at"));
    q.addBindValue(n);
    q.addBindValue(k);
    q.addBindValue(payloadJson);
    q.addBindValue(now);
    q.addBindValue(now);
    if (!q.exec()) {
        setError(error, tr("Cannot save profile: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

QVector<ProjectProfile> ProjectStore::profiles(QString *error) const
{
    QVector<ProjectProfile> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT id, name, kind, payload_json, created_at, updated_at FROM profiles ORDER BY name LIMIT 1000"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                       q.value(4).toString(), q.value(5).toString()});
    return out;
}

bool ProjectStore::profile(const QString &name, ProjectProfile *out, QString *error) const
{
    if (error)
        error->clear();
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const QString n = name.trimmed();
    if (n.isEmpty() || n.size() > 128) {
        setError(error, tr("Profile name is empty or exceeds its limit."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, name, kind, payload_json, created_at, updated_at FROM profiles WHERE name = ?"));
    q.addBindValue(n);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    if (!q.next())
        return false;
    if (out) {
        *out = {q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                q.value(4).toString(), q.value(5).toString()};
    }
    return true;
}

bool ProjectStore::removeProfile(const QString &name, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const QString n = name.trimmed();
    if (n.isEmpty() || n.size() > 128) {
        setError(error, tr("Profile name is empty or exceeds its limit."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM profiles WHERE name = ?"));
    q.addBindValue(n);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    if (q.numRowsAffected() == 0) {
        setError(error, tr("Profile '%1' was not found.").arg(n));
        return false;
    }
    return true;
}

bool ProjectStore::putAnalysisCache(const QString &cacheKey, const QString &imageSha, const QString &analysisKind,
                                    const QString &parametersJson, const QString &resultJson, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    static const QRegularExpression keyRe(QStringLiteral("^[A-Za-z0-9_.:-]{1,128}$"));
    const QString kind = analysisKind.trimmed();
    if (!keyRe.match(cacheKey).hasMatch() || !validSha(imageSha) || kind.isEmpty() || kind.size() > 64 ||
        parametersJson.size() > 32 * 1024 || resultJson.isEmpty() || resultJson.size() > 1024 * 1024) {
        setError(error, tr("Analysis cache key, image SHA, kind, parameters or result is invalid or exceeds its limit."));
        return false;
    }
    const QJsonDocument paramsDoc = QJsonDocument::fromJson(parametersJson.toUtf8());
    const QJsonDocument resultDoc = QJsonDocument::fromJson(resultJson.toUtf8());
    if (paramsDoc.isNull() || !paramsDoc.isObject() || resultDoc.isNull() || (!resultDoc.isObject() && !resultDoc.isArray())) {
        setError(error, tr("Analysis cache parameters must be a JSON object and result must be a JSON object or array."));
        return false;
    }
    const QString now = nowIso();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO analysis_cache(cache_key, image_sha, analysis_kind, parameters_json, result_json, bytes, created_at, last_used_at) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
                             "ON CONFLICT(cache_key) DO UPDATE SET image_sha = excluded.image_sha, analysis_kind = excluded.analysis_kind, "
                             "parameters_json = excluded.parameters_json, result_json = excluded.result_json, bytes = excluded.bytes, last_used_at = excluded.last_used_at"));
    q.addBindValue(cacheKey);
    q.addBindValue(imageSha.toLower());
    q.addBindValue(kind);
    q.addBindValue(parametersJson);
    q.addBindValue(resultJson);
    q.addBindValue(static_cast<qint64>(resultJson.toUtf8().size()));
    q.addBindValue(now);
    q.addBindValue(now);
    if (!q.exec()) {
        setError(error, tr("Cannot store analysis cache entry: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

bool ProjectStore::getAnalysisCache(const QString &cacheKey, QString *resultJson, QString *error) const
{
    if (error)
        error->clear();
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    static const QRegularExpression keyRe(QStringLiteral("^[A-Za-z0-9_.:-]{1,128}$"));
    if (!keyRe.match(cacheKey).hasMatch()) {
        setError(error, tr("Analysis cache key is invalid."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT result_json FROM analysis_cache WHERE cache_key = ?"));
    q.addBindValue(cacheKey);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    if (!q.next())
        return false;
    if (resultJson)
        *resultJson = q.value(0).toString();
    QSqlQuery touch(db_);
    touch.prepare(QStringLiteral("UPDATE analysis_cache SET last_used_at = ? WHERE cache_key = ?"));
    touch.addBindValue(nowIso());
    touch.addBindValue(cacheKey);
    touch.exec();
    return true;
}

bool ProjectStore::removeAnalysisCache(const QString &cacheKey, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM analysis_cache WHERE cache_key = ?"));
    q.addBindValue(cacheKey);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    if (q.numRowsAffected() == 0) {
        setError(error, tr("Analysis cache entry was not found."));
        return false;
    }
    return true;
}

ProjectCacheStats ProjectStore::cacheStats(QString *error) const
{
    ProjectCacheStats stats;
    if (!open_) {
        setError(error, tr("No project is open."));
        return stats;
    }
    auto one = [&](const QString &sql, qint64 &a, qint64 *b = nullptr) -> bool {
        QSqlQuery q(db_);
        if (!q.exec(sql) || !q.next()) {
            setError(error, q.lastError().text());
            return false;
        }
        a = q.value(0).toLongLong();
        if (b)
            *b = q.value(1).toLongLong();
        return true;
    };
    if (!one(QStringLiteral("SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM analysis_cache"), stats.analysisEntries, &stats.analysisBytes))
        return stats;
    if (!one(QStringLiteral("SELECT COUNT(*) FROM analysis_history"), stats.historyEntries))
        return stats;
    if (!one(QStringLiteral("SELECT COUNT(*) FROM comparison_history"), stats.comparisonEntries))
        return stats;
    if (!one(QStringLiteral("SELECT COUNT(*) FROM export_history"), stats.exportEntries))
        return stats;
    if (!one(QStringLiteral("SELECT COUNT(*) FROM profiles"), stats.profileEntries))
        return stats;
    one(QStringLiteral("SELECT COUNT(*) FROM artifact_versions"), stats.artifactVersionEntries);
    return stats;
}

bool ProjectStore::pruneCaches(int maxCacheEntries, qint64 maxCacheBytes, int maxHistoryEntries,
                               qint64 *removedCount, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (maxCacheEntries < 0 || maxCacheEntries > 100000 || maxCacheBytes < 0 || maxCacheBytes > 1024LL * 1024 * 1024 ||
        maxHistoryEntries < 1 || maxHistoryEntries > 100000) {
        setError(error, tr("Cache/history pruning bounds are outside supported limits."));
        return false;
    }
    if (!db_.transaction()) {
        setError(error, tr("Cannot start cache pruning transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QString err;
    qint64 removed = 0;
    bool ok = true;
    auto runDelete = [&](const QString &sql, const QVariantList &binds, qint64 *affected = nullptr) -> bool {
        QSqlQuery q(db_);
        if (!q.prepare(sql)) {
            err = q.lastError().text();
            return false;
        }
        for (const QVariant &b : binds)
            q.addBindValue(b);
        if (!q.exec()) {
            err = q.lastError().text();
            return false;
        }
        if (affected)
            *affected = q.numRowsAffected();
        return true;
    };
    if (ok) {
        qint64 n = 0;
        ok = runDelete(QStringLiteral("DELETE FROM analysis_cache WHERE id NOT IN (SELECT id FROM analysis_cache ORDER BY last_used_at DESC, id DESC LIMIT ?)"), {maxCacheEntries}, &n);
        removed += n;
    }
    if (ok) {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT id, bytes FROM analysis_cache ORDER BY last_used_at DESC, id DESC"))) {
            err = q.lastError().text();
            ok = false;
        } else {
            qint64 used = 0;
            QList<qint64> deleteIds;
            while (q.next()) {
                const qint64 id = q.value(0).toLongLong();
                const qint64 bytes = q.value(1).toLongLong();
                if (used + bytes <= maxCacheBytes) {
                    used += bytes;
                } else {
                    deleteIds.append(id);
                }
            }
            q.finish();
            for (qint64 id : deleteIds) {
                qint64 n = 0;
                if (!runDelete(QStringLiteral("DELETE FROM analysis_cache WHERE id = ?"), {id}, &n)) {
                    ok = false;
                    break;
                }
                removed += n;
            }
        }
    }
    if (ok) {
        qint64 n = 0;
        ok = runDelete(QStringLiteral("DELETE FROM analysis_history WHERE id NOT IN (SELECT id FROM analysis_history ORDER BY id DESC LIMIT ?)"), {maxHistoryEntries}, &n);
        removed += n;
    }
    if (ok) {
        qint64 n = 0;
        ok = runDelete(QStringLiteral("DELETE FROM comparison_history WHERE id NOT IN (SELECT id FROM comparison_history ORDER BY id DESC LIMIT ?)"), {maxHistoryEntries}, &n);
        removed += n;
    }
    if (ok) {
        qint64 n = 0;
        ok = runDelete(QStringLiteral("DELETE FROM export_history WHERE id NOT IN (SELECT id FROM export_history ORDER BY id DESC LIMIT ?)"), {maxHistoryEntries}, &n);
        removed += n;
    }
    if (ok && !db_.commit()) {
        err = db_.lastError().text();
        ok = false;
    }
    if (!ok) {
        db_.rollback();
        setError(error, tr("Cache pruning failed: %1").arg(err));
        return false;
    }
    if (removedCount)
        *removedCount = removed;
    return true;
}

bool ProjectStore::addComparisonRecord(const QString &oldSha256, const QString &newSha256, const QString &mode,
                                       const QString &summaryJson, QString *error)
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    const QString m = mode.trimmed();
    if (!validSha(oldSha256) || !validSha(newSha256) || m.isEmpty() || m.size() > 32 || summaryJson.isEmpty() || summaryJson.size() > 64 * 1024) {
        setError(error, tr("Comparison history SHA-256, mode or summary is invalid or exceeds its limit."));
        return false;
    }
    const QJsonDocument summary = QJsonDocument::fromJson(summaryJson.toUtf8());
    if (summary.isNull() || !summary.isObject()) {
        setError(error, tr("Comparison summary must be a JSON object."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO comparison_history(old_sha256, new_sha256, mode, summary_json, created_at) VALUES(?, ?, ?, ?, ?)"));
    q.addBindValue(oldSha256.toLower());
    q.addBindValue(newSha256.toLower());
    q.addBindValue(m);
    q.addBindValue(summaryJson);
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setError(error, tr("Cannot record comparison history: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

QVector<ProjectComparisonRecord> ProjectStore::comparisonHistory(int limit, QString *error) const
{
    QVector<ProjectComparisonRecord> out;
    if (!open_) {
        setError(error, tr("No project is open."));
        return out;
    }
    const int bounded = std::clamp(limit, 1, 500);
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, old_sha256, new_sha256, mode, summary_json, created_at FROM comparison_history ORDER BY id DESC LIMIT ?"));
    q.addBindValue(bounded);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.push_back({q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                       q.value(4).toString(), q.value(5).toString()});
    return out;
}

bool ProjectStore::backupProject(const QString &destinationPath, QString *error) const
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    if (destinationPath.trimmed().isEmpty() || destinationPath.contains(QChar('\0'))) {
        setError(error, tr("Backup destination path is empty or invalid."));
        return false;
    }
    const QFileInfo dest(destinationPath);
    if (dest.exists() || dest.isSymLink()) {
        setError(error, tr("Refusing to overwrite existing backup path: %1").arg(destinationPath));
        return false;
    }
    const QFileInfo parent(dest.absolutePath());
    if (!parent.exists() || !parent.isDir() || parent.isSymLink()) {
        setError(error, tr("Backup destination directory does not exist or is a symbolic link: %1").arg(dest.absolutePath()));
        return false;
    }
    QString escaped = dest.absoluteFilePath();
    escaped.replace(QLatin1Char('\''), QStringLiteral("''"));
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("VACUUM INTO '%1'").arg(escaped))) {
        setError(error, tr("Project backup failed: %1").arg(q.lastError().text()));
        QFile::remove(dest.absoluteFilePath());
        return false;
    }
    const QFileInfo written(dest.absoluteFilePath());
    if (!written.exists() || !written.isFile() || written.isSymLink() || written.size() == 0) {
        setError(error, tr("Project backup did not produce a regular file."));
        QFile::remove(dest.absoluteFilePath());
        return false;
    }
    if (::chmod(QFile::encodeName(written.absoluteFilePath()).constData(), 0600) != 0) {
        setError(error, tr("Cannot restrict backup file permissions."));
        return false;
    }
    return true;
}

bool ProjectStore::restoreBackup(const QString &backupPath, const QString &newProjectPath, QString *error)
{
    const QFileInfo src(backupPath);
    if (!src.exists() || !src.isFile() || src.isSymLink()) {
        setError(error, tr("Backup file does not exist or is not a regular non-symlink file: %1").arg(backupPath));
        return false;
    }
    if (src.size() <= 0 || src.size() > 512LL * 1024 * 1024) {
        setError(error, tr("Backup file is empty or exceeds the 512 MiB restore bound."));
        return false;
    }
    const QFileInfo dest(newProjectPath);
    if (dest.exists() || dest.isSymLink()) {
        setError(error, tr("Refusing to overwrite existing restore target: %1").arg(newProjectPath));
        return false;
    }
    if (!dest.absoluteDir().exists() || dest.absoluteDir().absolutePath() != QFileInfo(dest.absolutePath()).canonicalFilePath()) {
        if (!dest.absoluteDir().exists()) {
            setError(error, tr("Restore target directory does not exist: %1").arg(dest.absolutePath()));
            return false;
        }
        setError(error, tr("Restore target parent directory is a symbolic link: %1").arg(dest.absolutePath()));
        return false;
    }
    const QByteArray srcEncoded = QFile::encodeName(src.absoluteFilePath());
    const QByteArray dstEncoded = QFile::encodeName(dest.absoluteFilePath());
    const int in = ::open(srcEncoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (in < 0) {
        setError(error, tr("Cannot open backup file '%1': %2").arg(backupPath, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    const int out = ::open(dstEncoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (out < 0) {
        const int saved = errno;
        ::close(in);
        setError(error, tr("Cannot create restore target '%1': %2").arg(newProjectPath, QString::fromLocal8Bit(std::strerror(saved))));
        return false;
    }
    auto cleanupTarget = [&]() {
        QFile::remove(dest.absoluteFilePath());
        QFile::remove(dest.absoluteFilePath() + QStringLiteral("-wal"));
        QFile::remove(dest.absoluteFilePath() + QStringLiteral("-shm"));
        QFile::remove(dest.absoluteFilePath() + QStringLiteral("-journal"));
    };
    bool copyOk = true;
    QString copyError;
    std::vector<char> buffer(1024 * 1024);
    while (true) {
        const ssize_t got = ::read(in, buffer.data(), buffer.size());
        if (got == 0)
            break;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            copyOk = false;
            copyError = QString::fromLocal8Bit(std::strerror(errno));
            break;
        }
        size_t written = 0;
        while (written < static_cast<size_t>(got)) {
            const ssize_t n = ::write(out, buffer.data() + written, static_cast<size_t>(got) - written);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                copyOk = false;
                copyError = QString::fromLocal8Bit(std::strerror(errno));
                break;
            }
            written += static_cast<size_t>(n);
        }
        if (!copyOk)
            break;
    }
    if (copyOk && ::fsync(out) != 0) {
        copyOk = false;
        copyError = QString::fromLocal8Bit(std::strerror(errno));
    }
    ::close(in);
    if (::close(out) != 0 && copyOk) {
        copyOk = false;
        copyError = QString::fromLocal8Bit(std::strerror(errno));
    }
    if (!copyOk) {
        cleanupTarget();
        setError(error, tr("Backup restore copy failed: %1").arg(copyError));
        return false;
    }
    ProjectStore restored;
    QString openError;
    if (!restored.open(dest.absoluteFilePath(), &openError)) {
        restored.close();
        cleanupTarget();
        setError(error, tr("Backup validation failed: %1").arg(openError));
        return false;
    }
    QSqlQuery check(restored.db_);
    if (!check.exec(QStringLiteral("PRAGMA quick_check")) || !check.next() || check.value(0).toString() != QStringLiteral("ok")) {
        restored.close();
        cleanupTarget();
        setError(error, tr("Backup database failed SQLite quick_check and was not restored."));
        return false;
    }
    restored.close();
    return true;
}

bool ProjectStore::exportManifest(const QString &destinationPath, QString *error) const
{
    if (!open_) {
        setError(error, tr("No project is open."));
        return false;
    }
    QJsonObject root;
    root.insert(QStringLiteral("format"), QStringLiteral("firmwarescope-project"));
    root.insert(QStringLiteral("manifestVersion"), 2);
    root.insert(QStringLiteral("exportedAt"), nowIso());
    root.insert(QStringLiteral("note"), tr("This manifest contains project metadata, annotations, reusable profiles, artifact version history and comparison history only. It does not contain firmware bytes, analysis caches or AI conversation history."));

    QJsonArray imagesArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT sha256, size, path, label, status, added_at FROM images ORDER BY id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            QJsonObject o;
            o.insert(QStringLiteral("sha256"), q.value(0).toString());
            o.insert(QStringLiteral("size"), q.value(1).toLongLong());
            o.insert(QStringLiteral("pathHint"), q.value(2).toString());
            o.insert(QStringLiteral("label"), q.value(3).toString());
            o.insert(QStringLiteral("status"), q.value(4).toString());
            o.insert(QStringLiteral("addedAt"), q.value(5).toString());
            imagesArr.append(o);
            if (imagesArr.size() > 10000) {
                setError(error, tr("Project has too many images for a single manifest export."));
                return false;
            }
        }
    }
    root.insert(QStringLiteral("images"), imagesArr);

    QJsonArray bookmarksArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT i.sha256, b.node_key, b.label, b.created_at FROM bookmarks b JOIN images i ON i.id = b.image_id ORDER BY b.id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            QJsonObject o;
            o.insert(QStringLiteral("imageSha256"), q.value(0).toString());
            o.insert(QStringLiteral("nodeKey"), q.value(1).toString());
            o.insert(QStringLiteral("label"), q.value(2).toString());
            o.insert(QStringLiteral("createdAt"), q.value(3).toString());
            bookmarksArr.append(o);
            if (bookmarksArr.size() > 100000) {
                setError(error, tr("Project has too many bookmarks for a single manifest export."));
                return false;
            }
        }
    }
    root.insert(QStringLiteral("bookmarks"), bookmarksArr);

    QJsonArray notesArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT i.sha256, n.node_key, n.text, n.created_at FROM notes n JOIN images i ON i.id = n.image_id ORDER BY n.id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            QJsonObject o;
            o.insert(QStringLiteral("imageSha256"), q.value(0).toString());
            o.insert(QStringLiteral("nodeKey"), q.value(1).toString());
            o.insert(QStringLiteral("text"), q.value(2).toString());
            o.insert(QStringLiteral("createdAt"), q.value(3).toString());
            notesArr.append(o);
            if (notesArr.size() > 50000) {
                setError(error, tr("Project has too many notes for a single manifest export."));
                return false;
            }
        }
    }
    root.insert(QStringLiteral("notes"), notesArr);

    QJsonArray labelsArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT guid, label, source, created_at FROM guid_labels ORDER BY id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            QJsonObject o;
            o.insert(QStringLiteral("guid"), q.value(0).toString());
            o.insert(QStringLiteral("label"), q.value(1).toString());
            o.insert(QStringLiteral("source"), q.value(2).toString());
            o.insert(QStringLiteral("createdAt"), q.value(3).toString());
            labelsArr.append(o);
            if (labelsArr.size() > 50000) {
                setError(error, tr("Project has too many GUID labels for a single manifest export."));
                return false;
            }
        }
    }
    root.insert(QStringLiteral("guidLabels"), labelsArr);

    QJsonArray searchesArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT name, query, mode, created_at FROM saved_searches ORDER BY id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            QJsonObject o;
            o.insert(QStringLiteral("name"), q.value(0).toString());
            o.insert(QStringLiteral("query"), q.value(1).toString());
            o.insert(QStringLiteral("mode"), q.value(2).toString());
            o.insert(QStringLiteral("createdAt"), q.value(3).toString());
            searchesArr.append(o);
            if (searchesArr.size() > 10000) {
                setError(error, tr("Project has too many saved searches for a single manifest export."));
                return false;
            }
        }
    }
    root.insert(QStringLiteral("savedSearches"), searchesArr);

    QJsonArray versionsArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT artifact_name, sha256, size, note, created_at FROM artifact_versions ORDER BY artifact_name, id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (versionsArr.size() >= 20000) {
                setError(error, tr("Project has too many artifact versions for a single manifest export."));
                return false;
            }
            QJsonObject o;
            o.insert(QStringLiteral("artifactName"), q.value(0).toString());
            o.insert(QStringLiteral("sha256"), q.value(1).toString());
            o.insert(QStringLiteral("size"), q.value(2).toLongLong());
            o.insert(QStringLiteral("note"), q.value(3).toString());
            o.insert(QStringLiteral("createdAt"), q.value(4).toString());
            versionsArr.append(o);
        }
    }
    root.insert(QStringLiteral("artifactVersions"), versionsArr);

    QJsonArray comparisonsArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT old_sha256, new_sha256, mode, summary_json, created_at FROM comparison_history ORDER BY id"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (comparisonsArr.size() >= 5000) {
                setError(error, tr("Project has too many comparison history records for a single manifest export."));
                return false;
            }
            QJsonObject o;
            o.insert(QStringLiteral("oldSha256"), q.value(0).toString());
            o.insert(QStringLiteral("newSha256"), q.value(1).toString());
            o.insert(QStringLiteral("mode"), q.value(2).toString());
            o.insert(QStringLiteral("summaryJson"), q.value(3).toString());
            o.insert(QStringLiteral("createdAt"), q.value(4).toString());
            comparisonsArr.append(o);
        }
    }
    root.insert(QStringLiteral("comparisonHistory"), comparisonsArr);

    QJsonArray profilesArr;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT name, kind, payload_json, created_at, updated_at FROM profiles ORDER BY name"))) {
            setError(error, q.lastError().text());
            return false;
        }
        while (q.next()) {
            if (profilesArr.size() >= 1000) {
                setError(error, tr("Project has too many profiles for a single manifest export."));
                return false;
            }
            QJsonObject o;
            o.insert(QStringLiteral("name"), q.value(0).toString());
            o.insert(QStringLiteral("kind"), q.value(1).toString());
            o.insert(QStringLiteral("payloadJson"), q.value(2).toString());
            o.insert(QStringLiteral("createdAt"), q.value(3).toString());
            o.insert(QStringLiteral("updatedAt"), q.value(4).toString());
            profilesArr.append(o);
        }
    }
    root.insert(QStringLiteral("profiles"), profilesArr);

    const QByteArray json = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (json.size() > 16 * 1024 * 1024) {
        setError(error, tr("Project manifest exceeds the 16 MiB bound and was not exported."));
        return false;
    }
    return writeNewFile(destinationPath, json, error);
}

bool ProjectStore::importManifest(const QString &manifestPath, const QString &newProjectPath, QString *error)
{
    QFile file(manifestPath);
    if (!file.open(QIODevice::ReadOnly)) {
        setError(error, tr("Cannot open manifest '%1': %2").arg(manifestPath, file.errorString()));
        return false;
    }
    if (file.size() > 16 * 1024 * 1024) {
        setError(error, tr("Manifest exceeds the 16 MiB import bound."));
        return false;
    }
    const QByteArray bytes = file.read(16 * 1024 * 1024 + 1);
    file.close();
    if (bytes.size() > 16 * 1024 * 1024) {
        setError(error, tr("Manifest exceeds the 16 MiB import bound."));
        return false;
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        setError(error, tr("Manifest is not valid JSON: %1").arg(parseError.errorString()));
        return false;
    }
    const QJsonObject root = doc.object();
    const int manifestVersion = root.value(QStringLiteral("manifestVersion")).toInt(-1);
    if (root.value(QStringLiteral("format")).toString() != QStringLiteral("firmwarescope-project") ||
        (manifestVersion != 1 && manifestVersion != 2)) {
        setError(error, tr("Unsupported or unrecognized project manifest format/version."));
        return false;
    }

    auto getString = [&](const QJsonObject &o, const QString &key, int maxLen, bool required, QString &out) -> bool {
        const QJsonValue v = o.value(key);
        if (v.isUndefined() || v.isNull()) {
            if (required) {
                setError(error, tr("Manifest field '%1' is missing.").arg(key));
                return false;
            }
            out.clear();
            return true;
        }
        if (!v.isString() || v.toString().size() > maxLen) {
            setError(error, tr("Manifest field '%1' is not a bounded string.").arg(key));
            return false;
        }
        out = v.toString();
        return true;
    };
    auto getArray = [&](const QString &key, int maxCount, QJsonArray &out) -> bool {
        const QJsonValue v = root.value(key);
        if (v.isUndefined() || v.isNull()) {
            out = QJsonArray();
            return true;
        }
        if (!v.isArray() || v.toArray().size() > maxCount) {
            setError(error, tr("Manifest array '%1' is missing, not an array, or exceeds %2 entries.").arg(key).arg(maxCount));
            return false;
        }
        out = v.toArray();
        return true;
    };

    struct ImportImage {
        ProjectImage image;
    };
    std::vector<ImportImage> images;
    QJsonArray imagesArr, bookmarksArr, notesArr, labelsArr, searchesArr, versionsArr, comparisonsArr, profilesArr;
    if (!getArray(QStringLiteral("images"), 10000, imagesArr) || !getArray(QStringLiteral("bookmarks"), 100000, bookmarksArr) ||
        !getArray(QStringLiteral("notes"), 50000, notesArr) || !getArray(QStringLiteral("guidLabels"), 50000, labelsArr) ||
        !getArray(QStringLiteral("savedSearches"), 10000, searchesArr) || !getArray(QStringLiteral("artifactVersions"), 20000, versionsArr) ||
        !getArray(QStringLiteral("comparisonHistory"), 5000, comparisonsArr) || !getArray(QStringLiteral("profiles"), 1000, profilesArr))
        return false;

    QSet<QString> seenSha;
    for (const QJsonValue &v : imagesArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest image entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        ProjectImage img;
        if (!getString(o, QStringLiteral("sha256"), 64, true, img.sha256) || !getString(o, QStringLiteral("pathHint"), 4096, false, img.path) || !getString(o, QStringLiteral("label"), 512, false, img.label) || !getString(o, QStringLiteral("status"), 32, false, img.status) || !getString(o, QStringLiteral("addedAt"), 64, false, img.addedAt))
            return false;
        img.sha256 = img.sha256.toLower();
        if (!validSha(img.sha256)) {
            setError(error, tr("Manifest contains an invalid SHA-256 value."));
            return false;
        }
        if (seenSha.contains(img.sha256)) {
            setError(error, tr("Manifest contains duplicate image SHA-256 values."));
            return false;
        }
        seenSha.insert(img.sha256);
        const QJsonValue sizeVal = o.value(QStringLiteral("size"));
        if (!sizeVal.isDouble() || sizeVal.toDouble() < 0 || sizeVal.toDouble() > 9.0e15) {
            setError(error, tr("Manifest image size is invalid."));
            return false;
        }
        img.size = static_cast<qint64>(sizeVal.toDouble());
        img.mtimeMs = 0;
        if (img.path.isEmpty())
            img.path = tr("(not linked)");
        if (img.addedAt.isEmpty())
            img.addedAt = nowIso();
        images.push_back({img});
    }

    // Validate all arrays completely before creating any project file.
    struct PendingBookmark {
        QString sha, nodeKey, label, createdAt;
    };
    struct PendingNote {
        QString sha, nodeKey, text, createdAt;
    };
    struct PendingLabel {
        QString guid, label, source, createdAt;
    };
    struct PendingSearch {
        QString name, query, mode, createdAt;
    };
    std::vector<PendingBookmark> bookmarks;
    std::vector<PendingNote> notes;
    std::vector<PendingLabel> labels;
    std::vector<PendingSearch> searches;

    for (const QJsonValue &v : bookmarksArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest bookmark entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingBookmark b;
        if (!getString(o, QStringLiteral("imageSha256"), 64, true, b.sha) || !getString(o, QStringLiteral("nodeKey"), 1024, true, b.nodeKey) || !getString(o, QStringLiteral("label"), 512, false, b.label) || !getString(o, QStringLiteral("createdAt"), 64, false, b.createdAt))
            return false;
        if (b.nodeKey.isEmpty() || !seenSha.contains(b.sha.toLower())) {
            setError(error, tr("Manifest bookmark references an empty key or an image not present in the manifest."));
            return false;
        }
        b.sha = b.sha.toLower();
        if (b.createdAt.isEmpty())
            b.createdAt = nowIso();
        bookmarks.push_back(std::move(b));
    }
    for (const QJsonValue &v : notesArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest note entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingNote n;
        if (!getString(o, QStringLiteral("imageSha256"), 64, true, n.sha) || !getString(o, QStringLiteral("nodeKey"), 1024, false, n.nodeKey) || !getString(o, QStringLiteral("text"), 65536, true, n.text) || !getString(o, QStringLiteral("createdAt"), 64, false, n.createdAt))
            return false;
        if (n.text.trimmed().isEmpty() || !seenSha.contains(n.sha.toLower())) {
            setError(error, tr("Manifest note is empty or references an image not present in the manifest."));
            return false;
        }
        n.sha = n.sha.toLower();
        if (n.createdAt.isEmpty())
            n.createdAt = nowIso();
        notes.push_back(std::move(n));
    }
    for (const QJsonValue &v : labelsArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest GUID label entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingLabel l;
        if (!getString(o, QStringLiteral("guid"), 64, true, l.guid) || !getString(o, QStringLiteral("label"), 256, true, l.label) || !getString(o, QStringLiteral("source"), 256, false, l.source) || !getString(o, QStringLiteral("createdAt"), 64, false, l.createdAt))
            return false;
        const auto parsed = Guid::parse(l.guid.toStdString());
        if (!parsed || l.label.trimmed().isEmpty()) {
            setError(error, tr("Manifest contains an invalid GUID label entry."));
            return false;
        }
        l.guid = QString::fromStdString(parsed->toString());
        if (l.createdAt.isEmpty())
            l.createdAt = nowIso();
        labels.push_back(std::move(l));
    }
    for (const QJsonValue &v : searchesArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest saved search entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingSearch s;
        if (!getString(o, QStringLiteral("name"), 200, true, s.name) || !getString(o, QStringLiteral("query"), 2048, true, s.query) || !getString(o, QStringLiteral("mode"), 32, false, s.mode) || !getString(o, QStringLiteral("createdAt"), 64, false, s.createdAt))
            return false;
        if (s.name.trimmed().isEmpty() || s.query.isEmpty()) {
            setError(error, tr("Manifest contains an incomplete saved search entry."));
            return false;
        }
        if (s.createdAt.isEmpty())
            s.createdAt = nowIso();
        searches.push_back(std::move(s));
    }

    struct PendingVersion {
        QString artifactName, sha256, note, createdAt;
        qint64 size = 0;
    };
    struct PendingComparison {
        QString oldSha, newSha, mode, summaryJson, createdAt;
    };
    struct PendingProfile {
        QString name, kind, payloadJson, createdAt, updatedAt;
    };
    std::vector<PendingVersion> versions;
    std::vector<PendingComparison> comparisons;
    std::vector<PendingProfile> profiles;
    QSet<QString> seenVersionKeys, seenProfileNames;
    for (const QJsonValue &v : versionsArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest artifact version entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingVersion pv;
        if (!getString(o, QStringLiteral("artifactName"), 512, true, pv.artifactName) ||
            !getString(o, QStringLiteral("sha256"), 64, true, pv.sha256) ||
            !getString(o, QStringLiteral("note"), 1024, false, pv.note) ||
            !getString(o, QStringLiteral("createdAt"), 64, false, pv.createdAt))
            return false;
        pv.sha256 = pv.sha256.toLower();
        const QJsonValue sizeVal = o.value(QStringLiteral("size"));
        if (pv.artifactName.trimmed().isEmpty() || !validSha(pv.sha256) || !sizeVal.isDouble() ||
            sizeVal.toDouble() < 0 || sizeVal.toDouble() > 9.0e15) {
            setError(error, tr("Manifest contains an invalid artifact version entry."));
            return false;
        }
        pv.size = static_cast<qint64>(sizeVal.toDouble());
        const QString pair = pv.artifactName + QLatin1Char('|') + pv.sha256;
        if (seenVersionKeys.contains(pair)) {
            setError(error, tr("Manifest contains duplicate artifact version entries."));
            return false;
        }
        seenVersionKeys.insert(pair);
        if (pv.createdAt.isEmpty())
            pv.createdAt = nowIso();
        versions.push_back(std::move(pv));
    }
    for (const QJsonValue &v : comparisonsArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest comparison history entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingComparison pc;
        if (!getString(o, QStringLiteral("oldSha256"), 64, true, pc.oldSha) ||
            !getString(o, QStringLiteral("newSha256"), 64, true, pc.newSha) ||
            !getString(o, QStringLiteral("mode"), 32, true, pc.mode) ||
            !getString(o, QStringLiteral("summaryJson"), 65536, true, pc.summaryJson) ||
            !getString(o, QStringLiteral("createdAt"), 64, false, pc.createdAt))
            return false;
        pc.oldSha = pc.oldSha.toLower();
        pc.newSha = pc.newSha.toLower();
        const QJsonDocument summaryDoc = QJsonDocument::fromJson(pc.summaryJson.toUtf8());
        if (!validSha(pc.oldSha) || !validSha(pc.newSha) || pc.mode.trimmed().isEmpty() || summaryDoc.isNull() || !summaryDoc.isObject()) {
            setError(error, tr("Manifest contains an invalid comparison history entry."));
            return false;
        }
        if (pc.createdAt.isEmpty())
            pc.createdAt = nowIso();
        comparisons.push_back(std::move(pc));
    }
    for (const QJsonValue &v : profilesArr) {
        if (!v.isObject()) {
            setError(error, tr("Manifest profile entry is not an object."));
            return false;
        }
        const QJsonObject o = v.toObject();
        PendingProfile pp;
        if (!getString(o, QStringLiteral("name"), 128, true, pp.name) ||
            !getString(o, QStringLiteral("kind"), 32, true, pp.kind) ||
            !getString(o, QStringLiteral("payloadJson"), 16384, true, pp.payloadJson) ||
            !getString(o, QStringLiteral("createdAt"), 64, false, pp.createdAt) ||
            !getString(o, QStringLiteral("updatedAt"), 64, false, pp.updatedAt))
            return false;
        const QJsonDocument payloadDoc = QJsonDocument::fromJson(pp.payloadJson.toUtf8());
        if (pp.name.trimmed().isEmpty() || pp.kind.trimmed().isEmpty() || payloadDoc.isNull() || !payloadDoc.isObject()) {
            setError(error, tr("Manifest contains an invalid profile entry."));
            return false;
        }
        if (seenProfileNames.contains(pp.name.trimmed())) {
            setError(error, tr("Manifest contains duplicate profile names."));
            return false;
        }
        seenProfileNames.insert(pp.name.trimmed());
        if (pp.createdAt.isEmpty())
            pp.createdAt = nowIso();
        if (pp.updatedAt.isEmpty())
            pp.updatedAt = pp.createdAt;
        profiles.push_back(std::move(pp));
    }

    QString createErr;
    if (!createNew(newProjectPath, &createErr)) {
        setError(error, createErr);
        return false;
    }
    auto cleanup = [&]() {
        close();
        QFile::remove(newProjectPath);
        QFile::remove(newProjectPath + QStringLiteral("-wal"));
        QFile::remove(newProjectPath + QStringLiteral("-shm"));
        QFile::remove(newProjectPath + QStringLiteral("-journal"));
    };
    if (!db_.transaction()) {
        setError(error, tr("Cannot start import transaction: %1").arg(db_.lastError().text()));
        cleanup();
        return false;
    }
    QHash<QString, qint64> imageIds;
    QString err;
    bool ok = true;
    for (auto &entry : images) {
        qint64 id = 0;
        // Imported path hints may point to the exporting machine; require explicit relinking.
        ProjectImage img = entry.image;
        if (img.path == tr("(not linked)"))
            img.path.clear();
        img.status = QStringLiteral("unverified");
        if (!insertImageInternal(img, &err, &id)) {
            ok = false;
            break;
        }
        imageIds.insert(img.sha256, id);
    }
    for (const auto &b : bookmarks) {
        if (!ok)
            break;
        ok = insertBookmarkInternal(imageIds.value(b.sha), b.nodeKey, b.label, b.createdAt, &err);
    }
    for (const auto &n : notes) {
        if (!ok)
            break;
        ok = insertNoteInternal(imageIds.value(n.sha), n.nodeKey, n.text, n.createdAt, &err);
    }
    for (const auto &l : labels) {
        if (!ok)
            break;
        ok = insertGuidLabelInternal(l.guid, l.label, l.source.isEmpty() ? QStringLiteral("User-defined") : l.source, l.createdAt, &err);
    }
    for (const auto &s : searches) {
        if (!ok)
            break;
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO saved_searches(name, query, mode, created_at) VALUES(?, ?, ?, ?)"));
        q.addBindValue(s.name.trimmed());
        q.addBindValue(s.query);
        q.addBindValue(s.mode.isEmpty() ? QStringLiteral("hex") : s.mode);
        q.addBindValue(s.createdAt);
        if (!q.exec()) {
            ok = false;
            err = q.lastError().text();
        }
    }
    for (const auto &v : versions) {
        if (!ok)
            break;
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT OR IGNORE INTO artifact_versions(artifact_name, sha256, size, note, created_at) VALUES(?, ?, ?, ?, ?)"));
        q.addBindValue(v.artifactName);
        q.addBindValue(v.sha256);
        q.addBindValue(v.size);
        q.addBindValue(v.note);
        q.addBindValue(v.createdAt);
        if (!q.exec()) {
            ok = false;
            err = q.lastError().text();
        }
    }
    for (const auto &c : comparisons) {
        if (!ok)
            break;
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO comparison_history(old_sha256, new_sha256, mode, summary_json, created_at) VALUES(?, ?, ?, ?, ?)"));
        q.addBindValue(c.oldSha);
        q.addBindValue(c.newSha);
        q.addBindValue(c.mode.trimmed());
        q.addBindValue(c.summaryJson);
        q.addBindValue(c.createdAt);
        if (!q.exec()) {
            ok = false;
            err = q.lastError().text();
        }
    }
    for (const auto &p : profiles) {
        if (!ok)
            break;
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO profiles(name, kind, payload_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?)"));
        q.addBindValue(p.name.trimmed());
        q.addBindValue(p.kind.trimmed());
        q.addBindValue(p.payloadJson);
        q.addBindValue(p.createdAt);
        q.addBindValue(p.updatedAt);
        if (!q.exec()) {
            ok = false;
            err = q.lastError().text();
        }
    }
    if (ok && !db_.commit()) {
        ok = false;
        err = db_.lastError().text();
    }
    if (!ok) {
        db_.rollback();
        setError(error, tr("Project import failed and was rolled back: %1").arg(err));
        cleanup();
        return false;
    }
    return true;
}

} // namespace fs
