#include "lab/LabCommon.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QTimeZone>
#include <QDateTime>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

constexpr qint64 kChunkBytes = 256 * 1024;

} // namespace

bool labReadRegularFile(const QString &path, qint64 maxBytes, QByteArray &out, QString *error)
{
    out.clear();
    if (path.isEmpty()) {
        if (error)
            *error = trLab("File path is empty.");
        return false;
    }
    if (maxBytes <= 0)
        maxBytes = 64 * 1024 * 1024;
    const QByteArray encoded = QFile::encodeName(path);
    int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (error)
            *error = trLab("Cannot open regular file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        const int saved = errno;
        ::close(fd);
        if (error)
            *error = trLab("Cannot stat file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(saved)));
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        if (error)
            *error = trLab("Path '%1' is not a regular file (symlinks, devices, FIFOs and directories are rejected).").arg(path.left(240));
        return false;
    }
    if (st.st_size < 0 || st.st_size > maxBytes) {
        ::close(fd);
        if (error)
            *error = trLab("File '%1' is %2 bytes and exceeds the %3-byte laboratory bound.").arg(path.left(240)).arg(static_cast<qint64>(st.st_size)).arg(maxBytes);
        return false;
    }
    out.reserve(static_cast<int>(st.st_size));
    char buf[64 * 1024];
    qint64 total = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            out.clear();
            if (error)
                *error = trLab("Cannot read file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(saved)));
            return false;
        }
        if (n == 0)
            break;
        total += n;
        if (total > maxBytes) {
            ::close(fd);
            out.clear();
            if (error)
                *error = trLab("File '%1' grew beyond the %2-byte laboratory bound while being read.").arg(path.left(240)).arg(maxBytes);
            return false;
        }
        out.append(buf, static_cast<qsizetype>(n));
    }
    ::close(fd);
    if (error)
        error->clear();
    return true;
}

bool labSha256File(const QString &path, qint64 maxBytes, QString &sha256Out, qint64 *sizeOut, QString *error)
{
    sha256Out.clear();
    if (sizeOut)
        *sizeOut = 0;
    if (path.isEmpty()) {
        if (error)
            *error = trLab("File path is empty.");
        return false;
    }
    if (maxBytes <= 0)
        maxBytes = 64 * 1024 * 1024;
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (error)
            *error = trLab("Cannot open file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > maxBytes) {
        ::close(fd);
        if (error)
            *error = trLab("File '%1' is missing, not a regular non-symlink file or exceeds the %2-byte bound.").arg(path.left(240)).arg(maxBytes);
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    char buf[64 * 1024];
    qint64 total = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            if (error)
                *error = trLab("Cannot read file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(saved)));
            return false;
        }
        if (n == 0)
            break;
        total += n;
        if (total > maxBytes) {
            ::close(fd);
            if (error)
                *error = trLab("File '%1' exceeds the %2-byte bound.").arg(path.left(240)).arg(maxBytes);
            return false;
        }
        hash.addData(QByteArrayView(buf, n));
    }
    ::close(fd);
    sha256Out = QString::fromLatin1(hash.result().toHex());
    if (sizeOut)
        *sizeOut = total;
    if (error)
        error->clear();
    return true;
}

QString labSha256Bytes(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString labSafeName(const QString &value, int maxLength)
{
    QString out;
    out.reserve(value.size());
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if ((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.')
            out.append(c);
        else
            out.append(QLatin1Char('_'));
    }
    while (out.startsWith(QLatin1Char('.')))
        out.replace(0, 1, QLatin1Char('_'));
    if (out.isEmpty())
        out = QStringLiteral("unnamed");
    if (out.size() > maxLength)
        out = out.left(maxLength);
    return out;
}

bool labPathInside(const QString &parentRoot, const QString &path)
{
    if (parentRoot.isEmpty() || path.isEmpty())
        return false;
    const QString root = QDir(parentRoot).absolutePath();
    const QString target = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (target == root)
        return true;
    return target.startsWith(root + QLatin1Char('/'));
}

bool labWriteFileAtomic(const QString &path, const QByteArray &bytes, bool overwrite, bool executable, QString *error)
{
    if (path.isEmpty()) {
        if (error)
            *error = trLab("Output path is empty.");
        return false;
    }
    const QFileInfo fi(path);
    const QDir parent = fi.absoluteDir();
    if (!parent.exists()) {
        if (error)
            *error = trLab("Output directory does not exist: %1").arg(parent.absolutePath().left(240));
        return false;
    }
    if (fi.exists() || fi.isSymLink()) {
        if (fi.isSymLink()) {
            if (error)
                *error = trLab("Refusing to follow or overwrite symbolic link target '%1'.").arg(path.left(240));
            return false;
        }
        if (!fi.isFile()) {
            if (error)
                *error = trLab("Output path '%1' exists and is not a regular file.").arg(path.left(240));
            return false;
        }
        if (!overwrite) {
            if (error)
                *error = trLab("Output file already exists and no-clobber policy refused it: %1").arg(path.left(240));
            return false;
        }
    }
    const QString parentPath = parent.absolutePath();
    const QByteArray tmpTemplate = QFile::encodeName(parentPath + QStringLiteral("/.fslab-XXXXXX"));
    QByteArray tmpName = tmpTemplate;
    const int fd = ::mkstemp(tmpName.data());
    if (fd < 0) {
        if (error)
            *error = trLab("Cannot create temporary output file in '%1': %2").arg(parentPath.left(200), QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    bool ok = true;
    qint64 written = 0;
    while (ok && written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.constData() + written, static_cast<size_t>(bytes.size() - written));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        written += n;
    }
    if (ok && ::fsync(fd) != 0)
        ok = false;
    const int saved = errno;
    ::fchmod(fd, executable ? 0755 : 0644);
    ::close(fd);
    const QString tmpPath = QFile::decodeName(tmpName);
    if (!ok) {
        ::unlink(tmpName.constData());
        if (error)
            *error = trLab("Cannot write temporary output file: %1").arg(QString::fromLocal8Bit(std::strerror(saved)));
        return false;
    }
    const QByteArray target = QFile::encodeName(path);
    if (overwrite) {
        if (::rename(tmpName.constData(), target.constData()) != 0) {
            const int savedRename = errno;
            ::unlink(tmpName.constData());
            if (error)
                *error = trLab("Cannot publish output file '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(savedRename)));
            return false;
        }
    } else {
        if (::link(tmpName.constData(), target.constData()) != 0) {
            const int savedLink = errno;
            ::unlink(tmpName.constData());
            if (error)
                *error = trLab("Cannot publish output file without overwriting '%1': %2").arg(path.left(240), QString::fromLocal8Bit(std::strerror(savedLink)));
            return false;
        }
        ::unlink(tmpName.constData());
    }
    if (error)
        error->clear();
    return true;
}

void labWriteRecord(const QString &path, const QByteArray &bytes, QStringList &warnings)
{
    QString error;
    if (!labWriteFileAtomic(path, bytes, true, false, &error))
        warnings.append(trLab("Could not save %1: %2").arg(QFileInfo(path).fileName().left(120), error.left(240)));
}

bool labParseJsonObject(const QByteArray &bytes, qint64 maxBytes, QJsonObject &out, QString *error)
{
    out = {};
    if (bytes.isEmpty()) {
        if (error)
            *error = trLab("JSON document is empty.");
        return false;
    }
    if (bytes.size() > maxBytes) {
        if (error)
            *error = trLab("JSON document exceeds the %1-byte bound.").arg(maxBytes);
        return false;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trLab("Malformed JSON object: %1 at offset %2.").arg(pe.errorString()).arg(pe.offset);
        return false;
    }
    out = doc.object();
    if (error)
        error->clear();
    return true;
}

bool labPlainToken(const QString &value, int maxLength)
{
    if (value.isEmpty() || value.size() > maxLength)
        return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.'))
            return false;
    }
    return true;
}

QString labClip(const QString &value, int maxLength)
{
    if (maxLength <= 0 || value.size() <= maxLength)
        return value;
    return value.left(maxLength - 1) + QChar(0x2026);
}

QString labUtcNow()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            return QDateTime::fromSecsSinceEpoch(secs, QTimeZone::utc()).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

} // namespace fs
