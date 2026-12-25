#include "extraction/Extraction.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QUuid>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Extraction", text);
}

bool writeAll(int fd, const uint8_t *data, size_t size, const CancellationToken &token)
{
    size_t done = 0;
    while (done < size) {
        token.throwIfCancelled();
        const ssize_t n = ::write(fd, data + done, size - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

} // namespace

QString sanitizeFileName(const QString &untrusted, const QString &fallback)
{
    QString base = untrusted;
    // Strip any path prefix even if the caller passed an unsafe name.
    const qsizetype slash = std::max(base.lastIndexOf(QLatin1Char('/')), base.lastIndexOf(QLatin1Char('\\')));
    if (slash >= 0)
        base = base.mid(slash + 1);

    QString out;
    out.reserve(base.size());
    bool lastWasUnderscore = false;
    for (const QChar c : base) {
        const ushort u = c.unicode();
        const bool safe = (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || c == QLatin1Char('.') || c == QLatin1Char('-') || c == QLatin1Char('_') || c == QLatin1Char(' ');
        if (safe) {
            out.append(c);
            lastWasUnderscore = false;
        } else if (!lastWasUnderscore) {
            out.append(QLatin1Char('_'));
            lastWasUnderscore = true;
        }
    }
    out = out.simplified();
    for (qsizetype i = 0; i < out.size(); ++i) {
        if (out[i] == QLatin1Char(' '))
            out[i] = QLatin1Char('_');
    }
    while (out.startsWith(QLatin1Char('.')) || out.startsWith(QLatin1Char('-')))
        out.remove(0, 1);
    while (out.endsWith(QLatin1Char('.')) || out.endsWith(QLatin1Char('-')))
        out.chop(1);
    if (out.isEmpty() || out == QStringLiteral(".") || out == QStringLiteral(".."))
        out = fallback;

    // Reserved device names on Windows-like platforms; reject them even on Linux for portability.
    const QString stem = out.section(QLatin1Char('.'), 0, 0).toUpper();
    static const QStringList reserved = {
        QStringLiteral("CON"),
        QStringLiteral("PRN"),
        QStringLiteral("AUX"),
        QStringLiteral("NUL"),
        QStringLiteral("COM1"),
        QStringLiteral("COM2"),
        QStringLiteral("COM3"),
        QStringLiteral("COM4"),
        QStringLiteral("COM5"),
        QStringLiteral("COM6"),
        QStringLiteral("COM7"),
        QStringLiteral("COM8"),
        QStringLiteral("COM9"),
        QStringLiteral("LPT1"),
        QStringLiteral("LPT2"),
        QStringLiteral("LPT3"),
        QStringLiteral("LPT4"),
        QStringLiteral("LPT5"),
        QStringLiteral("LPT6"),
        QStringLiteral("LPT7"),
        QStringLiteral("LPT8"),
        QStringLiteral("LPT9"),
    };
    if (reserved.contains(stem))
        out.prepend(QLatin1Char('_'));

    // Keep filenames comfortably below common 255-byte component limits.
    constexpr qsizetype maxNameLength = 120;
    if (out.size() > maxNameLength) {
        // Keep a genuine short extension; anything longer after the last dot is part of the name.
        const qsizetype dot = out.lastIndexOf(QLatin1Char('.'));
        const QString extension = dot > 0 && out.size() - dot <= 16 ? out.mid(dot) : QString();
        out = out.left(maxNameLength - extension.size()) + extension;
    }
    if (out.isEmpty())
        out = fallback;
    return out;
}

QString suggestedFileName(const FirmwareNode &node, const QString &suffix)
{
    QString base;
    if (!node.name.isEmpty()) {
        base = node.name;
    } else if (node.guid) {
        base = QString::fromStdString(node.guid->toString());
    } else {
        base = QStringLiteral("%1_%2").arg(QString::fromLatin1(nodeTypeKey(node.type))).arg(node.physicalOffset, 0, 16);
    }
    QString ext;
    if (node.type == NodeType::FirmwareVolume)
        ext = QStringLiteral(".fv");
    else if (node.type == NodeType::File)
        ext = QStringLiteral(".ffs");
    else if (node.type == NodeType::Section && (node.sectionType == 0x10 || node.sectionType == 0x12))
        ext = QStringLiteral(".efi");
    else if (node.type == NodeType::CompressedSection || node.type == NodeType::GuidDefinedSection)
        ext = QStringLiteral(".sec");
    else if (node.type == NodeType::Capsule)
        ext = QStringLiteral(".cap");
    else if (node.type == NodeType::Section)
        ext = QStringLiteral(".sec");
    else
        ext = QStringLiteral(".bin");
    return sanitizeFileName(base, QStringLiteral("extracted")) + suffix + ext;
}

ExtractionResult extractBytes(const ByteSource &source, uint64_t offset, uint64_t length, const QString &directory,
                              const QString &suggestedName, const ExtractionOptions &options,
                              const CancellationToken &token)
{
    ExtractionResult result;
    if (directory.trimmed().isEmpty()) {
        result.error = tr("No extraction directory was selected.");
        return result;
    }
    if (length > options.maxBytes) {
        result.error = tr("Extraction would write %1 bytes, exceeding the configured limit of %2 bytes.").arg(length).arg(options.maxBytes);
        return result;
    }
    if (!source.inRange(offset, length)) {
        result.error = tr("Source range starting at %1 with length %2 lies outside the available data.")
                           .arg(formatOffset(offset))
                           .arg(length);
        return result;
    }
    const QString safeName = sanitizeFileName(suggestedName, QStringLiteral("extracted.bin"));
    if (safeName.isEmpty() || safeName.contains(QLatin1Char('/')) || safeName.contains(QLatin1Char('\\')) || safeName == QStringLiteral(".") || safeName == QStringLiteral("..")) {
        result.error = tr("The extraction filename could not be sanitized safely.");
        return result;
    }

    const QByteArray dirEncoded = QFile::encodeName(directory);
    struct stat dirStat {};
    if (::lstat(dirEncoded.constData(), &dirStat) != 0) {
        result.error = tr("Destination directory does not exist or cannot be inspected: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        return result;
    }
    if (S_ISLNK(dirStat.st_mode)) {
        result.error = tr("The destination directory is a symbolic link; refusing to extract through it.");
        return result;
    }
    if (!S_ISDIR(dirStat.st_mode)) {
        result.error = tr("The selected extraction destination is not a directory.");
        return result;
    }
    const int dirFd = ::open(dirEncoded.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirFd < 0) {
        result.error = tr("Cannot open destination directory safely: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        return result;
    }

    const QByteArray finalEncoded = QFile::encodeName(safeName);
    // Reject an existing destination early (and again atomically at link time).
    struct stat existing {};
    if (::fstatat(dirFd, finalEncoded.constData(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        ::close(dirFd);
        result.error = tr("Destination file already exists; refusing to overwrite: %1").arg(safeName);
        return result;
    }

    QByteArray tempName;
    int fd = -1;
    for (int attempt = 0; attempt < 8 && fd < 0; ++attempt) {
        const QByteArray uuid = QUuid::createUuid().toString(QUuid::Id128).toLatin1();
        tempName = ".firmwareScope-" + uuid.left(24) + ".part";
        fd = ::openat(dirFd, tempName.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0 && errno != EEXIST) {
            const int saved = errno;
            ::close(dirFd);
            result.error = tr("Cannot create temporary extraction file: %1").arg(QString::fromLocal8Bit(std::strerror(saved)));
            return result;
        }
    }
    if (fd < 0) {
        ::close(dirFd);
        result.error = tr("Cannot allocate a unique temporary file in the destination directory.");
        return result;
    }

    bool ok = true;
    QString errorText;
    try {
        constexpr uint64_t chunk = 1024 * 1024;
        uint64_t done = 0;
        while (done < length) {
            token.throwIfCancelled();
            const uint64_t take = std::min(chunk, length - done);
            const Bytes bytes = source.read(offset + done, take);
            if (!writeAll(fd, bytes.data(), static_cast<size_t>(bytes.size()), token)) {
                ok = false;
                errorText = tr("Writing extracted data failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
                break;
            }
            done += take;
        }
        if (ok && ::fsync(fd) != 0) {
            ok = false;
            errorText = tr("Flushing extracted data to disk failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        }
    } catch (const Cancelled &) {
        ok = false;
        errorText = tr("Extraction was cancelled.");
    } catch (const std::exception &e) {
        ok = false;
        errorText = tr("Extraction failed: %1").arg(QString::fromUtf8(e.what()));
    }
    ::close(fd);

    if (ok) {
        // linkat publishes the completely written file without replacing any existing entry.
        if (::linkat(dirFd, tempName.constData(), dirFd, finalEncoded.constData(), 0) != 0) {
            ok = false;
            if (errno == EEXIST)
                errorText = tr("Destination file already exists; refusing to overwrite: %1").arg(safeName);
            else
                errorText = tr("Could not publish extracted file without overwriting: %1")
                                .arg(QString::fromLocal8Bit(std::strerror(errno)));
        } else {
            ::fsync(dirFd);
        }
    }
    ::unlinkat(dirFd, tempName.constData(), 0);
    ::close(dirFd);

    if (!ok) {
        result.error = errorText;
        return result;
    }
    result.ok = true;
    result.path = QDir(directory).filePath(safeName);
    return result;
}

namespace {

QString defaultName(const FirmwareNode &node, const QString &suggestedName, const QString &suffix)
{
    return suggestedName.isEmpty() ? suggestedFileName(node, suffix) : suggestedName;
}

} // namespace

ExtractionResult extractNodeFull(const FirmwareNode &node, const QString &directory, const QString &suggestedName,
                                 const ExtractionOptions &options, const CancellationToken &token)
{
    if (!node.source)
        return {false, {}, tr("The selected node has no backing byte source.")};
    return extractBytes(*node.source, node.sourceOffset, node.size, directory, defaultName(node, suggestedName, QString()),
                        options, token);
}

ExtractionResult extractNodePayload(const FirmwareNode &node, const QString &directory, const QString &suggestedName,
                                    const ExtractionOptions &options, const CancellationToken &token)
{
    if (!node.source)
        return {false, {}, tr("The selected node has no backing byte source.")};
    if (node.headerSize > node.size)
        return {false, {}, tr("The node header size exceeds the node size.")};
    return extractBytes(*node.source, node.payloadOffset(), node.payloadSize(), directory,
                        defaultName(node, suggestedName, QStringLiteral(".payload")), options, token);
}

ExtractionResult extractDecodedPayload(const FirmwareNode &node, const QString &directory, const QString &suggestedName,
                                       const ExtractionOptions &options, const CancellationToken &token)
{
    if (!node.decodedSource)
        return {false, {}, tr("This node has no decoded payload. Supported decoded data is available only for successfully decoded compressed or GUID-defined sections.")};
    return extractBytes(*node.decodedSource, 0, node.decodedSource->size(), directory,
                        defaultName(node, suggestedName, QStringLiteral(".decoded")), options, token);
}

} // namespace fs
