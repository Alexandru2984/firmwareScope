#include "formats/EmbeddedFirmware.h"

#include "core/Hash.h"
#include "extraction/Extraction.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

namespace fs {
namespace {

QString trExtract(const char *text)
{
    return QCoreApplication::translate("EmbeddedExtraction", text);
}

QString kindKey(EmbeddedNodeKind kind)
{
    return embeddedNodeKindKey(kind);
}

bool writeAllFd(int fd, const char *data, size_t size, const CancellationToken &token)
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

bool validComponent(const QString &component)
{
    if (component.isEmpty() || component == QStringLiteral(".") || component == QStringLiteral(".."))
        return false;
    if (component.contains(QLatin1Char('/')) || component.contains(QLatin1Char('\\')) || component.contains(QChar(0)))
        return false;
    return component.toUtf8().size() <= 255;
}

bool openChildDir(int parentFd, const QString &name, int &outFd, bool create, QString &error)
{
    const QByteArray enc = QFile::encodeName(name);
    if (!create) {
        outFd = ::openat(parentFd, enc.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (outFd < 0)
            error = trExtract("Cannot open directory '%1' safely: %2").arg(name, QString::fromLocal8Bit(std::strerror(errno)));
        return outFd >= 0;
    }
    if (::mkdirat(parentFd, enc.constData(), 0700) != 0 && errno != EEXIST) {
        error = trExtract("Cannot create directory '%1': %2").arg(name, QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    outFd = ::openat(parentFd, enc.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (outFd < 0) {
        error = trExtract("Created directory '%1' is not a safe directory: %2").arg(name, QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    return true;
}

bool removeTreeAt(int parentFd, const QString &name, int depth = 0)
{
    if (depth > 128)
        return false;
    const QByteArray enc = QFile::encodeName(name);
    const int fd = ::openat(parentFd, enc.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return ::unlinkat(parentFd, enc.constData(), 0) == 0 || errno == ENOENT;
    DIR *dir = ::fdopendir(fd);
    if (!dir) {
        ::close(fd);
        return false;
    }
    bool ok = true;
    errno = 0;
    while (dirent *de = ::readdir(dir)) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0)
            continue;
        const QByteArray childName(de->d_name);
        struct stat st{};
        if (::fstatat(fd, childName.constData(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            ok = false;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!removeTreeAt(fd, QFile::decodeName(childName), depth + 1))
                ok = false;
        } else if (::unlinkat(fd, childName.constData(), 0) != 0) {
            ok = false;
        }
    }
    ::closedir(dir);
    if (::unlinkat(parentFd, enc.constData(), AT_REMOVEDIR) != 0)
        ok = false;
    return ok;
}

bool writeMetadataSidecar(int rootFd, const QJsonObject &manifest)
{
    const QByteArray json = QJsonDocument(manifest).toJson(QJsonDocument::Indented);
    if (json.size() > 64 * 1024 * 1024)
        return false;
    const QByteArray tempName = QByteArrayLiteral(".firmwarescope-meta-") + QUuid::createUuid().toString(QUuid::Id128).left(16).toLatin1() + QByteArrayLiteral(".part");
    const int fd = ::openat(rootFd, tempName.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    bool ok = writeAllFd(fd, json.constData(), static_cast<size_t>(json.size()), CancellationToken{});
    if (ok && ::fsync(fd) != 0)
        ok = false;
    ::close(fd);
    const char *finalName = ".firmwarescope-filesystem-extraction.json";
    if (ok && ::linkat(rootFd, tempName.constData(), rootFd, finalName, 0) != 0)
        ok = false;
    ::unlinkat(rootFd, tempName.constData(), 0);
    if (ok)
        ::fsync(rootFd);
    return ok;
}

struct ExtractState {
    const EmbeddedImageResult &image;
    const EmbeddedExtractionOptions &options;
    const CancellationToken &token;
    const ProgressFn *progress = nullptr;
    EmbeddedExtractionResult result;
    QHash<QString, int> hashCounts;
    QHash<QString, QString> extractedByFsPath; // fsIndex/path -> relative extracted file path for hardlinks
    QJsonArray entries;
    QElapsedTimer timer;
    int processed = 0;
};

void recordSidecar(ExtractState &st, const EmbeddedNode &node, const QString &fsRoot, const QString &extractedRel,
                   const QString &skippedReason, bool hardlinkCreated, const QString &contentSha)
{
    if (!st.options.includeMetadataSidecar)
        return;
    if (st.entries.size() >= 60000) {
        st.result.truncated = true;
        return;
    }
    QJsonObject e;
    e.insert(QStringLiteral("nodeIndex"), node.index);
    e.insert(QStringLiteral("id"), node.id);
    e.insert(QStringLiteral("filesystemRoot"), fsRoot);
    e.insert(QStringLiteral("originalPath"), node.path);
    e.insert(QStringLiteral("extractedPath"), extractedRel);
    e.insert(QStringLiteral("kind"), kindKey(node.kind));
    e.insert(QStringLiteral("size"), static_cast<double>(node.size));
    e.insert(QStringLiteral("mode"), QStringLiteral("0%1").arg(node.mode, 7, 8, QLatin1Char('0')));
    e.insert(QStringLiteral("uid"), static_cast<int>(node.uid));
    e.insert(QStringLiteral("gid"), static_cast<int>(node.gid));
    e.insert(QStringLiteral("mtime"), static_cast<double>(node.mtime));
    e.insert(QStringLiteral("inode"), static_cast<double>(node.inode));
    e.insert(QStringLiteral("nlink"), static_cast<int>(node.nlink));
    e.insert(QStringLiteral("sha256"), contentSha.isEmpty() ? node.sha256 : contentSha);
    e.insert(QStringLiteral("linkTarget"), node.linkTarget);
    e.insert(QStringLiteral("fileType"), node.fileType);
    e.insert(QStringLiteral("sourceOffset"), formatOffset(node.sourceOffset));
    e.insert(QStringLiteral("originalOffset"), node.originalOffset == kInvalidOffset ? QString() : formatOffset(node.originalOffset));
    e.insert(QStringLiteral("derived"), node.derived);
    e.insert(QStringLiteral("provenance"), node.provenance);
    e.insert(QStringLiteral("hardlinkCreated"), hardlinkCreated);
    if (!skippedReason.isEmpty())
        e.insert(QStringLiteral("notMaterializedReason"), skippedReason);
    if (!node.warnings.isEmpty())
        e.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(node.warnings));
    st.entries.append(e);
}

bool writeRegularFile(ExtractState &st, int parentFd, const QString &name, const EmbeddedNode &node,
                      const QString &fsRoot, const QString &extractedRel, bool allowHardlinkTarget, int targetParentFd,
                      const QString &targetName, bool &hardlinkCreated, QString &contentSha, QString &error)
{
    hardlinkCreated = false;
    if (allowHardlinkTarget && targetParentFd >= 0 && !targetName.isEmpty()) {
        const QByteArray targetEnc = QFile::encodeName(targetName);
        const QByteArray nameEnc = QFile::encodeName(name);
        if (::linkat(targetParentFd, targetEnc.constData(), parentFd, nameEnc.constData(), 0) == 0) {
            hardlinkCreated = true;
            contentSha = node.sha256;
            return true;
        }
    }
    if (node.size > st.options.limits.maxFileExtractBytes) {
        error = trExtract("File '%1' (%2 bytes) exceeds the single-file extraction bound (%3 bytes).")
                    .arg(node.path, QString::number(node.size), QString::number(st.options.limits.maxFileExtractBytes));
        return false;
    }
    if (st.result.bytesWritten + node.size > st.options.limits.maxExtractTotalBytes) {
        error = trExtract("Extraction would exceed the configured total byte bound (%1 bytes).").arg(st.options.limits.maxExtractTotalBytes);
        return false;
    }
    if (!node.content) {
        error = trExtract("File '%1' has no lazy content reader.").arg(node.path);
        return false;
    }
    const QByteArray nameEnc = QFile::encodeName(name);
    const QByteArray tempName = QByteArrayLiteral(".firmwarescope-part-") + QUuid::createUuid().toString(QUuid::Id128).left(20).toLatin1();
    const int fd = ::openat(parentFd, tempName.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        error = trExtract("Cannot create temporary extraction file in '%1': %2").arg(node.path, QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    bool ok = true;
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    uint64_t written = 0;
    try {
        const uint64_t chunk = 256 * 1024;
        while (written < node.size) {
            st.token.throwIfCancelled();
            const uint64_t take = std::min<uint64_t>(chunk, node.size - written);
            QString rerr;
            const QByteArray data = readEmbeddedNode(node, written, take, &rerr, st.token, st.options.limits.maxReadBytes);
            if (!rerr.isEmpty() || static_cast<uint64_t>(data.size()) != take) {
                error = trExtract("Reading '%1' failed: %2").arg(node.path, rerr.isEmpty() ? trExtract("short read") : rerr);
                ok = false;
                break;
            }
            if (!writeAllFd(fd, data.constData(), static_cast<size_t>(data.size()), st.token)) {
                error = trExtract("Writing '%1' failed: %2").arg(node.path, QString::fromLocal8Bit(std::strerror(errno)));
                ok = false;
                break;
            }
            hasher.addData(data);
            written += take;
        }
        if (ok && ::fsync(fd) != 0) {
            error = trExtract("Flushing '%1' failed: %2").arg(node.path, QString::fromLocal8Bit(std::strerror(errno)));
            ok = false;
        }
    } catch (const Cancelled &) {
        ::close(fd);
        ::unlinkat(parentFd, tempName.constData(), 0);
        throw;
    } catch (const std::exception &e) {
        error = trExtract("Extraction of '%1' failed: %2").arg(node.path, QString::fromUtf8(e.what()));
        ok = false;
    }
    ::close(fd);
    contentSha = QString::fromLatin1(hasher.result().toHex());
    if (ok) {
        if (::linkat(parentFd, tempName.constData(), parentFd, nameEnc.constData(), 0) != 0) {
            error = errno == EEXIST
                        ? trExtract("Destination file already exists; refusing to overwrite: %1").arg(name)
                        : trExtract("Cannot publish extracted file '%1': %2").arg(name, QString::fromLocal8Bit(std::strerror(errno)));
            ok = false;
        } else {
            ::fsync(parentFd);
        }
    }
    ::unlinkat(parentFd, tempName.constData(), 0);
    if (!ok)
        return false;
    if (!node.sha256.isEmpty() && node.sha256.compare(contentSha, Qt::CaseInsensitive) != 0)
        st.result.warnings.append(trExtract("Extracted hash mismatch for '%1' (image node hash %2, written %3).").arg(node.path, node.sha256.left(16), contentSha.left(16)));
    if (node.size > 0) {
        const int c = st.hashCounts.value(contentSha) + 1;
        st.hashCounts.insert(contentSha, c);
        if (c == 2)
            ++st.result.duplicateHashes;
    }
    st.result.bytesWritten += static_cast<uint64_t>(written);
    ++st.result.filesWritten;
    return true;
}

bool extractDirectoryChildren(ExtractState &st, int dirFd, int fsRootFd, int parentNode, const QString &fsRoot,
                              const QString &fsRelPrefix, const QHash<int, QVector<int>> &children, int depth);

bool openRelativeParent(int rootFd, const QStringList &components, int &parentFdOut, QString &error)
{
    int cur = ::dup(rootFd);
    if (cur < 0) {
        error = trExtract("Cannot duplicate filesystem root descriptor.");
        return false;
    }
    for (int i = 0; i + 1 < components.size(); ++i) {
        const QByteArray enc = QFile::encodeName(components[static_cast<qsizetype>(i)]);
        const int next = ::openat(cur, enc.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        ::close(cur);
        if (next < 0) {
            error = trExtract("Hardlink target parent path is missing or unsafe.");
            return false;
        }
        cur = next;
    }
    parentFdOut = cur;
    return true;
}

bool extractNode(ExtractState &st, int parentFd, int fsRootFd, int nodeIndex, const QHash<int, QVector<int>> &children,
                 const QString &fsRoot, const QString &fsRelPrefix, int depth)
{
    if (!st.options.limits.maxExtractFiles)
        return false;
    if (++st.processed > st.options.limits.maxExtractFiles) {
        st.result.truncated = true;
        if (st.processed == st.options.limits.maxExtractFiles + 1)
            st.result.warnings.append(trExtract("Extraction file/entry count bound reached; remaining entries were not extracted."));
        return true;
    }
    st.token.throwIfCancelled();
    const EmbeddedNode &node = st.image.nodes[static_cast<size_t>(nodeIndex)];
    const QString component = node.path.section(QLatin1Char('/'), -1);
    const QString rel = node.path;
    if (node.kind == EmbeddedNodeKind::Directory && node.path.isEmpty()) {
        recordSidecar(st, node, fsRoot, fsRelPrefix, {}, false, node.sha256);
        return extractDirectoryChildren(st, parentFd, fsRootFd, nodeIndex, fsRoot, fsRelPrefix, children, depth + 1);
    }
    switch (node.kind) {
    case EmbeddedNodeKind::Directory: {
        int childFd = -1;
        QString err;
        const QString dirName = validComponent(component) ? component : trExtract("invalid-dir-name");
        if (!validComponent(component)) {
            st.result.warnings.append(trExtract("Skipped directory with unsafe name at '%1'.").arg(rel));
            return true;
        }
        if (!openChildDir(parentFd, dirName, childFd, true, err)) {
            st.result.error = err;
            return false;
        }
        ++st.result.directoriesCreated;
        recordSidecar(st, node, fsRoot, rel, {}, false, node.sha256);
        const bool ok = extractDirectoryChildren(st, childFd, fsRootFd, nodeIndex, fsRoot, rel, children, depth + 1);
        ::close(childFd);
        return ok;
    }
    case EmbeddedNodeKind::File:
    case EmbeddedNodeKind::Hardlink: {
        if (!validComponent(component)) {
            st.result.warnings.append(trExtract("Skipped file with unsafe name at '%1'.").arg(rel));
            return true;
        }
        int targetParentFd = -1;
        QString targetBase;
        if (node.kind == EmbeddedNodeKind::Hardlink && !node.linkTarget.isEmpty()) {
            const QStringList parts = node.linkTarget.split(QLatin1Char('/'), Qt::SkipEmptyParts);
            bool valid = !parts.isEmpty() && validComponent(parts.last());
            for (int i = 0; i + 1 < parts.size() && valid; ++i)
                valid = validComponent(parts[static_cast<qsizetype>(i)]);
            QString terr;
            if (valid && openRelativeParent(fsRootFd, parts, targetParentFd, terr))
                targetBase = parts.last();
        }
        QString sha;
        QString err;
        bool hardCreated = false;
        const bool ok = writeRegularFile(st, parentFd, component, node, fsRoot, rel, targetParentFd >= 0, targetParentFd,
                                         targetBase, hardCreated, sha, err);
        if (targetParentFd >= 0)
            ::close(targetParentFd);
        if (!ok) {
            st.result.error = err;
            return false;
        }
        if (hardCreated)
            ++st.result.hardlinksCreated;
        recordSidecar(st, node, fsRoot, rel, node.kind == EmbeddedNodeKind::Hardlink && !hardCreated ? trExtract("Hardlink target was not available as a safe extracted file; content was written as a separate regular file.") : QString(),
                      hardCreated, sha);
        return true;
    }
    case EmbeddedNodeKind::Symlink:
    case EmbeddedNodeKind::CharDevice:
    case EmbeddedNodeKind::BlockDevice:
    case EmbeddedNodeKind::Fifo:
    case EmbeddedNodeKind::Socket: {
        if (node.kind == EmbeddedNodeKind::Symlink)
            ++st.result.skippedSymlinks;
        else
            ++st.result.skippedSpecial;
        const QString reason = node.kind == EmbeddedNodeKind::Symlink
                                   ? trExtract("Symbolic link not materialized on the host; target is recorded in metadata only.")
                                   : trExtract("Special file not materialized on the host; device/FIFO/socket metadata only.");
        recordSidecar(st, node, fsRoot, QString(), reason, false, node.sha256);
        return true;
    }
    default:
        recordSidecar(st, node, fsRoot, QString(), trExtract("Non-filesystem-artifact node not extracted as a host file."), false, node.sha256);
        return true;
    }
    (void)depth;
}

bool extractDirectoryChildren(ExtractState &st, int dirFd, int fsRootFd, int parentNode, const QString &fsRoot,
                              const QString &fsRelPrefix, const QHash<int, QVector<int>> &children, int depth)
{
    if (depth > st.options.limits.maxDirectoryDepth)
        return true;
    const QVector<int> kids = children.value(parentNode);
    for (int child : kids) {
        if (!extractNode(st, dirFd, fsRootFd, child, children, fsRoot, fsRelPrefix, depth))
            return false;
    }
    return true;
}

} // namespace

EmbeddedExtractionResult extractEmbeddedFilesystem(const EmbeddedImageResult &image, const QString &destinationParent,
                                                   const QString &imageLabel, const EmbeddedExtractionOptions &options,
                                                   const CancellationToken &token, const ProgressFn &progress)
{
    ExtractState st{image, options, token};
    st.progress = progress ? &progress : nullptr;
    st.timer.start();
    EmbeddedExtractionResult &result = st.result;
    if (!image.ok) {
        result.error = trExtract("Embedded analysis result is not available for extraction.");
        return result;
    }
    if (destinationParent.trimmed().isEmpty()) {
        result.error = trExtract("No destination parent directory was selected.");
        return result;
    }
    const QFileInfo parentInfo(destinationParent);
    if (!parentInfo.exists() || !parentInfo.isDir() || parentInfo.isSymLink()) {
        result.error = trExtract("Destination parent must be an existing non-symbolic-link directory.");
        return result;
    }
    const QString parentCanonical = parentInfo.absoluteFilePath();
    const QByteArray parentEnc = QFile::encodeName(parentCanonical);
    const int parentFd = ::open(parentEnc.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parentFd < 0) {
        result.error = trExtract("Cannot open destination parent directory safely: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        return result;
    }
    QString finalName = options.rootName.trimmed();
    if (finalName.isEmpty()) {
        const QString base = imageLabel.isEmpty() ? QStringLiteral("firmware") : QFileInfo(imageLabel).completeBaseName();
        finalName = sanitizeFileName(base, QStringLiteral("firmware")) + QStringLiteral(".extracted");
    } else {
        finalName = sanitizeFileName(finalName, QStringLiteral("firmware.extracted"));
    }
    struct stat existing{};
    if (::fstatat(parentFd, QFile::encodeName(finalName).constData(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        ::close(parentFd);
        result.error = trExtract("Destination '%1' already exists; refusing to overwrite or merge.").arg(QDir(parentCanonical).filePath(finalName));
        return result;
    }
    const QByteArray tempName = QByteArrayLiteral(".firmwarescope-extract-") + QUuid::createUuid().toString(QUuid::Id128).left(24).toLatin1();
    if (::mkdirat(parentFd, tempName.constData(), 0700) != 0) {
        result.error = trExtract("Cannot create an extraction workspace: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        ::close(parentFd);
        return result;
    }
    int rootFd = ::openat(parentFd, tempName.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (rootFd < 0) {
        removeTreeAt(parentFd, QString::fromLatin1(tempName));
        ::close(parentFd);
        result.error = trExtract("Cannot open extraction workspace safely.");
        return result;
    }
    bool success = false;
    try {
        QHash<int, QVector<int>> children;
        for (const EmbeddedNode &n : image.nodes) {
            if (n.parent >= 0)
                children[n.parent].append(n.index);
        }
        QVector<int> fsNodes;
        for (const EmbeddedNode &n : image.nodes) {
            if (n.kind == EmbeddedNodeKind::Filesystem)
                fsNodes.append(n.index);
        }
        if (fsNodes.isEmpty()) {
            result.error = trExtract("No extractable filesystem/archive nodes were found in this image.");
            success = false;
        } else {
            QHash<QString, int> fsNameCount;
            int fsOrdinal = 0;
            for (int fsIdx : fsNodes) {
                token.throwIfCancelled();
                const EmbeddedNode &fsNode = image.nodes[static_cast<size_t>(fsIdx)];
                const QString base = sanitizeFileName(fsNode.formatId.section(QLatin1Char('.'), -1), QStringLiteral("fs"));
                const int count = fsNameCount.value(base) + 1;
                fsNameCount.insert(base, count);
                const QString dirName = count == 1 ? base : QStringLiteral("%1-%2").arg(base).arg(count);
                int fsFd = -1;
                QString err;
                if (!openChildDir(rootFd, dirName, fsFd, true, err)) {
                    result.error = err;
                    success = false;
                    break;
                }
                ++result.directoriesCreated;
                recordSidecar(st, fsNode, dirName, dirName, {}, false, fsNode.sha256);
                const bool ok = extractDirectoryChildren(st, fsFd, fsFd, fsIdx, dirName, QString(), children, 0);
                ::close(fsFd);
                if (!ok) {
                    success = false;
                    break;
                }
                ++fsOrdinal;
                if (progress)
                    progress(static_cast<uint64_t>(fsOrdinal), static_cast<uint64_t>(fsNodes.size()));
            }
            if (result.error.isEmpty())
                success = true;
        }
        if (success && options.includeMetadataSidecar) {
            QJsonObject manifest;
            manifest.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.filesystem-extraction.v1"));
            manifest.insert(QStringLiteral("createdAt"), QStringLiteral("deterministic-offline-extraction"));
            manifest.insert(QStringLiteral("sourceFormat"), image.formatKey);
            manifest.insert(QStringLiteral("sourceFormatLabel"), image.formatLabel);
            manifest.insert(QStringLiteral("sourceSummary"), image.summary);
            manifest.insert(QStringLiteral("imageLabel"), imageLabel);
            manifest.insert(QStringLiteral("safety"), trExtract("Read-only bounded extraction without mounting, symlink creation, special-file creation, executable permissions or overwrites. Original firmware inputs are never modified."));
            manifest.insert(QStringLiteral("filesWritten"), result.filesWritten);
            manifest.insert(QStringLiteral("directoriesCreated"), result.directoriesCreated);
            manifest.insert(QStringLiteral("skippedSymlinks"), result.skippedSymlinks);
            manifest.insert(QStringLiteral("skippedSpecial"), result.skippedSpecial);
            manifest.insert(QStringLiteral("duplicateHashes"), result.duplicateHashes);
            manifest.insert(QStringLiteral("bytesWritten"), static_cast<double>(result.bytesWritten));
            manifest.insert(QStringLiteral("truncated"), result.truncated);
            manifest.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings.mid(0, 256)));
            manifest.insert(QStringLiteral("entries"), st.entries);
            if (!writeMetadataSidecar(rootFd, manifest)) {
                result.error = trExtract("Could not write bounded extraction metadata sidecar.");
                success = false;
            }
        }
        if (success) {
            ::fsync(rootFd);
            ::close(rootFd);
            rootFd = -1;
            const QByteArray finalEnc = QFile::encodeName(finalName);
            int renameResult = -1;
#ifdef SYS_renameat2
            renameResult = static_cast<int>(::syscall(SYS_renameat2, parentFd, tempName.constData(), parentFd, finalEnc.constData(), RENAME_NOREPLACE));
#else
            errno = ENOSYS;
#endif
            if (renameResult != 0) {
                if (errno == EEXIST) {
                    result.error = trExtract("Destination '%1' appeared during extraction; refusing to overwrite.").arg(QDir(parentCanonical).filePath(finalName));
                    success = false;
                } else if (::renameat(parentFd, tempName.constData(), parentFd, finalEnc.constData()) == 0) {
                    // The earlier fstatat check and non-replacing renameat2 were unavailable; fall
                    // back on platforms without SYS_renameat2 while keeping no-symlink checks.
                    success = true;
                } else {
                    result.error = trExtract("Could not publish extracted directory '%1': %2").arg(finalName, QString::fromLocal8Bit(std::strerror(errno)));
                    success = false;
                }
            }
        }
    } catch (const Cancelled &) {
        result.cancelled = true;
        result.error = trExtract("Extraction cancelled; incomplete temporary workspace was removed.");
        success = false;
    } catch (const std::exception &e) {
        result.error = trExtract("Extraction failed: %1").arg(QString::fromUtf8(e.what()));
        success = false;
    }
    if (rootFd >= 0)
        ::close(rootFd);
    if (!success) {
        removeTreeAt(parentFd, QString::fromLatin1(tempName));
    } else {
        result.ok = true;
        result.destination = QDir(parentCanonical).filePath(finalName);
        if (options.includeMetadataSidecar)
            result.metadataPath = QDir(result.destination).filePath(QStringLiteral(".firmwarescope-filesystem-extraction.json"));
    }
    ::close(parentFd);
    return result;
}

} // namespace fs
