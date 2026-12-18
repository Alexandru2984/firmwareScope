#include "formats/EmbeddedInternal.h"

#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/Decompress.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHash>
#include <QSet>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <vector>

namespace fs {
namespace detail {
namespace {

QString trFs(const char *text)
{
    return QCoreApplication::translate("EmbeddedFilesystems", text);
}

QString cleanFsComponent(const QString &name)
{
    QString out;
    out.reserve(name.size());
    for (const QChar c : name) {
        const ushort u = c.unicode();
        if (u == 0 || u == '/' || u == '\\')
            out.append(QLatin1Char('_'));
        else
            out.append(c);
    }
    return out;
}

bool safeFsName(const QString &name, QString &reason)
{
    if (name.isEmpty() || name == QStringLiteral(".") || name == QStringLiteral("..")) {
        reason = trFs("unsafe or dot directory name");
        return false;
    }
    if (name.contains(QLatin1Char('/')) || name.contains(QLatin1Char('\\')) || name.contains(QChar(0))) {
        reason = trFs("name contains a path separator or NUL");
        return false;
    }
    if (name.toUtf8().size() > 255) {
        reason = trFs("name exceeds 255 bytes");
        return false;
    }
    return true;
}

EmbeddedNodeKind kindFromPosixMode(uint32_t mode)
{
    switch (mode & 0170000u) {
    case 0040000u: return EmbeddedNodeKind::Directory;
    case 0100000u: return EmbeddedNodeKind::File;
    case 0120000u: return EmbeddedNodeKind::Symlink;
    case 0020000u: return EmbeddedNodeKind::CharDevice;
    case 0060000u: return EmbeddedNodeKind::BlockDevice;
    case 0010000u: return EmbeddedNodeKind::Fifo;
    case 0140000u: return EmbeddedNodeKind::Socket;
    default: return EmbeddedNodeKind::Other;
    }
}

uint64_t readU16(const uint8_t *p, Endian e)
{
    return loadU16(p, e);
}

uint64_t readU32(const uint8_t *p, Endian e)
{
    return loadU32(p, e);
}

uint64_t readU64(const uint8_t *p, Endian e)
{
    return loadU64(p, e);
}

int addFsNode(ParseContext &ctx, int parent, EmbeddedNodeKind kind, const QString &name, const QString &path,
              const QString &formatId, const QString &provenance, uint64_t offset, uint64_t size,
              uint64_t originalOffset, bool derived, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t mtime,
              uint64_t inode, uint32_t nlink, std::shared_ptr<EmbeddedContentReader> content = {})
{
    if (!ctx.checkCancelAndBudget(trFs("adding filesystem entry")))
        return -1;
    if (ctx.result->fileCount >= ctx.limits->maxFiles && kind != EmbeddedNodeKind::Directory) {
        ctx.markTruncated(trFs("Filesystem file count bound (%1) reached.").arg(ctx.limits->maxFiles));
        return -1;
    }
    if (ctx.result->nodes.size() >= static_cast<size_t>(ctx.limits->maxFilesystemEntries)) {
        ctx.markTruncated(trFs("Filesystem entry bound (%1) reached.").arg(ctx.limits->maxFilesystemEntries));
        return -1;
    }
    const int idx = ctx.addNode(parent, kind, name, path, formatId, QString(), provenance, offset, size);
    if (idx < 0)
        return -1;
    EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(idx)];
    node.mode = mode;
    node.uid = uid;
    node.gid = gid;
    node.mtime = mtime;
    node.inode = inode;
    node.nlink = nlink;
    node.originalOffset = originalOffset;
    node.derived = derived;
    node.content = std::move(content);
    node.attributes.insert(QStringLiteral("modeText"), QStringLiteral("0%1").arg(mode, 7, 8, QLatin1Char('0')));
    return idx;
}

} // namespace

// ===========================================================================
// CPIO newc / crc
// ===========================================================================

bool parseCpio(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const ByteSource &src = *view.source;
    const uint64_t totalSize = src.size();
    if (totalSize < 110)
        return false;
    const bool crcFormat = probe.format == EmbeddedFormat::CpioCrc;
    const int fsNode = ctx.addNode(parent, EmbeddedNodeKind::Filesystem,
                                   probe.format == EmbeddedFormat::CpioCrc ? trFs("CPIO (CRC) archive") : trFs("CPIO (newc) archive"),
                                   QStringLiteral("cpio"), probe.id, probe.evidence, view.provenance, 0, totalSize);
    if (fsNode < 0)
        return false;
    ctx.result->nodes[static_cast<size_t>(fsNode)].content = ctx.sliceReader(view, 0, totalSize);
    ctx.result->nodes[static_cast<size_t>(fsNode)].originalOffset = originalOffsetFor(view, 0);
    ctx.result->nodes[static_cast<size_t>(fsNode)].derived = view.derived;
    const int rootDir = addFsNode(ctx, fsNode, EmbeddedNodeKind::Directory, QStringLiteral("/"), QString(),
                                  probe.id, trFs("CPIO archive root"), 0, 0, originalOffsetFor(view, 0), view.derived,
                                  0040755, 0, 0, 0, 0, 2);
    if (rootDir < 0)
        return true;
    QStringList dirsByPath;
    dirsByPath.append(QString());
    QHash<QString, int> dirByPath;
    dirByPath.insert(QString(), rootDir);
    QHash<QString, int> seenInodes;
    QHash<QString, QString> hardlinkTargets;

    auto ensureDir = [&](const QStringList &parts) -> int {
        QString path;
        int cur = rootDir;
        for (const QString &rawPart : parts) {
            const QString part = cleanFsComponent(rawPart);
            if (part.isEmpty())
                return cur;
            path = path.isEmpty() ? part : path + QLatin1Char('/') + part;
            auto it = dirByPath.constFind(path);
            if (it != dirByPath.constEnd()) {
                cur = it.value();
                continue;
            }
            const int d = addFsNode(ctx, cur, EmbeddedNodeKind::Directory, part, path, probe.id,
                                    trFs("Implicit directory from CPIO path"), 0, 0, originalOffsetFor(view, 0),
                                    view.derived, 0040755, 0, 0, 0, 0, 2);
            if (d < 0)
                return -1;
            dirByPath.insert(path, d);
            cur = d;
        }
        return cur;
    };

    uint64_t rel = 0;
    int entries = 0;
    bool sawTrailer = false;
    while (rel + 110 <= totalSize && entries < ctx.limits->maxFiles) {
        if (!ctx.checkCancelAndBudget(trFs("parsing CPIO archive")))
            break;
        const Bytes h = src.read(rel, 110);
        const char *magic = reinterpret_cast<const char *>(h.data());
        if (std::memcmp(magic, crcFormat ? "070702" : "070701", 6) != 0) {
            // Accept either CPIO variant encountered in nested/concatenated archives.
            if (std::memcmp(magic, "070701", 6) == 0 || std::memcmp(magic, "070702", 6) == 0) {
                // handled below by recomputing crc flag per record
            } else {
                break;
            }
        }
        auto hexField = [&](int index) -> std::optional<uint64_t> {
            uint64_t value = 0;
            const char *start = magic + 6 + index * 8;
            for (int i = 0; i < 8; ++i) {
                const char c = start[i];
                int digit = -1;
                if (c >= '0' && c <= '9')
                    digit = c - '0';
                else if (c >= 'a' && c <= 'f')
                    digit = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F')
                    digit = c - 'A' + 10;
                if (digit < 0)
                    return std::nullopt;
                value = (value << 4) | static_cast<uint64_t>(digit);
            }
            return value;
        };
        const auto ino = hexField(0);
        const auto modeOpt = hexField(1);
        const auto uidOpt = hexField(2);
        const auto gidOpt = hexField(3);
        const auto nlinkOpt = hexField(4);
        const auto mtimeOpt = hexField(5);
        const auto filesizeOpt = hexField(6);
        const auto namesizeOpt = hexField(11);
        const auto checkOpt = hexField(12);
        if (!ino || !modeOpt || !uidOpt || !gidOpt || !nlinkOpt || !mtimeOpt || !filesizeOpt || !namesizeOpt || !checkOpt)
            break;
        if (*namesizeOpt < 1 || *namesizeOpt > 4096 || *filesizeOpt > ctx.limits->maxFileExtractBytes) {
            ctx.result->nodes[static_cast<size_t>(fsNode)].warnings.append(trFs("CPIO entry at %1 has out-of-bounds name/file size; remaining archive was not parsed.").arg(formatOffset(originalOffsetFor(view, rel))));
            ctx.warn(trFs("CPIO entry at %1 exceeds configured limits; parsing stopped.").arg(formatOffset(originalOffsetFor(view, rel))));
            break;
        }
        const uint64_t dataAndPad = (*filesizeOpt + 3) & ~3ULL;
        // CPIO newc aligns the combined 110-byte header + name field to 4 bytes.
        uint64_t dataStart = 0;
        uint64_t recordTotal = 0;
        if (!checkedAdd(110, *namesizeOpt, dataStart) || !checkedAdd(dataStart, 3, dataStart) ||
            !checkedAdd(dataStart & ~3ULL, dataAndPad, recordTotal) || recordTotal > totalSize - rel) {
            ctx.result->nodes[static_cast<size_t>(fsNode)].warnings.append(trFs("CPIO entry at %1 is truncated; remaining archive was not parsed.").arg(formatOffset(originalOffsetFor(view, rel))));
            break;
        }
        dataStart &= ~3ULL;
        const QByteArray nameBytes = toQByteArray(src.read(rel + 110, *namesizeOpt));
        if (nameBytes.isEmpty() || nameBytes.back() != '\0')
            break;
        const QString rawName = QString::fromUtf8(nameBytes.constData(), nameBytes.size() - 1);
        const uint64_t dataOffset = rel + dataStart;
        const uint64_t dataLength = *filesizeOpt;
        const uint32_t mode = static_cast<uint32_t>(*modeOpt);
        const bool isTrailer = rawName == QStringLiteral("TRAILER!!!");
        if (isTrailer) {
            sawTrailer = true;
            rel += recordTotal;
            break;
        }
        // Validate CRC variant checksum (sum of data bytes) when available.
        bool crcValid = true;
        if (std::memcmp(magic, "070702", 6) == 0 && dataLength > 0) {
            uint64_t sum = 0;
            uint64_t done = 0;
            while (done < dataLength) {
                const uint64_t take = std::min<uint64_t>(dataLength - done, 1ULL << 20);
                const Bytes data = src.read(dataOffset + done, take);
                for (uint8_t b : data)
                    sum = (sum + b) & 0xFFFFFFFFULL;
                done += take;
            }
            crcValid = sum == (*checkOpt & 0xFFFFFFFFULL);
        }
        QString normalized = rawName;
        while (normalized.startsWith(QStringLiteral("./")))
            normalized.remove(0, 2);
        while (normalized.startsWith(QLatin1Char('/')))
            normalized.remove(0, 1);
        QStringList parts;
        bool unsafe = normalized.isEmpty();
        for (const QString &part : normalized.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
            QString reason;
            if (!safeFsName(part, reason)) {
                unsafe = true;
                const QString msg = trFs("Skipped unsafe CPIO path component in '%1': %2").arg(rawName.left(120), reason);
                ctx.result->nodes[static_cast<size_t>(fsNode)].warnings.append(msg);
                ctx.warn(msg);
                break;
            }
            parts.append(part);
        }
        if (unsafe || parts.isEmpty()) {
            rel += recordTotal;
            ++entries;
            continue;
        }
        const QString cleanName = parts.last();
        const QString parentPath = parts.mid(0, parts.size() - 1).join(QLatin1Char('/'));
        const int parentNode = ensureDir(parts.mid(0, parts.size() - 1));
        if (parentNode < 0) {
            rel += recordTotal;
            ++entries;
            continue;
        }
        const EmbeddedNodeKind kind = kindFromPosixMode(mode);
        const QString fullPath = parts.join(QLatin1Char('/'));
        const QString inodeKey = QStringLiteral("%1:%2").arg(*ino).arg(*nlinkOpt);
        std::shared_ptr<EmbeddedContentReader> reader = ctx.sliceReader(view, dataOffset, dataLength);
        const uint32_t uid = static_cast<uint32_t>(*uidOpt & 0xFFFFFFFFu);
        const uint32_t gid = static_cast<uint32_t>(*gidOpt & 0xFFFFFFFFu);
        QString linkTarget;
        if (kind == EmbeddedNodeKind::Symlink && dataLength > 0 && dataLength <= 4096) {
            const QByteArray targetBytes = toQByteArray(src.read(dataOffset, dataLength));
            linkTarget = QString::fromUtf8(targetBytes.constData(), targetBytes.size()).left(1024);
        }
        EmbeddedNodeKind effectiveKind = kind;
        QString hardlinkTarget;
        if ((kind == EmbeddedNodeKind::File || kind == EmbeddedNodeKind::Symlink) && *nlinkOpt > 1 && seenInodes.contains(inodeKey) &&
            kind == EmbeddedNodeKind::File) {
            effectiveKind = EmbeddedNodeKind::Hardlink;
            hardlinkTarget = seenInodes.value(inodeKey) == -1 ? QString() : ctx.result->nodes[static_cast<size_t>(seenInodes.value(inodeKey))].path;
            hardlinkTargets.insert(fullPath, hardlinkTarget);
        }
        const int nodeIdx = addFsNode(ctx, parentNode, effectiveKind, cleanName, fullPath, probe.id,
                                      trFs("CPIO entry at %1%2").arg(formatOffset(originalOffsetFor(view, rel)), crcValid ? QString() : trFs(" (CRC mismatch)")),
                                      dataOffset, dataLength, originalOffsetFor(view, dataOffset), view.derived, mode, uid, gid,
                                      *mtimeOpt, *ino, static_cast<uint32_t>(*nlinkOpt), reader);
        if (nodeIdx >= 0) {
            EmbeddedNode &n = ctx.result->nodes[static_cast<size_t>(nodeIdx)];
            n.linkTarget = effectiveKind == EmbeddedNodeKind::Hardlink ? hardlinkTarget : linkTarget;
            if (!crcValid)
                n.warnings.append(trFs("CPIO CRC-format data checksum does not match header value."));
            if (kind == EmbeddedNodeKind::Directory) {
                dirByPath.insert(fullPath, nodeIdx);
                if (n.path.isEmpty())
                    n.path = fullPath;
            }
            if (kind == EmbeddedNodeKind::File && !seenInodes.contains(inodeKey))
                seenInodes.insert(inodeKey, nodeIdx);
        }
        rel += recordTotal;
        ++entries;
        if (entries % 256 == 0 && ctx.progress)
            (*ctx.progress)(0, static_cast<uint64_t>(ctx.limits->maxFiles));
    }
    ctx.result->nodes[static_cast<size_t>(fsNode)].attributes.insert(QStringLiteral("entriesParsed"), entries);
    ctx.result->nodes[static_cast<size_t>(fsNode)].attributes.insert(QStringLiteral("trailerSeen"), sawTrailer);
    if (!sawTrailer) {
        ctx.result->nodes[static_cast<size_t>(fsNode)].warnings.append(trFs("CPIO archive ended without a TRAILER!!! record; parse stopped at the first invalid/truncated entry."));
        ctx.warn(trFs("CPIO archive at %1 ended without a trailer; partial inventory was retained.").arg(formatOffset(originalOffsetFor(view, 0))));
    }
    return true;
}

// ===========================================================================
// CramFS
// ===========================================================================

namespace {

struct CramFsShared {
    std::shared_ptr<const ByteSource> source;
    uint64_t fileSize = 0;
    Endian endian = Endian::Little;
    uint32_t blockSize = 4096;
    mutable QHash<uint64_t, QByteArray> blockCache;
    mutable size_t cacheBytes = 0;
    static constexpr size_t kMaxCacheBytes = 8 * 1024 * 1024;

    QByteArray cacheGet(uint64_t key) const { return blockCache.value(key); }
    void cachePut(uint64_t key, const QByteArray &value) const
    {
        if (value.isEmpty())
            return;
        if (cacheBytes + static_cast<size_t>(value.size()) > kMaxCacheBytes && !blockCache.isEmpty())
            blockCache.clear(), cacheBytes = 0;
        blockCache.insert(key, value);
        cacheBytes += static_cast<size_t>(value.size());
    }
};

struct CramInode {
    uint16_t mode = 0;
    uint16_t uid = 0;
    uint32_t size = 0;
    uint8_t gid = 0;
    uint8_t nameLen = 0;
    uint32_t offset = 0;
    uint32_t rawOffset = 0;
};

CramInode decodeCramInode(const uint8_t *p, Endian e)
{
    const uint32_t w0 = static_cast<uint32_t>(readU32(p, e));
    const uint32_t w1 = static_cast<uint32_t>(readU32(p + 4, e));
    const uint32_t w2 = static_cast<uint32_t>(readU32(p + 8, e));
    CramInode ino;
    ino.mode = static_cast<uint16_t>(w0 & 0xFFFFu);
    ino.uid = static_cast<uint16_t>(w0 >> 16);
    ino.size = w1 & 0x00FFFFFFu;
    ino.gid = static_cast<uint8_t>((w1 >> 24) & 0xFFu);
    ino.nameLen = static_cast<uint8_t>(w2 & 0x3Fu);
    ino.offset = (w2 >> 6) & 0x03FFFFFFu;
    return ino;
}

bool readCramFileRange(const std::shared_ptr<CramFsShared> &fs, const CramInode &ino, uint64_t offset, uint64_t length,
                       QByteArray &out, QString *error, const CancellationToken &token, const EmbeddedLimits &limits)
{
    out.clear();
    if (ino.size > limits.maxFileExtractBytes || offset > ino.size || length > ino.size - offset) {
        if (error)
            *error = trFs("CramFS file read lies outside bounded node size.");
        return false;
    }
    const uint64_t blockSize = fs->blockSize;
    const uint64_t nBlocks = (static_cast<uint64_t>(ino.size) + blockSize - 1) / blockSize;
    if (nBlocks == 0)
        return true;
    if (nBlocks > 65536) {
        if (error)
            *error = trFs("CramFS file block count exceeds the bounded parser limit.");
        return false;
    }
    const uint64_t dataOffset = static_cast<uint64_t>(ino.offset) * 4;
    uint64_t tableEnd = 0;
    if (!checkedAdd(dataOffset, nBlocks * 4, tableEnd) || tableEnd > fs->source->size()) {
        if (error)
            *error = trFs("CramFS file block pointer table lies outside the image.");
        return false;
    }
    uint64_t nextBlockStart = tableEnd;
    const uint64_t firstBlock = offset / blockSize;
    const uint64_t lastBlock = (offset + length + blockSize - 1) / blockSize;
    out.reserve(static_cast<qsizetype>(std::min<uint64_t>(length, 8ULL * 1024 * 1024)));
    uint64_t current = offset / blockSize;
    uint64_t produceOffset = offset;
    // Block pointers are absolute end offsets for each block; the data for block i starts
    // immediately after the pointer table for block 0 and at the previous block end otherwise
    // (padded to a 4-byte boundary between files, but pointers are exact ends).
    uint64_t blockStart = tableEnd;
    for (uint64_t i = 0; i < nBlocks; ++i) {
        token.throwIfCancelled();
        if (i >= firstBlock && i < lastBlock) {
            uint64_t ptr = 0;
            if (!fs->source->inRange(dataOffset + i * 4, 4))
                return false;
            const Bytes pb = fs->source->read(dataOffset + i * 4, 4);
            ptr = readU32(pb.data(), fs->endian);
            if (ptr < blockStart || ptr > fs->source->size() || ptr - blockStart > 8ULL * 1024 * 1024) {
                if (error)
                    *error = trFs("CramFS block pointer %1 is out of bounds or inconsistent.").arg(i);
                return false;
            }
            const uint64_t compressedLen = ptr - blockStart;
            const uint64_t expectedOut = std::min<uint64_t>(blockSize, ino.size - i * blockSize);
            QByteArray block;
            const uint64_t cacheKey = blockStart;
            block = fs->cacheGet(cacheKey);
            if (block.isEmpty()) {
                const QByteArray compressed = toQByteArray(fs->source->read(blockStart, compressedLen));
                bool ok = false;
                if (compressedLen > 0) {
                    // Regular CramFS stores zlib-wrapped blocks. Uncompressed incompressible blocks
                    // are accepted only when their stored length equals the expected output size.
                    const uint64_t limit = std::min<uint64_t>(blockSize, 4096);
                    QString derr;
                    if (decompressBounded(CompressionKind::Gzip, Bytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size())),
                                          block, limit, 1024.0, token, &derr)) {
                        ok = true;
                    } else if (compressedLen == expectedOut) {
                        block = compressed;
                        ok = true;
                    } else if (error) {
                        *error = trFs("CramFS block decompression failed: %1").arg(derr);
                    }
                }
                if (!ok || static_cast<uint64_t>(block.size()) > blockSize) {
                    if (error && error->isEmpty())
                        *error = trFs("CramFS block decompression produced an invalid size.");
                    return false;
                }
                fs->cachePut(cacheKey, block);
            }
            if (produceOffset >= i * blockSize && produceOffset < (i + 1) * blockSize && block.size() > 0) {
                const uint64_t within = produceOffset - i * blockSize;
                const uint64_t take = std::min<uint64_t>(length - out.size(), static_cast<uint64_t>(block.size()) - std::min<uint64_t>(within, block.size()));
                if (take > 0 && within < static_cast<uint64_t>(block.size()))
                    out.append(block.constData() + static_cast<qsizetype>(within), static_cast<qsizetype>(take));
                produceOffset += take;
            }
            if (out.size() >= static_cast<qsizetype>(length))
                break;
        }
        // Read pointer even when skipping to keep blockStart in sync.
        if (i >= firstBlock) {
            // Already read pointer for range; for skipped but needed? loop breaks before later blocks.
        }
        const Bytes pb = fs->source->read(dataOffset + i * 4, 4);
        const uint64_t ptr = readU32(pb.data(), fs->endian);
        blockStart = ptr;
        nextBlockStart = ptr;
    }
    (void)current;
    if (static_cast<uint64_t>(out.size()) != length) {
        if (error)
            *error = trFs("CramFS read returned %1 of %2 requested bytes.").arg(out.size()).arg(length);
        return false;
    }
    return true;
}

void parseCramDirectory(ParseContext &ctx, const std::shared_ptr<CramFsShared> &fs, const SourceView &view,
                        int parentId, const QString &parentPath, const CramInode &dirInode, const QString &formatId,
                        const QString &provenance, int depth, const CancellationToken &token, QHash<uint64_t, int> &seenInodes)
{
    if (depth > ctx.limits->maxDirectoryDepth) {
        ctx.markTruncated(trFs("CramFS directory depth bound reached."));
        return;
    }
    const uint64_t start = static_cast<uint64_t>(dirInode.offset) * 4;
    const uint64_t len = dirInode.size;
    if (len == 0 || len > 32ULL * 1024 * 1024 || !view.source->inRange(start, len)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("CramFS directory range is invalid or exceeds bounds."));
        return;
    }
    uint64_t pos = 0;
    while (pos < len) {
        if (!ctx.checkCancelAndBudget(trFs("parsing CramFS directory")))
            return;
        if (pos + 12 > len)
            break;
        const Bytes inodeBytes = view.source->read(start + pos, 12);
        CramInode child = decodeCramInode(inodeBytes.data(), fs->endian);
        const uint64_t nameBytes = static_cast<uint64_t>(child.nameLen) * 4;
        if (nameBytes == 0 || nameBytes > 255) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("CramFS directory entry has invalid name length; remaining entries were not parsed."));
            return;
        }
        if (pos + 12 + nameBytes > len || !view.source->inRange(start + pos + 12, nameBytes)) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("CramFS directory entry name exceeds directory bounds; parsing stopped."));
            return;
        }
        QByteArray rawName = toQByteArray(view.source->read(start + pos + 12, nameBytes));
        const int nul = rawName.indexOf('\0');
        if (nul >= 0)
            rawName.truncate(nul);
        const QString name = cleanFsComponent(QString::fromUtf8(rawName.constData(), rawName.size()));
        pos += 12 + nameBytes;
        if (name.isEmpty())
            continue;
        if (name == QStringLiteral(".") || name == QStringLiteral(".."))
            continue;
        const EmbeddedNodeKind kind = kindFromPosixMode(child.mode);
        const QString path = parentPath.isEmpty() ? name : parentPath + QLatin1Char('/') + name;
        const uint64_t dataOffset = static_cast<uint64_t>(child.offset) * 4;
        std::shared_ptr<EmbeddedContentReader> reader;
        if (kind == EmbeddedNodeKind::File || kind == EmbeddedNodeKind::Symlink) {
            auto r = std::make_shared<EmbeddedContentReader>();
            r->size = child.size;
            const auto sharedFs = fs;
            const CramInode inoCopy = child;
            const EmbeddedLimits limitsCopy = *ctx.limits;
            r->read = [sharedFs, inoCopy, limitsCopy](uint64_t off, uint64_t len2, QString *err, const CancellationToken &rt) -> QByteArray {
                QByteArray out;
                if (!readCramFileRange(sharedFs, inoCopy, off, len2, out, err, rt, limitsCopy))
                    return {};
                return out;
            };
            reader = r;
        }
        const uint64_t inodeKey = static_cast<uint64_t>(child.rawOffset) == 0 ? static_cast<uint64_t>(child.offset) : static_cast<uint64_t>(child.offset);
        (void)inodeKey;
        const QString key = QStringLiteral("%1:%2:%3").arg(child.mode).arg(child.size).arg(child.offset);
        const int nodeIdx = addFsNode(ctx, parentId, kind, name, path, formatId,
                                      trFs("CramFS directory entry at %1").arg(formatOffset(originalOffsetFor(view, start + pos))),
                                      dataOffset, child.size, originalOffsetFor(view, dataOffset), view.derived, child.mode, child.uid,
                                      child.gid, 0, 0, 1, reader);
        if (nodeIdx < 0)
            return;
        EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(nodeIdx)];
        if (kind == EmbeddedNodeKind::Symlink) {
            if (child.size > 0 && child.size <= 4096 && reader) {
                QString err;
                const QByteArray target = readEmbeddedNodeAll(node, &err, token, 4096);
                if (err.isEmpty())
                    node.linkTarget = QString::fromUtf8(target.constData(), target.size()).left(1024);
                else
                    node.warnings.append(trFs("CramFS symlink target could not be decoded: %1").arg(err));
            }
            // Keep target data reader for bounded preview; no host symlink is created.
        }
        if (kind == EmbeddedNodeKind::Directory) {
            parseCramDirectory(ctx, fs, view, nodeIdx, path, child, formatId, provenance, depth + 1, token, seenInodes);
        }
        Q_UNUSED(key);
        Q_UNUSED(seenInodes);
    }
}

} // namespace

bool parseCramFs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const SourceView full = view;
    const ProbeHit p = probe;
    if (!full.source->inRange(0, 76))
        return false;
    const Bytes h = full.source->read(0, 76);
    Endian endian = Endian::Little;
    if (loadU32(h.data(), Endian::Little) == 0x28cd3d45u)
        endian = Endian::Little;
    else if (loadU32(h.data(), Endian::Big) == 0x28cd3d45u)
        endian = Endian::Big;
    else
        return false;
    const uint32_t size = loadU32(h.data() + 4, endian);
    if (size < 76 || size > full.source->size())
        return false;
    auto fs = std::make_shared<CramFsShared>();
    fs->source = full.source;
    fs->fileSize = size;
    fs->endian = endian;
    const CramInode rootInode = decodeCramInode(h.data() + 64, endian);
    const int fsNode = ctx.addNode(parent, EmbeddedNodeKind::Filesystem, trFs("CramFS filesystem"), QStringLiteral("cramfs"),
                                   p.id, p.evidence, full.provenance, 0, size);
    if (fsNode < 0)
        return false;
    EmbeddedNode &fsn = ctx.result->nodes[static_cast<size_t>(fsNode)];
    fsn.content = ctx.sliceReader(full, 0, size);
    fsn.originalOffset = originalOffsetFor(full, 0);
    fsn.depth = depth;
    for (auto it = p.details.constBegin(); it != p.details.constEnd(); ++it)
        fsn.attributes.insert(it.key(), it.value());
    const int rootDir = addFsNode(ctx, fsNode, EmbeddedNodeKind::Directory, QStringLiteral("/"), QString(), p.id,
                                  trFs("CramFS root directory"), rootInode.offset * 4ULL, rootInode.size,
                                  originalOffsetFor(full, rootInode.offset * 4ULL), full.derived, rootInode.mode, rootInode.uid,
                                  rootInode.gid, 0, 0, 2);
    if (rootDir < 0)
        return true;
    QHash<uint64_t, int> seen;
    parseCramDirectory(ctx, fs, full, rootDir, QString(), rootInode, p.id, full.provenance, depth + 1, *ctx.token, seen);
    return true;
}

// ===========================================================================
// SquashFS 4.x (bounded metadata, zlib/xz/zstd/lzma info, lazy file blocks)
// ===========================================================================

namespace {

struct SquashFsShared {
    std::shared_ptr<const ByteSource> source;
    Endian endian = Endian::Little;
    uint32_t inodeCount = 0;
    uint32_t blockSize = 0;
    uint32_t blockLog = 0;
    uint32_t fragmentCount = 0;
    uint16_t compression = 0;
    uint16_t flags = 0;
    uint16_t noIds = 0;
    uint32_t fragments = 0;
    uint64_t rootInodeRef = 0;
    uint64_t bytesUsed = 0;
    uint64_t idTableStart = 0;
    uint64_t xattrIdTableStart = 0;
    uint64_t inodeTableStart = 0;
    uint64_t directoryTableStart = 0;
    uint64_t fragmentTableStart = 0;
    uint64_t lookupTableStart = 0;
    EmbeddedLimits limits;
    uint64_t metadataBytesRead = 0;
    mutable QHash<uint64_t, QByteArray> metadataCache;
    mutable size_t metadataCacheBytes = 0;
    mutable QHash<uint64_t, QByteArray> dataCache; // keyed by absolute compressed block start for file blocks
    mutable size_t dataCacheBytes = 0;
    mutable QHash<uint32_t, QByteArray> fragmentCache;
    mutable QHash<uint32_t, QPair<uint64_t, uint64_t>> fragmentMetaCache;
    static constexpr size_t kMaxCacheBytes = 16 * 1024 * 1024;
};

QString squashCompressionName(uint16_t id)
{
    switch (id) {
    case 1: return QStringLiteral("gzip");
    case 2: return QStringLiteral("lzma");
    case 3: return QStringLiteral("lzo");
    case 4: return QStringLiteral("xz");
    case 5: return QStringLiteral("lz4");
    case 6: return QStringLiteral("zstd");
    default: return QStringLiteral("unknown-%1").arg(id);
    }
}

bool squashDecompress(const SquashFsShared &fs, CompressionKind kind, Bytes input, QByteArray &out, uint64_t maxOut,
                      QString &err, const CancellationToken &token)
{
    return decompressBounded(kind, input, out, maxOut, 4096.0, token, &err);
}

bool squashReadMetadataBlock(ParseContext &ctx, const SquashFsShared &fs, uint64_t absBlock, QByteArray &out,
                             uint64_t &nextBlock, QString &err)
{
    out.clear();
    if (absBlock + 2 > fs.bytesUsed || !fs.source->inRange(absBlock, 2)) {
        err = trFs("SquashFS metadata block header lies outside bytes_used.");
        return false;
    }
    const Bytes hb = fs.source->read(absBlock, 2);
    const uint16_t header = static_cast<uint16_t>(readU16(hb.data(), fs.endian));
    const uint32_t size = header & 0x7FFF;
    const bool uncompressed = (header & 0x8000) != 0;
    if (size == 0 || size > 8192) {
        err = trFs("SquashFS metadata block size %1 is invalid.").arg(size);
        return false;
    }
    if (absBlock + 2 + size > fs.bytesUsed || !fs.source->inRange(absBlock + 2, size)) {
        err = trFs("SquashFS metadata block extends outside bytes_used.");
        return false;
    }
    nextBlock = absBlock + 2 + size;
    if (!ctx.consumeMetadata(2 + size, trFs("reading SquashFS metadata"))) {
        err = trFs("SquashFS metadata budget exceeded.");
        return false;
    }
    const auto cached = fs.metadataCache.constFind(absBlock);
    if (cached != fs.metadataCache.constEnd() && !cached.value().isEmpty()) {
        out = cached.value();
        return true;
    }
    const Bytes raw = fs.source->read(absBlock + 2, size);
    if (uncompressed) {
        out = toQByteArray(raw);
    } else {
        if (out.size() > 8192)
            out.clear();
        CompressionKind ck = CompressionKind::Gzip;
        bool supported = true;
        if (fs.compression == 1)
            ck = CompressionKind::Gzip;
        else if (fs.compression == 2)
            ck = CompressionKind::LzmaAlone;
        else if (fs.compression == 4)
            ck = CompressionKind::Xz;
        else if (fs.compression == 6)
            ck = CompressionKind::Zstd;
        else
            supported = false;
        if (!supported) {
            err = trFs("SquashFS compression %1 is not linked/decoded by this build.").arg(squashCompressionName(fs.compression));
            return false;
        }
        QByteArray decoded;
        if (!squashDecompress(fs, ck, raw, decoded, 8192, err, *ctx.token)) {
            err = trFs("SquashFS metadata decompression failed (%1): %2").arg(squashCompressionName(fs.compression), err);
            return false;
        }
        if (decoded.size() > 8192) {
            err = trFs("SquashFS metadata block decompressed beyond 8192 bytes.");
            return false;
        }
        out = decoded;
    }
    if (fs.metadataCacheBytes + static_cast<size_t>(out.size()) > SquashFsShared::kMaxCacheBytes && !fs.metadataCache.isEmpty()) {
        fs.metadataCache.clear();
        fs.metadataCacheBytes = 0;
    }
    fs.metadataCache.insert(absBlock, out);
    fs.metadataCacheBytes += static_cast<size_t>(out.size());
    return true;
}

struct MetaCursor {
    uint64_t blockAbs = 0;
    uint64_t nextBlock = 0;
    QByteArray data;
    uint64_t pos = 0;
    bool loaded = false;
};

bool metaCursorLoad(ParseContext &ctx, const SquashFsShared &fs, MetaCursor &cur, uint64_t absBlock, uint64_t offset,
                    QString &err)
{
    cur = MetaCursor{};
    cur.blockAbs = absBlock;
    if (!squashReadMetadataBlock(ctx, fs, absBlock, cur.data, cur.nextBlock, err))
        return false;
    if (offset > cur.data.size()) {
        err = trFs("SquashFS metadata offset %1 exceeds block size %2.").arg(offset).arg(cur.data.size());
        return false;
    }
    cur.pos = offset;
    cur.loaded = true;
    return true;
}

bool metaCursorRead(ParseContext &ctx, const SquashFsShared &fs, MetaCursor &cur, QByteArray &out, uint64_t count,
                    QString &err)
{
    out.clear();
    if (!cur.loaded) {
        err = trFs("SquashFS metadata cursor is not loaded.");
        return false;
    }
    if (count > 64ULL * 1024 * 1024) {
        err = trFs("SquashFS metadata read exceeds the parser bound.");
        return false;
    }
    out.reserve(static_cast<qsizetype>(std::min<uint64_t>(count, 1ULL << 20)));
    uint64_t remaining = count;
    while (remaining > 0) {
        if (cur.pos >= static_cast<uint64_t>(cur.data.size())) {
            const uint64_t next = cur.nextBlock;
            if (next == 0 || !squashReadMetadataBlock(ctx, fs, next, cur.data, cur.nextBlock, err))
                return false;
            cur.blockAbs = next;
            cur.pos = 0;
        }
        const uint64_t avail = static_cast<uint64_t>(cur.data.size()) - cur.pos;
        if (avail == 0) {
            err = trFs("SquashFS metadata block is empty or malformed.");
            return false;
        }
        const uint64_t take = std::min(avail, remaining);
        out.append(cur.data.constData() + static_cast<qsizetype>(cur.pos), static_cast<qsizetype>(take));
        cur.pos += take;
        remaining -= take;
    }
    return true;
}

struct SqInode {
    uint16_t type = 0;
    uint16_t mode = 0;
    uint16_t uid = 0;
    uint16_t gid = 0;
    uint32_t mtime = 0;
    uint32_t inodeNumber = 0;
    uint64_t blocksStart = 0;
    uint32_t fragment = 0xFFFFFFFFu;
    uint32_t fragmentOffset = 0;
    uint64_t fileSize = 0;
    QVector<uint32_t> blockSizes;
    uint64_t dirStartBlock = 0;
    uint64_t dirOffset = 0;
    uint32_t dirFileSize = 0;
    uint64_t parentInode = 0;
    uint32_t nlink = 1;
    uint32_t rdev = 0;
    QString symlinkTarget;
};

bool squashReadInode(ParseContext &ctx, const SquashFsShared &fs, uint64_t inodeRef, SqInode &out, QString &err)
{
    const uint64_t blockRel = inodeRef >> 16;
    const uint64_t offset = inodeRef & 0xFFFFu;
    if (blockRel > fs.bytesUsed || offset > 8192) {
        err = trFs("SquashFS inode reference lies outside bounds.");
        return false;
    }
    MetaCursor cur;
    if (!metaCursorLoad(ctx, fs, cur, fs.inodeTableStart + blockRel, offset, err))
        return false;
    QByteArray hb;
    if (!metaCursorRead(ctx, fs, cur, hb, 16, err))
        return false;
    const uint8_t *h = reinterpret_cast<const uint8_t *>(hb.constData());
    out = SqInode{};
    out.type = static_cast<uint16_t>(readU16(h, fs.endian));
    out.mode = static_cast<uint16_t>(readU16(h + 2, fs.endian));
    out.uid = static_cast<uint16_t>(readU16(h + 4, fs.endian));
    out.gid = static_cast<uint16_t>(readU16(h + 6, fs.endian));
    out.mtime = static_cast<uint32_t>(readU32(h + 8, fs.endian));
    out.inodeNumber = static_cast<uint32_t>(readU32(h + 12, fs.endian));
    const bool extended = out.type >= 8;
    const uint16_t baseType = extended ? static_cast<uint16_t>(out.type - 7) : out.type;
    auto readFixed = [&](uint64_t n, QByteArray &buf) -> bool { return metaCursorRead(ctx, fs, cur, buf, n, err); };
    QByteArray buf;
    if (baseType == 1) { // directory
        if (!readFixed(extended ? 24 : 16, buf))
            return false;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(buf.constData());
        if (!extended) {
            out.dirStartBlock = readU32(p, fs.endian);
            out.nlink = static_cast<uint32_t>(readU32(p + 4, fs.endian));
            out.dirFileSize = static_cast<uint32_t>(readU16(p + 8, fs.endian));
            out.dirOffset = readU16(p + 10, fs.endian);
            out.parentInode = readU32(p + 12, fs.endian);
        } else {
            out.nlink = static_cast<uint32_t>(readU32(p, fs.endian));
            out.dirFileSize = static_cast<uint32_t>(readU32(p + 4, fs.endian));
            out.dirStartBlock = readU32(p + 8, fs.endian);
            out.parentInode = readU32(p + 12, fs.endian);
            // Extended dir index count/offset/xattr: layout: file_size(4), start_block(4), parent(4), i_count(2), offset(2), xattr(4)
            // Actual basic fields in extended form are read from p; normalize offset if present.
            out.dirOffset = readU16(p + 18, fs.endian);
            const uint16_t iCount = static_cast<uint16_t>(readU16(p + 16, fs.endian));
            if (iCount > 0) {
                // Directory indexes follow; skip them (bounded).
                const uint64_t skipBytes = static_cast<uint64_t>(iCount) * 8;
                if (skipBytes > 1024 * 1024) {
                    err = trFs("SquashFS extended directory index count is invalid.");
                    return false;
                }
                QByteArray skip;
                if (!metaCursorRead(ctx, fs, cur, skip, skipBytes, err))
                    return false;
            }
        }
    } else if (baseType == 2) { // regular file
        if (!readFixed(extended ? 40 : 16, buf))
            return false;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(buf.constData());
        if (!extended) {
            out.blocksStart = readU32(p, fs.endian);
            out.fragment = static_cast<uint32_t>(readU32(p + 4, fs.endian));
            out.fragmentOffset = static_cast<uint32_t>(readU32(p + 8, fs.endian));
            out.fileSize = readU32(p + 12, fs.endian);
        } else {
            out.blocksStart = readU64(p, fs.endian);
            out.fileSize = readU64(p + 8, fs.endian);
            out.nlink = static_cast<uint32_t>(readU32(p + 24, fs.endian));
            out.fragment = static_cast<uint32_t>(readU32(p + 28, fs.endian));
            out.fragmentOffset = static_cast<uint32_t>(readU32(p + 32, fs.endian));
            // p+36 is xattr index
        }
        if (out.fileSize > fs.limits.maxFileExtractBytes && out.fileSize > fs.limits.maxSingleDecompressedBytes) {
            // Keep metadata but avoid block list explosion; caller will mark truncated if read.
        }
        const uint64_t fullBlocks = out.fileSize / fs.blockSize;
        uint64_t blockCount = fullBlocks;
        if (out.fragment == 0xFFFFFFFFu && (out.fileSize % fs.blockSize) != 0)
            ++blockCount;
        if (blockCount > 65536) {
            err = trFs("SquashFS file block count %1 exceeds the bounded parser limit.").arg(blockCount);
            return false;
        }
        if (blockCount > 0) {
            QByteArray bs;
            if (!readFixed(blockCount * 4, bs)) {
                err = trFs("SquashFS file block table is truncated or exceeds bounds.");
                return false;
            }
            out.blockSizes.resize(static_cast<qsizetype>(blockCount));
            const uint8_t *bp = reinterpret_cast<const uint8_t *>(bs.constData());
            for (uint64_t i = 0; i < blockCount; ++i)
                out.blockSizes[static_cast<qsizetype>(i)] = static_cast<uint32_t>(readU32(bp + i * 4, fs.endian));
        }
    } else if (baseType == 3) { // symlink
        QByteArray b;
        if (!readFixed(8, b))
            return false;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(b.constData());
        out.nlink = static_cast<uint32_t>(readU32(p, fs.endian));
        const uint32_t targetSize = static_cast<uint32_t>(readU32(p + 4, fs.endian));
        if (targetSize == 0 || targetSize > 4096) {
            err = trFs("SquashFS symlink target size is invalid.");
            return false;
        }
        QByteArray target;
        if (!readFixed(targetSize, target))
            return false;
        out.symlinkTarget = QString::fromUtf8(target.constData(), target.size()).left(1024);
        out.fileSize = targetSize;
    } else if (baseType == 4 || baseType == 5) { // block/char device
        if (!readFixed(8, buf))
            return false;
        out.nlink = static_cast<uint32_t>(readU32(reinterpret_cast<const uint8_t *>(buf.constData()), fs.endian));
        out.rdev = static_cast<uint32_t>(readU32(reinterpret_cast<const uint8_t *>(buf.constData()) + 4, fs.endian));
    } else if (baseType == 6 || baseType == 7) { // fifo/socket
        if (!readFixed(4, buf))
            return false;
        out.nlink = static_cast<uint32_t>(readU32(reinterpret_cast<const uint8_t *>(buf.constData()), fs.endian));
    } else {
        err = trFs("SquashFS inode type %1 is not supported.").arg(out.type);
        return false;
    }
    return true;
}

bool squashReadFragmentEntry(ParseContext &ctx, const SquashFsShared &fs, uint32_t index, uint64_t &start, uint64_t &sizeField,
                             QString &err)
{
    const auto cached = fs.fragmentMetaCache.constFind(index);
    if (cached != fs.fragmentMetaCache.constEnd()) {
        start = cached.value().first;
        sizeField = cached.value().second;
        return true;
    }
    if (index >= fs.fragments) {
        err = trFs("SquashFS fragment index %1 is out of range.").arg(index);
        return false;
    }
    const uint64_t blocksPerMeta = 8192 / 16;
    const uint64_t metaIndex = index / blocksPerMeta;
    const uint64_t within = (index % blocksPerMeta) * 16;
    if (!fs.source->inRange(fs.fragmentTableStart + metaIndex * 8, 8)) {
        err = trFs("SquashFS fragment table index lies outside bounds.");
        return false;
    }
    const uint64_t blockPtr = readU64(fs.source->read(fs.fragmentTableStart + metaIndex * 8, 8).data(), fs.endian);
    if (blockPtr >= fs.bytesUsed) {
        err = trFs("SquashFS fragment metadata block pointer is out of bounds.");
        return false;
    }
    QByteArray block;
    uint64_t next = 0;
    if (!squashReadMetadataBlock(ctx, fs, blockPtr, block, next, err))
        return false;
    if (within + 16 > static_cast<uint64_t>(block.size())) {
        err = trFs("SquashFS fragment entry lies beyond its metadata block.");
        return false;
    }
    const uint8_t *p = reinterpret_cast<const uint8_t *>(block.constData()) + within;
    start = readU64(p, fs.endian);
    sizeField = readU64(p + 8, fs.endian);
    if (start >= fs.bytesUsed) {
        err = trFs("SquashFS fragment data block pointer is out of bounds.");
        return false;
    }
    fs.fragmentMetaCache.insert(index, {start, sizeField});
    return true;
}

bool squashReadFileRange(ParseContext &ctx, const SquashFsShared &fs, const SqInode &ino, uint64_t offset, uint64_t length,
                         QByteArray &out, QString &err)
{
    out.clear();
    if (offset > ino.fileSize || length > ino.fileSize - offset) {
        err = trFs("SquashFS file read lies outside the bounded file size.");
        return false;
    }
    if (ino.fileSize > fs.limits.maxFileExtractBytes) {
        err = trFs("SquashFS file exceeds the file extraction bound.");
        return false;
    }
    if (length == 0)
        return true;
    out.reserve(static_cast<qsizetype>(std::min<uint64_t>(length, 8ULL * 1024 * 1024)));
    const uint64_t blockSize = fs.blockSize;
    const uint64_t fullBlocks = ino.fileSize / blockSize;
    uint64_t compressedPos = ino.blocksStart;
    // Compute starting compressed offset for block containing offset.
    const uint64_t firstBlock = offset / blockSize;
    const uint64_t endOffset = offset + length;
    const uint64_t lastBlock = (endOffset + blockSize - 1) / blockSize;
    auto decompressDataBlock = [&](uint64_t absBlock, bool uncompressed, uint32_t compressedSize, uint64_t expectedOut,
                                   QByteArray &blockOut, QString &berr) -> bool {
        const auto cached = fs.dataCache.constFind(absBlock);
        if (cached != fs.dataCache.constEnd() && !cached.value().isEmpty()) {
            blockOut = cached.value();
            return true;
        }
        if (compressedSize == 0 || compressedSize > 8ULL * 1024 * 1024) {
            berr = trFs("SquashFS data block size is invalid.");
            return false;
        }
        if (!fs.source->inRange(absBlock, compressedSize)) {
            berr = trFs("SquashFS data block extends beyond bytes_used/image bounds.");
            return false;
        }
        const Bytes raw = fs.source->read(absBlock, compressedSize);
        if (uncompressed) {
            if (compressedSize != expectedOut && expectedOut != 0) {
                // Some producers store a shorter last block; require it not exceed expected output.
                if (compressedSize > expectedOut) {
                    berr = trFs("SquashFS uncompressed block exceeds expected block size.");
                    return false;
                }
            }
            blockOut = toQByteArray(raw);
        } else {
            CompressionKind ck = CompressionKind::Gzip;
            bool supported = true;
            if (fs.compression == 1)
                ck = CompressionKind::Gzip;
            else if (fs.compression == 2)
                ck = CompressionKind::LzmaAlone;
            else if (fs.compression == 4)
                ck = CompressionKind::Xz;
            else if (fs.compression == 6)
                ck = CompressionKind::Zstd;
            else
                supported = false;
            if (!supported) {
                berr = trFs("SquashFS compression %1 is not linked/decoded.").arg(squashCompressionName(fs.compression));
                return false;
            }
            if (!squashDecompress(fs, ck, raw, blockOut, blockSize, berr, *ctx.token)) {
                berr = trFs("SquashFS data block decompression failed: %1").arg(berr);
                return false;
            }
        }
        if (blockOut.size() > static_cast<qsizetype>(blockSize) || (expectedOut > 0 && static_cast<uint64_t>(blockOut.size()) > expectedOut + 512)) {
            berr = trFs("SquashFS data block decompressed size is inconsistent with block size.");
            return false;
        }
        if (fs.dataCacheBytes + static_cast<size_t>(blockOut.size()) > SquashFsShared::kMaxCacheBytes && !fs.dataCache.isEmpty()) {
            fs.dataCache.clear();
            fs.dataCacheBytes = 0;
        }
        fs.dataCache.insert(absBlock, blockOut);
        fs.dataCacheBytes += static_cast<size_t>(blockOut.size());
        return true;
    };
    QByteArray block;
    for (uint64_t bi = 0; bi < ino.blockSizes.size(); ++bi) {
        if (!ctx.checkCancelAndBudget(trFs("reading SquashFS file blocks")))
            return false;
        const uint32_t field = ino.blockSizes[static_cast<qsizetype>(bi)];
        const uint32_t compressedSize = field & 0x00FFFFFFu;
        const bool uncompressed = (field & 0x01000000u) != 0;
        const uint64_t blockDataOffset = compressedPos;
        if (bi >= firstBlock && bi < lastBlock) {
            const uint64_t expectedOut = (bi == fullBlocks) ? (ino.fileSize % blockSize == 0 ? blockSize : ino.fileSize % blockSize)
                                                            : std::min<uint64_t>(blockSize, ino.fileSize - bi * blockSize);
            if (compressedSize == 0) {
                // Sparse block represented by zero-length block; no on-disk bytes.
                block = QByteArray(static_cast<qsizetype>(std::min<uint64_t>(blockSize, 16 * 1024 * 1024)), '\0');
            } else {
                QString berr;
                if (!decompressDataBlock(blockDataOffset, uncompressed, compressedSize, expectedOut, block, berr)) {
                    err = berr;
                    return false;
                }
            }
            const uint64_t blockStart = bi * blockSize;
            const uint64_t from = std::max<uint64_t>(offset, blockStart);
            const uint64_t to = std::min<uint64_t>(endOffset, blockStart + blockSize);
            if (to > from) {
                const uint64_t within = from - blockStart;
                const uint64_t take = to - from;
                if (within + take > static_cast<uint64_t>(block.size())) {
                    err = trFs("SquashFS block does not contain requested range.");
                    return false;
                }
                out.append(block.constData() + static_cast<qsizetype>(within), static_cast<qsizetype>(take));
            }
        }
        compressedPos += compressedSize;
        if (static_cast<uint64_t>(out.size()) >= length && bi >= lastBlock - 1)
            break;
    }
    // Fragment tail.
    const uint64_t fragmentStart = fullBlocks * blockSize;
    if (ino.fragment != 0xFFFFFFFFu && endOffset > fragmentStart) {
        if (!ctx.checkCancelAndBudget(trFs("reading SquashFS fragment block")))
            return false;
        uint64_t fragStart = 0;
        uint64_t sizeField = 0;
        if (!squashReadFragmentEntry(ctx, fs, ino.fragment, fragStart, sizeField, err))
            return false;
        const uint32_t compressedSize = static_cast<uint32_t>(sizeField & 0x00FFFFFFu);
        const bool uncompressed = (sizeField & 0x01000000u) != 0;
        QByteArray fragBlock;
        const auto cached = fs.fragmentCache.constFind(ino.fragment);
        if (cached != fs.fragmentCache.constEnd() && !cached.value().isEmpty()) {
            fragBlock = cached.value();
        } else {
            if (compressedSize == 0 || compressedSize > 8ULL * 1024 * 1024 || !fs.source->inRange(fragStart, compressedSize)) {
                err = trFs("SquashFS fragment block is out of bounds or invalid.");
                return false;
            }
            const Bytes raw = fs.source->read(fragStart, compressedSize);
            if (uncompressed) {
                fragBlock = toQByteArray(raw);
            } else {
                CompressionKind ck = CompressionKind::Gzip;
                bool supported = true;
                if (fs.compression == 1)
                    ck = CompressionKind::Gzip;
                else if (fs.compression == 2)
                    ck = CompressionKind::LzmaAlone;
                else if (fs.compression == 4)
                    ck = CompressionKind::Xz;
                else if (fs.compression == 6)
                    ck = CompressionKind::Zstd;
                else
                    supported = false;
                if (!supported) {
                    err = trFs("SquashFS fragment compression %1 is not linked/decoded.").arg(squashCompressionName(fs.compression));
                    return false;
                }
                if (!squashDecompress(fs, ck, raw, fragBlock, blockSize, err, *ctx.token)) {
                    err = trFs("SquashFS fragment decompression failed: %1").arg(err);
                    return false;
                }
            }
            if (fragBlock.size() > static_cast<qsizetype>(blockSize) + 4096) {
                err = trFs("SquashFS fragment block size is inconsistent.");
                return false;
            }
            if (fs.dataCacheBytes + static_cast<size_t>(fragBlock.size()) > SquashFsShared::kMaxCacheBytes && !fs.fragmentCache.isEmpty())
                fs.fragmentCache.clear();
            fs.fragmentCache.insert(ino.fragment, fragBlock);
        }
        const uint64_t from = std::max<uint64_t>(offset, fragmentStart);
        const uint64_t to = endOffset;
        if (to > from) {
            const uint64_t fragPos = ino.fragmentOffset + (from - fragmentStart);
            const uint64_t take = to - from;
            if (fragPos + take > static_cast<uint64_t>(fragBlock.size())) {
                err = trFs("SquashFS fragment range exceeds decoded fragment block.");
                return false;
            }
            out.append(fragBlock.constData() + static_cast<qsizetype>(fragPos), static_cast<qsizetype>(take));
        }
    }
    if (static_cast<uint64_t>(out.size()) != length) {
        err = trFs("SquashFS read returned %1 of %2 requested bytes.").arg(out.size()).arg(length);
        return false;
    }
    return true;
}

void parseSquashDirectory(ParseContext &ctx, const std::shared_ptr<SquashFsShared> &fs, const SourceView &view,
                          int parentId, const QString &parentPath, uint64_t inodeRef, const QString &formatId,
                          const QString &provenance, int depth, QHash<uint64_t, int> &seenInodes,
                          QSet<uint64_t> &activeDirs, const QString &formatKey)
{
    if (depth > ctx.limits->maxDirectoryDepth) {
        ctx.markTruncated(trFs("SquashFS directory depth bound reached."));
        return;
    }
    if (activeDirs.contains(inodeRef)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory cycle detected; recursion stopped."));
        return;
    }
    activeDirs.insert(inodeRef);
    SqInode dir;
    QString err;
    if (!squashReadInode(ctx, *fs, inodeRef, dir, err)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory inode error: %1").arg(err));
        activeDirs.remove(inodeRef);
        return;
    }
    if (dir.type != 1 && dir.type != 8) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS inode is not a directory."));
        activeDirs.remove(inodeRef);
        return;
    }
    if (dir.dirFileSize < 3 || dir.dirFileSize > 64ULL * 1024 * 1024) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory size is invalid or exceeds bounds."));
        activeDirs.remove(inodeRef);
        return;
    }
    const uint64_t dirDataBytes = dir.dirFileSize - 3;
    const uint64_t dirBlockAbs = fs->directoryTableStart + dir.dirStartBlock;
    if (dirBlockAbs >= fs->bytesUsed) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory table offset is out of bounds."));
        activeDirs.remove(inodeRef);
        return;
    }
    MetaCursor cur;
    if (!metaCursorLoad(ctx, *fs, cur, dirBlockAbs, dir.dirOffset, err)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory cursor failed: %1").arg(err));
        activeDirs.remove(inodeRef);
        return;
    }
    uint64_t consumed = 0;
    int guard = 0;
    QSet<QString> namesInDir;
    while (consumed < dirDataBytes && guard++ < 100000) {
        if (!ctx.checkCancelAndBudget(trFs("parsing SquashFS directory")))
            break;
        QByteArray hb;
        if (!metaCursorRead(ctx, *fs, cur, hb, 12, err)) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory header read failed: %1").arg(err));
            break;
        }
        consumed += 12;
        const uint8_t *hp = reinterpret_cast<const uint8_t *>(hb.constData());
        const uint32_t countMinus1 = static_cast<uint32_t>(readU32(hp, fs->endian));
        const uint32_t startBlock = static_cast<uint32_t>(readU32(hp + 4, fs->endian));
        const uint32_t baseInode = static_cast<uint32_t>(readU32(hp + 8, fs->endian));
        if (countMinus1 > 4096) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory header count is invalid; remaining entries skipped."));
            break;
        }
        const uint64_t count = static_cast<uint64_t>(countMinus1) + 1;
        for (uint64_t ei = 0; ei < count; ++ei) {
            if (!ctx.checkCancelAndBudget(trFs("parsing SquashFS directory entries")))
                break;
            QByteArray eh;
            if (!metaCursorRead(ctx, *fs, cur, eh, 8, err)) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory entry header is truncated."));
                break;
            }
            consumed += 8;
            const uint8_t *ep = reinterpret_cast<const uint8_t *>(eh.constData());
            const uint16_t inodeOffset = static_cast<uint16_t>(readU16(ep, fs->endian));
            const uint16_t inodeNumberOffset = static_cast<uint16_t>(readU16(ep + 2, fs->endian));
            const uint16_t entryType = static_cast<uint16_t>(readU16(ep + 4, fs->endian));
            const uint16_t nameSizeMinus1 = static_cast<uint16_t>(readU16(ep + 6, fs->endian));
            const uint32_t nameLen = static_cast<uint32_t>(nameSizeMinus1) + 1;
            if (nameLen == 0 || nameLen > 4096) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory entry name length is invalid."));
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory parsing stopped."));
                break;
            }
            QByteArray nb;
            if (!metaCursorRead(ctx, *fs, cur, nb, nameLen, err)) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory entry name is truncated."));
                break;
            }
            consumed += nameLen;
            const QString rawName = QString::fromUtf8(nb.constData(), nb.size()).left(255);
            if (rawName == QStringLiteral(".") || rawName == QStringLiteral(".."))
                continue;
            QString reason;
            if (!safeFsName(rawName, reason)) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("Skipped unsafe SquashFS name '%1': %2").arg(rawName.left(80), reason));
                continue;
            }
            const QString name = cleanFsComponent(rawName);
            if (namesInDir.contains(name)) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("Duplicate SquashFS directory entry name '%1' skipped.").arg(name));
                continue;
            }
            namesInDir.insert(name);
            const uint64_t childRef = (static_cast<uint64_t>(startBlock) << 16) | inodeOffset;
            SqInode child;
            QString ierr;
            if (!squashReadInode(ctx, *fs, childRef, child, ierr)) {
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS inode at ref 0x%1 could not be parsed: %2").arg(childRef, 0, 16).arg(ierr));
                continue;
            }
            const QString childPath = parentPath.isEmpty() ? name : parentPath + QLatin1Char('/') + name;
            EmbeddedNodeKind kind = EmbeddedNodeKind::Other;
            uint32_t posixMode = child.mode;
            switch (child.type) {
            case 1:
            case 8:
                kind = EmbeddedNodeKind::Directory;
                posixMode |= 0040000u;
                break;
            case 2:
            case 9:
                kind = EmbeddedNodeKind::File;
                posixMode |= 0100000u;
                break;
            case 3:
            case 10:
                kind = EmbeddedNodeKind::Symlink;
                posixMode |= 0120000u;
                break;
            case 4:
            case 11:
                kind = EmbeddedNodeKind::BlockDevice;
                posixMode |= 0060000u;
                break;
            case 5:
            case 12:
                kind = EmbeddedNodeKind::CharDevice;
                posixMode |= 0020000u;
                break;
            case 6:
            case 13:
                kind = EmbeddedNodeKind::Fifo;
                posixMode |= 0010000u;
                break;
            case 7:
            case 14:
                kind = EmbeddedNodeKind::Socket;
                posixMode |= 0140000u;
                break;
            default:
                if (parentId >= 0)
                    ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS inode type %1 is unsupported; entry '%2' skipped.").arg(child.type).arg(name));
                continue;
            }
            std::shared_ptr<EmbeddedContentReader> reader;
            // Hardlink representation by inode reference.
            if (kind == EmbeddedNodeKind::File && child.nlink > 1 && seenInodes.contains(childRef)) {
                kind = EmbeddedNodeKind::Hardlink;
            }
            if (kind == EmbeddedNodeKind::Hardlink) {
                const int firstIdx = seenInodes.value(childRef, -1);
                const QString firstPath = firstIdx >= 0 ? ctx.result->nodes[static_cast<size_t>(firstIdx)].path : QString();
                if (firstIdx >= 0 && reader && ctx.result->nodes[static_cast<size_t>(firstIdx)].content)
                    reader = ctx.result->nodes[static_cast<size_t>(firstIdx)].content;
                const int nid = addFsNode(ctx, parentId, kind, name, childPath, formatId,
                                          trFs("SquashFS hardlink to %1").arg(firstPath), 0, child.fileSize,
                                          originalOffsetFor(view, 0), view.derived, posixMode, child.uid, child.gid, child.mtime,
                                          child.inodeNumber, child.nlink, reader);
                if (nid >= 0)
                    ctx.result->nodes[static_cast<size_t>(nid)].linkTarget = firstPath;
                continue;
            }
            if (kind == EmbeddedNodeKind::File) {
                // Need context-bound lazy reader. Replace the placeholder reader with one that
                // captures the shared backend plus budget limits and avoids borrowing ctx.
                auto r = std::make_shared<EmbeddedContentReader>();
                r->size = child.fileSize;
                const auto sharedFs = fs;
                const SqInode inoCopy = child;
                const EmbeddedLimits limCopy = *ctx.limits;
                r->read = [sharedFs, inoCopy, limCopy](uint64_t off, uint64_t len, QString *erre, const CancellationToken &rt) -> QByteArray {
                    // A lightweight context is used to satisfy metadata/decoding budget checks.
                    EmbeddedImageResult dummy;
                    EmbeddedLimits limits = limCopy;
                    ParseContext local;
                    local.limits = &limits;
                    local.token = &rt;
                    local.result = &dummy;
                    local.timer.start();
                    QByteArray out;
                    QString err2;
                    try {
                        if (!squashReadFileRange(local, *sharedFs, inoCopy, off, len, out, err2)) {
                            if (erre)
                                *erre = err2;
                            return {};
                        }
                    } catch (const Cancelled &) {
                        throw;
                    }
                    return out;
                };
                reader = r;
            }
            const int nidx = addFsNode(ctx, parentId, kind, name, childPath, formatId,
                                       trFs("SquashFS entry at inode ref 0x%1").arg(childRef, 0, 16), 0, child.fileSize,
                                       originalOffsetFor(view, 0), view.derived, posixMode, child.uid, child.gid, child.mtime,
                                       child.inodeNumber, child.nlink, reader);
            if (nidx < 0)
                break;
            EmbeddedNode &n = ctx.result->nodes[static_cast<size_t>(nidx)];
            n.attributes.insert(QStringLiteral("squashfsInodeRef"), QStringLiteral("0x%1").arg(childRef, 0, 16));
            n.attributes.insert(QStringLiteral("squashfsInodeType"), static_cast<int>(child.type));
            if (kind == EmbeddedNodeKind::Symlink)
                n.linkTarget = child.symlinkTarget;
            if (kind == EmbeddedNodeKind::BlockDevice || kind == EmbeddedNodeKind::CharDevice)
                n.attributes.insert(QStringLiteral("rdev"), static_cast<int>(child.rdev));
            if (kind == EmbeddedNodeKind::Directory) {
                parseSquashDirectory(ctx, fs, view, nidx, childPath, childRef, formatId, provenance, depth + 1, seenInodes,
                                     activeDirs, formatKey);
            } else if (kind == EmbeddedNodeKind::File) {
                if (!seenInodes.contains(childRef))
                    seenInodes.insert(childRef, nidx);
            }
        }
        if (consumed >= dirDataBytes)
            break;
    }
    if (consumed < dirDataBytes && parentId >= 0)
        ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("SquashFS directory ended before declared directory size (parsed %1 of %2 bytes).").arg(consumed).arg(dirDataBytes));
    activeDirs.remove(inodeRef);
    Q_UNUSED(formatKey);
}

} // namespace

bool parseSquashFs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    if (!view.source->inRange(0, 96))
        return false;
    const Bytes h = view.source->read(0, 96);
    auto fs = std::make_shared<SquashFsShared>();
    fs->source = view.source;
    fs->limits = *ctx.limits;
    if (std::memcmp(h.data(), "hsqs", 4) == 0)
        fs->endian = Endian::Little;
    else if (std::memcmp(h.data(), "sqsh", 4) == 0)
        fs->endian = Endian::Big;
    else
        return false;
    const Endian e = fs->endian;
    fs->inodeCount = static_cast<uint32_t>(readU32(h.data() + 4, e));
    fs->blockSize = static_cast<uint32_t>(readU32(h.data() + 12, e));
    fs->fragments = static_cast<uint32_t>(readU32(h.data() + 16, e));
    fs->compression = static_cast<uint16_t>(readU16(h.data() + 20, e));
    fs->blockLog = static_cast<uint16_t>(readU16(h.data() + 22, e));
    fs->flags = static_cast<uint16_t>(readU16(h.data() + 24, e));
    fs->noIds = static_cast<uint16_t>(readU16(h.data() + 26, e));
    fs->rootInodeRef = readU64(h.data() + 32, e);
    fs->bytesUsed = readU64(h.data() + 40, e);
    fs->idTableStart = readU64(h.data() + 48, e);
    fs->xattrIdTableStart = readU64(h.data() + 56, e);
    fs->inodeTableStart = readU64(h.data() + 64, e);
    fs->directoryTableStart = readU64(h.data() + 72, e);
    fs->fragmentTableStart = readU64(h.data() + 80, e);
    fs->lookupTableStart = readU64(h.data() + 88, e);
    if (fs->bytesUsed > view.source->size())
        fs->bytesUsed = view.source->size();
    const int fsNode = ctx.addNode(parent, EmbeddedNodeKind::Filesystem, trFs("SquashFS filesystem"), QStringLiteral("squashfs"),
                                   probe.id, probe.evidence, view.provenance, 0, fs->bytesUsed);
    if (fsNode < 0)
        return false;
    EmbeddedNode &fsn = ctx.result->nodes[static_cast<size_t>(fsNode)];
    fsn.content = ctx.sliceReader(view, 0, fs->bytesUsed);
    fsn.originalOffset = originalOffsetFor(view, 0);
    fsn.derived = view.derived;
    fsn.depth = depth;
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        fsn.attributes.insert(it.key(), it.value());
    fsn.attributes.insert(QStringLiteral("squashfsCompression"), squashCompressionName(fs->compression));
    if (fs->compression == 3 || fs->compression == 5) {
        fsn.warnings.append(trFs("SquashFS compression %1 is not decoded by linked libraries; only the superblock is reported.").arg(squashCompressionName(fs->compression)));
        ctx.warn(trFs("SquashFS at %1 uses unsupported compression %2; filesystem contents were not extracted.").arg(formatOffset(originalOffsetFor(view, 0)), squashCompressionName(fs->compression)));
        return true;
    }
    const int rootDir = addFsNode(ctx, fsNode, EmbeddedNodeKind::Directory, QStringLiteral("/"), QString(), probe.id,
                                  trFs("SquashFS root directory"), 0, 0, originalOffsetFor(view, 0), view.derived, 0040755, 0, 0,
                                  0, 0, 2);
    if (rootDir < 0)
        return true;
    QHash<uint64_t, int> seen;
    QSet<uint64_t> active;
    parseSquashDirectory(ctx, fs, view, rootDir, QString(), fs->rootInodeRef, probe.id, view.provenance, depth + 1,
                         seen, active, probe.id);
    return true;
}

// ===========================================================================
// ext2/ext3/ext4 read-only bounded parser
// ===========================================================================

namespace {

struct ExtFsShared {
    std::shared_ptr<const ByteSource> source;
    uint64_t fileSize = 0;
    uint32_t blockSize = 1024;
    uint32_t inodesCount = 0;
    uint64_t blocksCount = 0;
    uint32_t firstDataBlock = 0;
    uint32_t inodesPerGroup = 0;
    uint32_t blocksPerGroup = 0;
    uint16_t inodeSize = 128;
    uint16_t descSize = 32;
    uint32_t featureIncompat = 0;
    uint32_t featureRoCompat = 0;
    EmbeddedLimits limits;
    uint64_t groupDescTableOffset = 0;
    mutable QHash<uint64_t, QByteArray> blockCache;
    mutable size_t cacheBytes = 0;
    static constexpr size_t kMaxCacheBytes = 16 * 1024 * 1024;
};

bool extReadInode(ParseContext &ctx, const ExtFsShared &fs, uint32_t inodeNumber, QByteArray &raw, QString &err)
{
    if (inodeNumber == 0 || inodeNumber > fs.inodesCount) {
        err = trFs("ext inode number %1 is out of range.").arg(inodeNumber);
        return false;
    }
    const uint64_t group = (inodeNumber - 1) / fs.inodesPerGroup;
    const uint64_t index = (inodeNumber - 1) % fs.inodesPerGroup;
    const uint64_t maxGroups = (fs.inodesCount + fs.inodesPerGroup - 1) / fs.inodesPerGroup;
    if (group >= maxGroups || group >= 65536) {
        err = trFs("ext block group index is out of bounds.");
        return false;
    }
    const uint64_t descOff = fs.groupDescTableOffset + group * fs.descSize;
    if (!fs.source->inRange(descOff, fs.descSize)) {
        err = trFs("ext group descriptor lies outside bounds.");
        return false;
    }
    const QByteArray desc = toQByteArray(fs.source->read(descOff, fs.descSize));
    const uint8_t *dp = reinterpret_cast<const uint8_t *>(desc.constData());
    uint64_t inodeTable = readU32(dp + 8, Endian::Little);
    if (fs.descSize >= 64 && (fs.featureIncompat & 0x80u))
        inodeTable |= readU32(dp + 40, Endian::Little) << 32;
    const uint64_t inodeOff = inodeTable * fs.blockSize + index * fs.inodeSize;
    if (!fs.source->inRange(inodeOff, fs.inodeSize) || inodeOff + fs.inodeSize > fs.source->size()) {
        err = trFs("ext inode table entry lies outside bounds.");
        return false;
    }
    if (!ctx.consumeMetadata(fs.inodeSize, trFs("reading ext inode"))) {
        err = trFs("ext metadata budget exceeded.");
        return false;
    }
    raw = toQByteArray(fs.source->read(inodeOff, fs.inodeSize));
    return true;
}

struct ExtInode {
    uint16_t mode = 0;
    uint16_t uid = 0;
    uint16_t gid = 0;
    uint32_t links = 0;
    uint32_t flags = 0;
    uint64_t size = 0;
    uint32_t mtime = 0;
    uint64_t blocks = 0;
    QVector<uint32_t> iBlock;
    QByteArray symlinkFast;
};

bool decodeExtInode(const QByteArray &raw, ExtInode &ino)
{
    if (raw.size() < 128)
        return false;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(raw.constData());
    ino.mode = static_cast<uint16_t>(readU16(p, Endian::Little));
    ino.uid = static_cast<uint16_t>(readU16(p + 2, Endian::Little));
    uint64_t size = readU32(p + 4, Endian::Little);
    ino.mtime = static_cast<uint32_t>(readU32(p + 16, Endian::Little));
    ino.gid = static_cast<uint16_t>(readU16(p + 24, Endian::Little));
    ino.links = static_cast<uint32_t>(readU16(p + 26, Endian::Little));
    ino.blocks = readU32(p + 28, Endian::Little);
    ino.flags = static_cast<uint32_t>(readU32(p + 32, Endian::Little));
    for (int i = 0; i < 15; ++i)
        ino.iBlock.append(static_cast<uint32_t>(readU32(p + 40 + i * 4, Endian::Little)));
    if ((ino.mode & 0100000u) != 0)
        size |= static_cast<uint64_t>(readU32(p + 108, Endian::Little)) << 32;
    ino.size = size;
    ino.symlinkFast = raw.mid(40, 60);
    return true;
}

struct ExtBlockTarget {
    uint32_t logical = 0;
    uint64_t physical = 0;
    uint32_t count = 1;
    bool uninitialized = false;
};

bool extReadBlockRaw(ParseContext &ctx, const ExtFsShared &fs, uint64_t blockNo, QByteArray &out, QString &err)
{
    if (blockNo >= fs.blocksCount || blockNo > std::numeric_limits<uint64_t>::max() / fs.blockSize) {
        err = trFs("ext block %1 lies outside the filesystem block count.").arg(blockNo);
        return false;
    }
    const uint64_t off = blockNo * fs.blockSize;
    if (off + fs.blockSize > fs.source->size()) {
        err = trFs("ext block %1 lies outside the image bytes.").arg(blockNo);
        return false;
    }
    if (!ctx.consumeMetadata(fs.blockSize, trFs("reading ext metadata/data block"))) {
        err = trFs("ext metadata budget exceeded.");
        return false;
    }
    out = toQByteArray(fs.source->read(off, std::min<uint64_t>(fs.blockSize, fs.source->size() - off)));
    return true;
}

bool extParseExtentNode(ParseContext &ctx, const ExtFsShared &fs, const QByteArray &node, bool isRoot,
                        int depth, std::vector<bool> &visitedBlocks, QVector<ExtBlockTarget> &targets, QString &err);

bool extParseExtentBlock(ParseContext &ctx, const ExtFsShared &fs, uint64_t blockNo, int depth,
                         std::vector<bool> &visitedBlocks, QVector<ExtBlockTarget> &targets, QString &err)
{
    if (depth > 5) {
        err = trFs("ext extent tree depth exceeds bound.");
        return false;
    }
    if (blockNo >= fs.blocksCount || blockNo >= 65536 * 64) {
        err = trFs("ext extent tree block index is out of bounds.");
        return false;
    }
    if (blockNo >= visitedBlocks.size()) {
        err = trFs("ext extent tree block index exceeds visited-block map bound.");
        return false;
    }
    if (visitedBlocks[static_cast<size_t>(blockNo)])
        return true; // cycle guard
    visitedBlocks[static_cast<size_t>(blockNo)] = true;
    QByteArray block;
    if (!extReadBlockRaw(ctx, fs, blockNo, block, err))
        return false;
    // ext extent nodes are parsed from a block; avoid recursive inode reads by sharing helper.
    struct Header {
        uint16_t magic;
        uint16_t entries;
        uint16_t max;
        uint16_t depth;
    };
    if (block.size() < 12) {
        err = trFs("ext extent node block is truncated.");
        return false;
    }
    const uint8_t *p = reinterpret_cast<const uint8_t *>(block.constData());
    const uint16_t magic = static_cast<uint16_t>(readU16(p, Endian::Little));
    const uint16_t entries = static_cast<uint16_t>(readU16(p + 2, Endian::Little));
    const uint16_t maxEntries = static_cast<uint16_t>(readU16(p + 4, Endian::Little));
    const uint16_t nodeDepth = static_cast<uint16_t>(readU16(p + 6, Endian::Little));
    if (magic != 0xF30Au || entries > maxEntries || entries > 340 || 12 + entries * 12 > block.size()) {
        err = trFs("ext extent node header is malformed.");
        return false;
    }
    if (nodeDepth > 5) {
        err = trFs("ext extent node depth exceeds bound.");
        return false;
    }
    if (nodeDepth == 0) {
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *e = p + 12 + i * 12;
            const uint32_t eeBlock = static_cast<uint32_t>(readU32(e, Endian::Little));
            uint32_t eeLenRaw = static_cast<uint32_t>(readU16(e + 4, Endian::Little));
            bool uninit = false;
            if (eeLenRaw > 32768) {
                eeLenRaw -= 32768;
                uninit = true;
            }
            uint64_t start = readU32(e + 8, Endian::Little) | (static_cast<uint64_t>(readU16(e + 6, Endian::Little)) << 32);
            if (eeLenRaw == 0 || eeLenRaw > 32768) {
                err = trFs("ext extent length is invalid.");
                return false;
            }
            if (start + eeLenRaw > fs.blocksCount) {
                err = trFs("ext extent physical blocks exceed filesystem bounds.");
                return false;
            }
            targets.push_back({eeBlock, start, eeLenRaw, uninit});
            if (targets.size() > 65536) {
                err = trFs("ext extent map exceeds bounded entry count.");
                return false;
            }
        }
    } else {
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *e = p + 12 + i * 12;
            const uint64_t child = readU32(e + 4, Endian::Little) | (static_cast<uint64_t>(readU16(e + 8, Endian::Little)) << 32);
            if (!extParseExtentBlock(ctx, fs, child, static_cast<int>(nodeDepth) - 1, visitedBlocks, targets, err))
                return false;
        }
    }
    return true;
}

bool extParseExtentNode(ParseContext &ctx, const ExtFsShared &fs, const QByteArray &node, bool isRoot, int depth,
                        std::vector<bool> &visitedBlocks, QVector<ExtBlockTarget> &targets, QString &err)
{
    if (node.size() < 12) {
        err = trFs("ext extent header is truncated.");
        return false;
    }
    const uint8_t *p = reinterpret_cast<const uint8_t *>(node.constData());
    const uint16_t magic = static_cast<uint16_t>(readU16(p, Endian::Little));
    const uint16_t entries = static_cast<uint16_t>(readU16(p + 2, Endian::Little));
    const uint16_t maxEntries = static_cast<uint16_t>(readU16(p + 4, Endian::Little));
    const uint16_t nodeDepth = static_cast<uint16_t>(readU16(p + 6, Endian::Little));
    if (magic != 0xF30Au || entries > maxEntries || entries > 340) {
        err = trFs("ext extent header is malformed.");
        return false;
    }
    if (nodeDepth == 0) {
        if (12 + entries * 12 > node.size()) {
            err = trFs("ext leaf extent array is truncated.");
            return false;
        }
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *e = p + 12 + i * 12;
            const uint32_t eeBlock = static_cast<uint32_t>(readU32(e, Endian::Little));
            uint32_t eeLenRaw = static_cast<uint32_t>(readU16(e + 4, Endian::Little));
            bool uninit = false;
            if (eeLenRaw > 32768) {
                eeLenRaw -= 32768;
                uninit = true;
            }
            const uint64_t start = readU32(e + 8, Endian::Little) | (static_cast<uint64_t>(readU16(e + 6, Endian::Little)) << 32);
            if (eeLenRaw == 0 || eeLenRaw > 32768) {
                err = trFs("ext leaf extent length is invalid.");
                return false;
            }
            if (start + eeLenRaw > fs.blocksCount) {
                err = trFs("ext extent physical range exceeds filesystem bounds.");
                return false;
            }
            targets.push_back({eeBlock, start, eeLenRaw, uninit});
            if (targets.size() > 65536) {
                err = trFs("ext extent map exceeds bounded entry count.");
                return false;
            }
        }
    } else {
        if (12 + entries * 12 > node.size()) {
            err = trFs("ext internal extent array is truncated.");
            return false;
        }
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *e = p + 12 + i * 12;
            const uint64_t child = readU32(e + 4, Endian::Little) | (static_cast<uint64_t>(readU16(e + 8, Endian::Little)) << 32);
            if (!extParseExtentBlock(ctx, fs, child, static_cast<int>(nodeDepth) - 1, visitedBlocks, targets, err))
                return false;
        }
    }
    (void)depth;
    (void)isRoot;
    return true;
}

bool extBuildBlockMap(ParseContext &ctx, const ExtFsShared &fs, const ExtInode &ino, uint64_t &fileSize,
                      QVector<uint64_t> &blocksOut, QVector<uint8_t> &blockFlags, QString &err)
{
    fileSize = ino.size;
    const uint64_t neededBlocks = (fileSize + fs.blockSize - 1) / fs.blockSize;
    if (neededBlocks > 131072) {
        err = trFs("ext file block count exceeds parser bound.");
        return false;
    }
    blocksOut = QVector<uint64_t>(static_cast<qsizetype>(neededBlocks), 0);
    blockFlags = QVector<uint8_t>(static_cast<qsizetype>(neededBlocks), 0); // 0 hole, 1 data, 2 uninitialized
    constexpr uint32_t kExtentsFlag = 0x80000u;
    if (ino.flags & kExtentsFlag) {
        QByteArray rootNode;
        for (int i = 0; i < 15; ++i) {
            const uint32_t v = ino.iBlock[static_cast<qsizetype>(i)];
            rootNode.append(static_cast<char>(v & 0xFF));
            rootNode.append(static_cast<char>((v >> 8) & 0xFF));
            rootNode.append(static_cast<char>((v >> 16) & 0xFF));
            rootNode.append(static_cast<char>((v >> 24) & 0xFF));
        }
        std::vector<bool> visited(static_cast<size_t>(std::min<uint64_t>(fs.blocksCount, 1u << 21)), false);
        QVector<ExtBlockTarget> targets;
        if (!extParseExtentNode(ctx, fs, rootNode, true, 0, visited, targets, err))
            return false;
        for (const ExtBlockTarget &t : targets) {
            for (uint32_t j = 0; j < t.count; ++j) {
                const uint64_t logical = static_cast<uint64_t>(t.logical) + j;
                if (logical >= neededBlocks)
                    break;
                blocksOut[static_cast<qsizetype>(logical)] = t.physical + j;
                blockFlags[static_cast<qsizetype>(logical)] = t.uninitialized ? 2 : 1;
            }
        }
        return true;
    }
    // Direct and singly/doubly/triply indirect blocks (bounded).
    const uint32_t ptrsPerBlock = fs.blockSize / 4;
    auto readPtrBlock = [&](uint64_t blockNo, std::vector<uint32_t> &outPtrs) -> bool {
        QByteArray raw;
        if (!extReadBlockRaw(ctx, fs, blockNo, raw, err))
            return false;
        if (raw.size() < fs.blockSize) {
            err = trFs("ext indirect block is truncated.");
            return false;
        }
        outPtrs.resize(ptrsPerBlock);
        const uint8_t *p = reinterpret_cast<const uint8_t *>(raw.constData());
        for (uint32_t i = 0; i < ptrsPerBlock; ++i)
            outPtrs[i] = static_cast<uint32_t>(readU32(p + i * 4, Endian::Little));
        return true;
    };
    auto setBlock = [&](uint64_t logical, uint64_t physical) {
        if (logical < neededBlocks && physical > 0 && physical < fs.blocksCount) {
            blocksOut[static_cast<qsizetype>(logical)] = physical;
            blockFlags[static_cast<qsizetype>(logical)] = 1;
        }
    };
    for (int i = 0; i < 12; ++i)
        setBlock(static_cast<uint64_t>(i), ino.iBlock[static_cast<qsizetype>(i)]);
    uint64_t logical = 12;
    std::vector<uint32_t> level1, level2;
    if (ino.iBlock[12] != 0) {
        if (!readPtrBlock(ino.iBlock[12], level1))
            return false;
        for (uint32_t p : level1) {
            if (logical >= neededBlocks)
                break;
            setBlock(logical++, p);
        }
    } else {
        logical += ptrsPerBlock;
    }
    if (ino.iBlock[13] != 0) {
        if (!readPtrBlock(ino.iBlock[13], level1))
            return false;
        for (uint32_t p : level1) {
            if (logical >= neededBlocks)
                break;
            if (p == 0) {
                logical += ptrsPerBlock;
                continue;
            }
            if (!readPtrBlock(p, level2))
                return false;
            for (uint32_t p2 : level2) {
                if (logical >= neededBlocks)
                    break;
                setBlock(logical++, p2);
            }
        }
    } else {
        logical += static_cast<uint64_t>(ptrsPerBlock) * ptrsPerBlock;
    }
    if (ino.iBlock[14] != 0) {
        if (!readPtrBlock(ino.iBlock[14], level1))
            return false;
        for (uint32_t p1 : level1) {
            if (logical >= neededBlocks)
                break;
            if (p1 == 0) {
                logical += static_cast<uint64_t>(ptrsPerBlock) * ptrsPerBlock;
                continue;
            }
            std::vector<uint32_t> lv2;
            if (!readPtrBlock(p1, lv2))
                return false;
            for (uint32_t p2 : lv2) {
                if (logical >= neededBlocks)
                    break;
                if (p2 == 0) {
                    logical += ptrsPerBlock;
                    continue;
                }
                if (!readPtrBlock(p2, level2))
                    return false;
                for (uint32_t p3 : level2) {
                    if (logical >= neededBlocks)
                        break;
                    setBlock(logical++, p3);
                }
            }
        }
    }
    return true;
}

bool extReadFileRange(ParseContext &ctx, const ExtFsShared &fs, const QVector<uint64_t> &blocks,
                      const QVector<uint8_t> &flags, uint64_t fileSize, uint64_t offset, uint64_t length,
                      QByteArray &out, QString &err)
{
    out.clear();
    if (offset > fileSize || length > fileSize - offset) {
        err = trFs("ext file read range is outside bounds.");
        return false;
    }
    if (length == 0)
        return true;
    if (length > fs.limits.maxFileExtractBytes) {
        err = trFs("ext file read exceeds configured bound.");
        return false;
    }
    uint64_t pos = offset;
    uint64_t remaining = length;
    while (remaining > 0) {
        if (!ctx.checkCancelAndBudget(trFs("reading ext file")))
            return false;
        const uint64_t logical = pos / fs.blockSize;
        const uint64_t within = pos % fs.blockSize;
        const uint64_t take = std::min<uint64_t>(remaining, fs.blockSize - within);
        if (logical >= static_cast<uint64_t>(blocks.size())) {
            out.append(static_cast<qsizetype>(take), '\0');
        } else {
            const uint64_t phys = blocks[static_cast<qsizetype>(logical)];
            const uint8_t flag = flags[static_cast<qsizetype>(logical)];
            if (phys == 0 || flag == 0 || flag == 2) {
                out.append(static_cast<qsizetype>(take), '\0');
            } else {
                const uint64_t off = phys * fs.blockSize + within;
                if (!fs.source->inRange(off, take)) {
                    err = trFs("ext file block lies outside image bounds.");
                    return false;
                }
                const Bytes b = fs.source->read(off, take);
                out.append(reinterpret_cast<const char *>(b.data()), static_cast<qsizetype>(b.size()));
                ctx.bytesRead += take;
            }
        }
        pos += take;
        remaining -= take;
    }
    return true;
}

void parseExtDirectory(ParseContext &ctx, const std::shared_ptr<ExtFsShared> &fs, const SourceView &view, int parentId,
                       const QString &parentPath, uint32_t inodeNumber, const QString &formatId, int depth,
                       QHash<uint32_t, int> &seenInodes, QSet<uint32_t> &activeDirs, const QString &provenance)
{
    if (depth > ctx.limits->maxDirectoryDepth) {
        ctx.markTruncated(trFs("ext directory depth bound reached."));
        return;
    }
    if (activeDirs.contains(inodeNumber))
        return;
    activeDirs.insert(inodeNumber);
    QString err;
    QByteArray raw;
    if (!extReadInode(ctx, *fs, inodeNumber, raw, err)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(err);
        activeDirs.remove(inodeNumber);
        return;
    }
    ExtInode dir;
    if (!decodeExtInode(raw, dir) || !(dir.mode & 0040000u)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext inode %1 is not a valid directory.").arg(inodeNumber));
        activeDirs.remove(inodeNumber);
        return;
    }
    if (dir.size > 64ULL * 1024 * 1024) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext directory size exceeds parser bound."));
        activeDirs.remove(inodeNumber);
        return;
    }
    uint64_t fileSize = 0;
    QVector<uint64_t> blocks;
    QVector<uint8_t> flags;
    if (!extBuildBlockMap(ctx, *fs, dir, fileSize, blocks, flags, err)) {
        if (parentId >= 0)
            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext directory block map failed: %1").arg(err));
        activeDirs.remove(inodeNumber);
        return;
    }
    QByteArray dirData;
    if (dir.size > 0) {
        if (dir.size > fs->limits.maxReadBytes) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext directory data exceeds read bound."));
            activeDirs.remove(inodeNumber);
            return;
        }
        if (!extReadFileRange(ctx, *fs, blocks, flags, fileSize, 0, dir.size, dirData, err)) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext directory data read failed: %1").arg(err));
            activeDirs.remove(inodeNumber);
            return;
        }
    }
    uint64_t off = 0;
    QSet<QString> names;
    while (off + 8 <= static_cast<uint64_t>(dirData.size())) {
        if (!ctx.checkCancelAndBudget(trFs("parsing ext directory")))
            break;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(dirData.constData()) + off;
        const uint32_t childIno = static_cast<uint32_t>(readU32(p, Endian::Little));
        const uint16_t recLen = static_cast<uint16_t>(readU16(p + 4, Endian::Little));
        const uint8_t nameLen = p[6];
        const uint8_t fileType = p[7];
        if (recLen < 8 || (recLen & 3) != 0 || off + recLen > static_cast<uint64_t>(dirData.size())) {
            if (parentId >= 0)
                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext directory entry length is invalid at offset %1.").arg(off));
            break;
        }
        if (childIno != 0 && nameLen > 0 && 8u + nameLen <= recLen) {
            const QString rawName = QString::fromUtf8(reinterpret_cast<const char *>(p + 8), nameLen).left(255);
            if (rawName != QStringLiteral(".") && rawName != QStringLiteral("..")) {
                QString reason;
                if (!safeFsName(rawName, reason)) {
                    if (parentId >= 0)
                        ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("Skipped unsafe ext name: %1").arg(reason));
                } else {
                    const QString name = cleanFsComponent(rawName);
                    if (names.contains(name)) {
                        if (parentId >= 0)
                            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("Duplicate ext directory entry '%1' skipped.").arg(name));
                    } else {
                        names.insert(name);
                        QByteArray childRaw;
                        QString ierr;
                        ExtInode child;
                        if (!extReadInode(ctx, *fs, childIno, childRaw, ierr) || !decodeExtInode(childRaw, child)) {
                            if (parentId >= 0)
                                ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext inode %1 could not be read: %2").arg(childIno).arg(ierr));
                        } else {
                            const QString childPath = parentPath.isEmpty() ? name : parentPath + QLatin1Char('/') + name;
                            const EmbeddedNodeKind kind = kindFromPosixMode(child.mode);
                            if (seenInodes.contains(childIno) && kind != EmbeddedNodeKind::Directory) {
                                const int firstIdx = seenInodes.value(childIno);
                                const QString firstPath = firstIdx >= 0 ? ctx.result->nodes[static_cast<size_t>(firstIdx)].path : QString();
                                const int hidx = addFsNode(ctx, parentId, EmbeddedNodeKind::Hardlink, name, childPath, formatId,
                                                           trFs("ext hardlink to inode %1").arg(childIno), 0, child.size,
                                                           originalOffsetFor(view, 0), view.derived, child.mode, child.uid, child.gid,
                                                           child.mtime, childIno, child.links,
                                                           firstIdx >= 0 ? ctx.result->nodes[static_cast<size_t>(firstIdx)].content : nullptr);
                                if (hidx >= 0)
                                    ctx.result->nodes[static_cast<size_t>(hidx)].linkTarget = firstPath;
                            } else {
                                std::shared_ptr<EmbeddedContentReader> reader;
                                if (kind == EmbeddedNodeKind::File) {
                                    if (child.size > fs->limits.maxFileExtractBytes) {
                                        if (parentId >= 0)
                                            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext file '%1' exceeds extraction bound (%2 bytes).").arg(childPath).arg(child.size));
                                    } else {
                                        uint64_t fsize = 0;
                                        QVector<uint64_t> blocks2;
                                        QVector<uint8_t> flags2;
                                        QString berr;
                                        if (extBuildBlockMap(ctx, *fs, child, fsize, blocks2, flags2, berr)) {
                                            auto r = std::make_shared<EmbeddedContentReader>();
                                            r->size = child.size;
                                            const auto sharedFs = fs;
                                            const EmbeddedLimits lim = *ctx.limits;
                                            r->read = [sharedFs, blocks2, flags2, fsize, lim](uint64_t roff, uint64_t rlen, QString *er,
                                                                                              const CancellationToken &rt) -> QByteArray {
                                                EmbeddedImageResult dummy;
                                                EmbeddedLimits limits = lim;
                                                ParseContext local;
                                                local.limits = &limits;
                                                local.token = &rt;
                                                local.result = &dummy;
                                                local.timer.start();
                                                QByteArray out;
                                                QString e2;
                                                try {
                                                    if (!extReadFileRange(local, *sharedFs, blocks2, flags2, fsize, roff, rlen, out, e2)) {
                                                        if (er)
                                                            *er = e2;
                                                        return {};
                                                    }
                                                } catch (const Cancelled &) {
                                                    throw;
                                                }
                                                return out;
                                            };
                                            reader = r;
                                        } else if (parentId >= 0) {
                                            ctx.result->nodes[static_cast<size_t>(parentId)].warnings.append(trFs("ext file '%1' block map failed: %2").arg(childPath, berr));
                                        }
                                    }
                                } else if (kind == EmbeddedNodeKind::Symlink) {
                                    if (child.size <= 60 && child.blocks == 0) {
                                        QString target = QString::fromUtf8(child.symlinkFast.constData(), child.symlinkFast.size());
                                        const int nul = target.indexOf(QChar(0));
                                        if (nul >= 0)
                                            target.truncate(nul);
                                        childRaw.clear();
                                        const int sidx = addFsNode(ctx, parentId, kind, name, childPath, formatId,
                                                                   trFs("ext fast symlink inode %1").arg(childIno), 0, target.size(),
                                                                   originalOffsetFor(view, 0), view.derived, child.mode, child.uid,
                                                                   child.gid, child.mtime, childIno, child.links);
                                        if (sidx >= 0)
                                            ctx.result->nodes[static_cast<size_t>(sidx)].linkTarget = target.left(1024);
                                        off += recLen;
                                        continue;
                                    }
                                }
                                const int nidx = addFsNode(ctx, parentId, kind, name, childPath, formatId,
                                                           trFs("ext entry inode %1").arg(childIno), 0, child.size,
                                                           originalOffsetFor(view, 0), view.derived, child.mode, child.uid, child.gid,
                                                           child.mtime, childIno, child.links, reader);
                                if (nidx >= 0) {
                                    EmbeddedNode &n = ctx.result->nodes[static_cast<size_t>(nidx)];
                                    n.attributes.insert(QStringLiteral("extInode"), childIno);
                                    if (!seenInodes.contains(childIno))
                                        seenInodes.insert(childIno, nidx);
                                    if (kind == EmbeddedNodeKind::Directory) {
                                        parseExtDirectory(ctx, fs, view, nidx, childPath, childIno, formatId, depth + 1,
                                                          seenInodes, activeDirs, provenance);
                                    } else if (kind == EmbeddedNodeKind::Symlink && child.size > 0 && child.size <= 4096 && reader) {
                                        QString terr;
                                        const QByteArray target = readEmbeddedNodeAll(n, &terr, *ctx.token, 4096);
                                        if (terr.isEmpty())
                                            n.linkTarget = QString::fromUtf8(target.constData(), target.size()).left(1024);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        off += recLen;
    }
    activeDirs.remove(inodeNumber);
}

} // namespace

bool parseExtFilesystem(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    if (!view.source->inRange(1024, 1024))
        return false;
    const Bytes h = view.source->read(1024, 1024);
    if (loadU16(h.data() + 56, Endian::Little) != 0xEF53u)
        return false;
    auto fs = std::make_shared<ExtFsShared>();
    fs->source = view.source;
    fs->limits = *ctx.limits;
    fs->inodesCount = static_cast<uint32_t>(loadU32(h.data(), Endian::Little));
    fs->blocksCount = loadU32(h.data() + 4, Endian::Little);
    const uint32_t logBlock = loadU32(h.data() + 24, Endian::Little);
    fs->firstDataBlock = loadU32(h.data() + 20, Endian::Little);
    fs->inodesPerGroup = loadU32(h.data() + 40, Endian::Little);
    const uint32_t rev = loadU32(h.data() + 76, Endian::Little);
    fs->inodeSize = static_cast<uint16_t>(rev == 0 ? 128 : loadU16(h.data() + 88, Endian::Little));
    fs->featureIncompat = loadU32(h.data() + 96, Endian::Little);
    fs->featureRoCompat = loadU32(h.data() + 100, Endian::Little);
    if (logBlock > 6 || fs->inodesCount == 0 || fs->blocksCount == 0 || fs->inodesPerGroup == 0)
        return false;
    fs->blockSize = 1024u << logBlock;
    fs->descSize = (fs->featureIncompat & 0x80u) ? std::max<uint16_t>(32, loadU16(h.data() + 254, Endian::Little)) : 32;
    if (fs->descSize < 32 || fs->descSize > 1024 || (fs->descSize & 3) != 0)
        return false;
    const uint32_t blocksLo = loadU32(h.data() + 4, Endian::Little);
    const uint32_t blocksHi = loadU32(h.data() + 336, Endian::Little);
    if (fs->featureIncompat & 0x80u)
        fs->blocksCount |= static_cast<uint64_t>(blocksHi) << 32;
    (void)blocksLo;
    fs->groupDescTableOffset = (static_cast<uint64_t>(fs->firstDataBlock) + 1) * fs->blockSize;
    const uint64_t totalSize = std::min<uint64_t>(view.source->size(), fs->blocksCount * fs->blockSize);
    fs->fileSize = totalSize;
    const int fsNode = ctx.addNode(parent, EmbeddedNodeKind::Filesystem, trFs("ext filesystem"), QStringLiteral("ext"),
                                   probe.id, probe.evidence, view.provenance, 0, totalSize);
    if (fsNode < 0)
        return false;
    EmbeddedNode &fsn = ctx.result->nodes[static_cast<size_t>(fsNode)];
    fsn.content = ctx.sliceReader(view, 0, totalSize);
    fsn.originalOffset = originalOffsetFor(view, 0);
    fsn.derived = view.derived;
    fsn.depth = depth;
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        fsn.attributes.insert(it.key(), it.value());
    fsn.attributes.insert(QStringLiteral("readOnlyNote"), trFs("Parsed directly read-only; ext journal, checksums and encrypted/inline-data features are not replayed or cryptographically verified."));
    if (fs->featureIncompat & 0x10000u) { // EXT4_FEATURE_INCOMPAT_ENCRYPT
        fsn.warnings.append(trFs("ext encryption feature flag detected; encrypted file contents cannot be decoded and extraction is unsupported for encrypted files."));
        ctx.warn(trFs("ext filesystem at %1 uses per-file encryption; contents are not decoded.").arg(formatOffset(originalOffsetFor(view, 0))));
        return true;
    }
    if (fs->featureIncompat & 0x8000u) { // EXT4_FEATURE_INCOMPAT_INLINE_DATA
        fsn.warnings.append(trFs("ext inline_data feature detected; inline-data file contents are not decoded by this bounded parser."));
    }
    if (fs->featureRoCompat & 0x200u) { // EXT4_FEATURE_RO_COMPAT_BIGALLOC
        fsn.warnings.append(trFs("ext bigalloc feature detected; cluster allocation is not interpreted by this parser."));
        ctx.warn(trFs("ext filesystem at %1 uses bigalloc; extraction is not performed.").arg(formatOffset(originalOffsetFor(view, 0))));
        return true;
    }
    const int rootDir = addFsNode(ctx, fsNode, EmbeddedNodeKind::Directory, QStringLiteral("/"), QString(), probe.id,
                                  trFs("ext root directory"), 0, 0, originalOffsetFor(view, 0), view.derived, 0040755, 0, 0, 0,
                                  2, 2);
    if (rootDir < 0)
        return true;
    QHash<uint32_t, int> seen;
    seen.insert(2, rootDir);
    QSet<uint32_t> active;
    parseExtDirectory(ctx, fs, view, rootDir, QString(), 2, probe.id, depth + 1, seen, active, view.provenance);
    return true;
}

} // namespace detail
} // namespace fs
