// Bounded read-only UBIFS parser with lazy file readers.
//
// The parser validates on-flash node CRCs, structural bounds, inode/dentry/data
// relationships and decompresses file data with strict per-block output limits.
// It never mounts, writes, repairs, replays journals or executes content.

#include "formats/EmbeddedInternal.h"

#include "binary/Binary.h"

#include <QCoreApplication>
#include <QHash>
#include <QSet>
#include <QVector>

#include <algorithm>
#include <cstring>
#include <limits>
#include <zlib.h>
#include <zstd.h>

namespace fs::detail {
namespace {

QString trFs(const char *text)
{
    return QCoreApplication::translate("EmbeddedFilesystems", text);
}

constexpr uint32_t kUbifsMagic = 0x06101831u;
constexpr uint32_t kUbifsBlockSize = 4096u;
constexpr uint32_t kUbifsNodeHeaderSize = 24u;
constexpr uint32_t kUbifsSuperblockSize = 4096u;
constexpr uint32_t kUbifsInodeHeaderSize = 160u;
constexpr uint32_t kUbifsMaxNodeData = 4096u;
constexpr uint32_t kUbifsNodeTypes = 14u;
constexpr uint32_t kUbifsMaxName = 255u;

enum class UbifsNodeType : uint8_t {
    Inode = 0,
    Data = 1,
    Dent = 2,
    Xent = 3,
    Trun = 4,
    Pad = 5,
    Superblock = 6,
    Master = 7,
    Ref = 8,
    Index = 9,
    CommitStart = 10,
    Orphan = 11,
    Auth = 12,
    Signature = 13,
};

uint16_t readLe16(const uint8_t *p)
{
    return static_cast<uint16_t>(uint32_t(p[0]) | (uint32_t(p[1]) << 8));
}

uint32_t readLe32(const uint8_t *p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

uint64_t readLe64(const uint8_t *p)
{
    return static_cast<uint64_t>(readLe32(p)) | (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

QString hexOffset(uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 0, 16);
}

QString hexBytes(const QByteArray &bytes, int maxBytes = 32)
{
    return QString::fromLatin1(bytes.left(maxBytes).toHex());
}

uint32_t ubifsRawCrc32(const uint8_t *data, size_t len)
{
    uLong crc = crc32(0L, Z_NULL, 0);
    size_t done = 0;
    while (done < len) {
        const size_t chunk = std::min<size_t>(len - done, 1u << 20);
        crc = crc32(crc, reinterpret_cast<const Bytef *>(data + done), static_cast<uInt>(chunk));
        done += chunk;
    }
    return static_cast<uint32_t>(crc & 0xffffffffu) ^ 0xffffffffu;
}

bool validNodeMagic(const QByteArray &node)
{
    return node.size() >= static_cast<qsizetype>(kUbifsNodeHeaderSize) &&
           readLe32(reinterpret_cast<const uint8_t *>(node.constData())) == kUbifsMagic;
}

bool nodeChecksumValid(const QByteArray &node)
{
    if (!validNodeMagic(node))
        return false;
    const auto *bytes = reinterpret_cast<const uint8_t *>(node.constData());
    const uint32_t stored = readLe32(bytes + 4);
    const uint32_t actual = ubifsRawCrc32(bytes + 8, static_cast<size_t>(node.size()) - 8);
    return stored == actual;
}

struct UbifsSuperblock {
    bool valid = false;
    QString error;
    uint8_t keyHash = 0;
    uint8_t keyFormat = 0;
    uint32_t flags = 0;
    uint32_t minIoSize = 0;
    uint32_t lebSize = 0;
    uint32_t lebCount = 0;
    uint32_t maxLebCount = 0;
    uint32_t logLebs = 0;
    uint32_t lptLebs = 0;
    uint32_t orphanLebs = 0;
    uint32_t jheadCount = 0;
    uint32_t fanout = 0;
    uint32_t formatVersion = 0;
    uint16_t defaultCompression = 0;
    uint32_t roCompatVersion = 0;
    QByteArray uuid;
    QStringList warnings;
};

QString compressionName(uint16_t type)
{
    switch (type) {
    case 0: return QStringLiteral("none");
    case 1: return QStringLiteral("lzo");
    case 2: return QStringLiteral("zlib");
    case 3: return QStringLiteral("zstd");
    default: return QStringLiteral("unknown-%1").arg(type);
    }
}

QString keyHashName(uint8_t hash)
{
    switch (hash) {
    case 0: return QStringLiteral("r5");
    case 1: return QStringLiteral("test");
    default: return QStringLiteral("unknown-%1").arg(hash);
    }
}

bool parseSuperblock(const ByteSource &source, uint64_t nodeOffset, uint64_t available, UbifsSuperblock &sb)
{
    sb = UbifsSuperblock{};
    if (available < kUbifsSuperblockSize || !source.inRange(nodeOffset, kUbifsSuperblockSize)) {
        sb.error = trFs("UBIFS superblock node requires 4096 available bytes.");
        return false;
    }
    const QByteArray raw = toQByteArray(source.read(nodeOffset, kUbifsSuperblockSize));
    if (raw.size() != static_cast<qsizetype>(kUbifsSuperblockSize)) {
        sb.error = trFs("UBIFS superblock node could not be read completely.");
        return false;
    }
    const auto *h = reinterpret_cast<const uint8_t *>(raw.constData());
    if (readLe32(h) != kUbifsMagic) {
        sb.error = trFs("UBIFS node magic 0x06101831 was not found.");
        return false;
    }
    if (h[20] != static_cast<uint8_t>(UbifsNodeType::Superblock) || readLe32(h + 16) != kUbifsSuperblockSize) {
        sb.error = trFs("UBIFS superblock node type or length is invalid.");
        return false;
    }
    if (readLe32(h + 4) != ubifsRawCrc32(h + 8, kUbifsSuperblockSize - 8)) {
        sb.error = trFs("UBIFS superblock CRC-32 mismatch.");
        return false;
    }
    sb.keyHash = h[26];
    sb.keyFormat = h[27];
    sb.flags = readLe32(h + 28);
    sb.minIoSize = readLe32(h + 32);
    sb.lebSize = readLe32(h + 36);
    sb.lebCount = readLe32(h + 40);
    sb.maxLebCount = readLe32(h + 44);
    sb.logLebs = readLe32(h + 56);
    sb.lptLebs = readLe32(h + 60);
    sb.orphanLebs = readLe32(h + 64);
    sb.jheadCount = readLe32(h + 68);
    sb.fanout = readLe32(h + 72);
    sb.formatVersion = readLe32(h + 80);
    sb.defaultCompression = readLe16(h + 84);
    sb.roCompatVersion = readLe32(h + 124);
    sb.uuid = raw.mid(108, 16);
    if (sb.keyFormat != 0) {
        sb.error = trFs("UBIFS key format %1 is not supported.").arg(sb.keyFormat);
        return false;
    }
    if (sb.keyHash > 1) {
        sb.error = trFs("UBIFS key hash id %1 is not supported.").arg(sb.keyHash);
        return false;
    }
    if (sb.minIoSize == 0 || sb.lebSize < 4096u || sb.lebSize > 16u * 1024u * 1024u ||
        (sb.lebSize % 8u) != 0 || sb.minIoSize > sb.lebSize) {
        sb.error = trFs("UBIFS superblock geometry (min I/O %1, LEB %2) is outside supported bounds.")
                       .arg(sb.minIoSize)
                       .arg(sb.lebSize);
        return false;
    }
    if (sb.lebCount == 0 || sb.lebCount > 65536u || sb.maxLebCount < sb.lebCount) {
        sb.error = trFs("UBIFS superblock LEB count (%1 of max %2) is invalid.")
                       .arg(sb.lebCount)
                       .arg(sb.maxLebCount);
        return false;
    }
    if (sb.fanout < 3 || sb.fanout > 64 || (sb.fanout & (sb.fanout - 1)) != 0) {
        sb.error = trFs("UBIFS tree fanout %1 is invalid.").arg(sb.fanout);
        return false;
    }
    if (sb.formatVersion < 4 || sb.formatVersion > 5) {
        sb.error = trFs("UBIFS on-flash format version %1 is not supported (supported: 4-5).").arg(sb.formatVersion);
        return false;
    }
    if (sb.defaultCompression > 3) {
        sb.error = trFs("UBIFS default compression id %1 is not supported.").arg(sb.defaultCompression);
        return false;
    }
    if ((sb.flags & 0x10u) != 0)
        sb.warnings.append(trFs("UBIFS encryption flag is set; encrypted file contents are not decrypted by this parser."));
    if ((sb.flags & 0x20u) != 0)
        sb.warnings.append(trFs("UBIFS authentication flag is set; HMAC/authentication tags are not cryptographically verified."));
    sb.valid = true;
    return true;
}

struct UbifsInode {
    bool valid = false;
    quint64 sqnum = 0;
    quint64 inum = 0;
    quint64 size = 0;
    quint64 mtime = 0;
    uint32_t nlink = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t mode = 0;
    uint32_t flags = 0;
    uint32_t dataLen = 0;
    uint32_t xattrCount = 0;
    uint32_t xattrSize = 0;
    uint16_t compression = 0;
    uint64_t nodeOffset = 0;
    QByteArray inlineData;
};

struct UbifsDent {
    uint64_t sqnum = 0;
    uint64_t parent = 0;
    uint64_t inum = 0;
    uint8_t type = 0;
    QByteArray name;
    uint64_t nodeOffset = 0;
};

struct UbifsDataBlock {
    uint64_t sqnum = 0;
    uint64_t nodeOffset = 0;
    uint32_t nodeLength = 0;
    uint32_t blockIndex = 0;
    uint32_t declaredSize = 0;
    uint16_t compression = 0;
    bool invalid = false;
};

struct UbifsFileBacking {
    std::shared_ptr<const ByteSource> source;
    QHash<uint32_t, UbifsDataBlock> blocks;
    QByteArray inlineData;
    uint64_t size = 0;
    uint64_t maxReadBytes = 64ULL * 1024 * 1024;
    uint64_t maxFileBytes = 128ULL * 1024 * 1024;
};

enum class LzoStatus {
    Ok,
    BadInput,
    InputOverrun,
    OutputOverrun,
    Lookbehind,
    TrailingData,
};

bool lzo1xDecompress(const QByteArray &input, uint64_t maxOutput, QByteArray &out, LzoStatus &status)
{
    out.clear();
    status = LzoStatus::Ok;
    const auto *data = reinterpret_cast<const uint8_t *>(input.constData());
    const size_t n = static_cast<size_t>(input.size());
    if (maxOutput < 3)
        maxOutput = 3;
    out.reserve(static_cast<qsizetype>(std::min<uint64_t>(maxOutput, 65536)));

    size_t ip = 0;
    auto needIp = [&](size_t k) -> bool {
        if (k > n - ip) {
            status = LzoStatus::InputOverrun;
            return false;
        }
        return true;
    };
    auto needOp = [&](uint64_t k) -> bool {
        const uint64_t current = static_cast<uint64_t>(out.size());
        if (current + k < current || current + k > maxOutput) {
            status = LzoStatus::OutputOverrun;
            return false;
        }
        return true;
    };
    auto appendFromOut = [&](size_t pos) -> bool {
        if (pos >= static_cast<size_t>(out.size())) {
            status = LzoStatus::Lookbehind;
            return false;
        }
        const char value = out.at(static_cast<qsizetype>(pos));
        out.append(value);
        return true;
    };
    auto copyMatch = [&](uint64_t offset, uint64_t extra) -> bool {
        if (offset == 0 || offset > static_cast<uint64_t>(out.size())) {
            status = LzoStatus::Lookbehind;
            return false;
        }
        if (extra > maxOutput || !needOp(extra + 2))
            return false;
        size_t mpos = static_cast<size_t>(static_cast<uint64_t>(out.size()) - offset);
        if (!appendFromOut(mpos++))
            return false;
        if (!appendFromOut(mpos++))
            return false;
        for (uint64_t i = 0; i < extra; ++i) {
            if (!appendFromOut(mpos++))
                return false;
        }
        return true;
    };
    auto copyThree = [&](uint64_t offset) -> bool {
        if (offset == 0 || offset > static_cast<uint64_t>(out.size())) {
            status = LzoStatus::Lookbehind;
            return false;
        }
        if (!needOp(3))
            return false;
        size_t mpos = static_cast<size_t>(static_cast<uint64_t>(out.size()) - offset);
        for (int i = 0; i < 3; ++i) {
            if (!appendFromOut(mpos++))
                return false;
        }
        return true;
    };
    auto copyTwo = [&](uint64_t offset) -> bool {
        if (offset == 0 || offset > static_cast<uint64_t>(out.size())) {
            status = LzoStatus::Lookbehind;
            return false;
        }
        if (!needOp(2))
            return false;
        size_t mpos = static_cast<size_t>(static_cast<uint64_t>(out.size()) - offset);
        if (!appendFromOut(mpos++))
            return false;
        return appendFromOut(mpos++);
    };
    auto afterMatch = [&](bool &more) -> bool {
        if (ip < 2) {
            status = LzoStatus::BadInput;
            return false;
        }
        const uint8_t literalCount = data[ip - 2] & 3u;
        if (literalCount == 0) {
            more = false;
            return true;
        }
        if (!needOp(literalCount) || !needIp(static_cast<size_t>(literalCount) + 1))
            return false;
        out.append(reinterpret_cast<const char *>(data + ip), static_cast<qsizetype>(literalCount));
        ip += literalCount;
        more = true;
        return true;
    };
    auto extendLength = [&](uint64_t &length, uint64_t base) -> bool {
        for (;;) {
            if (!needIp(1))
                return false;
            if (data[ip] != 0)
                break;
            length += 255;
            if (length > maxOutput + 4096) {
                status = LzoStatus::OutputOverrun;
                return false;
            }
            ++ip;
        }
        length += base + data[ip];
        ++ip;
        if (length > maxOutput + 4096) {
            status = LzoStatus::OutputOverrun;
            return false;
        }
        return true;
    };
    auto dispatchMatch = [&](uint8_t token, bool &eof) -> bool {
        eof = false;
        if (token >= 64) {
            if (!needIp(1))
                return false;
            const uint64_t offset = 1 + ((token >> 2) & 7u) + (static_cast<uint64_t>(data[ip]) << 3);
            ++ip;
            const uint64_t extra = static_cast<uint64_t>(token >> 5) - 1;
            return copyMatch(offset, extra);
        }
        if (token >= 32) {
            uint64_t extra = token & 31u;
            if (extra == 0) {
                if (!extendLength(extra, 31))
                    return false;
            }
            if (!needIp(2))
                return false;
            const uint64_t offset = 1 + (data[ip] >> 2) + (static_cast<uint64_t>(data[ip + 1]) << 6);
            ip += 2;
            return copyMatch(offset, extra);
        }
        if (token >= 16) {
            uint64_t offset = static_cast<uint64_t>(token & 8u) << 11;
            uint64_t extra = token & 7u;
            if (extra == 0) {
                if (!extendLength(extra, 7))
                    return false;
            }
            if (!needIp(2))
                return false;
            offset += (data[ip] >> 2) + (static_cast<uint64_t>(data[ip + 1]) << 6);
            ip += 2;
            if (offset == 0) {
                eof = true;
                return true;
            }
            offset += 0x4000u;
            return copyMatch(offset, extra);
        }
        if (!needIp(1))
            return false;
        const uint64_t offset = 1 + (token >> 2) + (static_cast<uint64_t>(data[ip]) << 2);
        ++ip;
        return copyTwo(offset);
    };

    if (n < 3) {
        status = LzoStatus::BadInput;
        return false;
    }
    bool inner = false;
    uint8_t token = 0;
    if (!needIp(1))
        return false;
    if (data[ip] > 17) {
        size_t literal = static_cast<size_t>(data[ip++] - 17);
        if (literal < 4) {
            if (!needOp(literal) || !needIp(literal + 1))
                return false;
            out.append(reinterpret_cast<const char *>(data + ip), static_cast<qsizetype>(literal));
            ip += literal;
            if (!needIp(1))
                return false;
            token = data[ip++];
            inner = true;
        } else {
            if (!needOp(literal) || !needIp(literal + 3))
                return false;
            out.append(reinterpret_cast<const char *>(data + ip), static_cast<qsizetype>(literal));
            ip += literal;
            if (!needIp(1))
                return false;
            token = data[ip++];
            if (token >= 16) {
                inner = true;
            } else {
                if (!needIp(1))
                    return false;
                const uint64_t offset = 0x801u + (token >> 2) + (static_cast<uint64_t>(data[ip]) << 2);
                ++ip;
                if (!copyThree(offset))
                    return false;
                bool more = false;
                if (!afterMatch(more))
                    return false;
                if (more) {
                    if (!needIp(1))
                        return false;
                    token = data[ip++];
                    inner = true;
                }
            }
        }
    }
    for (;;) {
        if (!inner) {
            if (!needIp(3))
                return false;
            token = data[ip++];
            if (token >= 16) {
                inner = true;
                continue;
            }
            uint64_t literal = token;
            if (literal == 0) {
                for (;;) {
                    if (!needIp(1))
                        return false;
                    if (data[ip] != 0)
                        break;
                    literal += 255;
                    if (literal > maxOutput + 4096) {
                        status = LzoStatus::OutputOverrun;
                        return false;
                    }
                    ++ip;
                }
                literal += 15 + data[ip];
                ++ip;
            }
            const uint64_t run = literal + 3;
            if (!needOp(run) || !needIp(static_cast<size_t>(run)))
                return false;
            out.append(reinterpret_cast<const char *>(data + ip), static_cast<qsizetype>(run));
            ip += static_cast<size_t>(run);
            if (!needIp(1))
                return false;
            token = data[ip++];
            if (token >= 16) {
                inner = true;
                continue;
            }
            if (!needIp(1))
                return false;
            const uint64_t offset = 0x801u + (token >> 2) + (static_cast<uint64_t>(data[ip]) << 2);
            ++ip;
            if (!copyThree(offset))
                return false;
            bool more = false;
            if (!afterMatch(more))
                return false;
            if (more) {
                if (!needIp(1))
                    return false;
                token = data[ip++];
                inner = true;
            }
            continue;
        }
        bool eof = false;
        if (!dispatchMatch(token, eof))
            return false;
        if (eof)
            break;
        bool more = false;
        if (!afterMatch(more))
            return false;
        if (more) {
            if (!needIp(1))
                return false;
            token = data[ip++];
        } else {
            inner = false;
        }
    }
    if (ip > n) {
        status = LzoStatus::InputOverrun;
        return false;
    }
    if (ip != n) {
        for (size_t i = ip; i < n; ++i) {
            if (data[i] != 0) {
                status = LzoStatus::TrailingData;
                return false;
            }
        }
    }
    status = LzoStatus::Ok;
    return true;
}

bool decompressUbifsBlock(uint16_t compression, const QByteArray &payload, uint32_t declaredSize, QByteArray &out,
                          const CancellationToken &token, QString &error)
{
    token.throwIfCancelled();
    out.clear();
    if (declaredSize == 0 || declaredSize > kUbifsMaxNodeData) {
        error = trFs("UBIFS data block declares an invalid uncompressed size (%1 bytes; maximum 4096).").arg(declaredSize);
        return false;
    }
    if (compression == 0) {
        if (payload.size() != static_cast<qsizetype>(declaredSize)) {
            error = trFs("UBIFS uncompressed data node length does not match its declared size.");
            return false;
        }
        out = payload;
        return true;
    }
    if (compression == 1) {
        LzoStatus status = LzoStatus::Ok;
        if (!lzo1xDecompress(payload, declaredSize, out, status) || out.size() != static_cast<qsizetype>(declaredSize)) {
            switch (status) {
            case LzoStatus::InputOverrun: error = trFs("UBIFS LZO block is truncated."); break;
            case LzoStatus::OutputOverrun: error = trFs("UBIFS LZO block exceeds its declared output bound."); break;
            case LzoStatus::Lookbehind: error = trFs("UBIFS LZO block references bytes before its start."); break;
            case LzoStatus::TrailingData: error = trFs("UBIFS LZO block has unexpected trailing data."); break;
            case LzoStatus::BadInput:
            case LzoStatus::Ok:
            default:
                error = trFs("UBIFS LZO block is malformed or has an unexpected output size.");
                break;
            }
            out.clear();
            return false;
        }
        return true;
    }
    if (compression == 2) {
        z_stream stream{};
        if (inflateInit2(&stream, -15) != Z_OK) {
            error = trFs("UBIFS zlib decoder initialization failed.");
            return false;
        }
        QByteArray decoded(static_cast<qsizetype>(declaredSize) + 1, '\0');
        stream.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(payload.constData()));
        stream.avail_in = static_cast<uInt>(std::min<qsizetype>(payload.size(), std::numeric_limits<uInt>::max()));
        size_t produced = 0;
        int ret = Z_OK;
        try {
            for (;;) {
                token.throwIfCancelled();
                const size_t capacity = static_cast<size_t>(decoded.size()) - produced;
                if (capacity == 0) {
                    inflateEnd(&stream);
                    error = trFs("UBIFS zlib block exceeds its declared uncompressed size.");
                    return false;
                }
                stream.next_out = reinterpret_cast<Bytef *>(decoded.data() + produced);
                stream.avail_out = static_cast<uInt>(std::min<size_t>(capacity, std::numeric_limits<uInt>::max()));
                const uInt beforeOut = stream.avail_out;
                const uInt beforeIn = stream.avail_in;
                ret = inflate(&stream, Z_NO_FLUSH);
                produced += static_cast<size_t>(beforeOut - stream.avail_out);
                if (produced > declaredSize) {
                    inflateEnd(&stream);
                    error = trFs("UBIFS zlib block exceeds its declared uncompressed size.");
                    return false;
                }
                if (ret == Z_STREAM_END)
                    break;
                if (ret != Z_OK) {
                    inflateEnd(&stream);
                    error = trFs("UBIFS zlib block is corrupt or truncated (code %1).").arg(ret);
                    return false;
                }
                if (stream.avail_in == 0 && stream.avail_out == beforeOut && beforeIn == 0) {
                    inflateEnd(&stream);
                    error = trFs("UBIFS zlib block is truncated.");
                    return false;
                }
            }
        } catch (...) {
            inflateEnd(&stream);
            throw;
        }
        const uInt remainingInput = stream.avail_in;
        inflateEnd(&stream);
        if (produced != declaredSize) {
            error = trFs("UBIFS zlib block decompressed to %1 bytes, expected %2.").arg(produced).arg(declaredSize);
            return false;
        }
        if (remainingInput > 0) {
            bool allZero = true;
            for (uInt i = 0; i < remainingInput; ++i) {
                if (stream.next_in[i] != 0) {
                    allZero = false;
                    break;
                }
            }
            if (!allZero) {
                error = trFs("UBIFS zlib block has unexpected trailing data.");
                return false;
            }
        }
        out = decoded.left(static_cast<qsizetype>(declaredSize));
        return true;
    }
    if (compression == 3) {
        QByteArray decoded(static_cast<qsizetype>(declaredSize), '\0');
        const size_t result = ZSTD_decompress(decoded.data(), static_cast<size_t>(decoded.size()), payload.constData(),
                                              static_cast<size_t>(payload.size()));
        if (ZSTD_isError(result)) {
            error = trFs("UBIFS zstd block decompression failed: %1")
                        .arg(QString::fromLatin1(ZSTD_getErrorName(result)));
            return false;
        }
        if (result != declaredSize) {
            error = trFs("UBIFS zstd block decompressed to %1 bytes, expected %2.").arg(result).arg(declaredSize);
            return false;
        }
        out = std::move(decoded);
        return true;
    }
    error = trFs("UBIFS data block compression id %1 is not supported.").arg(compression);
    return false;
}

bool readDataBlock(const UbifsFileBacking &backing, const UbifsDataBlock &block, QByteArray &out,
                   const CancellationToken &token, QString &error)
{
    if (block.invalid) {
        error = trFs("UBIFS data node at %1 uses unsupported compression id %2 or declares an invalid uncompressed size (%3); content cannot be decoded.")
                    .arg(hexOffset(block.nodeOffset))
                    .arg(block.compression)
                    .arg(block.declaredSize);
        return false;
    }
    const ByteSource &source = *backing.source;
    if (block.nodeLength < 48 || block.nodeLength > 48 + kUbifsMaxNodeData ||
        !source.inRange(block.nodeOffset, block.nodeLength)) {
        error = trFs("UBIFS data node lies outside available bytes or has an invalid length.");
        return false;
    }
    token.throwIfCancelled();
    const QByteArray raw = toQByteArray(source.read(block.nodeOffset, block.nodeLength));
    if (raw.size() != static_cast<qsizetype>(block.nodeLength) || !nodeChecksumValid(raw)) {
        error = trFs("UBIFS data node CRC-32 or magic mismatch at %1.").arg(hexOffset(block.nodeOffset));
        return false;
    }
    const auto *h = reinterpret_cast<const uint8_t *>(raw.constData());
    if (h[20] != static_cast<uint8_t>(UbifsNodeType::Data) || readLe32(h + 16) != block.nodeLength) {
        error = trFs("UBIFS data node header is inconsistent at %1.").arg(hexOffset(block.nodeOffset));
        return false;
    }
    const uint32_t declaredSize = readLe32(h + 40);
    const uint16_t compression = readLe16(h + 44);
    if (declaredSize != block.declaredSize || compression != block.compression) {
        error = trFs("UBIFS data node metadata changed between indexing and reading at %1.").arg(hexOffset(block.nodeOffset));
        return false;
    }
    const QByteArray payload = raw.mid(48);
    return decompressUbifsBlock(compression, payload, declaredSize, out, token, error);
}

QByteArray readUbifsFileRange(const UbifsFileBacking &backing, uint64_t offset, uint64_t length, QString *error,
                              const CancellationToken &token)
{
    if (offset > backing.size || length > backing.size - offset) {
        if (error)
            *error = trFs("UBIFS file read range lies outside the file size.");
        return {};
    }
    if (backing.size > backing.maxFileBytes) {
        if (error)
            *error = trFs("UBIFS file size %1 exceeds the configured bounded read limit.").arg(backing.size);
        return {};
    }
    if (length > backing.maxReadBytes) {
        if (error)
            *error = trFs("UBIFS file read length exceeds the configured embedded read bound.");
        return {};
    }
    if (length == 0)
        return {};
    if (length > static_cast<uint64_t>(std::numeric_limits<qsizetype>::max())) {
        if (error)
            *error = trFs("UBIFS requested read is too large.");
        return {};
    }
    QByteArray out;
    out.reserve(static_cast<qsizetype>(std::min<uint64_t>(length, 8ULL * 1024 * 1024)));
    uint64_t position = offset;
    uint64_t remaining = length;
    while (remaining > 0) {
        token.throwIfCancelled();
        const uint64_t blockNumber = position / kUbifsBlockSize;
        const uint32_t within = static_cast<uint32_t>(position % kUbifsBlockSize);
        const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(remaining, kUbifsBlockSize - within));
        if (blockNumber > std::numeric_limits<uint32_t>::max()) {
            if (error)
                *error = trFs("UBIFS file block index exceeds supported bounds.");
            return {};
        }
        const auto it = backing.blocks.constFind(static_cast<uint32_t>(blockNumber));
        QByteArray block;
        if (it != backing.blocks.constEnd()) {
            QString blockError;
            if (!readDataBlock(backing, it.value(), block, token, blockError)) {
                if (error)
                    *error = blockError;
                return {};
            }
        } else if (blockNumber == 0 && !backing.inlineData.isEmpty()) {
            block = backing.inlineData;
        }
        if (within < static_cast<uint32_t>(block.size())) {
            const uint32_t available = static_cast<uint32_t>(block.size()) - within;
            const uint32_t copy = std::min(take, available);
            out.append(block.constData() + within, static_cast<qsizetype>(copy));
            if (copy < take)
                out.append(static_cast<qsizetype>(take - copy), '\0');
        } else {
            // Sparse hole or a short inline area: missing bytes read as zeros.
            out.append(static_cast<qsizetype>(take), '\0');
        }
        position += take;
        remaining -= take;
    }
    if (out.size() != static_cast<qsizetype>(length)) {
        if (error)
            *error = trFs("UBIFS file read produced an incomplete range.");
        return {};
    }
    return out;
}

std::shared_ptr<EmbeddedContentReader> makeReader(const std::shared_ptr<UbifsFileBacking> &backing)
{
    auto reader = std::make_shared<EmbeddedContentReader>();
    reader->size = backing->size;
    reader->read = [backing](uint64_t offset, uint64_t length, QString *error, const CancellationToken &token) -> QByteArray {
        try {
            return readUbifsFileRange(*backing, offset, length, error, token);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            if (error)
                *error = QString::fromUtf8(e.what());
            return {};
        }
    };
    return reader;
}

std::shared_ptr<EmbeddedContentReader> makeLogicalLebReader(const std::shared_ptr<const ByteSource> &source,
                                                            const QVector<UbifsLebRange> &ranges, uint32_t lebSize,
                                                            uint32_t lebCount, uint64_t maxReadBytes)
{
    auto reader = std::make_shared<EmbeddedContentReader>();
    reader->size = static_cast<uint64_t>(lebSize) * static_cast<uint64_t>(lebCount);
    reader->read = [source, ranges, lebSize, maxReadBytes](uint64_t offset, uint64_t length, QString *error,
                                                           const CancellationToken &token) -> QByteArray {
        if (offset > static_cast<uint64_t>(lebSize) * static_cast<uint64_t>(ranges.size()) || length > maxReadBytes) {
            if (error)
                *error = trFs("UBIFS filesystem read range is outside bounds or exceeds the read limit.");
            return {};
        }
        QByteArray out;
        out.reserve(static_cast<qsizetype>(std::min<uint64_t>(length, 8ULL * 1024 * 1024)));
        uint64_t remaining = length;
        uint64_t position = offset;
        while (remaining > 0) {
            token.throwIfCancelled();
            const uint64_t lnum = position / lebSize;
            const uint32_t within = static_cast<uint32_t>(position % lebSize);
            if (lnum >= static_cast<uint64_t>(ranges.size())) {
                if (error)
                    *error = trFs("UBIFS logical read addresses an unmapped LEB.");
                return {};
            }
            const UbifsLebRange &range = ranges[static_cast<qsizetype>(lnum)];
            if (range.length == 0 || range.length <= within) {
                if (error)
                    *error = trFs("UBIFS logical read addresses unavailable LEB bytes.");
                return {};
            }
            const uint64_t available = range.length - within;
            const uint32_t take = static_cast<uint32_t>(std::min<uint64_t>(remaining, std::min<uint64_t>(available, lebSize - within)));
            if (!source->inRange(range.offset + within, take)) {
                if (error)
                    *error = trFs("UBIFS logical read leaves the backing byte source.");
                return {};
            }
            out.append(toQByteArray(source->read(range.offset + within, take)));
            position += take;
            remaining -= take;
        }
        return out;
    };
    return reader;
}

bool safeName(const QByteArray &raw, QString &name, QString &reason)
{
    if (raw.isEmpty() || raw.size() > static_cast<qsizetype>(kUbifsMaxName)) {
        reason = trFs("empty or overlong UBIFS directory entry name");
        return false;
    }
    if (raw == "." || raw == "..") {
        reason = trFs("dot directory entry");
        return false;
    }
    for (const char c : raw) {
        if (c == '\0' || c == '/' || c == '\\') {
            reason = trFs("name contains a path separator or NUL");
            return false;
        }
    }
    name = QString::fromUtf8(raw.constData(), raw.size());
    if (name.isEmpty()) {
        reason = trFs("name is not valid UTF-8 text");
        return false;
    }
    return true;
}

EmbeddedNodeKind kindFromMode(uint32_t mode)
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

int addUbifsNode(ParseContext &ctx, int parent, EmbeddedNodeKind kind, const QString &name, const QString &path,
                 const QString &formatId, const QString &provenance, const UbifsInode &inode, uint64_t nodeSourceOffset,
                 const std::shared_ptr<EmbeddedContentReader> &reader, uint64_t originalOffset, bool derived)
{
    if (!ctx.checkCancelAndBudget(trFs("adding UBIFS entry")))
        return -1;
    if (kind != EmbeddedNodeKind::Directory && ctx.result->fileCount >= ctx.limits->maxFiles) {
        ctx.markTruncated(trFs("UBIFS filesystem file count bound (%1) reached.").arg(ctx.limits->maxFiles));
        return -1;
    }
    if (static_cast<size_t>(ctx.result->nodes.size()) >= static_cast<size_t>(ctx.limits->maxFilesystemEntries)) {
        ctx.markTruncated(trFs("UBIFS filesystem entry bound (%1) reached.").arg(ctx.limits->maxFilesystemEntries));
        return -1;
    }
    const int index = ctx.addNode(parent, kind, name, path, formatId, QString(), provenance, nodeSourceOffset, inode.size);
    if (index < 0)
        return -1;
    EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(index)];
    node.mode = inode.mode;
    node.uid = inode.uid;
    node.gid = inode.gid;
    node.mtime = inode.mtime;
    node.inode = inode.inum;
    node.nlink = inode.nlink;
    node.originalOffset = originalOffset;
    node.derived = derived;
    node.directSourceMapping = !derived;
    node.content = reader;
    node.attributes.insert(QStringLiteral("modeText"), QStringLiteral("0%1").arg(inode.mode, 7, 8, QLatin1Char('0')));
    node.attributes.insert(QStringLiteral("ubifsInode"), static_cast<double>(inode.inum));
    node.attributes.insert(QStringLiteral("ubifsCompression"), compressionName(inode.compression));
    return index;
}

std::shared_ptr<UbifsFileBacking> makeFileBacking(const SourceView &view, const UbifsInode &inode,
                                                  const QHash<uint32_t, UbifsDataBlock> &blocks,
                                                  const EmbeddedLimits &limits)
{
    auto backing = std::make_shared<UbifsFileBacking>();
    backing->source = view.source;
    backing->blocks = blocks;
    backing->inlineData = inode.inlineData;
    backing->size = inode.size;
    backing->maxReadBytes = limits.maxReadBytes;
    backing->maxFileBytes = limits.maxFileExtractBytes;
    return backing;
}

} // namespace

bool parseUbifsLebSet(ParseContext &ctx, const SourceView &view, const QVector<UbifsLebRange> &providedRanges,
                      int parent, int depth, const ProbeHit &probe)
{
    if (!view.source || !ctx.limits || !ctx.token)
        return false;
    const ByteSource &source = *view.source;
    QVector<UbifsLebRange> ranges = providedRanges;
    UbifsSuperblock sb;
    if (!ranges.isEmpty()) {
        if (!parseSuperblock(source, ranges[0].offset, ranges[0].length, sb))
            return false;
    } else {
        if (!parseSuperblock(source, 0, source.size(), sb))
            return false;
        const uint64_t usableLebs = std::min<uint64_t>(sb.lebCount, source.size() / sb.lebSize);
        if (usableLebs == 0)
            return false;
        ranges.reserve(static_cast<qsizetype>(usableLebs));
        for (uint64_t i = 0; i < usableLebs; ++i) {
            UbifsLebRange range;
            range.offset = i * sb.lebSize;
            range.length = std::min<uint64_t>(sb.lebSize, source.size() - range.offset);
            ranges.append(range);
        }
    }
    if (ranges.isEmpty())
        return false;

    const QString formatId = probe.id.isEmpty() ? QStringLiteral("filesystem.ubifs") : probe.id;
    const uint64_t totalLogical = static_cast<uint64_t>(sb.lebSize) * static_cast<uint64_t>(sb.lebCount);
    const uint64_t fsOriginal = originalOffsetFor(view, ranges[0].offset);
    const int fsNode = ctx.addNode(parent, EmbeddedNodeKind::Filesystem, trFs("UBIFS filesystem"), QStringLiteral("ubifs"),
                                   formatId, probe.description.isEmpty() ? trFs("UBIFS filesystem") : probe.description,
                                   view.provenance, ranges[0].offset, totalLogical);
    if (fsNode < 0)
        return false;
    auto fsNodeRef = [&]() -> EmbeddedNode & { return ctx.result->nodes[static_cast<size_t>(fsNode)]; };
    fsNodeRef().originalOffset = fsOriginal;
    fsNodeRef().derived = view.derived;
    fsNodeRef().directSourceMapping = !view.derived;
    fsNodeRef().content = makeLogicalLebReader(view.source, ranges, sb.lebSize, sb.lebCount, ctx.limits->maxReadBytes);
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        fsNodeRef().attributes.insert(it.key(), it.value());
    fsNodeRef().attributes.insert(QStringLiteral("ubifsKeyHash"), keyHashName(sb.keyHash));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsFlags"), static_cast<double>(sb.flags));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsMinIoSize"), static_cast<double>(sb.minIoSize));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsLebSize"), static_cast<double>(sb.lebSize));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsLebCount"), static_cast<double>(sb.lebCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsMaxLebCount"), static_cast<double>(sb.maxLebCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsFormatVersion"), static_cast<double>(sb.formatVersion));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsFanout"), static_cast<double>(sb.fanout));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsDefaultCompression"), compressionName(sb.defaultCompression));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsRoCompatVersion"), static_cast<double>(sb.roCompatVersion));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsUuid"), QString::fromLatin1(sb.uuid.toHex()));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsReadOnlyNote"),
                                  trFs("UBIFS superblock, inode, dentry and data nodes are parsed read-only; the journal is not replayed, orphan/deleted nodes are not exposed, and encrypted or authenticated content is not verified."));
    for (const QString &w : sb.warnings) {
        if (fsNodeRef().warnings.size() < 64)
            fsNodeRef().warnings.append(w);
        ctx.warn(w);
    }
    if (static_cast<uint32_t>(ranges.size()) < sb.lebCount) {
        fsNodeRef().truncated = true;
        if (ctx.result)
            ctx.result->truncated = true;
        const QString message = trFs("UBIFS declares %1 LEBs but only %2 LEB mappings are available; missing LEBs are not scanned.")
                                    .arg(sb.lebCount)
                                    .arg(ranges.size());
        fsNodeRef().warnings.append(message);
        ctx.warn(message);
    }
    int shortLebMappings = 0;
    for (uint32_t li = 0; li < std::min<uint32_t>(sb.lebCount, static_cast<uint32_t>(std::min<qsizetype>(ranges.size(), std::numeric_limits<qsizetype>::max()))); ++li) {
        if (ranges[static_cast<qsizetype>(li)].length < sb.lebSize)
            ++shortLebMappings;
    }
    if (shortLebMappings > 0) {
        fsNodeRef().truncated = true;
        if (ctx.result)
            ctx.result->truncated = true;
        const QString message = trFs("%1 UBIFS LEB mapping(s) are shorter than the declared LEB size %2 bytes; only available bytes are scanned.")
                                    .arg(shortLebMappings)
                                    .arg(sb.lebSize);
        fsNodeRef().warnings.append(message);
        ctx.warn(message);
    }

    QHash<uint64_t, UbifsInode> inodes;
    QHash<uint64_t, QHash<QByteArray, UbifsDent>> dentries;
    QHash<uint64_t, QHash<uint32_t, UbifsDataBlock>> dataBlocks;
    int scannedNodes = 0;
    int corruptNodes = 0;
    int crcFailures = 0;
    int ignoredNodes = 0;
    const uint64_t configuredScanBound = std::max<uint64_t>(4096, static_cast<uint64_t>(std::max(0, ctx.limits->maxNodes)) * 16ULL);
    const uint64_t maxScanNodes = std::min<uint64_t>(1000000ULL, configuredScanBound);
    const uint32_t scanLebs = std::min<uint32_t>(sb.lebCount, static_cast<uint32_t>(std::min<qsizetype>(ranges.size(), std::numeric_limits<qsizetype>::max())));

    auto warnOnce = [&](const QString &message) {
        if (fsNodeRef().warnings.size() < 64)
            fsNodeRef().warnings.append(message);
    };

    for (uint32_t lnum = 0; lnum < scanLebs; ++lnum) {
        if (!ctx.checkCancelAndBudget(trFs("scanning UBIFS LEBs")))
            break;
        const UbifsLebRange &range = ranges[static_cast<size_t>(lnum)];
        const uint64_t scanLimit = std::min<uint64_t>(sb.lebSize, range.length);
        if (range.length == 0 || scanLimit < kUbifsNodeHeaderSize || !source.inRange(range.offset, scanLimit))
            continue;
        uint64_t offs = 0;
        bool startedLeb = false;
        while (offs + kUbifsNodeHeaderSize <= scanLimit) {
            if (!ctx.checkCancelAndBudget(trFs("scanning UBIFS nodes")))
                break;
            if (static_cast<uint64_t>(scannedNodes) >= maxScanNodes) {
                ctx.markTruncated(trFs("UBIFS node scan bound (%1) reached.").arg(maxScanNodes));
                break;
            }
            if (!source.inRange(range.offset + offs, kUbifsNodeHeaderSize))
                break;
            const QByteArray header = toQByteArray(source.read(range.offset + offs, kUbifsNodeHeaderSize));
            const auto *h = reinterpret_cast<const uint8_t *>(header.constData());
            if (readLe32(h) != kUbifsMagic) {
                if (startedLeb) {
                    // Padding after nodes is normal; only warn for clearly non-erased truncated tails.
                    bool erasedOrZero = true;
                    const uint64_t tail = std::min<uint64_t>(scanLimit - offs, 256);
                    if (tail > 0) {
                        const QByteArray rest = toQByteArray(source.read(range.offset + offs, tail));
                        for (const char c : rest) {
                            const auto u = static_cast<uint8_t>(c);
                            if (u != 0 && u != 0xFF) {
                                erasedOrZero = false;
                                break;
                            }
                        }
                    }
                    if (!erasedOrZero) {
                        ++corruptNodes;
                        warnOnce(trFs("UBIFS node stream in LEB %1 ended unexpectedly at offset %2.").arg(lnum).arg(hexOffset(offs)));
                    }
                }
                break;
            }
            startedLeb = true;
            const uint64_t sqnum = readLe64(h + 8);
            const uint32_t nodeLen = readLe32(h + 16);
            const uint8_t type = h[20];
            if (nodeLen < kUbifsNodeHeaderSize || nodeLen > sb.lebSize || type >= kUbifsNodeTypes ||
                offs + nodeLen > scanLimit) {
                ++corruptNodes;
                warnOnce(trFs("UBIFS node header at LEB %1:%2 is invalid (type %3, length %4); scanning this LEB stopped.")
                             .arg(lnum)
                             .arg(hexOffset(offs))
                             .arg(type)
                             .arg(nodeLen));
                break;
            }
            const uint64_t aligned = (static_cast<uint64_t>(nodeLen) + 7ULL) & ~7ULL;
            const uint64_t nodeSourceOffset = range.offset + offs;
            bool advance = true;
            if (type == static_cast<uint8_t>(UbifsNodeType::Inode)) {
                bool skipPlaceholder = false;
                if (nodeLen >= 64 && nodeLen < kUbifsInodeHeaderSize) {
                    // Some mkfs.ubifs images contain a 64-byte placeholder inode node for inode 0.
                    const QByteArray prefix = toQByteArray(source.read(nodeSourceOffset, 64));
                    skipPlaceholder = prefix.size() == 64 && readLe32(reinterpret_cast<const uint8_t *>(prefix.constData()) + 24) == 0;
                }
                if (skipPlaceholder) {
                    ++ignoredNodes;
                } else if (nodeLen < kUbifsInodeHeaderSize || nodeLen > kUbifsInodeHeaderSize + kUbifsMaxNodeData) {
                    ++corruptNodes;
                    warnOnce(trFs("UBIFS inode node at LEB %1:%2 has an invalid length (%3).").arg(lnum).arg(hexOffset(offs)).arg(nodeLen));
                } else if (!ctx.consumeMetadata(nodeLen, trFs("reading UBIFS inode node"))) {
                    break;
                } else {
                    const QByteArray raw = toQByteArray(source.read(nodeSourceOffset, nodeLen));
                    if (raw.size() != static_cast<qsizetype>(nodeLen) || !nodeChecksumValid(raw)) {
                        ++crcFailures;
                        ++corruptNodes;
                        warnOnce(trFs("UBIFS inode node CRC-32 mismatch at LEB %1:%2; node skipped.").arg(lnum).arg(hexOffset(offs)));
                    } else {
                        const auto *n = reinterpret_cast<const uint8_t *>(raw.constData());
                        const uint32_t keyType = readLe32(n + 28) >> 29;
                        if (keyType != 0) {
                            ++corruptNodes;
                            warnOnce(trFs("UBIFS inode node at LEB %1:%2 has an unexpected key type.").arg(lnum).arg(hexOffset(offs)));
                        } else {
                            UbifsInode inode;
                            inode.valid = true;
                            inode.sqnum = sqnum;
                            inode.inum = readLe32(n + 24);
                            inode.size = readLe64(n + 48);
                            inode.mtime = readLe64(n + 72);
                            inode.nlink = readLe32(n + 92);
                            inode.uid = readLe32(n + 96);
                            inode.gid = readLe32(n + 100);
                            inode.mode = readLe32(n + 104);
                            inode.flags = readLe32(n + 108);
                            inode.dataLen = readLe32(n + 112);
                            inode.xattrCount = readLe32(n + 116);
                            inode.xattrSize = readLe32(n + 120);
                            inode.compression = readLe16(n + 132);
                            inode.nodeOffset = nodeSourceOffset;
                            if (inode.inum == 0 || inode.dataLen > kUbifsMaxNodeData ||
                                inode.dataLen > nodeLen - kUbifsInodeHeaderSize) {
                                ++corruptNodes;
                                warnOnce(trFs("UBIFS inode at LEB %1:%2 has invalid inode/data lengths.").arg(lnum).arg(hexOffset(offs)));
                            } else {
                                if (inode.dataLen > 0)
                                    inode.inlineData = raw.mid(kUbifsInodeHeaderSize, static_cast<qsizetype>(inode.dataLen));
                                auto it = inodes.find(inode.inum);
                                if (it == inodes.end() || !it->valid || inode.sqnum >= it->sqnum)
                                    inodes.insert(inode.inum, inode);
                            }
                        }
                    }
                }
            } else if (type == static_cast<uint8_t>(UbifsNodeType::Dent)) {
                if (nodeLen < 56 || nodeLen > 56 + kUbifsMaxName) {
                    ++corruptNodes;
                    warnOnce(trFs("UBIFS directory entry node at LEB %1:%2 has an invalid length (%3).").arg(lnum).arg(hexOffset(offs)).arg(nodeLen));
                } else if (!ctx.consumeMetadata(nodeLen, trFs("reading UBIFS directory entry"))) {
                    break;
                } else {
                    const QByteArray raw = toQByteArray(source.read(nodeSourceOffset, nodeLen));
                    if (raw.size() != static_cast<qsizetype>(nodeLen) || !nodeChecksumValid(raw)) {
                        ++crcFailures;
                        ++corruptNodes;
                        warnOnce(trFs("UBIFS directory entry CRC-32 mismatch at LEB %1:%2; node skipped.").arg(lnum).arg(hexOffset(offs)));
                    } else {
                        const auto *n = reinterpret_cast<const uint8_t *>(raw.constData());
                        const uint32_t keyType = readLe32(n + 28) >> 29;
                        const uint32_t nameLen = readLe16(n + 50);
                        if (keyType != 2 || nameLen == 0 || nameLen > kUbifsMaxName ||
                            static_cast<uint64_t>(56) + nameLen > nodeLen) {
                            ++corruptNodes;
                            warnOnce(trFs("UBIFS directory entry at LEB %1:%2 has invalid key/name fields.").arg(lnum).arg(hexOffset(offs)));
                        } else {
                            UbifsDent dent;
                            dent.sqnum = sqnum;
                            dent.parent = readLe32(n + 24);
                            dent.inum = readLe64(n + 40);
                            dent.type = n[49];
                            dent.name = raw.mid(56, static_cast<qsizetype>(nameLen));
                            dent.nodeOffset = nodeSourceOffset;
                            if (dent.parent == 0 || dent.inum == 0) {
                                ++corruptNodes;
                            } else {
                                auto &parentMap = dentries[dent.parent];
                                const auto existing = parentMap.constFind(dent.name);
                                if (existing == parentMap.constEnd() || dent.sqnum >= existing->sqnum)
                                    parentMap.insert(dent.name, dent);
                            }
                        }
                    }
                }
            } else if (type == static_cast<uint8_t>(UbifsNodeType::Data)) {
                if (nodeLen < 48 || nodeLen > 48 + kUbifsMaxNodeData) {
                    ++corruptNodes;
                    warnOnce(trFs("UBIFS data node at LEB %1:%2 has an invalid length (%3).").arg(lnum).arg(hexOffset(offs)).arg(nodeLen));
                } else {
                    const QByteArray raw = toQByteArray(source.read(nodeSourceOffset, 48));
                    const auto *n = reinterpret_cast<const uint8_t *>(raw.constData());
                    const uint32_t keyType = readLe32(n + 28) >> 29;
                    const uint32_t inum = readLe32(n + 24);
                    const uint32_t blockIndex = readLe32(n + 28) & 0x1FFFFFFFu;
                    const uint32_t declaredSize = readLe32(n + 40);
                    const uint16_t compression = readLe16(n + 44);
                    if (raw.size() != 48 || keyType != 1 || inum == 0) {
                        ++corruptNodes;
                        warnOnce(trFs("UBIFS data node header at LEB %1:%2 is malformed.").arg(lnum).arg(hexOffset(offs)));
                    } else if (declaredSize == 0 || declaredSize > kUbifsMaxNodeData || compression > 3 ||
                               blockIndex > (1u << 20)) {
                        ++corruptNodes;
                        warnOnce(trFs("UBIFS data node header at LEB %1:%2 is invalid or uses unsupported compression %3.")
                                     .arg(lnum)
                                     .arg(hexOffset(offs))
                                     .arg(compression));
                        UbifsDataBlock block;
                        block.sqnum = sqnum;
                        block.nodeOffset = nodeSourceOffset;
                        block.nodeLength = nodeLen;
                        block.blockIndex = blockIndex;
                        block.declaredSize = declaredSize;
                        block.compression = compression;
                        block.invalid = true;
                        auto &map = dataBlocks[inum];
                        const auto existing = map.constFind(blockIndex);
                        if (existing == map.constEnd() || block.sqnum >= existing->sqnum)
                            map.insert(blockIndex, block);
                    } else {
                        UbifsDataBlock block;
                        block.sqnum = sqnum;
                        block.nodeOffset = nodeSourceOffset;
                        block.nodeLength = nodeLen;
                        block.blockIndex = blockIndex;
                        block.declaredSize = declaredSize;
                        block.compression = compression;
                        auto &map = dataBlocks[inum];
                        const auto existing = map.constFind(blockIndex);
                        if (existing == map.constEnd() || block.sqnum >= existing->sqnum)
                            map.insert(blockIndex, block);
                    }
                }
            } else if (type == static_cast<uint8_t>(UbifsNodeType::Superblock)) {
                if (nodeLen != kUbifsSuperblockSize) {
                    ++corruptNodes;
                    warnOnce(trFs("UBIFS superblock node in LEB %1 has a non-standard length.").arg(lnum));
                }
            } else {
                ++ignoredNodes;
            }
            ++scannedNodes;
            if (!advance)
                break;
            offs += aligned;
            if (offs > scanLimit)
                break;
        }
    }

    QSet<uint64_t> visitedDirs;
    QHash<uint64_t, QString> firstFilePaths;
    int dirCount = 0;
    int fileCount = 0;
    int symlinkCount = 0;
    int specialCount = 0;
    int skippedEntries = 0;
    int missingInodes = 0;
    int depthTruncated = 0;
    int addedEntries = 0;
    bool stopped = false;

    const auto rootIt = inodes.constFind(1);
    if (rootIt == inodes.constEnd() || !rootIt->valid) {
        fsNodeRef().warnings.append(trFs("UBIFS root inode 1 was not found in valid scanned nodes; no files are listed."));
        fsNodeRef().attributes.insert(QStringLiteral("ubifsScannedNodes"), scannedNodes);
        fsNodeRef().attributes.insert(QStringLiteral("ubifsCorruptNodes"), corruptNodes);
        fsNodeRef().attributes.insert(QStringLiteral("ubifsCrcFailures"), crcFailures);
        ctx.warn(trFs("UBIFS filesystem at %1 has no valid root inode.").arg(hexOffset(fsOriginal)));
        return true;
    }
    const UbifsInode &rootInode = *rootIt;
    const int rootDir = addUbifsNode(ctx, fsNode, EmbeddedNodeKind::Directory, QStringLiteral("/"), QString(), formatId,
                                     trFs("UBIFS root directory"), rootInode, rootInode.nodeOffset, nullptr, fsOriginal,
                                     view.derived);
    if (rootDir < 0) {
        fsNodeRef().attributes.insert(QStringLiteral("ubifsScannedNodes"), scannedNodes);
        return true;
    }
    ++dirCount;
    visitedDirs.insert(1);

    struct PendingDir {
        uint64_t inum = 0;
        int nodeIndex = -1;
        QString path;
        int depth = 1;
    };
    QVector<PendingDir> pending;
    pending.append({1, rootDir, QString(), 1});
    while (!pending.isEmpty() && !stopped) {
        const PendingDir current = pending.takeLast();
        if (current.depth > ctx.limits->maxDirectoryDepth) {
            ++depthTruncated;
            if (ctx.result->nodes[static_cast<size_t>(current.nodeIndex)].warnings.size() < 32)
                ctx.result->nodes[static_cast<size_t>(current.nodeIndex)].warnings.append(trFs("UBIFS directory depth bound reached; subdirectories were not listed."));
            continue;
        }
        const auto childrenIt = dentries.constFind(current.inum);
        if (childrenIt == dentries.constEnd())
            continue;
        QVector<const UbifsDent *> ordered;
        ordered.reserve(childrenIt->size());
        for (auto it = childrenIt->constBegin(); it != childrenIt->constEnd(); ++it)
            ordered.append(&it.value());
        std::sort(ordered.begin(), ordered.end(), [](const UbifsDent *a, const UbifsDent *b) {
            return a->name < b->name;
        });
        for (const UbifsDent *dent : ordered) {
            if (!ctx.checkCancelAndBudget(trFs("indexing UBIFS directory entries"))) {
                stopped = true;
                break;
            }
            QString name;
            QString reason;
            if (!safeName(dent->name, name, reason)) {
                ++skippedEntries;
                warnOnce(trFs("UBIFS entry in directory inode %1 was skipped: %2.").arg(current.inum).arg(reason));
                continue;
            }
            const auto inodeIt = inodes.constFind(dent->inum);
            if (inodeIt == inodes.constEnd() || !inodeIt->valid) {
                ++missingInodes;
                warnOnce(trFs("UBIFS directory entry '%1' references missing inode %2.").arg(name).arg(dent->inum));
                continue;
            }
            const UbifsInode &inode = *inodeIt;
            const EmbeddedNodeKind kind = kindFromMode(inode.mode);
            const QString path = current.path.isEmpty() ? name : current.path + QLatin1Char('/') + name;
            const uint64_t originalOffset = originalOffsetFor(view, inode.nodeOffset);
            if (kind == EmbeddedNodeKind::Directory) {
                const int dirNode = addUbifsNode(ctx, current.nodeIndex, kind, name, path, formatId,
                                                 trFs("UBIFS directory at %1").arg(hexOffset(inode.nodeOffset)), inode,
                                                 inode.nodeOffset, nullptr, originalOffset, view.derived);
                if (dirNode < 0) {
                    stopped = true;
                    break;
                }
                ++dirCount;
                ++addedEntries;
                if (visitedDirs.contains(inode.inum)) {
                    if (ctx.result->nodes[static_cast<size_t>(dirNode)].warnings.size() < 32)
                        ctx.result->nodes[static_cast<size_t>(dirNode)].warnings.append(trFs("Repeated/cyclic UBIFS directory inode %1 was not descended again.").arg(inode.inum));
                    continue;
                }
                visitedDirs.insert(inode.inum);
                pending.append({inode.inum, dirNode, path, current.depth + 1});
                continue;
            }
            const QHash<uint32_t, UbifsDataBlock> emptyBlocks;
            const auto blocksIt = dataBlocks.constFind(inode.inum);
            const auto &blocks = blocksIt == dataBlocks.constEnd() ? emptyBlocks : blocksIt.value();
            std::shared_ptr<UbifsFileBacking> backing;
            if (kind == EmbeddedNodeKind::File || kind == EmbeddedNodeKind::Symlink) {
                backing = makeFileBacking(view, inode, blocks, *ctx.limits);
            }
            if (kind == EmbeddedNodeKind::File && firstFilePaths.contains(inode.inum)) {
                const QString linkTarget = firstFilePaths.value(inode.inum);
                const int hardNode = addUbifsNode(ctx, current.nodeIndex, EmbeddedNodeKind::Hardlink, name, path, formatId,
                                                  trFs("UBIFS hardlink at %1").arg(hexOffset(inode.nodeOffset)), inode,
                                                  inode.nodeOffset, makeReader(backing), originalOffset, view.derived);
                if (hardNode < 0) {
                    stopped = true;
                    break;
                }
                ctx.result->nodes[static_cast<size_t>(hardNode)].linkTarget = linkTarget;
                ++fileCount;
                ++addedEntries;
                continue;
            }
            if (kind == EmbeddedNodeKind::File) {
                firstFilePaths.insert(inode.inum, path);
                const int fileNode = addUbifsNode(ctx, current.nodeIndex, kind, name, path, formatId,
                                                  trFs("UBIFS file at %1").arg(hexOffset(inode.nodeOffset)), inode,
                                                  inode.nodeOffset, makeReader(backing), originalOffset, view.derived);
                if (fileNode < 0) {
                    stopped = true;
                    break;
                }
                ++fileCount;
                ++addedEntries;
                continue;
            }
            if (kind == EmbeddedNodeKind::Symlink) {
                QString target;
                if (!inode.inlineData.isEmpty() && inode.size <= static_cast<uint64_t>(inode.inlineData.size()) + 4096ULL) {
                    const QByteArray rawTarget = !inode.inlineData.isEmpty() ? inode.inlineData : QByteArray();
                    target = QString::fromUtf8(rawTarget.constData(), rawTarget.size()).left(1024);
                } else if (backing && backing->size > 0) {
                    QString readError;
                    const uint64_t want = std::min<uint64_t>(backing->size, 4096);
                    const QByteArray rawTarget = readUbifsFileRange(*backing, 0, want, &readError, *ctx.token);
                    if (readError.isEmpty())
                        target = QString::fromUtf8(rawTarget.constData(), rawTarget.size()).left(1024);
                }
                const int symlinkNode = addUbifsNode(ctx, current.nodeIndex, kind, name, path, formatId,
                                                     trFs("UBIFS symlink at %1").arg(hexOffset(inode.nodeOffset)), inode,
                                                     inode.nodeOffset, makeReader(backing), originalOffset, view.derived);
                if (symlinkNode < 0) {
                    stopped = true;
                    break;
                }
                ctx.result->nodes[static_cast<size_t>(symlinkNode)].linkTarget = target;
                ++symlinkCount;
                ++addedEntries;
                continue;
            }
            const int specialNode = addUbifsNode(ctx, current.nodeIndex, kind, name, path, formatId,
                                                 trFs("UBIFS special entry at %1").arg(hexOffset(inode.nodeOffset)), inode,
                                                 inode.nodeOffset, nullptr, originalOffset, view.derived);
            if (specialNode < 0) {
                stopped = true;
                break;
            }
            EmbeddedNode &special = ctx.result->nodes[static_cast<size_t>(specialNode)];
            if (!inode.inlineData.isEmpty()) {
                special.attributes.insert(QStringLiteral("deviceDescriptorHex"), hexBytes(inode.inlineData, 16));
                if (inode.inlineData.size() >= 4) {
                    const uint32_t encoded = readLe32(reinterpret_cast<const uint8_t *>(inode.inlineData.constData()));
                    const uint32_t major = (encoded & 0xfff00u) >> 8;
                    const uint32_t minor = (encoded & 0xffu) | ((encoded >> 12) & 0xfff00u);
                    special.attributes.insert(QStringLiteral("deviceMajor"), static_cast<double>(major));
                    special.attributes.insert(QStringLiteral("deviceMinor"), static_cast<double>(minor));
                }
            }
            ++specialCount;
            ++addedEntries;
        }
    }

    if (stopped && !ctx.result->truncated)
        ctx.markTruncated(trFs("UBIFS indexing stopped at a configured bound."));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsScannedNodes"), scannedNodes);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsCorruptNodes"), corruptNodes);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsCrcFailures"), crcFailures);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsIgnoredNodes"), ignoredNodes);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsDirectories"), static_cast<double>(dirCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsFiles"), static_cast<double>(fileCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsSymlinks"), static_cast<double>(symlinkCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsSpecialEntries"), static_cast<double>(specialCount));
    fsNodeRef().attributes.insert(QStringLiteral("ubifsSkippedEntries"), skippedEntries);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsMissingInodes"), missingInodes);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsDepthTruncated"), depthTruncated);
    fsNodeRef().attributes.insert(QStringLiteral("ubifsEntriesListed"), addedEntries);
    if (corruptNodes > 0 || crcFailures > 0 || missingInodes > 0 || depthTruncated > 0) {
        fsNodeRef().truncated = fsNodeRef().truncated || depthTruncated > 0;
        const QString summary = trFs("UBIFS structural summary: %1 corrupt node(s), %2 CRC failure(s), %3 missing inode reference(s), %4 skipped name(s), %5 depth-limited directories.")
                                    .arg(corruptNodes)
                                    .arg(crcFailures)
                                    .arg(missingInodes)
                                    .arg(skippedEntries)
                                    .arg(depthTruncated);
        ctx.warn(summary);
    }
    (void)depth;
    return true;
}

bool parseUbifs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const QVector<UbifsLebRange> noRanges;
    return parseUbifsLebSet(ctx, view, noRanges, parent, depth, probe);
}

} // namespace fs::detail
