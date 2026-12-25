#include "formats/EmbeddedInternal.h"

#include "formats/EmbeddedResearch.h"
#include "firmware/Decompress.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <array>
#include <cstring>
#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

namespace fs {
namespace {

QString trEmbedded(const char *text)
{
    return QCoreApplication::translate("EmbeddedFormats", text);
}

uint64_t crc32Bytes(Bytes data)
{
    uLong crc = crc32(0L, Z_NULL, 0);
    size_t done = 0;
    while (done < data.size()) {
        const size_t chunk = std::min<size_t>(data.size() - done, 1u << 20);
        crc = crc32(crc, data.data() + done, static_cast<uInt>(chunk));
        done += chunk;
    }
    return static_cast<uint64_t>(crc & 0xFFFFFFFFu);
}

uint32_t readBe32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

bool asciiString(Bytes b, int maxLen = 256)
{
    const int n = static_cast<int>(std::min<size_t>(b.size(), static_cast<size_t>(maxLen)));
    int i = 0;
    for (; i < n; ++i) {
        if (b[static_cast<size_t>(i)] == 0)
            break;
        if (b[static_cast<size_t>(i)] < 0x20 || b[static_cast<size_t>(i)] > 0x7E)
            return false;
    }
    return i > 0;
}

bool probeTrx(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details)
{
    if (!source.inRange(offset, 32))
        return false;
    const Bytes h = source.read(offset, 32);
    if (std::memcmp(h.data(), "HDR0", 4) != 0)
        return false;
    const uint32_t len = loadU32(h.data() + 4, Endian::Little);
    const uint32_t storedCrc = loadU32(h.data() + 8, Endian::Little);
    const uint32_t flagVersion = loadU32(h.data() + 12, Endian::Little);
    const uint32_t off0 = loadU32(h.data() + 16, Endian::Little);
    const uint32_t off1 = loadU32(h.data() + 20, Endian::Little);
    const uint32_t off2 = loadU32(h.data() + 24, Endian::Little);
    const uint32_t version = loadU32(h.data() + 28, Endian::Little);
    if (len < 32 || len > source.size() - offset)
        return false;
    if (version == 0 || version > 4)
        return false;
    const uint64_t total = len;
    const uint32_t offs[3] = {off0, off1, off2};
    uint32_t prev = 32;
    for (int i = 0; i < 3; ++i) {
        if (offs[i] == 0)
            continue;
        if (offs[i] < prev || offs[i] >= total)
            return false;
        prev = offs[i];
    }
    const Bytes body = source.read(offset + 12, total - 12);
    const uint32_t actualCrc = static_cast<uint32_t>(crc32Bytes(body));
    const bool crcOk = actualCrc == storedCrc;
    length = total;
    details.insert(QStringLiteral("version"), static_cast<int>(version));
    details.insert(QStringLiteral("flags"), static_cast<int>(flagVersion >> 16));
    details.insert(QStringLiteral("crc32Valid"), crcOk);
    QJsonArray parts;
    const uint32_t starts[3] = {off0, off1, off2};
    for (int i = 0; i < 3; ++i) {
        if (starts[i] == 0)
            continue;
        uint32_t end = total;
        for (int j = i + 1; j < 3; ++j) {
            if (starts[j] != 0) {
                end = starts[j];
                break;
            }
        }
        QJsonObject p;
        p.insert(QStringLiteral("index"), i);
        p.insert(QStringLiteral("offset"), QString::number(starts[i]));
        p.insert(QStringLiteral("length"), static_cast<double>(end - starts[i]));
        parts.append(p);
    }
    details.insert(QStringLiteral("partitions"), parts);
    evidence = crcOk ? trEmbedded("Broadcom TRX header with valid length, monotonic partition offsets and matching CRC-32 over flag/offsets/data.")
                     : trEmbedded("Broadcom TRX header with plausible length and partition offsets, but CRC-32 does not match.");
    return true;
}

bool probeAndroidBoot(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
                      const CancellationToken &token)
{
    if (!source.inRange(offset, 44))
        return false;
    const Bytes magic = source.read(offset, 8);
    if (std::memcmp(magic.data(), "ANDROID!", 8) != 0)
        return false;
    const uint64_t remaining = source.size() - offset;
    const AndroidBootInfo info = parseAndroidBootImage(source, offset, remaining, token, false);
    if (!info.ok || !info.layoutValid)
        return false;
    length = std::min<uint64_t>(info.totalSize, remaining);
    details.insert(QStringLiteral("kind"), QStringLiteral("android-boot"));
    details.insert(QStringLiteral("headerVersion"), static_cast<int>(info.headerVersion));
    details.insert(QStringLiteral("headerSize"), static_cast<int>(info.headerSize));
    details.insert(QStringLiteral("pageSize"), static_cast<int>(info.pageSize));
    details.insert(QStringLiteral("osVersionRaw"), static_cast<double>(info.osVersionRaw));
    details.insert(QStringLiteral("osVersion"), info.osVersion);
    details.insert(QStringLiteral("securityPatchLevel"), info.securityPatchLevel);
    details.insert(QStringLiteral("name"), info.name);
    details.insert(QStringLiteral("cmdline"), info.cmdline);
    details.insert(QStringLiteral("storedIdHex"), info.storedIdHex);
    details.insert(QStringLiteral("totalSize"), static_cast<double>(info.totalSize));
    details.insert(QStringLiteral("truncated"), info.truncated);
    QJsonArray components;
    for (const AndroidBootComponent &c : info.components) {
        components.append(QJsonObject{{QStringLiteral("key"), c.key},
                                      {QStringLiteral("offset"), static_cast<double>(c.offset)},
                                      {QStringLiteral("relativeOffset"), static_cast<double>(c.relativeOffset)},
                                      {QStringLiteral("size"), static_cast<double>(c.size)},
                                      {QStringLiteral("inBounds"), c.inBounds}});
    }
    details.insert(QStringLiteral("components"), components);
    evidence = info.truncated
                   ? trEmbedded("Android boot image v%1 header, page alignment and component table are structurally consistent, but declared components extend beyond available bytes.")
                         .arg(info.headerVersion)
                   : trEmbedded("Android boot image v%1 header, page alignment, component table and command line metadata validated within bounds.")
                         .arg(info.headerVersion);
    return true;
}

bool probeAndroidSparse(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
                        const CancellationToken &token)
{
    if (!source.inRange(offset, 28))
        return false;
    const Bytes magic = source.read(offset, 4);
    if (loadU32(magic.data(), Endian::Little) != 0xED26FF3Au)
        return false;
    const uint64_t remaining = source.size() - offset;
    const AndroidSparseInfo info = parseAndroidSparseImage(source, offset, remaining, token, 4096);
    if (!info.ok || !info.layoutValid)
        return false;
    length = std::min<uint64_t>(info.totalSize, remaining);
    details.insert(QStringLiteral("kind"), QStringLiteral("android-sparse"));
    details.insert(QStringLiteral("majorVersion"), static_cast<int>(info.majorVersion));
    details.insert(QStringLiteral("minorVersion"), static_cast<int>(info.minorVersion));
    details.insert(QStringLiteral("fileHeaderSize"), static_cast<int>(info.fileHeaderSize));
    details.insert(QStringLiteral("chunkHeaderSize"), static_cast<int>(info.chunkHeaderSize));
    details.insert(QStringLiteral("blockSize"), static_cast<double>(info.blockSize));
    details.insert(QStringLiteral("totalBlocks"), static_cast<double>(info.totalBlocks));
    details.insert(QStringLiteral("totalChunks"), static_cast<double>(info.totalChunks));
    details.insert(QStringLiteral("expandedSize"), static_cast<double>(info.expandedSize));
    details.insert(QStringLiteral("imageChecksum"), QStringLiteral("0x%1").arg(info.imageChecksum, 8, 16, QLatin1Char('0')));
    details.insert(QStringLiteral("imageChecksumPresent"), info.imageChecksumPresent);
    details.insert(QStringLiteral("truncated"), info.truncated);
    QVariantMap counts;
    for (auto it = info.chunkTypeCounts.constBegin(); it != info.chunkTypeCounts.constEnd(); ++it)
        counts.insert(it.key(), it.value());
    details.insert(QStringLiteral("chunkTypeCounts"), counts);
    evidence = info.truncated
                   ? trEmbedded("Android sparse image header and parsed chunk headers are structurally consistent, but the image is truncated or chunk parsing was capped.")
                   : trEmbedded("Android sparse image header and %1 bounded chunks validated (block size %2; expanded size %3 bytes); no expansion was performed by probing.")
                         .arg(info.chunks.size())
                         .arg(info.blockSize)
                         .arg(info.expandedSize);
    return true;
}

bool probeUImage(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
                 QString &errorOut)
{
    if (!source.inRange(offset, 64))
        return false;
    const Bytes h = source.read(offset, 64);
    if (readBe32(h.data()) != 0x27051956u)
        return false;
    const uint32_t storedHcrc = readBe32(h.data() + 4);
    const uint32_t timestamp = readBe32(h.data() + 8);
    const uint32_t size = readBe32(h.data() + 12);
    const uint32_t loadAddr = readBe32(h.data() + 16);
    const uint32_t entry = readBe32(h.data() + 20);
    const uint32_t dcrc = readBe32(h.data() + 24);
    const uint8_t os = h[28];
    const uint8_t arch = h[29];
    const uint8_t type = h[30];
    const uint8_t comp = h[31];
    const uint64_t total = 64ULL + size;
    if (!source.inRange(offset, total) || size < 1)
        return false;
    // Header CRC covers the 64-byte header with the header CRC field zeroed.
    QByteArray copy = toQByteArray(h);
    copy[4] = 0;
    copy[5] = 0;
    copy[6] = 0;
    copy[7] = 0;
    const uint32_t actualHcrc = static_cast<uint32_t>(crc32Bytes(Bytes(reinterpret_cast<const uint8_t *>(copy.constData()), static_cast<size_t>(copy.size()))));
    const bool hcrcOk = actualHcrc == storedHcrc;
    if (!hcrcOk) {
        errorOut = trEmbedded("uImage header CRC mismatch; rejected as malformed rather than trusted.");
        return false;
    }
    bool dcrcOk = true;
    bool dcrcChecked = false;
    if (dcrc != 0 && size <= 16ULL * 1024 * 1024) {
        dcrcChecked = true;
        const Bytes data = source.read(offset + 64, size);
        dcrcOk = static_cast<uint32_t>(crc32Bytes(data)) == dcrc;
    } else if (dcrc != 0) {
        // Large payload: still check data CRC by bounded streaming chunks.
        dcrcChecked = true;
        uLong crc = crc32(0L, Z_NULL, 0);
        uint64_t done = 0;
        while (done < size) {
            const uint64_t take = std::min<uint64_t>(size - done, 1ULL << 20);
            const Bytes chunk = source.read(offset + 64 + done, take);
            crc = crc32(crc, chunk.data(), static_cast<uInt>(chunk.size()));
            done += take;
        }
        dcrcOk = static_cast<uint32_t>(crc & 0xFFFFFFFFu) == dcrc;
    }
    length = total;
    QByteArray nameBytes = toQByteArray(h).mid(32, 32);
    const int zero = nameBytes.indexOf('\0');
    if (zero >= 0)
        nameBytes.truncate(zero);
    details.insert(QStringLiteral("name"), QString::fromLatin1(nameBytes));
    details.insert(QStringLiteral("timestamp"), static_cast<double>(timestamp));
    details.insert(QStringLiteral("dataSize"), static_cast<double>(size));
    details.insert(QStringLiteral("loadAddress"), QStringLiteral("0x%1").arg(loadAddr, 0, 16));
    details.insert(QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(entry, 0, 16));
    details.insert(QStringLiteral("os"), static_cast<int>(os));
    details.insert(QStringLiteral("arch"), static_cast<int>(arch));
    details.insert(QStringLiteral("imageType"), static_cast<int>(type));
    details.insert(QStringLiteral("compression"), static_cast<int>(comp));
    details.insert(QStringLiteral("headerCrcValid"), hcrcOk);
    details.insert(QStringLiteral("dataCrcChecked"), dcrcChecked);
    details.insert(QStringLiteral("dataCrcValid"), dcrcOk);
    if (!dcrcOk) {
        errorOut = trEmbedded("uImage header is valid but payload CRC-32 does not match; report as malformed payload.");
    }
    evidence = trEmbedded("uImage magic, valid header CRC and in-bounds declared payload size%1.")
                   .arg(dcrcChecked ? (dcrcOk ? trEmbedded("; payload CRC-32 matches") : trEmbedded("; payload CRC-32 mismatches")) : QString());
    return true;
}

bool probeIntelIfd(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
                   const CancellationToken &token)
{
    const uint64_t remaining = offset < source.size() ? source.size() - offset : 0;
    if (remaining < 0x30)
        return false;
    bool sigFound = false;
    for (uint64_t rel : {uint64_t(0x10), uint64_t(0x20)}) {
        if (rel + 16 > remaining)
            continue;
        const Bytes b = source.read(offset + rel, 4);
        if (b.size() == 4 && loadU32(b.data(), Endian::Little) == 0x0FF0A55Au) {
            sigFound = true;
            break;
        }
    }
    if (!sigFound)
        return false;
    const IntelDescriptorInfo info = parseIntelDescriptor(source, offset, remaining, token);
    if (!info.ok)
        return false;
    length = remaining;
    details.insert(QStringLiteral("flmap0"), QStringLiteral("0x%1").arg(info.flmap0, 8, 16, QLatin1Char('0')));
    details.insert(QStringLiteral("flmap1"), QStringLiteral("0x%1").arg(info.flmap1, 8, 16, QLatin1Char('0')));
    details.insert(QStringLiteral("flmap2"), QStringLiteral("0x%1").arg(info.flmap2, 8, 16, QLatin1Char('0')));
    details.insert(QStringLiteral("flcomp"), QStringLiteral("0x%1").arg(info.flcomp, 8, 16, QLatin1Char('0')));
    int used = 0;
    for (const IntelFlashRegion &r : info.regions)
        if (r.used)
            ++used;
    details.insert(QStringLiteral("regionCount"), used);
    details.insert(QStringLiteral("signatureOffset"), QStringLiteral("0x%1").arg(info.signatureOffset, 0, 16));
    evidence = trEmbedded("Intel flash descriptor signature and FLMAP-derived component/region tables are structurally valid; %1 FLREG entries are used.").arg(used);
    return true;
}

bool probeCbfs(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
               const EmbeddedLimits &limits, const CancellationToken &token)
{
    const uint64_t remaining = offset < source.size() ? source.size() - offset : 0;
    if (remaining < 32)
        return false;
    // Cheap bounded check for the master header magic before invoking the full walker.
    const uint64_t quick = std::min<uint64_t>(remaining, 64 * 1024);
    const QByteArray head = toQByteArray(source.read(offset, quick));
    if (!head.contains("ORBC"))
        return false;
    CbfsInfo info = parseCbfs(source, offset, remaining, limits, token);
    if (!info.ok)
        return false;
    length = info.romSize > 0 && info.romSize <= remaining ? info.romSize : remaining;
    details.insert(QStringLiteral("version"), info.versionNumber);
    details.insert(QStringLiteral("architecture"), info.architectureName);
    details.insert(QStringLiteral("alignment"), info.alignment);
    details.insert(QStringLiteral("fileCount"), info.files.size());
    details.insert(QStringLiteral("romSize"), static_cast<double>(info.romSize));
    details.insert(QStringLiteral("masterHeaderOffset"), static_cast<double>(info.masterHeaderOffset - offset));
    evidence = trEmbedded("coreboot CBFS master header and %1 aligned LARCHIVE file entr%2 validated within bounds.")
                   .arg(info.files.size())
                   .arg(info.files.size() == 1 ? QStringLiteral("y") : QStringLiteral("ies"));
    return true;
}

bool probePartitionTable(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
                         EmbeddedFormat &formatOut, Confidence &confidenceOut, const CancellationToken &token)
{
    const uint64_t remaining = offset < source.size() ? source.size() - offset : 0;
    if (remaining < 512)
        return false;
    const Bytes sig = source.read(offset + 510, 2);
    if (sig.size() < 2 || sig[0] != 0x55 || sig[1] != 0xAA)
        return false;
    const PartitionTableInfo info = parsePartitionTable(source, offset, remaining, token);
    if (!info.ok)
        return false;
    formatOut = info.scheme == QStringLiteral("gpt") ? EmbeddedFormat::GptPartitionTable : EmbeddedFormat::MbrPartitionTable;
    length = remaining;
    details.insert(QStringLiteral("scheme"), info.scheme);
    details.insert(QStringLiteral("sectorSize"), info.sectorSize);
    details.insert(QStringLiteral("partitionCount"), info.partitions.size());
    if (info.scheme == QStringLiteral("gpt")) {
        details.insert(QStringLiteral("headerCrcValid"), info.headerCrcValid);
        details.insert(QStringLiteral("entryArrayCrcValid"), info.entryArrayCrcValid);
        details.insert(QStringLiteral("entryArrayCrcChecked"), info.entryArrayCrcChecked);
        details.insert(QStringLiteral("diskGuid"), info.diskGuid);
        confidenceOut = (info.headerCrcValid && (!info.entryArrayCrcChecked || info.entryArrayCrcValid)) ? Confidence::Confirmed : Confidence::Probable;
        evidence = info.headerCrcValid
                       ? trEmbedded("Protective MBR and GPT header with validated CRC structure; %1 partition entr%2 decoded.")
                             .arg(info.partitions.size())
                             .arg(info.partitions.size() == 1 ? QStringLiteral("y") : QStringLiteral("ies"))
                       : trEmbedded("GPT structure is present but its header/entry CRC did not validate; reported as probable only.");
    } else {
        details.insert(QStringLiteral("mbrDiskSignature"), QStringLiteral("0x%1").arg(info.mbrDiskSignature, 8, 16, QLatin1Char('0')));
        confidenceOut = Confidence::Probable;
        evidence = trEmbedded("MBR boot signature with %1 plausible primary partition entr%2; extended chains are not followed.")
                       .arg(info.partitions.size())
                       .arg(info.partitions.size() == 1 ? QStringLiteral("y") : QStringLiteral("ies"));
    }
    return true;
}

bool probeSquashFs(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details)
{
    if (!source.inRange(offset, 96))
        return false;
    const Bytes h = source.read(offset, 96);
    Endian e = Endian::Little;
    if (std::memcmp(h.data(), "hsqs", 4) == 0)
        e = Endian::Little;
    else if (std::memcmp(h.data(), "sqsh", 4) == 0)
        e = Endian::Big;
    else
        return false;
    const uint32_t inodes = loadU32(h.data() + 4, e);
    const uint32_t mkfsTime = loadU32(h.data() + 8, e);
    const uint32_t blockSize = loadU32(h.data() + 12, e);
    const uint32_t fragments = loadU32(h.data() + 16, e);
    const uint16_t compression = loadU16(h.data() + 20, e);
    const uint16_t blockLog = loadU16(h.data() + 22, e);
    const uint16_t flags = loadU16(h.data() + 24, e);
    const uint16_t noIds = loadU16(h.data() + 26, e);
    const uint16_t major = loadU16(h.data() + 28, e);
    const uint16_t minor = loadU16(h.data() + 30, e);
    const uint64_t rootInode = loadU64(h.data() + 32, e);
    const uint64_t bytesUsed = loadU64(h.data() + 40, e);
    const uint64_t idTable = loadU64(h.data() + 48, e);
    const uint64_t xattrTable = loadU64(h.data() + 56, e);
    const uint64_t inodeTable = loadU64(h.data() + 64, e);
    const uint64_t directoryTable = loadU64(h.data() + 72, e);
    const uint64_t fragmentTable = loadU64(h.data() + 80, e);
    const uint64_t lookupTable = loadU64(h.data() + 88, e);
    if (major != 4 || minor != 0)
        return false;
    if (blockSize < 4096 || blockSize > 1024 * 1024 || (blockSize & (blockSize - 1)) != 0 || blockLog > 20 || (1u << blockLog) != blockSize)
        return false;
    if (inodes == 0 || bytesUsed < 96 || bytesUsed > source.size() - offset)
        return false;
    if (inodeTable < 96 || inodeTable >= bytesUsed || directoryTable < 96 || directoryTable >= bytesUsed)
        return false;
    if (compression < 1 || compression > 6)
        return false;
    if (rootInode == 0)
        return false;
    constexpr uint64_t kInvalidBlk = 0xFFFFFFFFFFFFFFFFULL;
    auto validOptionalTable = [&](uint64_t t) { return t == kInvalidBlk || t == 0 || (t >= 96 && t < bytesUsed); };
    if (!validOptionalTable(idTable) || !validOptionalTable(fragmentTable) || !validOptionalTable(xattrTable) ||
        !validOptionalTable(lookupTable))
        return false;
    length = bytesUsed;
    static const char *compNames[] = {"", "gzip", "lzma", "lzo", "xz", "lz4", "zstd"};
    const QString compName = compression <= 6 ? QString::fromLatin1(compNames[compression]) : QStringLiteral("unknown");
    details.insert(QStringLiteral("endian"), e == Endian::Little ? QStringLiteral("little") : QStringLiteral("big"));
    details.insert(QStringLiteral("inodeCount"), static_cast<int>(inodes));
    details.insert(QStringLiteral("blockSize"), static_cast<int>(blockSize));
    details.insert(QStringLiteral("fragmentCount"), static_cast<int>(fragments));
    details.insert(QStringLiteral("compression"), compName);
    details.insert(QStringLiteral("compressionId"), static_cast<int>(compression));
    details.insert(QStringLiteral("flags"), static_cast<int>(flags));
    details.insert(QStringLiteral("idCount"), static_cast<int>(noIds));
    details.insert(QStringLiteral("mkfsTime"), static_cast<double>(mkfsTime));
    details.insert(QStringLiteral("bytesUsed"), static_cast<double>(bytesUsed));
    details.insert(QStringLiteral("rootInodeRef"), QString::number(rootInode));
    details.insert(QStringLiteral("idTableStart"), QString::number(idTable));
    details.insert(QStringLiteral("inodeTableStart"), QString::number(inodeTable));
    details.insert(QStringLiteral("directoryTableStart"), QString::number(directoryTable));
    details.insert(QStringLiteral("fragmentTableStart"), QString::number(fragmentTable));
    details.insert(QStringLiteral("lookupTableStart"), QString::number(lookupTable));
    evidence = trEmbedded("SquashFS 4.0 %1-endian superblock with consistent block size/log, compression id, table bounds and %2 inode(s).")
                   .arg(e == Endian::Little ? trEmbedded("little") : trEmbedded("big"))
                   .arg(inodes);
    return true;
}

bool probeCramFs(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details)
{
    if (!source.inRange(offset, 76))
        return false;
    const Bytes h = source.read(offset, 76);
    const uint32_t leMagic = loadU32(h.data(), Endian::Little);
    const uint32_t beMagic = loadU32(h.data(), Endian::Big);
    Endian e = Endian::Little;
    if (leMagic == 0x28cd3d45u)
        e = Endian::Little;
    else if (beMagic == 0x28cd3d45u)
        e = Endian::Big;
    else
        return false;
    const uint32_t size = loadU32(h.data() + 4, e);
    const uint32_t flags = loadU32(h.data() + 8, e);
    if (size < 76 || size > source.size() - offset)
        return false;
    if (std::memcmp(h.data() + 16, "Compressed ROMFS", 16) != 0)
        return false;
    const uint32_t crc = loadU32(h.data() + 32, e);
    const uint32_t editions = loadU32(h.data() + 36, e);
    const uint32_t blocks = loadU32(h.data() + 40, e);
    const uint32_t files = loadU32(h.data() + 44, e);
    if (files == 0 || blocks > size)
        return false;
    length = size;
    details.insert(QStringLiteral("endian"), e == Endian::Little ? QStringLiteral("little") : QStringLiteral("big"));
    details.insert(QStringLiteral("files"), static_cast<int>(files));
    details.insert(QStringLiteral("blocks"), static_cast<int>(blocks));
    details.insert(QStringLiteral("flags"), static_cast<int>(flags));
    details.insert(QStringLiteral("fsidCrc"), QString::number(crc));
    details.insert(QStringLiteral("fsidEditions"), static_cast<double>(editions));
    evidence = trEmbedded("CramFS superblock magic, \"Compressed ROMFS\" signature, bounded size and nonzero file count.");
    return true;
}

bool probeExt(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details)
{
    if (!source.inRange(offset + 1024, 1024))
        return false;
    const Bytes h = source.read(offset + 1024, 1024);
    if (loadU16(h.data() + 56, Endian::Little) != 0xEF53u)
        return false;
    const uint32_t inodes = loadU32(h.data(), Endian::Little);
    const uint32_t blocks = loadU32(h.data() + 4, Endian::Little);
    const uint32_t logBlock = loadU32(h.data() + 24, Endian::Little);
    const uint32_t blocksPerGroup = loadU32(h.data() + 32, Endian::Little);
    const uint32_t inodesPerGroup = loadU32(h.data() + 40, Endian::Little);
    const uint16_t magic = loadU16(h.data() + 56, Endian::Little);
    const uint32_t rev = loadU32(h.data() + 76, Endian::Little);
    const uint16_t inodeSize = loadU16(h.data() + 88, Endian::Little);
    const uint32_t compat = loadU32(h.data() + 92, Endian::Little);
    const uint32_t incompat = loadU32(h.data() + 96, Endian::Little);
    (void)magic;
    if (logBlock > 6)
        return false;
    const uint64_t blockSize = 1024ULL << logBlock;
    if (inodes == 0 || blocks == 0 || blocksPerGroup == 0 || inodesPerGroup == 0)
        return false;
    const uint16_t effectiveInode = rev == 0 ? 128 : inodeSize;
    if (effectiveInode < 128 || effectiveInode > blockSize || (effectiveInode & (effectiveInode - 1)) != 0)
        return false;
    uint64_t total = static_cast<uint64_t>(blocks) * blockSize;
    if (total == 0)
        return false;
    length = std::min<uint64_t>(total, source.size() - offset);
    if (source.size() - offset < total)
        length = source.size() - offset; // truncated images remain cataloged with warning
    QString fsType = QStringLiteral("ext2");
    if (compat & 0x4u)
        fsType = QStringLiteral("ext3");
    if (incompat & 0x40u || compat & 0x8u)
        fsType = QStringLiteral("ext4");
    details.insert(QStringLiteral("blockSize"), static_cast<double>(blockSize));
    details.insert(QStringLiteral("blockCount"), static_cast<double>(blocks));
    details.insert(QStringLiteral("inodeCount"), static_cast<int>(inodes));
    details.insert(QStringLiteral("inodeSize"), static_cast<int>(effectiveInode));
    details.insert(QStringLiteral("revision"), static_cast<int>(rev));
    details.insert(QStringLiteral("featureCompat"), QStringLiteral("0x%1").arg(compat, 0, 16));
    details.insert(QStringLiteral("featureIncompat"), QStringLiteral("0x%1").arg(incompat, 0, 16));
    details.insert(QStringLiteral("extType"), fsType);
    details.insert(QStringLiteral("truncatedContainer"), source.size() - offset < total);
    evidence = trEmbedded("ext-family superblock at +1024 with 0xEF53 magic, consistent block/inode geometry and bounded size.");
    return true;
}

bool parseCpioHeaderFields(Bytes h, const QString &expectedMagic, uint64_t offset, QString &nameOut, uint64_t &fileSizeOut,
                           uint32_t &modeOut, uint32_t &inodeOut, uint64_t &headerAndNameLengthOut)
{
    if (h.size() < 110)
        return false;
    if (QString::fromLatin1(reinterpret_cast<const char *>(h.data()), 6) != expectedMagic)
        return false;
    auto field = [&](int index) -> std::optional<uint64_t> {
        const char *start = reinterpret_cast<const char *>(h.data()) + 6 + index * 8;
        uint64_t value = 0;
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
    const auto ino = field(0);
    const auto mode = field(1);
    const auto uid = field(2);
    const auto gid = field(3);
    const auto nlink = field(4);
    const auto mtime = field(5);
    const auto filesize = field(6);
    const auto namesize = field(11);
    const auto check = field(12);
    (void)ino;
    (void)uid;
    (void)gid;
    (void)nlink;
    (void)mtime;
    (void)check;
    if (!mode || !filesize || !namesize || *namesize < 1 || *namesize > 4096)
        return false;
    if (*filesize > (1ULL << 42))
        return false;
    const uint64_t nameLen = *namesize;
    const uint64_t headerLen = 110 + ((nameLen + 3) & ~3ULL);
    if (!checkedAdd(offset, headerLen, offset))
        return false;
    if (!checkedRange(offset, headerLen, offset + headerLen))
        return false;
    if (headerLen > 1024 * 1024)
        return false;
    fileSizeOut = *filesize;
    modeOut = static_cast<uint32_t>(*mode);
    inodeOut = static_cast<uint32_t>(*ino);
    headerAndNameLengthOut = headerLen;
    return true;
}

struct CpioProbe {
    bool valid = false;
    bool sawTrailer = false;
    uint64_t consumed = 0;
    int entries = 0;
    bool crc = false;
    QString name;
};

CpioProbe probeCpioRecords(const ByteSource &source, uint64_t offset, uint64_t maxAvailable, int maxEntries, const CancellationToken &token)
{
    CpioProbe result;
    uint64_t rel = 0;
    while (result.entries < maxEntries && rel + 110 <= maxAvailable) {
        token.throwIfCancelled();
        const Bytes h = source.read(offset + rel, std::min<uint64_t>(110, maxAvailable - rel));
        QString magic;
        bool crc = false;
        if (h.size() >= 6 && std::memcmp(h.data(), "070701", 6) == 0) {
            magic = QStringLiteral("070701");
        } else if (h.size() >= 6 && std::memcmp(h.data(), "070702", 6) == 0) {
            magic = QStringLiteral("070702");
            crc = true;
        } else {
            break;
        }
        // Parse using a local bounded buffer containing header + name.
        auto hexField = [&](int index) -> std::optional<uint64_t> {
            const char *start = reinterpret_cast<const char *>(h.data()) + 6 + index * 8;
            uint64_t value = 0;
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
        const auto namesize = hexField(11);
        const auto filesize = hexField(6);
        const auto mode = hexField(1);
        if (!namesize || !filesize || !mode || *namesize < 1 || *namesize > 4096 || *filesize > (1ULL << 40))
            break;
        const uint64_t dataAndPad = (*filesize + 3) & ~3ULL;
        // In CPIO newc, padding aligns the total of the 110-byte header plus the name field to
        // a 4-byte boundary from the start of the record (header+name, not name alone).
        uint64_t headerAndName = 0;
        uint64_t recordLen = 0;
        if (!checkedAdd(110, *namesize, headerAndName) || !checkedAdd(headerAndName, 3, headerAndName) ||
            !checkedAdd(headerAndName & ~3ULL, dataAndPad, recordLen))
            break;
        if (recordLen > maxAvailable - rel)
            break;
        const Bytes nameBytes = source.read(offset + rel + 110, static_cast<uint64_t>(*namesize));
        if (nameBytes.empty() || nameBytes.back() != 0)
            break;
        QString name = QString::fromUtf8(reinterpret_cast<const char *>(nameBytes.data()), static_cast<qsizetype>(nameBytes.size() - 1));
        if (name.isEmpty() || name.size() > 4096)
            break;
        if (result.entries == 0)
            result.name = name.left(120);
        result.crc = crc;
        result.entries++;
        rel += recordLen;
        if (name == QStringLiteral("TRAILER!!!")) {
            result.sawTrailer = true;
            break;
        }
    }
    result.consumed = rel;
    result.valid = result.entries > 0;
    return result;
}

bool probeCpio(const ByteSource &source, uint64_t offset, uint64_t maxLength, uint64_t &length, QString &evidence,
               QVariantMap &details, bool &crcOut, const CancellationToken &token)
{
    const CpioProbe p = probeCpioRecords(source, offset, maxLength, 8, token);
    if (!p.valid)
        return false;
    crcOut = p.crc;
    length = p.sawTrailer ? p.consumed : maxLength;
    details.insert(QStringLiteral("entriesSampled"), p.entries);
    details.insert(QStringLiteral("trailerSeen"), p.sawTrailer);
    details.insert(QStringLiteral("firstName"), p.name);
    details.insert(QStringLiteral("variant"), p.crc ? QStringLiteral("crc") : QStringLiteral("newc"));
    evidence = p.sawTrailer
                   ? trEmbedded("CPIO archive with valid ASCII header fields, NUL-terminated names, 4-byte alignment and TRAILER!!! marker.")
                   : trEmbedded("CPIO header has valid magic, field bounds and name/alignment, but no trailer was found within the bounded probe.");
    return true;
}

bool probeFdt(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details,
              bool &isFit, const CancellationToken &token)
{
    if (!source.inRange(offset, 40))
        return false;
    const Bytes h = source.read(offset, 40);
    if (readBe32(h.data()) != 0xd00dfeedu)
        return false;
    const uint32_t totalsize = readBe32(h.data() + 4);
    const uint32_t offStruct = readBe32(h.data() + 8);
    const uint32_t offStrings = readBe32(h.data() + 12);
    const uint32_t offRsv = readBe32(h.data() + 16);
    const uint32_t version = readBe32(h.data() + 20);
    const uint32_t lastCompat = readBe32(h.data() + 24);
    const uint32_t sizeStrings = readBe32(h.data() + 32);
    const uint32_t sizeStruct = readBe32(h.data() + 36);
    if (totalsize < 40 || totalsize > source.size() - offset || totalsize > 256ULL * 1024 * 1024)
        return false;
    if (version < 16 || lastCompat > version || version > 17)
        return false;
    if (offStruct < 40 || offStruct >= totalsize || offStrings >= totalsize || offRsv >= totalsize)
        return false;
    if (uint64_t(offStruct) + sizeStruct > totalsize || uint64_t(offStrings) + sizeStrings > totalsize)
        return false;
    // Probe root structure token and END token bounds.
    if (sizeStruct < 16)
        return false;
    const Bytes s0 = source.read(offset + offStruct, std::min<uint32_t>(sizeStruct, 16));
    if (s0.size() < 12 || readBe32(s0.data()) != 1u)
        return false;
    uint32_t rootNameLen = 0;
    while (4 + rootNameLen < s0.size() && s0[4 + rootNameLen] != 0)
        ++rootNameLen;
    if (4 + rootNameLen >= s0.size())
        return false;
    const uint64_t firstNext = (offStruct + 4 + rootNameLen + 1 + 3) & ~3ULL;
    if (firstNext > uint64_t(offStruct) + sizeStruct)
        return false;
    const Bytes sEnd = source.read(offset + offStruct + sizeStruct - 4, 4);
    if (sEnd.size() < 4 || readBe32(sEnd.data()) != 9u)
        return false;
    // Scan nodes/properties lightly to distinguish FIT.
    isFit = false;
    uint32_t pos = static_cast<uint32_t>(firstNext);
    const uint64_t structEnd = uint64_t(offStruct) + sizeStruct;
    int tokens = 0;
    QStringList path;
    path.append(QString()); // Root node header was consumed before the loop.
    QString model;
    QString compatible;
    int nodeCount = 1; // root node header was consumed before the loop
    int propCount = 0;
    while (pos + 4 <= structEnd && tokens < 20000) {
        token.throwIfCancelled();
        const Bytes tok = source.read(offset + pos, std::min<uint32_t>(4, static_cast<uint32_t>(structEnd - pos)));
        if (tok.size() < 4)
            break;
        const uint32_t t = readBe32(tok.data());
        pos += 4;
        if (t == 1) { // BEGIN_NODE
            const uint32_t maxRead = static_cast<uint32_t>(std::min<uint64_t>(structEnd - pos, 256));
            const Bytes nameB = source.read(offset + pos, maxRead);
            const int nul = nameB.empty() ? -1 : [&]() {
                for (size_t i = 0; i < nameB.size(); ++i)
                    if (nameB[i] == 0)
                        return static_cast<int>(i);
                return -1;
            }();
            if (nul < 0)
                return false;
            const QString name = QString::fromLatin1(reinterpret_cast<const char *>(nameB.data()), nul).left(160);
            path.append(name);
            pos = static_cast<uint32_t>((uint64_t(pos) + static_cast<uint64_t>(nul) + 1 + 3) & ~3ULL);
            if (pos > structEnd)
                return false;
            ++nodeCount;
        } else if (t == 2) { // END_NODE
            if (path.isEmpty())
                return false;
            path.removeLast();
            ++tokens;
        } else if (t == 3) { // PROP
            if (pos + 8 > structEnd)
                return false;
            const Bytes ph = source.read(offset + pos, 8);
            const uint32_t len = readBe32(ph.data());
            const uint32_t nameOff = readBe32(ph.data() + 4);
            pos += 8;
            if (len > totalsize || pos + ((len + 3) & ~3u) > structEnd)
                return false;
            if (nameOff >= sizeStrings)
                return false;
            const uint32_t nameRead = std::min<uint32_t>(sizeStrings - nameOff, 128);
            const Bytes nb = source.read(offset + offStrings + nameOff, nameRead);
            int nul = -1;
            for (size_t i = 0; i < nb.size(); ++i) {
                if (nb[i] == 0) {
                    nul = static_cast<int>(i);
                    break;
                }
            }
            if (nul <= 0)
                return false;
            const QString propName = QString::fromLatin1(reinterpret_cast<const char *>(nb.data()), nul);
            if (propName == QStringLiteral("model") && len > 0 && len <= 128) {
                const Bytes val = source.read(offset + pos, len);
                model = QString::fromUtf8(reinterpret_cast<const char *>(val.data()), static_cast<qsizetype>(val.size())).trimmed();
            } else if (propName == QStringLiteral("compatible") && len > 0 && len <= 256) {
                const Bytes val = source.read(offset + pos, len);
                compatible = QString::fromUtf8(reinterpret_cast<const char *>(val.data()), static_cast<qsizetype>(val.size())).trimmed();
            } else if (path.size() >= 2 && path[path.size() - 2] == QStringLiteral("images") && propName == QStringLiteral("type")) {
                isFit = true;
            }
            ++propCount;
            pos = static_cast<uint32_t>((static_cast<uint64_t>(pos) + len + 3) & ~3ULL);
            if (pos > structEnd)
                return false;
        } else if (t == 4) { // NOP
            // no payload
        } else if (t == 9) { // END
            break;
        } else {
            return false;
        }
        ++tokens;
    }
    if (nodeCount == 0)
        return false;
    length = totalsize;
    details.insert(QStringLiteral("version"), static_cast<int>(version));
    details.insert(QStringLiteral("lastCompatibleVersion"), static_cast<int>(lastCompat));
    details.insert(QStringLiteral("bootCpuid"), static_cast<int>(readBe32(h.data() + 28)));
    details.insert(QStringLiteral("totalSize"), static_cast<double>(totalsize));
    details.insert(QStringLiteral("structureOffset"), static_cast<int>(offStruct));
    details.insert(QStringLiteral("structureSize"), static_cast<int>(sizeStruct));
    details.insert(QStringLiteral("stringsOffset"), static_cast<int>(offStrings));
    details.insert(QStringLiteral("stringsSize"), static_cast<int>(sizeStrings));
    details.insert(QStringLiteral("nodeCountProbed"), nodeCount);
    details.insert(QStringLiteral("propertyCountProbed"), propCount);
    details.insert(QStringLiteral("model"), model);
    details.insert(QStringLiteral("compatible"), compatible);
    details.insert(QStringLiteral("fitImage"), isFit);
    evidence = isFit
                   ? trEmbedded("FDT blob with valid header/offsets/bounds and /images image-type properties (FIT/Flattened Image Tree).")
                   : trEmbedded("FDT blob with valid big-endian header, in-bounds structure/strings regions and BEGIN_ROOT/END tokens.");
    return true;
}

bool probeCompressed(const ByteSource &source, uint64_t offset, uint64_t &length, QString &evidence, QVariantMap &details)
{
    if (!source.inRange(offset, 8))
        return false;
    const uint64_t probeLength = std::min<uint64_t>(16, source.size() - offset);
    const Bytes h = source.read(offset, probeLength);
    if (h.size() >= 2 && h[0] == 0x1F && h[1] == 0x8B) {
        if (h.size() < 10 || h[2] != 8)
            return false;
        const uint8_t flg = h[3];
        if ((flg & 0xE0) != 0)
            return false;
        length = source.size() - offset;
        details.insert(QStringLiteral("compression"), QStringLiteral("gzip"));
        details.insert(QStringLiteral("flags"), static_cast<int>(flg));
        evidence = trEmbedded("GZIP magic/CM/FLG header fields; decompression bounds apply before nested parsing.");
        return true;
    }
    if (h.size() >= 12 && h[0] == 0xFD && h[1] == 0x37 && h[2] == 0x7A && h[3] == 0x58 && h[4] == 0x5A && h[5] == 0x00) {
        // XZ stream header: reserved flag bits must be zero, check type 0..4 and header CRC32.
        if ((h[6] & 0xF0) != 0 || (h[7] & 0xF0) != 0 || h[7] > 4)
            return false;
        const uint32_t stored = loadU32(h.data() + 8, Endian::Little);
        const uint32_t actual = static_cast<uint32_t>(crc32(0L, h.data() + 6, 2) & 0xFFFFFFFFu);
        if (stored != actual)
            return false;
        length = source.size() - offset;
        details.insert(QStringLiteral("compression"), QStringLiteral("xz"));
        details.insert(QStringLiteral("streamFlags"), QStringLiteral("0x%1").arg(loadU16(h.data() + 6, Endian::Little), 4, 16, QLatin1Char('0')));
        evidence = trEmbedded("XZ stream magic, valid stream flags/header CRC-32; nested content requires bounded liblzma decoding.");
        return true;
    }
    if (h.size() >= 13 && h[0] == 0x5D) {
        const uint32_t dict = loadU32(h.data() + 1, Endian::Little);
        const uint64_t uncompressed = loadU64(h.data() + 5, Endian::Little);
        if (dict >= 4096 && dict <= 64ULL * 1024 * 1024 && uncompressed <= (1ULL << 36)) {
            length = source.size() - offset;
            details.insert(QStringLiteral("compression"), QStringLiteral("lzma"));
            details.insert(QStringLiteral("declaredUncompressedSize"), static_cast<double>(uncompressed));
            evidence = trEmbedded("LZMA-alone properties byte 0x5D, plausible dictionary size and bounded declared uncompressed size.");
            return true;
        }
    }
    if (h.size() >= 4 && h[0] == 0x28 && h[1] == 0xB5 && h[2] == 0x2F && h[3] == 0xFD) {
        length = source.size() - offset;
        details.insert(QStringLiteral("compression"), QStringLiteral("zstd"));
        evidence = trEmbedded("Zstandard frame magic bytes; decompression bounds apply before nested parsing.");
        return true;
    }
    if (h.size() >= 4 && h[0] == 'B' && h[1] == 'Z' && h[2] == 'h' && h[3] >= '1' && h[3] <= '9') {
        length = source.size() - offset;
        details.insert(QStringLiteral("compression"), QStringLiteral("bzip2"));
        evidence = trEmbedded("BZip2 stream magic; decompression unsupported unless a bounded decoder is available.");
        return true;
    }
    if (h.size() >= 4 && h[0] == 0x02 && h[1] == 0x21 && h[2] == 0x4C && h[3] == 0x18) {
        length = source.size() - offset;
        details.insert(QStringLiteral("compression"), QStringLiteral("lz4"));
        evidence = trEmbedded("LZ4 legacy frame magic; decoder is not linked, so nested content is reported unsupported.");
        return true;
    }
    return false;
}

bool probeUbi(const ByteSource &source, uint64_t offset, uint64_t maxLength, uint64_t &length, QString &evidence,
              QVariantMap &details, const CancellationToken &token)
{
    (void)token;
    if (source.inRange(offset, 64)) {
        const Bytes h = source.read(offset, 64);
        if (std::memcmp(h.data(), "UBI#", 4) == 0) {
            const uint8_t version = h[4];
            const uint32_t vidOff = readBe32(h.data() + 16);
            const uint32_t dataOff = readBe32(h.data() + 20);
            const uint32_t imageSeq = readBe32(h.data() + 24);
            const uint64_t ec = (static_cast<uint64_t>(readBe32(h.data() + 8)) << 32) | readBe32(h.data() + 12);
            const uint32_t storedCrc = readBe32(h.data() + 60);
            // Linux UBI computes crc32 with initial value 0xffffffff and no final inversion.
            const uint32_t actualCrc = static_cast<uint32_t>(crc32Bytes(h.first(60))) ^ 0xFFFFFFFFu;
            if (version == 1 && vidOff >= 64 && dataOff >= vidOff + 64 && dataOff <= 16 * 1024 * 1024 && storedCrc == actualCrc) {
                length = maxLength;
                details.insert(QStringLiteral("kind"), QStringLiteral("erase-counter-header"));
                details.insert(QStringLiteral("eraseCounter"), static_cast<double>(ec));
                details.insert(QStringLiteral("imageSequence"), static_cast<int>(imageSeq));
                details.insert(QStringLiteral("vidHeaderOffset"), static_cast<int>(vidOff));
                details.insert(QStringLiteral("dataOffset"), static_cast<int>(dataOff));
                details.insert(QStringLiteral("headerCrcValid"), true);
                evidence = trEmbedded("UBI big-endian erase-counter header with version 1, valid header CRC-32 and plausible VID/data offsets; volumes are mapped read-only.");
                return true;
            }
        }
    }
    return false;
}

bool probeUbifs(const ByteSource &source, uint64_t offset, uint64_t maxLength, uint64_t &length, QString &evidence,
                QVariantMap &details)
{
    if (!source.inRange(offset, 4096))
        return false;
    const Bytes h = source.read(offset, 4096);
    if (loadU32(h.data(), Endian::Little) != 0x06101831u)
        return false;
    if (h[20] != 6 || loadU32(h.data() + 16, Endian::Little) != 4096)
        return false;
    const uint32_t storedCrc = loadU32(h.data() + 4, Endian::Little);
    const uint32_t actualCrc = static_cast<uint32_t>(crc32Bytes(Bytes(h.data() + 8, 4096 - 8))) ^ 0xFFFFFFFFu;
    if (storedCrc != actualCrc)
        return false;
    const uint8_t keyHash = h[26];
    const uint8_t keyFmt = h[27];
    const uint32_t flags = loadU32(h.data() + 28, Endian::Little);
    const uint32_t minIo = loadU32(h.data() + 32, Endian::Little);
    const uint32_t lebSize = loadU32(h.data() + 36, Endian::Little);
    const uint32_t lebCnt = loadU32(h.data() + 40, Endian::Little);
    const uint32_t maxLebCnt = loadU32(h.data() + 44, Endian::Little);
    const uint32_t fanout = loadU32(h.data() + 72, Endian::Little);
    const uint32_t fmtVersion = loadU32(h.data() + 80, Endian::Little);
    const uint16_t defaultCompr = loadU16(h.data() + 84, Endian::Little);
    if (keyFmt != 0 || keyHash > 1 || minIo == 0 || minIo > lebSize || lebSize < 4096 || lebSize > 16u * 1024u * 1024u ||
        (lebSize % 8) != 0 || lebCnt == 0 || lebCnt > 65536 || maxLebCnt < lebCnt || fanout < 3 || fanout > 64 ||
        (fanout & (fanout - 1)) != 0 || fmtVersion < 4 || fmtVersion > 5 || defaultCompr > 3)
        return false;
    const uint64_t total = static_cast<uint64_t>(lebCnt) * static_cast<uint64_t>(lebSize);
    length = std::min<uint64_t>(maxLength, total);
    details.insert(QStringLiteral("kind"), QStringLiteral("ubifs-superblock"));
    details.insert(QStringLiteral("keyHash"), keyHash == 0 ? QStringLiteral("r5") : QStringLiteral("test"));
    details.insert(QStringLiteral("flags"), static_cast<int>(flags));
    details.insert(QStringLiteral("minIoSize"), static_cast<int>(minIo));
    details.insert(QStringLiteral("lebSize"), static_cast<int>(lebSize));
    details.insert(QStringLiteral("lebCount"), static_cast<int>(lebCnt));
    details.insert(QStringLiteral("formatVersion"), static_cast<int>(fmtVersion));
    details.insert(QStringLiteral("defaultCompression"),
                   defaultCompr == 0 ? QStringLiteral("none") : defaultCompr == 1 ? QStringLiteral("lzo")
                                                            : defaultCompr == 2   ? QStringLiteral("zlib")
                                                                                  : QStringLiteral("zstd"));
    evidence = trEmbedded("UBIFS superblock node with valid CRC-32, key format/hash, geometry, format version 4-5 and default compression id; filesystem metadata and lazy file data are parsed read-only.");
    return true;
}

} // namespace

QString embeddedFormatKey(EmbeddedFormat format)
{
    switch (format) {
    case EmbeddedFormat::Unknown: return QStringLiteral("unknown");
    case EmbeddedFormat::UefiFirmwareVolume: return QStringLiteral("uefi.firmware-volume");
    case EmbeddedFormat::UefiCapsule: return QStringLiteral("uefi.capsule");
    case EmbeddedFormat::UefiRawFirmware: return QStringLiteral("uefi.raw-firmware");
    case EmbeddedFormat::Pe: return QStringLiteral("executable.pe");
    case EmbeddedFormat::Te: return QStringLiteral("executable.te");
    case EmbeddedFormat::Elf: return QStringLiteral("executable.elf");
    case EmbeddedFormat::AcpiTable: return QStringLiteral("acpi.table");
    case EmbeddedFormat::AcpiRsdp: return QStringLiteral("acpi.rsdp");
    case EmbeddedFormat::RawContainer: return QStringLiteral("container.raw");
    case EmbeddedFormat::Trx: return QStringLiteral("container.trx");
    case EmbeddedFormat::UImage: return QStringLiteral("container.uimage");
    case EmbeddedFormat::AndroidBoot: return QStringLiteral("container.android-boot");
    case EmbeddedFormat::AndroidSparse: return QStringLiteral("container.android-sparse");
    case EmbeddedFormat::FitImage: return QStringLiteral("container.fit");
    case EmbeddedFormat::DeviceTreeBlob: return QStringLiteral("firmware.fdt");
    case EmbeddedFormat::IntelFlashDescriptor: return QStringLiteral("flash.intel-ifd");
    case EmbeddedFormat::Cbfs: return QStringLiteral("flash.cbfs");
    case EmbeddedFormat::MbrPartitionTable: return QStringLiteral("partition.mbr");
    case EmbeddedFormat::GptPartitionTable: return QStringLiteral("partition.gpt");
    case EmbeddedFormat::SquashFs: return QStringLiteral("filesystem.squashfs");
    case EmbeddedFormat::CramFs: return QStringLiteral("filesystem.cramfs");
    case EmbeddedFormat::CpioNewc: return QStringLiteral("archive.cpio-newc");
    case EmbeddedFormat::CpioCrc: return QStringLiteral("archive.cpio-crc");
    case EmbeddedFormat::ExtFilesystem: return QStringLiteral("filesystem.ext");
    case EmbeddedFormat::Ubi: return QStringLiteral("flash.ubi");
    case EmbeddedFormat::Ubifs: return QStringLiteral("filesystem.ubifs");
    case EmbeddedFormat::Gzip: return QStringLiteral("compressed.gzip");
    case EmbeddedFormat::Xz: return QStringLiteral("compressed.xz");
    case EmbeddedFormat::LzmaAlone: return QStringLiteral("compressed.lzma");
    case EmbeddedFormat::Zstd: return QStringLiteral("compressed.zstd");
    case EmbeddedFormat::Bzip2: return QStringLiteral("compressed.bzip2");
    case EmbeddedFormat::Lz4Legacy: return QStringLiteral("compressed.lz4");
    case EmbeddedFormat::EncryptedOrOpaque: return QStringLiteral("opaque");
    }
    return QStringLiteral("unknown");
}

QString embeddedFormatLabel(EmbeddedFormat format)
{
    switch (format) {
    case EmbeddedFormat::Unknown: return trEmbedded("Unknown");
    case EmbeddedFormat::UefiFirmwareVolume: return trEmbedded("UEFI firmware volume");
    case EmbeddedFormat::UefiCapsule: return trEmbedded("UEFI capsule");
    case EmbeddedFormat::UefiRawFirmware: return trEmbedded("UEFI raw firmware");
    case EmbeddedFormat::Pe: return trEmbedded("PE/COFF executable");
    case EmbeddedFormat::Te: return trEmbedded("UEFI TE executable");
    case EmbeddedFormat::Elf: return trEmbedded("ELF executable/library");
    case EmbeddedFormat::AcpiTable: return trEmbedded("ACPI table");
    case EmbeddedFormat::AcpiRsdp: return trEmbedded("ACPI RSDP");
    case EmbeddedFormat::RawContainer: return trEmbedded("Raw container with embedded structures");
    case EmbeddedFormat::Trx: return trEmbedded("Broadcom TRX container");
    case EmbeddedFormat::UImage: return trEmbedded("U-Boot uImage");
    case EmbeddedFormat::AndroidBoot: return trEmbedded("Android boot image");
    case EmbeddedFormat::AndroidSparse: return trEmbedded("Android sparse image");
    case EmbeddedFormat::FitImage: return trEmbedded("Flattened Image Tree (FIT)");
    case EmbeddedFormat::DeviceTreeBlob: return trEmbedded("Device tree blob (FDT)");
    case EmbeddedFormat::IntelFlashDescriptor: return trEmbedded("Intel Flash Descriptor image");
    case EmbeddedFormat::Cbfs: return trEmbedded("coreboot CBFS image");
    case EmbeddedFormat::MbrPartitionTable: return trEmbedded("MBR partitioned image");
    case EmbeddedFormat::GptPartitionTable: return trEmbedded("GPT partitioned image");
    case EmbeddedFormat::SquashFs: return trEmbedded("SquashFS filesystem");
    case EmbeddedFormat::CramFs: return trEmbedded("CramFS filesystem");
    case EmbeddedFormat::CpioNewc: return trEmbedded("CPIO newc archive");
    case EmbeddedFormat::CpioCrc: return trEmbedded("CPIO CRC archive");
    case EmbeddedFormat::ExtFilesystem: return trEmbedded("ext2/ext3/ext4 filesystem");
    case EmbeddedFormat::Ubi: return trEmbedded("UBI container");
    case EmbeddedFormat::Ubifs: return trEmbedded("UBIFS filesystem node");
    case EmbeddedFormat::Gzip: return trEmbedded("GZIP stream");
    case EmbeddedFormat::Xz: return trEmbedded("XZ stream");
    case EmbeddedFormat::LzmaAlone: return trEmbedded("LZMA-alone stream");
    case EmbeddedFormat::Zstd: return trEmbedded("Zstandard stream");
    case EmbeddedFormat::Bzip2: return trEmbedded("BZip2 stream");
    case EmbeddedFormat::Lz4Legacy: return trEmbedded("LZ4 stream");
    case EmbeddedFormat::EncryptedOrOpaque: return trEmbedded("Encrypted/opaque payload");
    }
    return trEmbedded("Unknown");
}

bool isFilesystemFormat(EmbeddedFormat format) noexcept
{
    return format == EmbeddedFormat::SquashFs || format == EmbeddedFormat::CramFs || format == EmbeddedFormat::CpioNewc ||
           format == EmbeddedFormat::CpioCrc || format == EmbeddedFormat::ExtFilesystem || format == EmbeddedFormat::Ubifs;
}

bool isCompressedWrapperFormat(EmbeddedFormat format) noexcept
{
    return format == EmbeddedFormat::Gzip || format == EmbeddedFormat::Xz || format == EmbeddedFormat::LzmaAlone ||
           format == EmbeddedFormat::Zstd || format == EmbeddedFormat::Bzip2 || format == EmbeddedFormat::Lz4Legacy;
}

namespace detail {

bool decompressStreaming(CompressionKind kind, Bytes input, QByteArray &out, uint64_t maxOutput, double maxRatio,
                         const CancellationToken &token, QString *error)
{
    out.clear();
    if (input.empty()) {
        if (error)
            *error = trEmbedded("Compressed input is empty.");
        return false;
    }
    if (kind == CompressionKind::Gzip) {
        z_stream zs{};
        // 15 + 32 auto-detects gzip or zlib wrappers.
        if (inflateInit2(&zs, 15 + 32) != Z_OK) {
            if (error)
                *error = trEmbedded("GZIP/ZLIB initialization failed.");
            return false;
        }
        zs.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(input.data()));
        zs.avail_in = static_cast<uInt>(std::min<size_t>(input.size(), std::numeric_limits<uInt>::max()));
        const uint64_t inputSize = std::max<uint64_t>(1, input.size());
        const uint64_t ratioBudget = static_cast<uint64_t>(std::min<double>(static_cast<double>(maxOutput), static_cast<double>(inputSize) * maxRatio + 1024.0));
        std::array<uint8_t, 64 * 1024> buf{};
        try {
            for (;;) {
                token.throwIfCancelled();
                zs.next_out = buf.data();
                zs.avail_out = static_cast<uInt>(buf.size());
                const int ret = inflate(&zs, Z_NO_FLUSH);
                const size_t produced = buf.size() - zs.avail_out;
                if (produced > 0) {
                    if (out.size() + static_cast<qsizetype>(produced) > static_cast<qsizetype>(std::min(maxOutput, ratioBudget))) {
                        inflateEnd(&zs);
                        if (error)
                            *error = trEmbedded("Decompressed output exceeds configured size or ratio limit.");
                        out.clear();
                        return false;
                    }
                    out.append(reinterpret_cast<const char *>(buf.data()), static_cast<qsizetype>(produced));
                }
                if (ret == Z_STREAM_END)
                    break;
                if (ret != Z_OK) {
                    inflateEnd(&zs);
                    if (error)
                        *error = ret == Z_BUF_ERROR ? trEmbedded("Truncated compressed stream.") : trEmbedded("Corrupt compressed stream.");
                    out.clear();
                    return false;
                }
                if (zs.avail_in == 0 && produced == 0) {
                    inflateEnd(&zs);
                    if (error)
                        *error = trEmbedded("Truncated compressed stream.");
                    out.clear();
                    return false;
                }
            }
        } catch (...) {
            inflateEnd(&zs);
            throw;
        }
        inflateEnd(&zs);
        return true;
    }
    if (kind == CompressionKind::Xz || kind == CompressionKind::LzmaAlone) {
        lzma_stream strm = LZMA_STREAM_INIT;
        lzma_ret retInit = kind == CompressionKind::Xz ? lzma_stream_decoder(&strm, 128ULL * 1024 * 1024, 0)
                                                       : lzma_alone_decoder(&strm, 128ULL * 1024 * 1024);
        if (retInit != LZMA_OK) {
            if (error)
                *error = trEmbedded("LZMA/XZ decoder initialization failed.");
            return false;
        }
        strm.next_in = input.data();
        strm.avail_in = input.size();
        const uint64_t inputSize = std::max<uint64_t>(1, input.size());
        const uint64_t ratioBudget = static_cast<uint64_t>(std::min<double>(static_cast<double>(maxOutput), static_cast<double>(inputSize) * maxRatio + 1024.0));
        const uint64_t limit = std::min<uint64_t>(maxOutput, ratioBudget);
        std::array<uint8_t, 64 * 1024> buf{};
        try {
            for (;;) {
                token.throwIfCancelled();
                strm.next_out = buf.data();
                strm.avail_out = buf.size();
                const lzma_ret ret = lzma_code(&strm, LZMA_FINISH);
                const size_t produced = buf.size() - strm.avail_out;
                if (produced > 0) {
                    if (static_cast<uint64_t>(out.size()) + produced > limit) {
                        lzma_end(&strm);
                        if (error)
                            *error = trEmbedded("Decompressed output exceeds configured size or ratio limit.");
                        out.clear();
                        return false;
                    }
                    out.append(reinterpret_cast<const char *>(buf.data()), static_cast<qsizetype>(produced));
                }
                if (ret == LZMA_STREAM_END)
                    break;
                if (ret != LZMA_OK) {
                    lzma_end(&strm);
                    if (error)
                        *error = trEmbedded("LZMA/XZ decompression failed (code %1).").arg(int(ret));
                    out.clear();
                    return false;
                }
                if (strm.avail_in == 0 && produced == 0) {
                    lzma_end(&strm);
                    if (error)
                        *error = trEmbedded("Truncated LZMA/XZ stream.");
                    out.clear();
                    return false;
                }
            }
        } catch (...) {
            lzma_end(&strm);
            throw;
        }
        lzma_end(&strm);
        return true;
    }
    if (kind == CompressionKind::Zstd) {
        ZSTD_DCtx *dctx = ZSTD_createDCtx();
        if (!dctx) {
            if (error)
                *error = trEmbedded("Zstandard decoder allocation failed.");
            return false;
        }
        const uint64_t inputSize = std::max<uint64_t>(1, input.size());
        const uint64_t ratioBudget = static_cast<uint64_t>(std::min<double>(static_cast<double>(maxOutput), static_cast<double>(inputSize) * maxRatio + 1024.0));
        const uint64_t limit = std::min<uint64_t>(maxOutput, ratioBudget);
        const unsigned long long frameContent = ZSTD_getFrameContentSize(input.data(), input.size());
        if (frameContent != ZSTD_CONTENTSIZE_UNKNOWN && frameContent != ZSTD_CONTENTSIZE_ERROR && frameContent > limit) {
            ZSTD_freeDCtx(dctx);
            if (error)
                *error = trEmbedded("Zstandard declared content size exceeds configured size or ratio limit.");
            return false;
        }
        ZSTD_inBuffer in{input.data(), input.size(), 0};
        std::array<uint8_t, 64 * 1024> buf{};
        try {
            while (in.pos < in.size) {
                token.throwIfCancelled();
                ZSTD_outBuffer outBuf{buf.data(), buf.size(), 0};
                const size_t r = ZSTD_decompressStream(dctx, &outBuf, &in);
                if (ZSTD_isError(r)) {
                    ZSTD_freeDCtx(dctx);
                    if (error)
                        *error = trEmbedded("Zstandard decompression failed: %1").arg(QString::fromLatin1(ZSTD_getErrorName(r)));
                    out.clear();
                    return false;
                }
                if (outBuf.pos > 0) {
                    if (static_cast<uint64_t>(out.size()) + outBuf.pos > limit) {
                        ZSTD_freeDCtx(dctx);
                        if (error)
                            *error = trEmbedded("Decompressed output exceeds configured size or ratio limit.");
                        out.clear();
                        return false;
                    }
                    out.append(reinterpret_cast<const char *>(buf.data()), static_cast<qsizetype>(outBuf.pos));
                }
                if (r == 0)
                    break;
            }
        } catch (...) {
            ZSTD_freeDCtx(dctx);
            throw;
        }
        ZSTD_freeDCtx(dctx);
        return true;
    }
    if (error)
        *error = trEmbedded("Compression algorithm is not supported by the linked decoders (bzip2/lz4).");
    return false;
}

} // namespace detail

bool decompressBounded(CompressionKind kind, Bytes input, QByteArray &out, uint64_t maxOutput, double maxRatio,
                       const CancellationToken &token, QString *error)
{
    return detail::decompressStreaming(kind, input, out, maxOutput, maxRatio, token, error);
}

namespace detail {

ProbeHit probeFormatAt(const ByteSource &source, uint64_t offset, const EmbeddedLimits &limits,
                       const CancellationToken &token, bool deep)
{
    ProbeHit hit;
    hit.offset = offset;
    const uint64_t remaining = offset < source.size() ? source.size() - offset : 0;
    if (remaining == 0)
        return hit;
    auto setHit = [&](EmbeddedFormat f, const QString &evidence, Confidence c, uint64_t len, const QVariantMap &details = {}) {
        hit.format = f;
        hit.id = embeddedFormatKey(f);
        hit.description = embeddedFormatLabel(f);
        hit.evidence = evidence;
        hit.confidence = c;
        hit.length = len;
        hit.details = details;
        hit.valid = true;
    };
    const QStringList warnings;
    QVariantMap details;
    QString evidence;
    uint64_t length = 0;
    if (probeAndroidBoot(source, offset, length, evidence, details, token)) {
        setHit(EmbeddedFormat::AndroidBoot, evidence,
               details.value(QStringLiteral("truncated")).toBool() ? Confidence::Probable : Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeAndroidSparse(source, offset, length, evidence, details, token)) {
        setHit(EmbeddedFormat::AndroidSparse, evidence,
               details.value(QStringLiteral("truncated")).toBool() ? Confidence::Probable : Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeTrx(source, offset, length, evidence, details)) {
        setHit(EmbeddedFormat::Trx, evidence, details.value(QStringLiteral("crc32Valid")).toBool() ? Confidence::Confirmed : Confidence::Probable, length, details);
        return hit;
    }
    QString uImageError;
    if (probeUImage(source, offset, length, evidence, details, uImageError)) {
        setHit(EmbeddedFormat::UImage, evidence, details.value(QStringLiteral("dataCrcValid"), true).toBool() ? Confidence::Confirmed : Confidence::Probable, length, details);
        return hit;
    }
    bool crcVariant = false;
    if (probeCpio(source, offset, remaining, length, evidence, details, crcVariant, token)) {
        setHit(crcVariant ? EmbeddedFormat::CpioCrc : EmbeddedFormat::CpioNewc, evidence,
               details.value(QStringLiteral("trailerSeen")).toBool() ? Confidence::Confirmed : Confidence::Probable, length, details);
        return hit;
    }
    if (probeSquashFs(source, offset, length, evidence, details)) {
        setHit(EmbeddedFormat::SquashFs, evidence, Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeCramFs(source, offset, length, evidence, details)) {
        setHit(EmbeddedFormat::CramFs, evidence, Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeExt(source, offset, length, evidence, details)) {
        setHit(EmbeddedFormat::ExtFilesystem, evidence,
               details.value(QStringLiteral("truncatedContainer")).toBool() ? Confidence::Probable : Confidence::Confirmed, length, details);
        return hit;
    }
    {
        bool isFit = false;
        if (probeFdt(source, offset, length, evidence, details, isFit, token)) {
            setHit(isFit ? EmbeddedFormat::FitImage : EmbeddedFormat::DeviceTreeBlob, evidence, Confidence::Confirmed, length, details);
            return hit;
        }
    }
    if (probeUbifs(source, offset, remaining, length, evidence, details)) {
        setHit(EmbeddedFormat::Ubifs, evidence, Confidence::Probable, length, details);
        return hit;
    }
    if (probeUbi(source, offset, remaining, length, evidence, details, token)) {
        setHit(EmbeddedFormat::Ubi, evidence, Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeIntelIfd(source, offset, length, evidence, details, token)) {
        setHit(EmbeddedFormat::IntelFlashDescriptor, evidence, Confidence::Confirmed, length, details);
        return hit;
    }
    if (probeCbfs(source, offset, length, evidence, details, limits, token)) {
        setHit(EmbeddedFormat::Cbfs, evidence, Confidence::Confirmed, length, details);
        return hit;
    }
    EmbeddedFormat partFormat = EmbeddedFormat::MbrPartitionTable;
    Confidence partConfidence = Confidence::Probable;
    if (probePartitionTable(source, offset, length, evidence, details, partFormat, partConfidence, token)) {
        setHit(partFormat, evidence, partConfidence, length, details);
        return hit;
    }
    if (probeCompressed(source, offset, length, evidence, details)) {
        const QString comp = details.value(QStringLiteral("compression")).toString();
        EmbeddedFormat f = EmbeddedFormat::Gzip;
        if (comp == QStringLiteral("xz"))
            f = EmbeddedFormat::Xz;
        else if (comp == QStringLiteral("lzma"))
            f = EmbeddedFormat::LzmaAlone;
        else if (comp == QStringLiteral("zstd"))
            f = EmbeddedFormat::Zstd;
        else if (comp == QStringLiteral("bzip2"))
            f = EmbeddedFormat::Bzip2;
        else if (comp == QStringLiteral("lz4"))
            f = EmbeddedFormat::Lz4Legacy;
        setHit(f, evidence, Confidence::Probable, length, details);
        return hit;
    }
    if (deep) {
        // Delegate UEFI/executable/ACPI detection to the verified core detector only at offset 0.
        if (offset == 0) {
            const FormatDetection uefi = detectFormat(source, token);
            switch (uefi.kind) {
            case FormatKind::FirmwareVolume:
                setHit(EmbeddedFormat::UefiFirmwareVolume, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::RawFirmware:
                setHit(EmbeddedFormat::UefiRawFirmware, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::Capsule:
            case FormatKind::FmpCapsule:
                setHit(EmbeddedFormat::UefiCapsule, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::Pe:
                setHit(EmbeddedFormat::Pe, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::Te:
                setHit(EmbeddedFormat::Te, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::Elf:
                setHit(EmbeddedFormat::Elf, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::AcpiRsdp:
                setHit(EmbeddedFormat::AcpiRsdp, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            case FormatKind::AcpiTable:
                setHit(EmbeddedFormat::AcpiTable, uefi.evidence, uefi.confidence, source.size(), details);
                return hit;
            default:
                break;
            }
        }
    }
    return hit;
}

QVector<FormatCandidate> scanEmbeddedCandidates(const ByteSource &source, uint64_t start, uint64_t length,
                                                const EmbeddedLimits &limits, const CancellationToken &token,
                                                int maxCandidates, bool &truncated)
{
    QVector<FormatCandidate> out;
    truncated = false;
    if (start >= source.size() || length == 0 || maxCandidates <= 0)
        return out;
    const uint64_t limit = std::min<uint64_t>(source.size() - start, length);
    const uint64_t maxScan = std::min<uint64_t>(limit, 128ULL * 1024 * 1024);
    if (limit > maxScan)
        truncated = true;
    static const std::array<std::array<uint8_t, 4>, 9> magics = {{
        {'H', 'D', 'R', '0'},
        {0x27, 0x05, 0x19, 0x56},
        {0xd0, 0x0d, 0xfe, 0xed},
        {'h', 's', 'q', 's'},
        {'s', 'q', 's', 'h'},
        {'0', '7', '0', '7'},
        {'U', 'B', 'I', '#'},
        {0xFD, 0x37, 0x7A, 0x58},
        {0x28, 0xB5, 0x2F, 0xFD},
    }};
    constexpr uint64_t chunkSize = 1024 * 1024;
    constexpr uint64_t overlap = 64;
    uint64_t pos = 0;
    QSet<uint64_t> seenOffsets;
    uint64_t scanStop = maxScan;
    auto candidateContained = [&](uint64_t off, uint64_t len) {
        for (const FormatCandidate &existing : out) {
            if (existing.length > 0 && off >= existing.offset && off + std::max<uint64_t>(len, 1) <= existing.offset + existing.length)
                return true;
        }
        return false;
    };
    auto addCandidate = [&](const FormatCandidate &c) {
        const uint64_t cEnd = c.length > 0 ? c.offset + c.length : c.offset + 1;
        QVector<FormatCandidate> kept;
        for (const FormatCandidate &e : out) {
            const uint64_t eEnd = e.length > 0 ? e.offset + e.length : e.offset + 1;
            if (c.offset <= e.offset && cEnd >= eEnd && (c.length > e.length || c.offset < e.offset))
                continue;
            kept.append(e);
        }
        kept.append(c);
        out = kept;
        if (c.length > 0 && c.offset + c.length > start + scanStop)
            scanStop = std::min(scanStop, c.offset - start + c.length);
    };
    while (pos < scanStop) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(chunkSize + overlap, scanStop - pos);
        const Bytes chunk = source.read(start + pos, take);
        if (chunk.empty())
            break;
        bool found = false;
        for (const auto &magic : magics) {
            size_t at = 0;
            while (at + 4 <= chunk.size()) {
                const auto begin = chunk.begin() + static_cast<qsizetype>(at);
                const auto it = std::search(begin, chunk.end(), magic.begin(), magic.end());
                if (it == chunk.end())
                    break;
                const uint64_t rel = static_cast<uint64_t>(std::distance(chunk.begin(), it));
                at = static_cast<size_t>(rel) + 1;
                const uint64_t abs = pos + rel;
                if (abs >= maxScan || abs >= limit)
                    break;
                if (seenOffsets.contains(abs))
                    continue;
                seenOffsets.insert(abs);
                ProbeHit hit = probeFormatAt(source, start + abs, limits, token, false);
                if (hit.valid && hit.offset == start + abs) {
                    FormatCandidate c;
                    c.id = hit.id;
                    c.description = hit.description;
                    c.evidence = hit.evidence;
                    c.confidence = hit.confidence;
                    c.offset = hit.offset;
                    c.length = hit.length;
                    c.details = hit.details;
                    if (!candidateContained(c.offset, c.length)) {
                        addCandidate(c);
                        if (out.size() >= maxCandidates) {
                            truncated = true;
                            return out;
                        }
                    }
                }
                if (chunk.size() - rel < 32)
                    break;
            }
        }
        Q_UNUSED(found);
        pos += chunkSize;
    }
    std::sort(out.begin(), out.end(), [](const FormatCandidate &a, const FormatCandidate &b) {
        if (a.offset != b.offset)
            return a.offset < b.offset;
        return a.length > b.length;
    });
    // Suppress signatures contained inside a validated outer container candidate. Nested content
    // is parsed from the container itself with depth/provenance bounds.
    QVector<FormatCandidate> filtered;
    uint64_t coveredUntil = 0;
    for (const FormatCandidate &c : out) {
        if (c.offset < coveredUntil)
            continue;
        filtered.append(c);
        if (c.length > 0 && c.offset + c.length > coveredUntil)
            coveredUntil = c.offset + c.length;
    }
    return filtered;
}

} // namespace detail

FormatProbeResult probeEmbeddedFormats(const ByteSource &source, const EmbeddedLimits &limits, const CancellationToken &token)
{
    FormatProbeResult result;
    detail::ProbeHit hit = detail::probeFormatAt(source, 0, limits, token, true);
    if (hit.valid) {
        FormatCandidate c;
        c.id = hit.id;
        c.description = hit.description;
        c.evidence = hit.evidence;
        c.confidence = hit.confidence;
        c.offset = 0;
        c.length = hit.length;
        c.details = hit.details;
        result.primary = c;
        result.candidates.append(c);
        // For recognized containers, also record nested signature candidates at offsets > 0.
        if (hit.format == EmbeddedFormat::RawContainer || hit.format == EmbeddedFormat::UefiRawFirmware ||
            hit.format == EmbeddedFormat::UefiCapsule || hit.format == EmbeddedFormat::UefiFirmwareVolume) {
            bool trunc = false;
            const auto nested = detail::scanEmbeddedCandidates(source, 1, std::min<uint64_t>(source.size(), 128ULL * 1024 * 1024),
                                                               limits, token, 64, trunc);
            for (const FormatCandidate &n : nested) {
                result.candidates.append(n);
            }
            if (trunc)
                result.warnings.append(trEmbedded("Nested format signature scan reached its bounded 128 MiB range."));
        }
    } else {
        bool trunc = false;
        const auto nested = detail::scanEmbeddedCandidates(source, 0, std::min<uint64_t>(source.size(), 128ULL * 1024 * 1024),
                                                           limits, token, 64, trunc);
        result.candidates = nested;
        result.truncated = trunc;
        if (!nested.isEmpty()) {
            FormatCandidate raw;
            raw.id = embeddedFormatKey(EmbeddedFormat::RawContainer);
            raw.description = embeddedFormatLabel(EmbeddedFormat::RawContainer);
            raw.evidence = trEmbedded("No supported structure at offset 0; %1 structurally validated embedded signature(s) found in the bounded scan.").arg(nested.size());
            raw.confidence = Confidence::Probable;
            raw.offset = 0;
            raw.length = source.size();
            QVariantMap d;
            QJsonArray arr;
            for (const FormatCandidate &n : nested)
                arr.append(static_cast<double>(n.offset));
            d.insert(QStringLiteral("embeddedOffsets"), arr);
            raw.details = d;
            result.primary = raw;
            result.candidates.prepend(raw);
        } else {
            result.primary.id = embeddedFormatKey(EmbeddedFormat::Unknown);
            result.primary.description = embeddedFormatLabel(EmbeddedFormat::Unknown);
            result.primary.evidence = trEmbedded("No supported firmware, container, filesystem, compressed wrapper or executable structure was validated at offset 0 or in the bounded scan.");
            result.primary.confidence = Confidence::Heuristic;
            result.primary.offset = 0;
            result.primary.length = source.size();
        }
        if (trunc)
            result.warnings.append(trEmbedded("Nested format signature scan reached its bounded 128 MiB range."));
    }
    return result;
}

// Fix ambiguous call overload used above remain unique; only the FormatProbeResult overload is public.
} // namespace fs
