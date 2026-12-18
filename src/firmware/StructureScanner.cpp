#include "firmware/StructureScanner.h"

#include <QCoreApplication>

#include <algorithm>
#include <array>
#include <cstring>

namespace fs {
namespace {

constexpr uint64_t kIntelFdSignatureOffset = 0x10;
constexpr uint32_t kIntelFdSignature = 0x0FF0A55Au;
constexpr uint64_t kIntelFdMinSize = 0x68;
constexpr uint64_t kIntelFdRegionBase = 0x54;
constexpr int kIntelRegionCount = 5;

constexpr uint64_t kAmdPspMinSize = 0x10;
constexpr uint32_t kAmdPspSignature = 0x50535024u; // bytes "$PSP"
constexpr uint32_t kAmdComboSignature = 0x50535032u; // bytes "$PS2"
constexpr uint64_t kAmdPspMaxHeader = 0x4000;
constexpr uint32_t kAmdPspMaxEntries = 256;

constexpr uint32_t kIntelMicrocodeHeaderSize = 48;
constexpr uint32_t kIntelMicrocodeMaxSize = 4u * 1024u * 1024u;

QString tr(const char *text)
{
    return QCoreApplication::translate("StructureScanner", text);
}

QString hex(uint64_t v, int width = 0)
{
    return QStringLiteral("0x%1").arg(v, width, 16, QLatin1Char('0'));
}

QString keyPart(const QString &kind, uint64_t offset)
{
    return kind + QLatin1Char(':') + QString::number(offset, 16);
}

void addField(FirmwareStructure &s, const QString &name, const QString &value)
{
    if (s.fields.size() < 128)
        s.fields.push_back({name, value});
}

void addWarning(FirmwareStructure &s, const QString &message)
{
    if (s.warnings.size() < 32)
        s.warnings.append(message);
}

const std::array<const char *, kIntelRegionCount> kRegionNames = {
    "Descriptor / BIOS region",
    "Intel Management Engine region",
    "Gigabit Ethernet region",
    "Platform Data region",
    "Embedded Controller region",
};

const std::array<const char *, kIntelRegionCount> kRegionKeys = {
    "bios",
    "me",
    "gbe",
    "pdr",
    "ec",
};

void parseIntelFlashDescriptor(const ByteSource &source, StructureScanResult &result, const CancellationToken &token)
{
    if (source.size() < kIntelFdMinSize)
        return;
    const Bytes sig = source.read(kIntelFdSignatureOffset, 4);
    if (loadU32(sig.data(), Endian::Little) != kIntelFdSignature)
        return;
    token.throwIfCancelled();

    FirmwareStructure descriptor;
    descriptor.kind = QStringLiteral("intel-flash-descriptor");
    descriptor.key = keyPart(descriptor.kind, 0);
    descriptor.physicalOffset = 0;
    descriptor.size = kIntelFdMinSize;
    descriptor.confidence = QStringLiteral("confirmed");
    descriptor.name = tr("Intel flash descriptor");
    descriptor.evidence = tr("Signature 0x0FF0A55A at offset 0x10; FLREG fields are decoded conservatively and bounds-checked against the image size.");

    const Bytes map = source.read(0x14, 12);
    const uint32_t flmap0 = loadU32(map.data(), Endian::Little);
    const uint32_t flmap1 = loadU32(map.data() + 4, Endian::Little);
    const uint32_t flmap2 = loadU32(map.data() + 8, Endian::Little);
    addField(descriptor, tr("FLMAP0"), hex(flmap0, 8));
    addField(descriptor, tr("FLMAP1"), hex(flmap1, 8));
    addField(descriptor, tr("FLMAP2"), hex(flmap2, 8));
    const uint32_t componentDensity = (flmap0 >> 8) & 0x3u;
    if (componentDensity <= 4) {
        const uint64_t densityMb = 1ULL << componentDensity;
        addField(descriptor, tr("Component density encoding"), tr("%1 MiB").arg(densityMb));
    }
    if (flmap0 == 0xFFFFFFFFu || flmap1 == 0xFFFFFFFFu || flmap2 == 0xFFFFFFFFu)
        addWarning(descriptor, tr("Flash descriptor map registers are erased (0xFFFFFFFF)."));
    result.structures.push_back(std::move(descriptor));
    const QString descriptorKey = result.structures.back().key;

    for (int i = 0; i < kIntelRegionCount; ++i) {
        token.throwIfCancelled();
        const uint64_t regOffset = kIntelFdRegionBase + static_cast<uint64_t>(i) * 4;
        const uint32_t reg = loadU32(source.read(regOffset, 4).data(), Endian::Little);
        if (reg == 0xFFFFFFFFu || reg == 0)
            continue;
        const uint64_t base = (static_cast<uint64_t>(reg) & 0x7FFFu) << 12;
        const uint64_t limit = ((static_cast<uint64_t>(reg) >> 16) & 0x7FFFu) << 12 | 0xFFFu;
        FirmwareStructure region;
        region.kind = QStringLiteral("intel-flash-region");
        region.key = keyPart(region.kind, regOffset);
        region.parentKey = descriptorKey;
        region.name = tr("%1 (%2)").arg(tr(kRegionNames[static_cast<size_t>(i)]), QLatin1String(kRegionKeys[static_cast<size_t>(i)]));
        region.physicalOffset = base;
        region.size = limit >= base ? limit - base + 1 : 0;
        region.confidence = QStringLiteral("confirmed");
        region.evidence = tr("Decoded from FLREG at %1; base=(reg & 0x7FFF)<<12, limit=((reg>>16) & 0x7FFF)<<12 | 0xFFF.").arg(hex(regOffset));
        addField(region, tr("FLREG"), hex(reg, 8));
        addField(region, tr("Raw region base"), hex(base));
        addField(region, tr("Raw region limit"), hex(limit));
        if (limit < base) {
            region.supported = false;
            region.confidence = QStringLiteral("unsupported");
            region.size = 0;
            addWarning(region, tr("Region limit is lower than its base; region bounds were not interpreted."));
        } else if (base >= source.size()) {
            region.supported = false;
            region.confidence = QStringLiteral("unsupported");
            addWarning(region, tr("Region starts at %1 beyond the %2-byte image; the region is not present in this dump.").arg(hex(base)).arg(source.size()));
        } else {
            const uint64_t available = source.size() - base;
            if (region.size > available) {
                region.size = available;
                region.truncated = true;
                addWarning(region, tr("Region extends beyond the end of the input image; its size was clamped to the available bytes."));
            }
        }
        result.structures.push_back(std::move(region));
    }
}

bool validateIntelMicrocode(const ByteSource &source, uint64_t offset, uint32_t &totalSize, QString &failure)
{
    if (!source.inRange(offset, kIntelMicrocodeHeaderSize))
        return false;
    const Bytes header = source.read(offset, kIntelMicrocodeHeaderSize);
    const uint32_t headerVersion = loadU32(header.data() + 0, Endian::Little);
    const uint32_t revision = loadU32(header.data() + 4, Endian::Little);
    const uint32_t date = loadU32(header.data() + 8, Endian::Little);
    const uint32_t processorSignature = loadU32(header.data() + 12, Endian::Little);
    const uint32_t storedChecksum = loadU32(header.data() + 16, Endian::Little);
    const uint32_t loaderRevision = loadU32(header.data() + 20, Endian::Little);
    const uint32_t platformMask = loadU32(header.data() + 24, Endian::Little);
    const uint32_t dataSize = loadU32(header.data() + 28, Endian::Little);
    const uint32_t declaredTotal = loadU32(header.data() + 32, Endian::Little);
    if (headerVersion != 1 || declaredTotal < kIntelMicrocodeHeaderSize || declaredTotal > kIntelMicrocodeMaxSize)
        return false;
    if ((declaredTotal & 0x3FFu) != 0 || declaredTotal % 1024 != 0)
        return false;
    if (dataSize == 0 || dataSize > declaredTotal - kIntelMicrocodeHeaderSize)
        return false;
    if (declaredTotal > source.size() - offset)
        return false;
    if (revision == 0 || processorSignature == 0 || loaderRevision > 0x100 || platformMask > 0xFFFFFFFFu)
        return false;
    // Date is encoded as packed BCD-like YYYYMMDD; validate the month/day ranges only after checksum.
    if (date == 0 || date == 0xFFFFFFFFu)
        return false;
    // Intel microcode checksum: sum of all 32-bit little-endian words in the update equals zero.
    uint32_t sum = 0;
    uint64_t done = 0;
    while (done < declaredTotal) {
        const uint64_t chunk = std::min<uint64_t>(declaredTotal - done, 4096);
        const Bytes part = source.read(offset + done, chunk);
        for (uint64_t i = 0; i + 4 <= part.size(); i += 4)
            sum += loadU32(part.data() + i, Endian::Little);
        done += chunk;
    }
    if (sum != 0) {
        failure = tr("Microcode candidate at %1 failed the 32-bit checksum (stored %2).").arg(hex(offset)).arg(hex(storedChecksum, 8));
        return false;
    }
    totalSize = declaredTotal;
    return true;
}

void scanIntelMicrocode(const ByteSource &source, const StructureScanOptions &options, StructureScanResult &result,
                        const CancellationToken &token, const ProgressFn &progress)
{
    const uint64_t limit = std::min<uint64_t>(source.size(), options.maxMicrocodeScanBytes);
    if (limit < source.size()) {
        result.truncatedScan = true;
        result.warnings.append(tr("Microcode signature scan was bounded to the first %1 bytes of the image.").arg(limit));
    }
    uint32_t found = 0;
    // Scan mmap-backed chunks by pointer so checking two million aligned positions does not
    // dispatch through ByteSource::read per position. Updates are still validated through the
    // bounded checksum path before being recorded.
    constexpr uint64_t kScanChunk = 256 * 1024;
    uint64_t chunkStart = 0;
    while (chunkStart + kIntelMicrocodeHeaderSize <= limit && found < options.maxMicrocodes) {
        token.throwIfCancelled();
        if (progress)
            progress(chunkStart, limit);
        const uint64_t chunkEnd = std::min<uint64_t>(limit, chunkStart + kScanChunk);
        const Bytes data = source.read(chunkStart, chunkEnd - chunkStart);
        for (uint64_t i = 0; i + kIntelMicrocodeHeaderSize <= data.size() && found < options.maxMicrocodes; i += 16) {
            const uint8_t *p = data.data() + i;
            if (loadU32(p, Endian::Little) != 1)
                continue;
            if (loadU32(p + 4, Endian::Little) == 0)
                continue;
            const uint64_t offset = chunkStart + i;
            uint32_t totalSize = 0;
            QString failure;
            if (!validateIntelMicrocode(source, offset, totalSize, failure)) {
                // A near-valid microcode header with a bad checksum is worth reporting explicitly,
                // but only when all structural fields match closely enough to avoid noise.
                if (!failure.isEmpty()) {
                    const uint32_t hv = loadU32(p, Endian::Little);
                    const uint32_t total = loadU32(p + 32, Endian::Little);
                    if (hv == 1 && total >= 1024 && total <= kIntelMicrocodeMaxSize && (total % 1024) == 0 && source.inRange(offset, total)) {
                        FirmwareStructure bad;
                        bad.kind = QStringLiteral("intel-microcode");
                        bad.key = keyPart(bad.kind, offset);
                        bad.name = tr("Intel microcode update (checksum mismatch)");
                        bad.physicalOffset = offset;
                        bad.size = total;
                        bad.headerSize = kIntelMicrocodeHeaderSize;
                        bad.supported = false;
                        bad.confidence = QStringLiteral("unsupported");
                        bad.evidence = failure;
                        addWarning(bad, failure);
                        result.structures.push_back(std::move(bad));
                        ++found;
                    }
                }
                continue;
            }
            FirmwareStructure u;
            u.kind = QStringLiteral("intel-microcode");
            u.key = keyPart(u.kind, offset);
            u.name = tr("Intel microcode update");
            u.physicalOffset = offset;
            u.size = totalSize;
            u.headerSize = kIntelMicrocodeHeaderSize;
            u.confidence = QStringLiteral("confirmed");
            u.evidence = tr("Header version 1, 1024-byte-aligned total size, bounded data size and zero 32-bit word checksum over the complete update.");
            addField(u, tr("Header version"), QString::number(loadU32(p, Endian::Little)));
            addField(u, tr("Revision"), hex(loadU32(p + 4, Endian::Little), 8));
            addField(u, tr("Date (packed)"), hex(loadU32(p + 8, Endian::Little), 8));
            addField(u, tr("Processor signature"), hex(loadU32(p + 12, Endian::Little), 8));
            addField(u, tr("Loader revision"), hex(loadU32(p + 20, Endian::Little), 8));
            addField(u, tr("Platform mask"), hex(loadU32(p + 24, Endian::Little), 8));
            addField(u, tr("Data size"), QStringLiteral("%1 bytes").arg(loadU32(p + 28, Endian::Little)));
            addField(u, tr("Total size"), QStringLiteral("%1 bytes").arg(totalSize));
            addField(u, tr("Checksum"), tr("valid (32-bit sum is zero)"));
            result.structures.push_back(std::move(u));
            ++found;
        }
        if (chunkEnd == limit)
            break;
        chunkStart = chunkEnd;
    }
    if (found >= options.maxMicrocodes)
        result.warnings.append(tr("Microcode scan stopped at the configured limit (%1).").arg(options.maxMicrocodes));
    if (progress)
        progress(limit, limit);
}

void scanAmdPspDirectories(const ByteSource &source, const StructureScanOptions &options, StructureScanResult &result,
                           const CancellationToken &token)
{
    const uint64_t limit = std::min<uint64_t>(source.size(), options.maxMicrocodeScanBytes);
    uint32_t found = 0;
    constexpr uint64_t kScanChunk = 256 * 1024;
    uint64_t chunkStart = 0;
    while (chunkStart + kAmdPspMinSize <= limit && found < options.maxAmdDirectories) {
        token.throwIfCancelled();
        const uint64_t chunkEnd = std::min<uint64_t>(limit, chunkStart + kScanChunk);
        const Bytes data = source.read(chunkStart, chunkEnd - chunkStart);
        for (uint64_t i = 0; i + kAmdPspMinSize <= data.size() && found < options.maxAmdDirectories; i += 16) {
            const uint32_t sig = loadU32(data.data() + i, Endian::Little);
            if (sig != kAmdPspSignature && sig != kAmdComboSignature)
                continue;
            const uint64_t offset = chunkStart + i;
            FirmwareStructure d;
            d.kind = QStringLiteral("amd-psp-directory");
            d.key = keyPart(d.kind, offset);
            d.physicalOffset = offset;
            d.name = sig == kAmdPspSignature ? tr("AMD PSP firmware directory") : tr("AMD PSP combo directory");
            const uint32_t storedChecksum = loadU32(source.read(offset + 4, 4).data(), Endian::Little);
            const uint32_t totalEntries = loadU32(source.read(offset + 8, 4).data(), Endian::Little);
            const uint32_t headerSize = loadU32(source.read(offset + 12, 4).data(), Endian::Little);
            d.headerSize = headerSize;
            addField(d, tr("Signature"), sig == kAmdPspSignature ? QStringLiteral("$PSP") : QStringLiteral("$PS2"));
            addField(d, tr("Stored checksum"), hex(storedChecksum, 8));
            addField(d, tr("Entry count"), QString::number(totalEntries));
            addField(d, tr("Header size"), QString::number(headerSize));
            const bool headerPlausible = headerSize >= kAmdPspMinSize && headerSize <= kAmdPspMaxHeader &&
                                         (headerSize % 16) == 0 && totalEntries <= kAmdPspMaxEntries;
            const uint64_t entryBytes = uint64_t(totalEntries) * 16;
            const uint64_t tableSize = uint64_t(headerSize) + entryBytes;
            if (!headerPlausible || !source.inRange(offset, tableSize)) {
                d.supported = false;
                d.confidence = QStringLiteral("unsupported");
                d.size = kAmdPspMinSize;
                d.evidence = tr("Signature matched but the header/entry table bounds are not plausible; fields were not interpreted as a directory.");
                addWarning(d, tr("AMD directory candidate at %1 failed conservative header/table bounds validation.").arg(hex(offset)));
                result.structures.push_back(std::move(d));
                ++found;
                continue;
            }
            d.size = tableSize;
            d.supported = true;
            d.confidence = QStringLiteral("probable");
            d.evidence = tr("AMD PSP directory signature plus conservative header-size, entry-count and table-bounds validation. Vendor entry semantics are not decoded; raw entries are bounded below.");
            // Verify the documented 32-bit zero-sum checksum over the directory table. If it does
            // not match, keep the candidate visible but do not treat its entries as validated.
            uint32_t sum = 0;
            const Bytes table = source.read(offset, tableSize);
            for (uint64_t i = 0; i + 4 <= table.size(); i += 4)
                sum += loadU32(table.data() + i, Endian::Little);
            if (sum != 0) {
                d.confidence = QStringLiteral("probable");
                addWarning(d, tr("AMD directory table 32-bit zero-sum check did not pass; entry fields are reported as raw observations only."));
            } else {
                addField(d, tr("Table checksum"), tr("32-bit zero-sum check passed"));
            }
            for (uint32_t i = 0; i < totalEntries && i < 64; ++i) {
                const uint64_t entryOffset = uint64_t(headerSize) + uint64_t(i) * 16;
                const Bytes e = source.read(offset + entryOffset, 16);
                const uint32_t type = loadU32(e.data(), Endian::Little);
                const uint32_t subType = loadU32(e.data() + 4, Endian::Little);
                const uint32_t size = loadU32(e.data() + 8, Endian::Little);
                const uint32_t dataOffset = loadU32(e.data() + 12, Endian::Little);
                addField(d, tr("Entry %1").arg(i),
                         tr("type=%1 subType=%2 size=%3 offset=%4 (raw fields; not interpreted)")
                             .arg(hex(type, 8), hex(subType, 8))
                             .arg(size)
                             .arg(hex(dataOffset, 8)));
                if (size > 0 && dataOffset < source.size() && !source.inRange(dataOffset, size))
                    addWarning(d, tr("Entry %1 raw range lies outside the image and is not followed.").arg(i));
            }
            result.structures.push_back(std::move(d));
            ++found;
        }
        if (chunkEnd == limit)
            break;
        chunkStart = chunkEnd;
    }
}

} // namespace

QString firmwareFileModuleRole(uint8_t fileType)
{
    switch (fileType) {
    case 0x04: return QStringLiteral("pei");
    case 0x05: return QStringLiteral("dxe");
    case 0x06: return QStringLiteral("pei");
    case 0x07: return QStringLiteral("dxe");
    case 0x08: return QStringLiteral("pei+dxe");
    case 0x09: return QStringLiteral("dxe");
    case 0x0A: return QStringLiteral("smm");
    case 0x0C: return QStringLiteral("smm+dxe");
    case 0x0D: return QStringLiteral("smm");
    case 0x0E: return QStringLiteral("mm");
    case 0x0F: return QStringLiteral("mm");
    default: return QString();
    }
}

QString firmwareFileModuleRoleEvidence(uint8_t fileType)
{
    switch (fileType) {
    case 0x04: return QStringLiteral("FFS file type 0x04 (PEI_CORE)");
    case 0x05: return QStringLiteral("FFS file type 0x05 (DXE_CORE)");
    case 0x06: return QStringLiteral("FFS file type 0x06 (PEIM)");
    case 0x07: return QStringLiteral("FFS file type 0x07 (DRIVER)");
    case 0x08: return QStringLiteral("FFS file type 0x08 (COMBINED_PEIM_DRIVER)");
    case 0x09: return QStringLiteral("FFS file type 0x09 (APPLICATION)");
    case 0x0A: return QStringLiteral("FFS file type 0x0A (SMM)");
    case 0x0C: return QStringLiteral("FFS file type 0x0C (COMBINED_SMM_DXE)");
    case 0x0D: return QStringLiteral("FFS file type 0x0D (SMM_CORE)");
    case 0x0E: return QStringLiteral("FFS file type 0x0E (MM)");
    case 0x0F: return QStringLiteral("FFS file type 0x0F (MM_CORE)");
    default: return QString();
    }
}

StructureScanResult scanFirmwareStructures(const ByteSource &source, const StructureScanOptions &options,
                                           const CancellationToken &token, const ProgressFn &progress)
{
    StructureScanResult result;
    result.scannedBytes = source.size();
    if (source.size() == 0)
        return result;
    try {
        token.throwIfCancelled();
        parseIntelFlashDescriptor(source, result, token);
        if (progress)
            progress(std::min<uint64_t>(source.size(), 0x100), source.size());
        scanIntelMicrocode(source, options, result, token, progress);
        scanAmdPspDirectories(source, options, result, token);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = tr("Structure scan failed: %1").arg(QString::fromUtf8(e.what()));
    }
    return result;
}

} // namespace fs
