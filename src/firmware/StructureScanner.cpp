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
constexpr uint32_t kAmdPspL2Signature = 0x324C5024u; // bytes "$PL2"
constexpr uint32_t kAmdBiosSignature = 0x44484224u; // bytes "$BHD"
constexpr uint32_t kAmdBiosL2Signature = 0x324C4224u; // bytes "$BL2"
constexpr uint32_t kAmdComboSignature = 0x50535032u; // bytes "2PSP"
constexpr uint64_t kAmdPspMaxHeader = 0x4000;
constexpr uint32_t kAmdPspMaxEntries = 4096;
constexpr uint64_t kAmdPspMaxTableBytes = 64 * 1024;

uint32_t fletcher32(Bytes data)
{
    uint32_t sum1 = 0xFFFFu;
    uint32_t sum2 = 0xFFFFu;
    size_t i = 0;
    while (i + 1 < data.size()) {
        const uint32_t word = uint32_t(data[i]) | (uint32_t(data[i + 1]) << 8);
        i += 2;
        sum1 = (sum1 + word) % 65535u;
        sum2 = (sum2 + sum1) % 65535u;
    }
    if (i < data.size()) {
        sum1 = (sum1 + data[i]) % 65535u;
        sum2 = (sum2 + sum1) % 65535u;
    }
    return ((sum2 << 16) | sum1) & 0xFFFFFFFFu;
}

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
    struct DirectoryKind {
        uint32_t cookie;
        const char *kind;
        const char *name;
        bool combo;
        bool bios;
    };
    const std::array<DirectoryKind, 5> kinds = {{
        {kAmdPspSignature, "amd-psp-directory", "AMD PSP firmware directory", false, false},
        {kAmdPspL2Signature, "amd-psp-l2-directory", "AMD PSP L2 firmware directory", false, false},
        {kAmdBiosSignature, "amd-bios-directory", "AMD BIOS directory", false, true},
        {kAmdBiosL2Signature, "amd-bios-l2-directory", "AMD BIOS L2 directory", false, true},
        {kAmdComboSignature, "amd-combo-directory", "AMD PSP/BIOS combo directory", true, false},
    }};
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
            const DirectoryKind *matched = nullptr;
            for (const DirectoryKind &candidate : kinds) {
                if (candidate.cookie == sig) {
                    matched = &candidate;
                    break;
                }
            }
            if (!matched)
                continue;
            const uint64_t offset = chunkStart + i;
            FirmwareStructure d;
            d.kind = QString::fromLatin1(matched->kind);
            d.key = keyPart(d.kind, offset);
            d.physicalOffset = offset;
            d.name = tr(matched->name);
            if (!source.inRange(offset, 16)) {
                d.supported = false;
                d.confidence = QStringLiteral("unsupported");
                d.size = kAmdPspMinSize;
                d.evidence = tr("Recognized AMD directory cookie but the header is truncated.");
                addWarning(d, tr("AMD directory candidate at %1 is truncated.").arg(hex(offset)));
                result.structures.push_back(std::move(d));
                ++found;
                continue;
            }
            const Bytes head = source.read(offset, 16);
            const uint32_t storedChecksum = loadU32(head.data() + 4, Endian::Little);
            const uint32_t totalEntries = loadU32(head.data() + 8, Endian::Little);
            const uint32_t additional = loadU32(head.data() + 12, Endian::Little);
            uint64_t headerSize = matched->combo ? 32 : 16;
            const uint32_t entrySize = matched->bios ? 24 : 16;

            addField(d, tr("Signature"), QString::fromLatin1(reinterpret_cast<const char *>(&sig), 4) == QStringLiteral("$PSP") ? QStringLiteral("$PSP") : QStringLiteral("0x%1").arg(sig, 8, 16, QLatin1Char('0')));
            addField(d, tr("Stored checksum"), hex(storedChecksum, 8));
            addField(d, tr("Entry count"), QString::number(totalEntries));
            bool headerPlausible = totalEntries <= kAmdPspMaxEntries;
            if (!matched->combo) {
                const bool version1 = (additional & 0x80000000u) != 0;
                const uint32_t dirHeaderSize = (additional >> 20) & 0x0Fu;
                if (version1) {
                    if (dirHeaderSize > 5)
                        headerPlausible = false;
                    else
                        headerSize = 16ULL << dirHeaderSize;
                }
                addField(d, tr("Additional info raw"), hex(additional, 8));
                addField(d, tr("Directory header version"), QString::number(version1 ? 1 : 0));
                if (version1) {
                    addField(d, tr("Dir size raw"), QString::number(additional & 0xFFFFu));
                    addField(d, tr("SPI block size raw"), QString::number((additional >> 16) & 0x0Fu));
                    addField(d, tr("DirHeaderSize raw"), QString::number(dirHeaderSize));
                    addField(d, tr("Address mode raw"), QString::number((additional >> 24) & 0x03u));
                } else {
                    addField(d, tr("Dir size raw"), QString::number(additional & 0x03FFu));
                    addField(d, tr("SPI block size raw"), QString::number((additional >> 10) & 0x0Fu));
                    addField(d, tr("Base address raw"), hex((additional >> 14) & 0x7FFFu));
                    addField(d, tr("Address mode raw"), QString::number((additional >> 29) & 0x03u));
                }
            }
            const uint64_t tableSize = totalEntries > kAmdPspMaxEntries
                                           ? 0
                                           : headerSize + uint64_t(totalEntries) * entrySize;
            headerPlausible = headerPlausible && headerSize >= kAmdPspMinSize && headerSize <= kAmdPspMaxHeader &&
                              (headerSize % 16) == 0 && tableSize >= headerSize && tableSize <= kAmdPspMaxTableBytes;
            if (!headerPlausible || !source.inRange(offset, tableSize)) {
                d.supported = false;
                d.confidence = QStringLiteral("unsupported");
                d.size = kAmdPspMinSize;
                d.headerSize = headerSize;
                d.evidence = tr("Signature matched a known AMD directory cookie but header-size/entry-count/table bounds are not plausible; fields were not interpreted as a directory.");
                addWarning(d, tr("AMD directory candidate at %1 failed conservative header/table bounds validation.").arg(hex(offset)));
                result.structures.push_back(std::move(d));
                ++found;
                continue;
            }
            d.headerSize = headerSize;
            d.size = tableSize;
            d.supported = true;
            d.confidence = QStringLiteral("probable");
            d.evidence = tr("Recognized AMD directory cookie plus documented common-header, version-dependent header-size, entry-count, table-bounds and Fletcher32 checksum validation. Entry fields are reported as raw observations and are not followed or assigned vendor semantics.");
            addField(d, tr("Header size"), QString::number(headerSize));
            addField(d, tr("Entry size"), QString::number(entrySize));
            const Bytes table = source.read(offset, tableSize);
            const uint32_t calculatedChecksum = fletcher32(table.subspan(8));
            addField(d, tr("Calculated Fletcher32 checksum"), hex(calculatedChecksum, 8));
            if (calculatedChecksum == storedChecksum) {
                addField(d, tr("Table checksum"), tr("Fletcher32 passed"));
            } else {
                addWarning(d, tr("AMD directory table Fletcher32 checksum mismatch (stored %1, calculated %2); entry fields are reported as raw observations only.").arg(hex(storedChecksum, 8), hex(calculatedChecksum, 8)));
            }
            const uint32_t displayEntries = std::min<uint32_t>(totalEntries, 64);
            for (uint32_t e = 0; e < displayEntries; ++e) {
                const uint64_t entryRel = headerSize + uint64_t(e) * entrySize;
                const Bytes entry = table.subspan(static_cast<size_t>(entryRel), entrySize);
                if (matched->combo) {
                    addField(d, tr("Entry %1").arg(e),
                             tr("idSel=%1 id=%2 l2Address=%3 reserved=%4 (raw fields; not followed)")
                                 .arg(hex(loadU32(entry.data(), Endian::Little), 8), hex(loadU32(entry.data() + 4, Endian::Little), 8),
                                      hex(loadU32(entry.data() + 8, Endian::Little), 8), hex(loadU32(entry.data() + 12, Endian::Little), 8)));
                } else if (matched->bios) {
                    const uint16_t flags = loadU16(entry.data() + 2, Endian::Little);
                    addField(d, tr("Entry %1").arg(e),
                             tr("type=%1 regionType=%2 flags=%3 size=%4 address=%5 destination=%6 (raw fields; not followed)")
                                 .arg(QString::number(entry[0]), QString::number(entry[1]), hex(flags, 4), hex(loadU32(entry.data() + 4, Endian::Little), 8),
                                      hex(loadU64(entry.data() + 8, Endian::Little), 16), hex(loadU64(entry.data() + 16, Endian::Little), 16)));
                } else {
                    const uint16_t flags = loadU16(entry.data() + 2, Endian::Little);
                    const uint64_t addressWord = loadU64(entry.data() + 8, Endian::Little);
                    addField(d, tr("Entry %1").arg(e),
                             tr("type=%1 subProgram=%2 flags=%3 romId=%4 writable=%5 instance=%6 size=%7 address raw=%8 addrMode=%9 (raw fields; not followed)")
                                 .arg(hex(entry[0], 2), hex(entry[1], 2), hex(flags, 4))
                                 .arg(flags & 0x03u)
                                 .arg((flags >> 2) & 0x01u)
                                 .arg((flags >> 3) & 0x0Fu)
                                 .arg(hex(loadU32(entry.data() + 4, Endian::Little), 8), hex(addressWord, 16))
                                 .arg((addressWord >> 62) & 0x03u));
                }
            }
            if (totalEntries > displayEntries)
                addField(d, tr("Additional entries"), tr("%1 more entries not expanded").arg(totalEntries - displayEntries));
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
