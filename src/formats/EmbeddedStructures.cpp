#include "formats/EmbeddedResearch.h"

#include "core/Guid.h"
#include "core/Hash.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <zlib.h>

namespace fs {
namespace {

QString trEs(const char *text)
{
    return QCoreApplication::translate("EmbeddedStructures", text);
}

uint16_t be16(const uint8_t *p)
{
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}

uint32_t be32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

uint64_t be64(const uint8_t *p)
{
    return (uint64_t(be32(p)) << 32) | be32(p + 4);
}

uint16_t le16(const uint8_t *p)
{
    return static_cast<uint16_t>((uint16_t(p[1]) << 8) | p[0]);
}

uint32_t le32(const uint8_t *p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

uint64_t le64(const uint8_t *p)
{
    return uint64_t(le32(p)) | (uint64_t(le32(p + 4)) << 32);
}

QString hex32(uint32_t v)
{
    return QStringLiteral("0x%1").arg(v, 8, 16, QLatin1Char('0'));
}

QString hex64(uint64_t v)
{
    return QStringLiteral("0x%1").arg(v, 16, 16, QLatin1Char('0'));
}

QString hexOffset(uint64_t v)
{
    return QStringLiteral("0x%1").arg(v, 0, 16);
}

uint32_t crc32Bytes(Bytes bytes)
{
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, bytes.data(), static_cast<uInt>(bytes.size()));
    return static_cast<uint32_t>(crc & 0xFFFFFFFFu);
}

bool addWarn(QStringList &warnings, int max, const QString &message)
{
    if (warnings.size() >= max || message.isEmpty())
        return false;
    warnings.append(message.left(1000));
    return true;
}

QString guidString(const uint8_t *bytes, bool *ok = nullptr)
{
    const Guid g = Guid::fromRaw(bytes);
    if (ok)
        *ok = !g.isNil() && !g.isErased();
    return QString::fromStdString(g.toString()).toLower();
}

} // namespace

QString researchEvidenceKey(ResearchEvidence evidence)
{
    switch (evidence) {
    case ResearchEvidence::Declared: return QStringLiteral("declared");
    case ResearchEvidence::Observed: return QStringLiteral("observed");
    case ResearchEvidence::Inferred: return QStringLiteral("inferred");
    case ResearchEvidence::Unknown: return QStringLiteral("unknown");
    }
    return QStringLiteral("unknown");
}

QString researchEvidenceLabel(ResearchEvidence evidence)
{
    switch (evidence) {
    case ResearchEvidence::Declared: return trEs("Declared in static metadata");
    case ResearchEvidence::Observed: return trEs("Observed directly in bytes");
    case ResearchEvidence::Inferred: return trEs("Inferred by resolving metadata");
    case ResearchEvidence::Unknown: return trEs("Unknown / unresolved");
    }
    return trEs("Unknown / unresolved");
}

QVector<FormatSupportEntry> embeddedResearchSupportMatrix()
{
    auto entry = [](const QString &key, const QString &label, const QString &detection, const QString &structure,
                    const QString &semantics, const QString &extraction, const QStringList &limitations) {
        FormatSupportEntry e;
        e.formatKey = key;
        e.label = label;
        e.detection = detection;
        e.structure = structure;
        e.semantics = semantics;
        e.extraction = extraction;
        e.limitations = limitations;
        return e;
    };
    QVector<FormatSupportEntry> out;
    out.append(entry(QStringLiteral("firmware.fdt"), trEs("Flattened Device Tree (FDT/DTB)"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("semantic"),
                     QStringLiteral("read-only-slice"),
                     {trEs("Tree describes static declarations only; no runtime claim, no dtc validation."),
                      trEs("Unknown properties are preserved as bounded raw summaries, not guessed."),
                      trEs("Interrupt specifier cells are not converted into operating-system IRQ numbers.")}));
    out.append(entry(QStringLiteral("container.fit"), trEs("U-Boot FIT image"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("partial"),
                     QStringLiteral("supports-regions"),
                     {trEs("Image data and configuration references are resolved; signatures are recorded but not cryptographically verified."),
                      trEs("Hashes are verified only for bounded payloads and supported algorithms.")}));
    out.append(entry(QStringLiteral("container.uimage"), trEs("U-Boot legacy uImage"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("metadata"),
                     QStringLiteral("supports-regions"),
                     {trEs("Legacy CRC-32 checks are validated; multi-file tables are parsed structurally."),
                      trEs("Compression decoding depends on linked decoders; bzip2/LZO/LZ4 are reported unsupported."),
                      trEs("Entry-point/load-address values are declared metadata, not execution evidence.")}));
    out.append(entry(QStringLiteral("container.android-boot"), trEs("Android boot image"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("metadata"),
                     QStringLiteral("supports-regions"),
                     {trEs("Header v0-v4 validation checks magic, page alignment, component offsets and bounds."),
                      trEs("Component CRC/AVB/signature verification is not performed; stored id bytes are not treated as verified signatures."),
                      trEs("Load/entry addresses, OS version, security patch and cmdline are declared header metadata, not runtime facts.")}));
    out.append(entry(QStringLiteral("container.android-sparse"), trEs("Android sparse image"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("partial"),
                     QStringLiteral("safe-lazy"),
                     {trEs("Chunk headers, block counts and bounds are validated with overflow-safe arithmetic."),
                      trEs("Expansion is bounded by output/ratio budgets and verifies sparse CRC32 chunks and optional header checksum when expanded."),
                      trEs("Expanded bytes are derived data and never presented as original physical bytes.")}));
    out.append(entry(QStringLiteral("flash.intel-ifd"), trEs("Intel Flash Descriptor"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("regions"),
                     QStringLiteral("supports-regions"),
                     {trEs("FLMAP-derived base addresses and FLREG bounds are validated; vendor-specific locks/straps are not interpreted."),
                      trEs("Out-of-image or reversed regions are reported explicitly and never fabricated.")}));
    out.append(entry(QStringLiteral("flash.cbfs"), trEs("coreboot CBFS"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("partial"),
                     QStringLiteral("supports-regions"),
                     {trEs("File metadata and known attributes are parsed; cryptographic hash attributes are preserved but not verified."),
                      trEs("Compressed files are decoded only by linked bounded decoders; unknown attributes remain opaque.")}));
    out.append(entry(QStringLiteral("partition.mbr"), trEs("MBR partition table"),
                     QStringLiteral("probable"), QStringLiteral("primary-entries"), QStringLiteral("metadata"),
                     QStringLiteral("supports-regions"),
                     {trEs("Primary entries are decoded; extended/logical partitions are not followed."),
                      trEs("CHS geometry bytes are not interpreted.")}));
    out.append(entry(QStringLiteral("partition.gpt"), trEs("GUID Partition Table"),
                     QStringLiteral("confirmed"), QStringLiteral("full-with-crc"), QStringLiteral("metadata"),
                     QStringLiteral("supports-regions"),
                     {trEs("Header and entry-array CRC-32 values are validated; backup headers are checked when in bounds."),
                      trEs("Only 512-byte logical sectors are accepted; other sector sizes are reported unsupported.")}));
    out.append(entry(QStringLiteral("filesystem.squashfs"), trEs("SquashFS 4.0"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"), {trEs("Read-only filesystem metadata; write operations are outside the product by design.")}));
    out.append(entry(QStringLiteral("filesystem.cramfs"), trEs("CramFS"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"), {trEs("Read-only metadata extraction.")}));
    out.append(entry(QStringLiteral("filesystem.ext"), trEs("ext2/ext3/ext4"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"), {trEs("Journal replay and filesystem repair are not performed.")}));
    out.append(entry(QStringLiteral("archive.cpio-newc"), trEs("CPIO newc archive"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"), {trEs("Traversal names and device nodes are metadata-only.")}));
    out.append(entry(QStringLiteral("archive.cpio-crc"), trEs("CPIO CRC archive"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"), {trEs("Checksum mismatches are reported without forbidding inspection.")}));
    out.append(entry(QStringLiteral("flash.ubi"), trEs("UBI container"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("partial"),
                     QStringLiteral("supports-regions"),
                     {trEs("Big-endian erase-counter/VID headers, header CRC-32 values, volume table records and LEB mappings are validated with overflow-safe bounds."),
                      trEs("UBIFS volumes are decoded into bounded read-only filesystem trees; other volume contents remain opaque metadata."),
                      trEs("No flash writes, wear-leveling simulation, mounting or repair are implemented.")}));
    out.append(entry(QStringLiteral("filesystem.ubifs"), trEs("UBIFS filesystem"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("filesystem"),
                     QStringLiteral("safe-lazy"),
                     {trEs("Superblock, inode, dentry and data node CRC-32 values are checked; directory names are constrained and cycles are not descended twice."),
                      trEs("Compression modes none, LZO1X, raw zlib/deflate and zstd are decoded with 4096-byte per-block bounds; encrypted content is not decrypted."),
                      trEs("Journal replay, orphan cleanup, LPT reconstruction and authentication/HMAC verification are not implemented; removed/orphan inodes are not exposed."),
                      trEs("Read-only static metadata only; no flash writes, mounting or repair.")}));
    out.append(entry(QStringLiteral("compressed.bzip2"), trEs("BZip2 stream"),
                     QStringLiteral("probable"), QStringLiteral("signature"), QStringLiteral("unsupported"),
                     QStringLiteral("read-only-slice"), {trEs("No bounded BZip2 decoder is linked; bytes are preserved as opaque evidence.")}));
    out.append(entry(QStringLiteral("compressed.lz4"), trEs("LZ4 legacy stream"),
                     QStringLiteral("probable"), QStringLiteral("signature"), QStringLiteral("unsupported"),
                     QStringLiteral("read-only-slice"), {trEs("No bounded LZ4 decoder is linked; bytes are preserved as opaque evidence.")}));
    out.append(entry(QStringLiteral("executable.elf"), trEs("ELF executable/library"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("architecture-aware"),
                     QStringLiteral("read-only-slice"),
                     {trEs("Static header/segment/section/symbol metadata only; never executed or loaded.")}));
    out.append(entry(QStringLiteral("executable.pe"), trEs("PE/COFF executable"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("architecture-aware"),
                     QStringLiteral("read-only-slice"),
                     {trEs("Static header/segment/section/symbol metadata only; never executed or loaded.")}));
    out.append(entry(QStringLiteral("executable.te"), trEs("UEFI TE executable"),
                     QStringLiteral("confirmed"), QStringLiteral("full"), QStringLiteral("architecture-aware"),
                     QStringLiteral("read-only-slice"),
                     {trEs("Static header/section metadata only; never executed or loaded.")}));
    return out;
}

QJsonObject embeddedResearchSupportMatrixToJson()
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.embedded-support-matrix.v1"));
    QJsonArray arr;
    for (const FormatSupportEntry &e : embeddedResearchSupportMatrix()) {
        arr.append(QJsonObject{{QStringLiteral("formatKey"), e.formatKey},
                               {QStringLiteral("label"), e.label},
                               {QStringLiteral("detection"), e.detection},
                               {QStringLiteral("structure"), e.structure},
                               {QStringLiteral("semantics"), e.semantics},
                               {QStringLiteral("extraction"), e.extraction},
                               {QStringLiteral("writeSupport"), e.writeSupport},
                               {QStringLiteral("limitations"), QJsonArray::fromStringList(e.limitations)}});
    }
    o.insert(QStringLiteral("formats"), arr);
    o.insert(QStringLiteral("globalLimitations"), QJsonArray::fromStringList(QStringList{
                                                      trEs("All analysis is static and read-only. Declared firmware metadata does not prove actual boot behavior."),
                                                      trEs("No flashing, raw device access, mounting, module loading, firmware execution or privilege escalation is implemented."),
                                                      trEs("Only algorithms implemented with bounded decoders are decoded; unsupported structures are reported explicitly."),
                                                  }));
    return o;
}

// ---------------------------------------------------------------------------
// Intel Flash Descriptor
// ---------------------------------------------------------------------------

namespace {

const std::array<const char *, 16> kIntelRegionKeys = {
    "fd",
    "bios",
    "me",
    "gbe",
    "pd",
    "devexp",
    "bios2",
    "res7",
    "ec",
    "devexp2",
    "ie",
    "10gbe0",
    "10gbe1",
    "res13",
    "res14",
    "ptt",
};

const std::array<const char *, 16> kIntelRegionNames = {
    "Flash Descriptor",
    "BIOS",
    "Intel Management Engine",
    "GbE",
    "Platform Data",
    "Device Expansion 1",
    "Secondary BIOS",
    "Reserved 7",
    "EC/BMC",
    "Device Expansion 2",
    "IE",
    "10GbE 0",
    "10GbE 1",
    "Reserved 13",
    "Reserved 14",
    "PTT",
};

} // namespace

IntelDescriptorInfo parseIntelDescriptor(const ByteSource &source, uint64_t offset, uint64_t available,
                                         const CancellationToken &token)
{
    IntelDescriptorInfo out;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("Intel descriptor view lies outside the backing byte source.");
        return out;
    }
    if (available < 0x30) {
        out.error = trEs("Image is too small to contain an Intel flash descriptor.");
        return out;
    }
    uint64_t sigRel = kInvalidOffset;
    const uint64_t candidates[2] = {0x10, 0x20};
    for (uint64_t c : candidates) {
        if (c + 16 > available)
            continue;
        const Bytes b = source.read(offset + c, 4);
        if (b.size() == 4 && le32(b.data()) == 0x0FF0A55Au) {
            sigRel = c;
            break;
        }
    }
    if (sigRel == kInvalidOffset) {
        out.error = trEs("Intel flash descriptor signature 0x0FF0A55A was not found at offset 0x10 or 0x20.");
        return out;
    }
    const Bytes header = source.read(offset + sigRel, 16);
    if (header.size() < 16) {
        out.error = trEs("Intel flash descriptor header is truncated.");
        return out;
    }
    out.signatureOffset = offset + sigRel;
    out.flvalsig = le32(header.data());
    out.flmap0 = le32(header.data() + 4);
    out.flmap1 = le32(header.data() + 8);
    out.flmap2 = le32(header.data() + 12);
    if (out.flvalsig != 0x0FF0A55Au) {
        out.error = trEs("Intel flash descriptor signature mismatch.");
        return out;
    }
    if (out.flmap0 == 0xFFFFFFFFu || out.flmap1 == 0xFFFFFFFFu || out.flmap2 == 0xFFFFFFFFu) {
        addWarn(out.warnings, 64, trEs("One or more FLMAP registers are erased (0xFFFFFFFF); the descriptor is reported as suspect."));
    }
    // Authoritative flashrom/ifdtool formulas: base = (field_byte << 4), aligned to 16 bytes.
    out.componentBase = uint64_t(out.flmap0 & 0xFFu) << 4;
    out.regionBase = uint64_t((out.flmap0 >> 16) & 0xFFu) << 4;
    out.masterBase = uint64_t(out.flmap1 & 0xFFu) << 4;
    out.ichStrapBase = uint64_t((out.flmap1 >> 16) & 0xFFu) << 4;
    out.mchStrapBase = uint64_t(out.flmap2 & 0xFFu) << 4;
    out.declaredRegionCount = static_cast<int>((out.flmap0 >> 24) & 0x7u) + 1;
    if (out.componentBase + 4 > available) {
        out.error = trEs("FLCOMP component base %1 lies outside the bounded image view.").arg(hexOffset(out.componentBase));
        return out;
    }
    out.flcomp = le32(source.read(offset + out.componentBase, 4).data());
    if (out.regionBase < 0x10 || out.regionBase + 16 * 4 > available) {
        out.error = trEs("FLREG region table base %1 is invalid or outside the image.").arg(hexOffset(out.regionBase));
        return out;
    }
    // Older platforms define fewer FLREG slots and place the FLMSTR table right after them; never
    // decode master access registers as flash regions.
    const uint64_t regionSlots = out.masterBase > out.regionBase ? std::min<uint64_t>(16, (out.masterBase - out.regionBase) / 4) : 16;
    for (int i = 0; i < static_cast<int>(regionSlots); ++i) {
        token.throwIfCancelled();
        IntelFlashRegion r;
        r.index = i;
        r.key = QString::fromLatin1(kIntelRegionKeys[static_cast<size_t>(i)]);
        r.name = trEs(kIntelRegionNames[static_cast<size_t>(i)]);
        const Bytes rb = source.read(offset + out.regionBase + static_cast<uint64_t>(i) * 4, 4);
        r.flreg = le32(rb.data());
        r.base = (uint64_t(r.flreg & 0x7FFFu)) << 12;
        r.rawLimit = ((uint64_t((r.flreg >> 16) & 0x7FFFu)) << 12) | 0xFFFu;
        if (r.flreg == 0xFFFFFFFFu || (r.flreg == 0 && i != 0)) {
            r.used = false;
            r.supported = true;
            out.regions.append(std::move(r));
            continue;
        }
        // FLREG0 == 0 decodes as the 4 KiB descriptor region (base 0, limit 0xFFF).
        r.used = true;
        if (r.rawLimit < r.base) {
            r.reversed = true;
            r.used = false;
            r.supported = true; // reversed FLREG means "region unused" in the authoritative definitions
            r.warnings.append(trEs("FLREG base is above its limit; treated as an unused region per Intel definition."));
            out.regions.append(std::move(r));
            continue;
        }
        r.rawSize = r.rawLimit - r.base + 1;
        if (r.base >= available) {
            r.presentInImage = false;
            r.supported = false;
            r.accessibleOffset = kInvalidOffset;
            r.accessibleSize = 0;
            r.warnings.append(trEs("Region %1 starts at %2, beyond the %3-byte image view; no bytes are present.")
                                  .arg(r.index)
                                  .arg(hexOffset(r.base))
                                  .arg(available));
            out.regions.append(std::move(r));
            continue;
        }
        r.presentInImage = true;
        r.accessibleOffset = offset + r.base;
        const uint64_t avail = available - r.base;
        if (r.rawSize > avail) {
            r.accessibleSize = avail;
            r.truncated = true;
            r.warnings.append(trEs("Region %1 extends beyond the image view; accessible length was clipped to %2 bytes of %3 declared.")
                                  .arg(r.index)
                                  .arg(avail)
                                  .arg(r.rawSize));
        } else {
            r.accessibleSize = r.rawSize;
        }
        out.regions.append(std::move(r));
    }
    out.ok = true;
    return out;
}

QJsonObject intelDescriptorToJson(const IntelDescriptorInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.intel-ifd.v1"));
    if (info.signatureOffset != kInvalidOffset)
        o.insert(QStringLiteral("signatureOffset"), hexOffset(info.signatureOffset));
    o.insert(QStringLiteral("flvalsig"), hex32(info.flvalsig));
    o.insert(QStringLiteral("flmap0"), hex32(info.flmap0));
    o.insert(QStringLiteral("flmap1"), hex32(info.flmap1));
    o.insert(QStringLiteral("flmap2"), hex32(info.flmap2));
    o.insert(QStringLiteral("flcomp"), hex32(info.flcomp));
    o.insert(QStringLiteral("componentBase"), hexOffset(info.componentBase));
    o.insert(QStringLiteral("regionBase"), hexOffset(info.regionBase));
    o.insert(QStringLiteral("masterBase"), hexOffset(info.masterBase));
    o.insert(QStringLiteral("ichStrapBase"), hexOffset(info.ichStrapBase));
    o.insert(QStringLiteral("mchStrapBase"), hexOffset(info.mchStrapBase));
    o.insert(QStringLiteral("declaredRegionCount"), info.declaredRegionCount);
    o.insert(QStringLiteral("truncated"), info.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    QJsonArray regions;
    for (const IntelFlashRegion &r : info.regions) {
        QJsonObject ro;
        ro.insert(QStringLiteral("index"), r.index);
        ro.insert(QStringLiteral("key"), r.key);
        ro.insert(QStringLiteral("name"), r.name);
        ro.insert(QStringLiteral("flreg"), hex32(r.flreg));
        ro.insert(QStringLiteral("used"), r.used);
        ro.insert(QStringLiteral("reversed"), r.reversed);
        ro.insert(QStringLiteral("supported"), r.supported);
        ro.insert(QStringLiteral("presentInImage"), r.presentInImage);
        ro.insert(QStringLiteral("truncated"), r.truncated);
        ro.insert(QStringLiteral("base"), hexOffset(r.base));
        ro.insert(QStringLiteral("rawLimit"), hexOffset(r.rawLimit));
        ro.insert(QStringLiteral("rawSize"), static_cast<double>(r.rawSize));
        ro.insert(QStringLiteral("accessibleSize"), static_cast<double>(r.accessibleSize));
        if (r.accessibleOffset != kInvalidOffset)
            ro.insert(QStringLiteral("accessibleSourceOffset"), hexOffset(r.accessibleOffset));
        ro.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
        regions.append(ro);
    }
    o.insert(QStringLiteral("regions"), regions);
    o.insert(QStringLiteral("limitations"),
             trEs("Only documented FLMAP/FLREG region geometry is interpreted. Straps, locks, vendor policy and hidden regions are not decoded or modified."));
    return o;
}

// ---------------------------------------------------------------------------
// CBFS
// ---------------------------------------------------------------------------

namespace {

QString cbfsTypeName(uint32_t type)
{
    switch (type) {
    case 0x00000000u: return QStringLiteral("deleted");
    case 0xFFFFFFFFu: return QStringLiteral("null");
    case 0x01: return QStringLiteral("bootblock");
    case 0x02: return QStringLiteral("cbfs-header");
    case 0x03: return QStringLiteral("ecbfs-mcache");
    case 0x10: return QStringLiteral("legacy-stage");
    case 0x11: return QStringLiteral("stage");
    case 0x20: return QStringLiteral("self");
    case 0x21: return QStringLiteral("fit-payload");
    case 0x30: return QStringLiteral("optionrom");
    case 0x40: return QStringLiteral("bootsplash");
    case 0x50: return QStringLiteral("raw");
    case 0x51: return QStringLiteral("vsa");
    case 0x52: return QStringLiteral("mbi");
    case 0x53: return QStringLiteral("microcode");
    case 0x54: return QStringLiteral("intel-fit");
    case 0x60: return QStringLiteral("fsp");
    case 0x61: return QStringLiteral("mrc");
    case 0x62: return QStringLiteral("mma");
    case 0x63: return QStringLiteral("efi");
    case 0x70: return QStringLiteral("struct");
    case 0x80: return QStringLiteral("amdfw");
    case 0xAA: return QStringLiteral("cmos-default");
    case 0xAB: return QStringLiteral("spd");
    case 0xAC: return QStringLiteral("mrc-cache");
    case 0x01AA: return QStringLiteral("cmos-layout");
    default: return QStringLiteral("type-0x%1").arg(type, 0, 16);
    }
}

QString cbfsCompressionName(uint32_t id)
{
    switch (id) {
    case 0: return QStringLiteral("none");
    case 1: return QStringLiteral("lzma");
    case 2: return QStringLiteral("lz4");
    case 3: return QStringLiteral("zstd");
    default: return QStringLiteral("compression-%1").arg(id);
    }
}

bool validCbfsCompression(uint32_t id)
{
    return id <= 3;
}

QString cbfsArchitectureName(uint32_t arch)
{
    switch (arch) {
    case 0xFFFFFFFFu: return QStringLiteral("unknown/legacy");
    case 0x00000001u: return QStringLiteral("x86");
    case 0x00000010u: return QStringLiteral("arm");
    case 0x0000AA64u: return QStringLiteral("aarch64");
    case 0x00000100u: return QStringLiteral("mips");
    case 0xC001D0DEu: return QStringLiteral("riscv");
    case 0x407570FFu: return QStringLiteral("ppc64");
    default: return QStringLiteral("architecture-0x%1").arg(arch, 8, 16, QLatin1Char('0'));
    }
}

bool readCStringAt(const ByteSource &source, uint64_t absolute, uint64_t limit, uint64_t maxLen, QString &out, uint64_t &consumed)
{
    out.clear();
    consumed = 0;
    if (absolute > limit || limit > source.size())
        return false;
    const uint64_t avail = std::min<uint64_t>(limit - absolute, maxLen);
    for (uint64_t i = 0; i < avail; i += 256) {
        const uint64_t take = std::min<uint64_t>(avail - i, 256);
        const Bytes b = source.read(absolute + i, take);
        for (size_t j = 0; j < b.size(); ++j) {
            if (b[j] == 0) {
                const QByteArray raw = toQByteArray(source.read(absolute, i + j));
                out = QString::fromUtf8(raw.constData(), static_cast<qsizetype>(raw.size())).left(512);
                consumed = i + j + 1;
                return true;
            }
        }
        if (b.empty())
            break;
    }
    return false;
}

struct ParsedCbfsCandidate {
    CbfsInfo info;
};

bool parseCbfsAt(const ByteSource &source, uint64_t offset, uint64_t available, uint64_t masterRel,
                 const EmbeddedLimits &limits, bool requireComplete, CbfsInfo &out, const CancellationToken &token)
{
    if (masterRel + 32 > available)
        return false;
    const Bytes h = source.read(offset + masterRel, 32);
    if (h.size() < 32 || be32(h.data()) != 0x4F524243u)
        return false;
    const uint32_t version = be32(h.data() + 4);
    if (version != 0x31313131u && version != 0x31313132u)
        return false;
    const uint32_t romSize = be32(h.data() + 8);
    const uint32_t bootblockSize = be32(h.data() + 12);
    const uint32_t align = be32(h.data() + 16);
    const uint32_t headersOffset = be32(h.data() + 20);
    const uint32_t arch = be32(h.data() + 24);
    if (align < 16 || align > 4096 || (align & (align - 1)) != 0)
        return false;
    if (align != 64)
        addWarn(out.warnings, 64, trEs("CBFS master header alignment is %1 instead of the documented 64 bytes.").arg(align));
    if (romSize < headersOffset || headersOffset < masterRel + 32 || headersOffset >= available)
        return false;
    if (uint64_t(romSize) > available) {
        if (requireComplete)
            return false;
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("CBFS declared romsize %1 exceeds the %2-byte view; parsing was clipped to the available bytes.").arg(romSize).arg(available));
    }
    const uint64_t romEnd = std::min<uint64_t>(romSize, available);
    if (headersOffset >= romEnd)
        return false;
    out.masterHeaderOffset = offset + masterRel;
    out.magic = 0x4F524243u;
    out.version = version;
    out.versionNumber = version == 0x31313132u ? 2 : 1;
    out.romSize = romSize;
    out.bootblockSize = bootblockSize;
    out.alignment = align;
    out.filesStart = static_cast<uint32_t>(std::min<uint64_t>(offset + headersOffset, 0xFFFFFFFFULL));
    out.architecture = arch;
    out.architectureName = cbfsArchitectureName(arch);

    // Walk file entries with the coreboot 64-byte alignment rule and bounded gap scanning.
    uint64_t rel = headersOffset;
    const int maxFiles = std::max(1, std::min(limits.maxFiles, 8192));
    int scanIterations = 0;
    int gaps = 0;
    const int maxIterations = 262144;
    while (rel + 24 <= romEnd && out.files.size() < maxFiles && ++scanIterations <= maxIterations) {
        token.throwIfCancelled();
        if (rel % align != 0) {
            const uint64_t aligned = alignUp(rel, align);
            if (aligned <= rel) {
                addWarn(out.warnings, 64, trEs("CBFS alignment arithmetic did not advance; scanning stopped."));
                break;
            }
            rel = aligned;
            if (rel + 24 > romEnd)
                break;
        }
        const Bytes fh = source.read(offset + rel, 24);
        if (fh.size() < 24) {
            out.truncated = true;
            break;
        }
        if (std::memcmp(fh.data(), "LARCHIVE", 8) != 0) {
            ++gaps;
            rel += align;
            continue;
        }
        const uint32_t len = be32(fh.data() + 8);
        const uint32_t type = be32(fh.data() + 12);
        const uint32_t attrOff = be32(fh.data() + 16);
        const uint32_t dataOff = be32(fh.data() + 20);
        uint64_t dataPos = 0, dataEnd = 0;
        bool boundsOk = checkedAdd(rel, dataOff, dataPos) && checkedAdd(dataPos, len, dataEnd) && dataEnd <= romEnd;
        if (!boundsOk || dataOff < 24 || dataOff > romEnd - rel || attrOff > dataOff ||
            (attrOff != 0 && attrOff < 24)) {
            addWarn(out.warnings, 64, trEs("Malformed CBFS file header at %1 (offset/length fields out of bounds); entry was skipped.").arg(hexOffset(offset + rel)));
            rel += align;
            continue;
        }
        const uint64_t filenameStart = rel + 24;
        const uint64_t filenameLimit = rel + (attrOff != 0 ? attrOff : dataOff);
        QString name;
        uint64_t consumed = 0;
        if (!readCStringAt(source, offset + filenameStart, offset + filenameLimit, 256, name, consumed) || consumed <= 1) {
            addWarn(out.warnings, 64, trEs("Malformed CBFS filename at %1 (missing NUL terminator or empty name); entry was skipped.").arg(hexOffset(offset + rel)));
            rel += align;
            continue;
        }
        CbfsFileEntry entry;
        entry.index = out.files.size();
        entry.headerOffset = offset + rel;
        entry.dataOffset = offset + dataPos;
        entry.dataLength = len;
        entry.type = type;
        entry.typeName = cbfsTypeName(type);
        entry.name = name.left(256);
        entry.emptyEntry = (type == 0 || type == 0xFFFFFFFFu) && len == 0;
        if (attrOff != 0) {
            uint64_t cur = rel + attrOff;
            const uint64_t attrEnd = rel + dataOff;
            while (cur + 8 <= attrEnd) {
                token.throwIfCancelled();
                const Bytes ah = source.read(offset + cur, 8);
                const uint32_t tag = be32(ah.data());
                const uint32_t alen = be32(ah.data() + 4);
                if (alen < 8 || (alen % 4) != 0 || alen > attrEnd - cur) {
                    entry.warnings.append(trEs("Malformed CBFS attribute at %1; remaining attributes were not parsed.")
                                              .arg(hexOffset(offset + cur)));
                    break;
                }
                CbfsAttribute attr;
                attr.tag = tag;
                attr.length = alen;
                attr.offset = offset + cur;
                attr.rawPrefix = toQByteArray(source.read(offset + cur + 8, std::min<uint32_t>(alen - 8, 64)));
                attr.rawTruncated = alen - 8 > 64;
                if (tag == 0x42435A4Cu) { // 'BCZL' compression
                    attr.tagKey = QStringLiteral("compression");
                    if (alen >= 16) {
                        attr.compressionId = be32(source.read(offset + cur + 8, 4).data());
                        attr.decompressedSize = be32(source.read(offset + cur + 12, 4).data());
                        attr.compressionName = cbfsCompressionName(attr.compressionId);
                        if (!validCbfsCompression(attr.compressionId)) {
                            attr.supported = false;
                            attr.warnings.append(trEs("CBFS compression id %1 is not documented; data is preserved undecoded.").arg(attr.compressionId));
                        }
                        if (entry.compressionId != 0 && entry.compressionId != attr.compressionId)
                            entry.warnings.append(trEs("Multiple compression attributes disagree on CBFS file %1.").arg(entry.name));
                        entry.compressionId = attr.compressionId;
                        entry.compressionName = attr.compressionName;
                        entry.decompressedSize = attr.decompressedSize;
                    } else {
                        attr.supported = false;
                        attr.warnings.append(trEs("Compression attribute is shorter than 16 bytes."));
                    }
                } else if (tag == 0x68736148u) { // 'hsaH' hash
                    attr.tagKey = QStringLiteral("hash");
                    attr.supported = true;
                    attr.warnings.append(trEs("CBFS hash attribute was preserved as raw metadata and was not cryptographically verified."));
                } else if (tag == 0x42435350u) { // 'BCSP' position
                    attr.tagKey = QStringLiteral("position");
                    if (alen >= 12)
                        attr.position = be32(source.read(offset + cur + 8, 4).data());
                    else
                        attr.warnings.append(trEs("Position attribute is shorter than 12 bytes."));
                } else if (tag == 0x42434C41u) { // 'BCLA' alignment
                    attr.tagKey = QStringLiteral("alignment");
                    if (alen >= 12) {
                        attr.alignment = be32(source.read(offset + cur + 8, 4).data());
                        if (attr.alignment != 0 && (attr.alignment & (attr.alignment - 1)) != 0) {
                            attr.supported = false;
                            attr.warnings.append(trEs("Alignment attribute is not a power of two."));
                        }
                    } else {
                        attr.warnings.append(trEs("Alignment attribute is shorter than 12 bytes."));
                    }
                } else if (tag == 0x32494242u) { // '2IBB' IBB
                    attr.tagKey = QStringLiteral("ibb");
                } else if (tag == 0x47444150u) { // 'GNDP' padding
                    attr.tagKey = QStringLiteral("padding");
                } else if (tag == 0x53746748u) { // 'StgH' stage header
                    attr.tagKey = QStringLiteral("stageheader");
                    if (alen >= 24) {
                        const Bytes sh = source.read(offset + cur + 8, 16);
                        attr.loadAddress = be64(sh.data());
                        attr.entryOffset = be32(sh.data() + 8);
                        attr.memoryLength = be32(sh.data() + 12);
                        entry.hasStageHeader = true;
                        entry.loadAddress = attr.loadAddress;
                        entry.entryOffset = attr.entryOffset;
                        entry.memoryLength = attr.memoryLength;
                    } else {
                        attr.supported = false;
                        attr.warnings.append(trEs("Stage header attribute is shorter than 24 bytes."));
                    }
                } else {
                    attr.tagKey = QStringLiteral("tag-0x%1").arg(tag, 0, 16);
                    attr.supported = false;
                    attr.warnings.append(trEs("Unrecognized CBFS attribute tag 0x%1 was preserved as opaque metadata.").arg(tag, 0, 16));
                }
                entry.attributes.append(std::move(attr));
                cur += alen;
            }
            if (cur != attrEnd)
                entry.warnings.append(trEs("CBFS attribute area for %1 has %2 trailing unparsed bytes.").arg(entry.name).arg(attrEnd - cur));
        }
        if (entry.compressionId == 2) {
            entry.supported = true;
            entry.warnings.append(trEs("CBFS file %1 uses LZ4 compression; no bounded LZ4 decoder is linked, so payload remains metadata/raw-only.").arg(entry.name));
        } else if (entry.compressionId == 1 || entry.compressionId == 3) {
            if (entry.decompressedSize > limits.maxSingleDecompressedBytes)
                entry.warnings.append(trEs("CBFS file %1 declares decompressed size %2 beyond the configured single-stream bound.").arg(entry.name).arg(entry.decompressedSize));
        }
        if (len > 0 && dataOff + 0ULL > romSize)
            entry.truncated = true;
        out.files.append(std::move(entry));
        const uint64_t next = dataEnd;
        if (next <= rel) {
            addWarn(out.warnings, 64, trEs("CBFS file entry at %1 did not advance; scan stopped.").arg(hexOffset(offset + rel)));
            break;
        }
        rel = next;
    }
    if (scanIterations > maxIterations) {
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("CBFS scan iteration bound reached."));
    }
    if (out.files.size() >= maxFiles) {
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("CBFS file bound reached; remaining entries were not inspected."));
    }
    if (gaps > 0)
        addWarn(out.warnings, 64, trEs("Skipped %1 aligned non-LARCHIVE slot(s) while walking CBFS.").arg(gaps));
    out.ok = true;
    return true;
}

} // namespace

CbfsInfo parseCbfs(const ByteSource &source, uint64_t offset, uint64_t available, const EmbeddedLimits &limits,
                   const CancellationToken &token)
{
    CbfsInfo out;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("CBFS view lies outside the backing byte source.");
        return out;
    }
    if (available < 32) {
        out.error = trEs("CBFS view is shorter than the 32-byte master header.");
        return out;
    }
    const uint64_t scanLimit = std::min<uint64_t>(available, 16ULL * 1024 * 1024);
    if (scanLimit < available) {
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("CBFS master-header search was bounded to the first %1 bytes; image tail was not scanned.").arg(scanLimit));
    }
    constexpr uint64_t kChunk = 256 * 1024;
    const QByteArray magic = QByteArrayLiteral("ORBC");
    uint64_t found = kInvalidOffset;
    uint64_t start = 0;
    QByteArray carry;
    uint64_t carryBase = 0;
    while (start < scanLimit && found == kInvalidOffset) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(scanLimit - start, kChunk);
        QByteArray block = carry;
        const uint64_t blockBase = carry.isEmpty() ? start : carryBase;
        block.append(toQByteArray(source.read(offset + start, take)));
        qsizetype pos = block.indexOf(magic);
        if (pos >= 0)
            found = blockBase + static_cast<uint64_t>(pos);
        // Keep 3 overlap bytes for a signature crossing a chunk boundary.
        if (found == kInvalidOffset && block.size() > 3) {
            carryBase = blockBase + static_cast<uint64_t>(block.size() - 3);
            carry = block.right(3);
        } else {
            carry.clear();
        }
        start += take;
    }
    if (found == kInvalidOffset) {
        out.error = trEs("CBFS master header magic 'ORBC' was not found within the bounded scan range.");
        return out;
    }
    CbfsInfo parsed;
    if (!parseCbfsAt(source, offset, available, found, limits, true, parsed, token)) {
        // Retry allowing truncated declared romsize, but keep the parser outcome explicit.
        CbfsInfo clipped;
        if (!parseCbfsAt(source, offset, available, found, limits, false, clipped, token)) {
            out.error = trEs("CBFS master header was found at %1 but its fields/entry area are malformed.").arg(hexOffset(offset + found));
            return out;
        }
        parsed = std::move(clipped);
    }
    return parsed;
}

QJsonObject cbfsInfoToJson(const CbfsInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cbfs.v1"));
    o.insert(QStringLiteral("truncated"), info.truncated);
    if (info.ok) {
        o.insert(QStringLiteral("masterHeaderOffset"), hexOffset(info.masterHeaderOffset));
        o.insert(QStringLiteral("version"), hex32(info.version));
        o.insert(QStringLiteral("versionNumber"), info.versionNumber);
        o.insert(QStringLiteral("romSize"), static_cast<double>(info.romSize));
        o.insert(QStringLiteral("bootblockSize"), static_cast<double>(info.bootblockSize));
        o.insert(QStringLiteral("alignment"), static_cast<int>(info.alignment));
        o.insert(QStringLiteral("filesStart"), hexOffset(info.filesStart));
        o.insert(QStringLiteral("architecture"), hex32(info.architecture));
        o.insert(QStringLiteral("architectureName"), info.architectureName);
    }
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    QJsonArray files;
    for (const CbfsFileEntry &f : info.files) {
        QJsonObject fo;
        fo.insert(QStringLiteral("index"), f.index);
        fo.insert(QStringLiteral("headerOffset"), hexOffset(f.headerOffset));
        fo.insert(QStringLiteral("dataOffset"), hexOffset(f.dataOffset));
        fo.insert(QStringLiteral("dataLength"), static_cast<double>(f.dataLength));
        fo.insert(QStringLiteral("typeId"), static_cast<double>(f.type));
        fo.insert(QStringLiteral("type"), f.typeName);
        fo.insert(QStringLiteral("name"), f.name);
        fo.insert(QStringLiteral("emptyEntry"), f.emptyEntry);
        fo.insert(QStringLiteral("compressionId"), static_cast<int>(f.compressionId));
        fo.insert(QStringLiteral("compression"), f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName);
        fo.insert(QStringLiteral("decompressedSize"), static_cast<double>(f.decompressedSize));
        fo.insert(QStringLiteral("hasStageHeader"), f.hasStageHeader);
        if (f.hasStageHeader) {
            fo.insert(QStringLiteral("loadAddress"), hex64(f.loadAddress));
            fo.insert(QStringLiteral("entryOffset"), hex32(f.entryOffset));
            fo.insert(QStringLiteral("memoryLength"), static_cast<double>(f.memoryLength));
        }
        fo.insert(QStringLiteral("supported"), f.supported);
        fo.insert(QStringLiteral("truncated"), f.truncated);
        fo.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(f.warnings));
        QJsonArray attrs;
        for (const CbfsAttribute &a : f.attributes) {
            QJsonObject ao;
            ao.insert(QStringLiteral("tag"), hex32(a.tag));
            ao.insert(QStringLiteral("kind"), a.tagKey);
            ao.insert(QStringLiteral("length"), static_cast<double>(a.length));
            ao.insert(QStringLiteral("offset"), hexOffset(a.offset));
            ao.insert(QStringLiteral("supported"), a.supported);
            ao.insert(QStringLiteral("rawPrefixHex"),
                      bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(a.rawPrefix.constData()), static_cast<size_t>(a.rawPrefix.size()))));
            ao.insert(QStringLiteral("rawTruncated"), a.rawTruncated);
            if (a.tagKey == QStringLiteral("compression")) {
                ao.insert(QStringLiteral("compressionId"), static_cast<int>(a.compressionId));
                ao.insert(QStringLiteral("compression"), a.compressionName);
                ao.insert(QStringLiteral("decompressedSize"), static_cast<double>(a.decompressedSize));
            } else if (a.tagKey == QStringLiteral("stageheader")) {
                ao.insert(QStringLiteral("loadAddress"), hex64(a.loadAddress));
                ao.insert(QStringLiteral("entryOffset"), hex32(a.entryOffset));
                ao.insert(QStringLiteral("memoryLength"), static_cast<double>(a.memoryLength));
            } else if (a.tagKey == QStringLiteral("alignment")) {
                ao.insert(QStringLiteral("alignment"), static_cast<double>(a.alignment));
            } else if (a.tagKey == QStringLiteral("position")) {
                ao.insert(QStringLiteral("position"), static_cast<double>(a.position));
            }
            ao.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(a.warnings));
            attrs.append(ao);
        }
        fo.insert(QStringLiteral("attributes"), attrs);
        files.append(fo);
    }
    o.insert(QStringLiteral("files"), files);
    o.insert(QStringLiteral("limitations"),
             trEs("CBFS metadata is parsed read-only. Hash algorithm values and optional signatures are preserved for inspection but are not cryptographically verified here."));
    return o;
}

// ---------------------------------------------------------------------------
// MBR / GPT
// ---------------------------------------------------------------------------

namespace {

constexpr uint64_t kSectorSize = 512;
constexpr uint64_t kMaxGptEntries = 4096;
constexpr uint64_t kMaxGptEntrySize = 4096;

QString utf16LeName(const uint8_t *data, size_t byteLen)
{
    QString out;
    for (size_t i = 0; i + 1 < byteLen && out.size() < 72; i += 2) {
        const uint16_t ch = le16(data + i);
        if (ch == 0)
            break;
        if (ch < 0x20 || ch > 0x7E)
            out.append(QLatin1Char('?'));
        else
            out.append(QChar(ch));
    }
    return out.trimmed();
}

bool addPartitionOverlapCheck(QVector<PartitionEntry> &parts, QStringList &warnings)
{
    for (int i = 0; i < parts.size(); ++i) {
        PartitionEntry &a = parts[i];
        if (!a.used || a.byteLength == 0)
            continue;
        for (int j = 0; j < i; ++j) {
            const PartitionEntry &b = parts[j];
            if (!b.used || b.byteLength == 0)
                continue;
            const uint64_t aEnd = (a.byteOffset > std::numeric_limits<uint64_t>::max() - a.byteLength) ? std::numeric_limits<uint64_t>::max() : a.byteOffset + a.byteLength;
            const uint64_t bEnd = (b.byteOffset > std::numeric_limits<uint64_t>::max() - b.byteLength) ? std::numeric_limits<uint64_t>::max() : b.byteOffset + b.byteLength;
            if (a.byteOffset < bEnd && b.byteOffset < aEnd) {
                a.overlapsPrevious = true;
                addWarn(a.warnings, 16, trEs("Partition overlaps partition %1 in byte range; both were retained as declared metadata.").arg(b.index));
                addWarn(warnings, 64, trEs("Partition overlap detected between entries %1 and %2.").arg(j).arg(i));
            }
        }
    }
    return true;
}

bool parseGpt(const ByteSource &source, uint64_t offset, uint64_t available, PartitionTableInfo &out,
              const CancellationToken &token)
{
    const uint64_t headerAddr = offset + kSectorSize;
    if (available < 2 * kSectorSize) {
        out.error = trEs("GPT header at LBA 1 is outside the image view.");
        return false;
    }
    const Bytes h = source.read(headerAddr, 92);
    if (h.size() < 92 || std::memcmp(h.data(), "EFI PART", 8) != 0) {
        out.error = trEs("GPT signature 'EFI PART' is missing at LBA 1.");
        return false;
    }
    out.scheme = QStringLiteral("gpt");
    out.tableOffset = offset;
    out.gptRevision = le32(h.data() + 8);
    out.gptHeaderSize = le32(h.data() + 12);
    const uint32_t storedHeaderCrc = le32(h.data() + 16);
    out.gptBackupLba = le64(h.data() + 32);
    out.gptFirstUsableLba = le64(h.data() + 40);
    out.gptLastUsableLba = le64(h.data() + 48);
    out.diskGuid = guidString(h.data() + 56);
    out.gptEntriesLba = le64(h.data() + 72);
    out.gptEntryCount = le32(h.data() + 80);
    out.gptEntrySize = le32(h.data() + 84);
    const uint32_t storedEntryCrc = le32(h.data() + 88);
    if (le32(h.data() + 20) != 0)
        addWarn(out.warnings, 64, trEs("GPT header reserved field is non-zero."));
    if (out.gptRevision < 0x00010000u) {
        out.error = trEs("Unsupported GPT revision 0x%1.").arg(out.gptRevision, 0, 16);
        return false;
    }
    if (out.gptHeaderSize < 92 || out.gptHeaderSize > kSectorSize || out.gptHeaderSize > available - kSectorSize) {
        out.error = trEs("GPT header size %1 is invalid for a 512-byte sector.").arg(out.gptHeaderSize);
        return false;
    }
    if (le64(h.data() + 24) != 1) {
        out.error = trEs("GPT current LBA field is not 1; alternate sector size or corrupt table.");
        return false;
    }
    if (out.gptEntryCount == 0 || out.gptEntryCount > kMaxGptEntries ||
        out.gptEntrySize < 128 || out.gptEntrySize > kMaxGptEntrySize || (out.gptEntrySize % 8) != 0) {
        out.error = trEs("GPT partition entry count/size are outside supported bounds.");
        return false;
    }
    uint64_t entriesBytes = 0;
    uint64_t entriesRel = 0;
    if (!checkedMul(out.gptEntriesLba, kSectorSize, entriesRel) ||
        !checkedMul(out.gptEntryCount, out.gptEntrySize, entriesBytes) ||
        !checkedAdd(offset, entriesRel, out.gptEntryArrayOffset)) {
        out.error = trEs("GPT partition entry array arithmetic overflowed.");
        return false;
    }
    out.gptEntryArrayBytes = entriesBytes;
    // Header CRC covers gptHeaderSize bytes with the CRC field zeroed.
    const Bytes headerFull = source.read(headerAddr, out.gptHeaderSize);
    if (headerFull.size() == out.gptHeaderSize) {
        QByteArray copy = toQByteArray(headerFull);
        if (copy.size() >= 20) {
            copy[16] = 0;
            copy[17] = 0;
            copy[18] = 0;
            copy[19] = 0;
            out.headerCrcValid = crc32Bytes(Bytes(reinterpret_cast<const uint8_t *>(copy.constData()), static_cast<size_t>(copy.size()))) == storedHeaderCrc;
            out.headerCrcChecked = true;
            if (!out.headerCrcValid)
                addWarn(out.warnings, 64, trEs("GPT header CRC-32 mismatch (stored 0x%1, computed over %2 bytes).").arg(storedHeaderCrc, 8, 16, QLatin1Char('0')).arg(out.gptHeaderSize));
        }
    } else {
        out.error = trEs("GPT header could not be read in full for CRC validation.");
        return false;
    }
    // Entry array may extend beyond the view; parse available complete entries and report clipping.
    const bool arrayInBounds = out.gptEntryArrayOffset <= source.size() &&
                               out.gptEntryArrayOffset >= offset &&
                               entriesBytes <= available - (out.gptEntryArrayOffset - offset);
    if (!arrayInBounds) {
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("GPT partition entry array extends beyond the image view; only complete available entries were inspected."));
    }
    uint64_t parseBytes = 0;
    if (out.gptEntryArrayOffset >= offset && out.gptEntryArrayOffset <= offset + available)
        parseBytes = std::min<uint64_t>(entriesBytes, offset + available - out.gptEntryArrayOffset);
    if (parseBytes > 0) {
        const Bytes arr = source.read(out.gptEntryArrayOffset, parseBytes);
        if (arr.size() == static_cast<size_t>(parseBytes) && parseBytes == entriesBytes) {
            out.entryArrayCrcChecked = true;
            out.entryArrayCrcValid = crc32Bytes(arr) == storedEntryCrc;
            if (!out.entryArrayCrcValid)
                addWarn(out.warnings, 64, trEs("GPT partition entry array CRC-32 mismatch."));
        } else if (parseBytes < entriesBytes) {
            addWarn(out.warnings, 64, trEs("GPT entry array CRC was not validated because the array is truncated in this image."));
        }
    }
    const uint64_t entryCount = parseBytes / out.gptEntrySize;
    for (uint64_t i = 0; i < entryCount; ++i) {
        token.throwIfCancelled();
        const Bytes e = source.read(out.gptEntryArrayOffset + i * out.gptEntrySize, out.gptEntrySize);
        if (e.size() < 56)
            break;
        bool typeNonNil = false;
        for (int k = 0; k < 16; ++k) {
            if (e[k] != 0) {
                typeNonNil = true;
                break;
            }
        }
        if (!typeNonNil)
            continue;
        PartitionEntry p;
        p.index = static_cast<int>(out.partitions.size());
        p.scheme = QStringLiteral("gpt");
        p.typeGuid = guidString(e.data());
        p.uniqueGuid = guidString(e.data() + 16);
        p.rawTypeGuid = QByteArray(reinterpret_cast<const char *>(e.data()), 16);
        p.rawUniqueGuid = QByteArray(reinterpret_cast<const char *>(e.data() + 16), 16);
        p.startLba = le64(e.data() + 32);
        // GPT stores inclusive first/last LBA values (not a sector count).
        const uint64_t lastLba = le64(e.data() + 40);
        p.attributes = le32(e.data() + 48);
        if (lastLba < p.startLba) {
            p.sectorCount = 0;
            p.warnings.append(trEs("GPT partition %1 last LBA %2 is below its first LBA %3.")
                                  .arg(p.index)
                                  .arg(lastLba)
                                  .arg(p.startLba));
        } else if (!checkedAdd(lastLba - p.startLba, 1, p.sectorCount)) {
            p.sectorCount = 0;
            p.warnings.append(trEs("GPT partition %1 sector count overflows.").arg(p.index));
        }
        p.name = utf16LeName(e.data() + 56, 72);
        p.used = true;
        uint64_t relOffset = 0;
        if (!checkedMul(p.startLba, kSectorSize, relOffset) || !checkedMul(p.sectorCount, kSectorSize, p.byteLength)) {
            p.byteLength = 0;
            p.byteOffset = kInvalidOffset;
            p.warnings.append(trEs("GPT partition %1 sector geometry overflows byte arithmetic.").arg(p.index));
        } else if (!checkedAdd(offset, relOffset, p.byteOffset)) {
            p.byteLength = 0;
            p.byteOffset = kInvalidOffset;
            p.warnings.append(trEs("GPT partition %1 byte offset overflows.").arg(p.index));
        } else if (p.byteOffset > offset + available || p.byteLength > (offset + available) - p.byteOffset) {
            p.inBounds = false;
            p.truncated = true;
            if (p.byteOffset <= offset + available) {
                // Keep the declared byte length for address-range records but mark it clipped.
                addWarn(p.warnings, 16, trEs("GPT partition %1 extends beyond the image view; declared length retained but availability is clipped.").arg(p.index));
            } else {
                addWarn(p.warnings, 16, trEs("GPT partition %1 starts beyond the image view.").arg(p.index));
            }
        } else {
            p.inBounds = true;
        }
        out.partitions.append(std::move(p));
    }
    if (out.gptEntryCount > entryCount && !out.truncated) {
        out.truncated = true;
        addWarn(out.warnings, 64, trEs("GPT declared more entries than were available for parsing."));
    }
    // Optional backup header at backupLBA if inside the image view.
    if (out.gptBackupLba != 0 && out.gptBackupLba < (std::numeric_limits<uint64_t>::max() / kSectorSize)) {
        uint64_t backupRel = out.gptBackupLba * kSectorSize;
        if (backupRel <= available && available - backupRel >= 92) {
            const Bytes bh = source.read(offset + backupRel, 92);
            out.backupHeaderChecked = true;
            out.backupHeaderValid = bh.size() >= 92 && std::memcmp(bh.data(), "EFI PART", 8) == 0;
            if (out.backupHeaderValid) {
                const uint32_t backupSize = le32(bh.data() + 12);
                if (backupSize < 92 || backupSize > kSectorSize || backupSize > available - backupRel) {
                    out.backupHeaderValid = false;
                } else {
                    QByteArray copy = toQByteArray(source.read(offset + backupRel, backupSize));
                    const uint32_t storedBackupCrc = le32(bh.data() + 16);
                    copy[16] = copy[17] = copy[18] = copy[19] = 0;
                    if (crc32Bytes(Bytes(reinterpret_cast<const uint8_t *>(copy.constData()), static_cast<size_t>(copy.size()))) != storedBackupCrc)
                        out.backupHeaderValid = false;
                    if (out.backupHeaderValid && le64(bh.data() + 32) != 1)
                        out.backupHeaderValid = false; // backup header must point back to primary LBA 1
                }
            }
            if (!out.backupHeaderValid)
                addWarn(out.warnings, 64, trEs("Backup GPT header at LBA %1 is present but failed structural/CRC validation.").arg(out.gptBackupLba));
        }
    }
    addPartitionOverlapCheck(out.partitions, out.warnings);
    out.ok = true;
    return true;
}

} // namespace

PartitionTableInfo parsePartitionTable(const ByteSource &source, uint64_t offset, uint64_t available,
                                       const CancellationToken &token)
{
    PartitionTableInfo out;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("Partition table view lies outside the backing byte source.");
        return out;
    }
    if (available < kSectorSize) {
        out.error = trEs("Partition table view is shorter than one 512-byte sector.");
        return out;
    }
    const Bytes mbr = source.read(offset, kSectorSize);
    if (mbr.size() < kSectorSize || mbr[510] != 0x55 || mbr[511] != 0xAA) {
        out.error = trEs("MBR boot signature 0x55AA is missing.");
        return out;
    }
    out.sectorSize = 512;
    out.tableOffset = offset;
    out.diskSize = available;
    out.mbrDiskSignature = le32(mbr.data() + 440);
    PartitionTableInfo gpt;
    const bool gptOk = parseGpt(source, offset, available, gpt, token);
    bool protective = false;
    for (int i = 0; i < 4; ++i) {
        const uint64_t base = 446 + static_cast<uint64_t>(i) * 16;
        const uint8_t status = mbr[base];
        const uint8_t type = mbr[base + 4];
        const uint32_t start = le32(mbr.data() + base + 8);
        const uint32_t count = le32(mbr.data() + base + 12);
        const bool empty = (status == 0 && type == 0 && start == 0 && count == 0);
        if (empty)
            continue;
        PartitionEntry p;
        p.index = static_cast<int>(out.partitions.size());
        p.scheme = QStringLiteral("mbr");
        p.mbrStatus = status;
        p.mbrType = type;
        p.bootable = status == 0x80;
        p.protective = type == 0xEE;
        p.startLba = start;
        p.sectorCount = count;
        p.used = type != 0 && count != 0;
        p.name = QStringLiteral("partition%1").arg(i + 1);
        if (status != 0 && status != 0x80)
            p.warnings.append(trEs("MBR partition entry %1 has an invalid status byte 0x%2.").arg(i).arg(status, 2, 16, QLatin1Char('0')));
        if (type == 0xEE)
            protective = true;
        if (p.used) {
            uint64_t relOffset = 0;
            if (!checkedMul(p.startLba, kSectorSize, relOffset) || !checkedMul(p.sectorCount, kSectorSize, p.byteLength)) {
                p.byteLength = 0;
                p.byteOffset = kInvalidOffset;
                p.warnings.append(trEs("MBR partition %1 sector geometry overflows byte arithmetic.").arg(i));
            } else if (!checkedAdd(offset, relOffset, p.byteOffset)) {
                p.byteLength = 0;
                p.byteOffset = kInvalidOffset;
                p.warnings.append(trEs("MBR partition %1 byte offset overflows.").arg(i));
            } else if (p.byteOffset > offset + available || p.byteLength > (offset + available) - p.byteOffset) {
                p.inBounds = false;
                p.truncated = true;
                addWarn(p.warnings, 16, trEs("MBR partition %1 extends beyond the image view.").arg(i));
            } else {
                p.inBounds = true;
            }
            if (type == 0x05 || type == 0x0F || type == 0x85)
                p.warnings.append(trEs("Extended partition entry %1 was recorded but logical partitions (EBR chain) are not followed.").arg(i));
        }
        out.partitions.append(std::move(p));
    }
    out.protectiveMbr = protective;
    if (gptOk && (protective || gpt.entryArrayCrcChecked || gpt.headerCrcChecked)) {
        // Return GPT metadata, preserving the protective MBR entry as observed context only if requested;
        // the GPT partition list is the authoritative primary table for this image.
        gpt.diskSize = available;
        gpt.tableOffset = offset;
        gpt.mbrDiskSignature = out.mbrDiskSignature;
        gpt.protectiveMbr = protective;
        if (!gpt.headerCrcValid || (gpt.entryArrayCrcChecked && !gpt.entryArrayCrcValid)) {
            if (gpt.warnings.isEmpty())
                addWarn(gpt.warnings, 64, trEs("GPT checksum validation failed; table is reported as probable rather than confirmed."));
        }
        return gpt;
    }
    if (protective && !gptOk) {
        addWarn(out.warnings, 64, trEs("Protective MBR indicates GPT, but no valid GPT header was found: %1").arg(gpt.error));
    }
    // Validate that at least one entry has plausible fields; otherwise reject random boot sectors.
    bool anyPlausible = false;
    for (const PartitionEntry &p : out.partitions) {
        if (p.used && p.sectorCount > 0 && p.startLba > 0 && p.mbrStatus <= 0x80)
            anyPlausible = true;
    }
    if (!anyPlausible) {
        out.error = trEs("MBR boot signature is present but no plausible non-empty primary partition entry was found.");
        return out;
    }
    addPartitionOverlapCheck(out.partitions, out.warnings);
    out.scheme = QStringLiteral("mbr");
    out.ok = true;
    return out;
}

QJsonObject partitionTableToJson(const PartitionTableInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.partition-table.v1"));
    o.insert(QStringLiteral("scheme"), info.scheme);
    o.insert(QStringLiteral("sectorSize"), static_cast<int>(info.sectorSize));
    o.insert(QStringLiteral("tableOffset"), hexOffset(info.tableOffset));
    o.insert(QStringLiteral("diskSize"), static_cast<double>(info.diskSize));
    o.insert(QStringLiteral("truncated"), info.truncated);
    o.insert(QStringLiteral("protectiveMbr"), info.protectiveMbr);
    o.insert(QStringLiteral("mbrDiskSignature"), hex32(info.mbrDiskSignature));
    if (info.scheme == QStringLiteral("gpt")) {
        o.insert(QStringLiteral("gptRevision"), hex32(info.gptRevision));
        o.insert(QStringLiteral("gptHeaderSize"), static_cast<int>(info.gptHeaderSize));
        o.insert(QStringLiteral("gptEntryCount"), static_cast<double>(info.gptEntryCount));
        o.insert(QStringLiteral("gptEntrySize"), static_cast<double>(info.gptEntrySize));
        o.insert(QStringLiteral("gptEntriesLba"), static_cast<double>(info.gptEntriesLba));
        o.insert(QStringLiteral("gptFirstUsableLba"), static_cast<double>(info.gptFirstUsableLba));
        o.insert(QStringLiteral("gptLastUsableLba"), static_cast<double>(info.gptLastUsableLba));
        o.insert(QStringLiteral("gptBackupLba"), static_cast<double>(info.gptBackupLba));
        o.insert(QStringLiteral("diskGuid"), info.diskGuid);
        o.insert(QStringLiteral("headerCrcChecked"), info.headerCrcChecked);
        o.insert(QStringLiteral("headerCrcValid"), info.headerCrcValid);
        o.insert(QStringLiteral("entryArrayCrcChecked"), info.entryArrayCrcChecked);
        o.insert(QStringLiteral("entryArrayCrcValid"), info.entryArrayCrcValid);
        o.insert(QStringLiteral("backupHeaderChecked"), info.backupHeaderChecked);
        o.insert(QStringLiteral("backupHeaderValid"), info.backupHeaderValid);
    }
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    QJsonArray parts;
    for (const PartitionEntry &p : info.partitions) {
        QJsonObject po;
        po.insert(QStringLiteral("index"), p.index);
        po.insert(QStringLiteral("scheme"), p.scheme);
        po.insert(QStringLiteral("name"), p.name);
        if (p.scheme == QStringLiteral("gpt")) {
            po.insert(QStringLiteral("typeGuid"), p.typeGuid);
            po.insert(QStringLiteral("uniqueGuid"), p.uniqueGuid);
            po.insert(QStringLiteral("attributes"), hex32(p.attributes));
        } else {
            po.insert(QStringLiteral("mbrType"), QStringLiteral("0x%1").arg(p.mbrType, 2, 16, QLatin1Char('0')));
            po.insert(QStringLiteral("mbrStatus"), QStringLiteral("0x%1").arg(p.mbrStatus, 2, 16, QLatin1Char('0')));
            po.insert(QStringLiteral("bootable"), p.bootable);
            po.insert(QStringLiteral("protective"), p.protective);
        }
        po.insert(QStringLiteral("used"), p.used);
        po.insert(QStringLiteral("startLba"), static_cast<double>(p.startLba));
        po.insert(QStringLiteral("sectorCount"), static_cast<double>(p.sectorCount));
        po.insert(QStringLiteral("byteOffset"), p.byteOffset == kInvalidOffset ? QString() : hexOffset(p.byteOffset));
        po.insert(QStringLiteral("byteLength"), static_cast<double>(p.byteLength));
        po.insert(QStringLiteral("inBounds"), p.inBounds);
        po.insert(QStringLiteral("truncated"), p.truncated);
        po.insert(QStringLiteral("overlapsPrevious"), p.overlapsPrevious);
        po.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(p.warnings));
        parts.append(po);
    }
    o.insert(QStringLiteral("partitions"), parts);
    o.insert(QStringLiteral("limitations"),
             trEs("Partition tables are evidence only. Extended MBR chains are not followed, filesystems are not mounted and no write or boot operation is performed."));
    return o;
}

// ---------------------------------------------------------------------------
// U-Boot legacy uImage
// ---------------------------------------------------------------------------

namespace {

const std::array<const char *, 30> kUImageOsNames = {
    "invalid",
    "openbsd",
    "netbsd",
    "freebsd",
    "4_4bsd",
    "linux",
    "svr4",
    "esix",
    "solaris",
    "irix",
    "sco",
    "dell",
    "ncr",
    "lynxos",
    "vxworks",
    "psos",
    "qnx",
    "u_boot",
    "rtems",
    "artos",
    "unity",
    "integrity",
    "ose",
    "plan9",
    "openrtos",
    "arm_trusted_firmware",
    "tee",
    "opensbi",
    "efi",
    "elf",
};

const std::array<const char *, 27> kUImageArchNames = {
    "invalid",
    "alpha",
    "arm",
    "i386",
    "ia64",
    "mips",
    "mips64",
    "ppc",
    "s390",
    "sh",
    "sparc",
    "sparc64",
    "m68k",
    "nios",
    "microblaze",
    "nios2",
    "blackfin",
    "avr32",
    "st200",
    "sandbox",
    "nds32",
    "openrisc",
    "arm64",
    "arc",
    "x86_64",
    "xtensa",
    "riscv",
};

const std::array<const char *, 49> kUImageTypeNames = {
    "invalid",
    "standalone",
    "kernel",
    "ramdisk",
    "multi",
    "firmware",
    "script",
    "filesystem",
    "flat_dt",
    "kwbimage",
    "imximage",
    "ublimage",
    "omapimage",
    "aisimage",
    "kernel_noload",
    "pblimage",
    "mximage",
    "gpimage",
    "atmelimage",
    "socfpgaimage",
    "x86_setup",
    "lpc32xximage",
    "loadable",
    "rkimage",
    "rksd",
    "rkspi",
    "zynqimage",
    "zynqmpimage",
    "zynqmpbif",
    "fpga",
    "vybridimage",
    "tee",
    "firmware_ivt",
    "pmmc",
    "stm32image",
    "socfpgaimage_v1",
    "mtkimage",
    "imx8mimage",
    "imx8image",
    "copro",
    "sunxi_egon",
    "sunxi_toc0",
    "fdt_legacy",
    "renesas_spkg",
    "starfive_spl",
    "tfa_bl31",
    "stm32image_v2",
    "amlaimage",
    "count",
};

const std::array<const char *, 7> kUImageCompNames = {
    "none",
    "gzip",
    "bzip2",
    "lzma",
    "lzo",
    "lz4",
    "zstd",
};

} // namespace

UImageInfo parseUImageLegacy(const ByteSource &source, uint64_t offset, uint64_t available,
                             const CancellationToken &token)
{
    UImageInfo out;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("uImage view lies outside the backing byte source.");
        return out;
    }
    if (available < 64) {
        out.error = trEs("uImage header is shorter than 64 bytes.");
        return out;
    }
    const Bytes h = source.read(offset, 64);
    out.headerOffset = offset;
    out.magic = be32(h.data());
    if (out.magic != 0x27051956u) {
        out.error = trEs("U-Boot legacy image magic 0x27051956 was not found.");
        return out;
    }
    out.headerCrc = be32(h.data() + 4);
    out.timestamp = be32(h.data() + 8);
    out.dataSize = be32(h.data() + 12);
    out.loadAddress = be32(h.data() + 16);
    out.entryPoint = be32(h.data() + 20);
    out.dataCrc = be32(h.data() + 24);
    out.osId = h[28];
    out.archId = h[29];
    out.typeId = h[30];
    out.compressionId = h[31];
    QByteArray nameRaw = toQByteArray(Bytes(h.data() + 32, 32));
    const qsizetype nul = nameRaw.indexOf('\0');
    if (nul >= 0)
        nameRaw.truncate(nul);
    out.name = QString::fromLatin1(nameRaw);
    auto enumName = [](const auto &arr, uint8_t id, const QString &prefix) {
        if (id < arr.size())
            return QString::fromLatin1(arr[static_cast<size_t>(id)]);
        return prefix + QString::number(id);
    };
    out.osName = enumName(kUImageOsNames, out.osId, QStringLiteral("os-"));
    out.archName = enumName(kUImageArchNames, out.archId, QStringLiteral("arch-"));
    out.typeName = enumName(kUImageTypeNames, out.typeId, QStringLiteral("type-"));
    out.compressionName = enumName(kUImageCompNames, out.compressionId, QStringLiteral("compression-"));
    out.payloadOffset = 64;
    out.payloadSize = out.dataSize;
    if (out.dataSize > available - 64) {
        out.error = trEs("uImage declared payload of %1 bytes exceeds the available %2 bytes after its header.")
                        .arg(out.dataSize)
                        .arg(available - 64);
        return out;
    }
    out.totalSize = 64ULL + out.dataSize;
    QByteArray copy = toQByteArray(h);
    copy[4] = copy[5] = copy[6] = copy[7] = 0;
    out.headerCrcValid = crc32Bytes(Bytes(reinterpret_cast<const uint8_t *>(copy.constData()), 64)) == out.headerCrc;
    if (!out.headerCrcValid)
        addWarn(out.warnings, 32, trEs("uImage header CRC-32 mismatch; header fields are reported as supplied but not trusted."));
    out.dataCrcPresent = out.dataCrc != 0;
    if (out.dataCrcPresent) {
        out.dataCrcChecked = true;
        uLong crc = crc32(0L, Z_NULL, 0);
        uint64_t done = 0;
        while (done < out.dataSize) {
            token.throwIfCancelled();
            const uint64_t take = std::min<uint64_t>(out.dataSize - done, 1ULL << 20);
            const Bytes chunk = source.read(offset + 64 + done, take);
            if (chunk.size() != take) {
                out.dataCrcChecked = false;
                addWarn(out.warnings, 32, trEs("uImage payload could not be read completely for CRC validation."));
                break;
            }
            crc = crc32(crc, chunk.data(), static_cast<uInt>(chunk.size()));
            done += take;
        }
        if (out.dataCrcChecked) {
            out.dataCrcValid = static_cast<uint32_t>(crc & 0xFFFFFFFFu) == out.dataCrc;
            if (!out.dataCrcValid)
                addWarn(out.warnings, 32, trEs("uImage payload CRC-32 mismatch (declared 0x%1); payload bytes are preserved as malformed evidence.").arg(out.dataCrc, 8, 16, QLatin1Char('0')));
        }
    } else {
        out.dataCrcChecked = false;
        out.dataCrcValid = true;
    }
    if (out.typeId == 2 || out.typeId == 14)
        addWarn(out.warnings, 32, trEs("uImage kernel load/entry addresses are declared metadata and are not proof of executable compatibility."));
    out.ok = true;
    return out;
}

QJsonObject uImageInfoToJson(const UImageInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.uboot-uimage.v1"));
    o.insert(QStringLiteral("headerOffset"), hexOffset(info.headerOffset));
    o.insert(QStringLiteral("magic"), hex32(info.magic));
    o.insert(QStringLiteral("headerCrc"), hex32(info.headerCrc));
    o.insert(QStringLiteral("timestamp"), static_cast<double>(info.timestamp));
    o.insert(QStringLiteral("dataSize"), static_cast<double>(info.dataSize));
    o.insert(QStringLiteral("loadAddress"), hex32(info.loadAddress));
    o.insert(QStringLiteral("entryPoint"), hex32(info.entryPoint));
    o.insert(QStringLiteral("dataCrc"), hex32(info.dataCrc));
    o.insert(QStringLiteral("osId"), info.osId);
    o.insert(QStringLiteral("os"), info.osName);
    o.insert(QStringLiteral("archId"), info.archId);
    o.insert(QStringLiteral("arch"), info.archName);
    o.insert(QStringLiteral("typeId"), info.typeId);
    o.insert(QStringLiteral("type"), info.typeName);
    o.insert(QStringLiteral("compressionId"), info.compressionId);
    o.insert(QStringLiteral("compression"), info.compressionName);
    o.insert(QStringLiteral("name"), info.name);
    o.insert(QStringLiteral("headerCrcValid"), info.headerCrcValid);
    o.insert(QStringLiteral("dataCrcPresent"), info.dataCrcPresent);
    o.insert(QStringLiteral("dataCrcChecked"), info.dataCrcChecked);
    o.insert(QStringLiteral("dataCrcValid"), info.dataCrcValid);
    o.insert(QStringLiteral("payloadOffset"), static_cast<double>(info.payloadOffset));
    o.insert(QStringLiteral("payloadSize"), static_cast<double>(info.payloadSize));
    o.insert(QStringLiteral("totalSize"), static_cast<double>(info.totalSize));
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    o.insert(QStringLiteral("limitations"),
             trEs("The uImage header is static metadata. Load/entry addresses and image type IDs are declared values, not validated hardware execution facts."));
    return o;
}

// ---------------------------------------------------------------------------
// Android boot image and Android sparse image
// ---------------------------------------------------------------------------

AndroidBootInfo parseAndroidBootImage(const ByteSource &source, uint64_t offset, uint64_t available,
                                      const CancellationToken &token, bool hashComponents,
                                      uint64_t maxComponentHashBytes)
{
    AndroidBootInfo out;
    out.headerOffset = offset;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("Android boot image view lies outside the backing byte source.");
        return out;
    }
    if (available < 44) {
        out.error = trEs("Android boot image header is shorter than the minimum 44 bytes required to read its version.");
        return out;
    }
    token.throwIfCancelled();
    const QByteArray prefix = toQByteArray(source.read(offset, 44));
    if (prefix.mid(0, 8) != QByteArrayLiteral("ANDROID!")) {
        out.error = trEs("Android boot image magic ANDROID! was not found.");
        return out;
    }
    out.headerVersion = le32(reinterpret_cast<const uint8_t *>(prefix.constData() + 40));
    if (out.headerVersion > 4) {
        out.error = trEs("Android boot image header version %1 is not supported (supported: v0-v4).").arg(out.headerVersion);
        return out;
    }
    const uint32_t minHeader = out.headerVersion == 0   ? 1632u
                               : out.headerVersion == 1 ? 1648u
                               : out.headerVersion == 2 ? 1660u
                               : out.headerVersion == 3 ? 1580u
                                                        : 1584u;
    if (available < minHeader) {
        out.error = trEs("Android boot image v%1 header is truncated: need at least %2 bytes, have %3.")
                        .arg(out.headerVersion)
                        .arg(minHeader)
                        .arg(available);
        return out;
    }
    const uint32_t readLen = out.headerVersion <= 2 ? 1660u : (out.headerVersion == 3 ? 1580u : 1584u);
    const QByteArray h = toQByteArray(source.read(offset, std::min<uint64_t>(available, readLen)));
    if (h.size() < static_cast<qsizetype>(minHeader)) {
        out.error = trEs("Android boot image header could not be read completely.");
        return out;
    }
    auto cstr = [](const char *data, qsizetype maxLen) -> QString {
        QByteArray raw;
        raw.reserve(std::min<qsizetype>(maxLen, 4096));
        for (qsizetype i = 0; i < maxLen; ++i) {
            const char c = data[i];
            if (c == '\0')
                break;
            const unsigned char u = static_cast<unsigned char>(c);
            raw.append((u >= 0x20 && u < 0x7f) ? c : '.');
        }
        return QString::fromLatin1(raw).trimmed();
    };
    const uint8_t *b = reinterpret_cast<const uint8_t *>(h.constData());
    if (out.headerVersion <= 2) {
        out.kernelSize = le32(b + 8);
        out.kernelAddr = le32(b + 12);
        out.ramdiskSize = le32(b + 16);
        out.ramdiskAddr = le32(b + 20);
        out.secondSize = le32(b + 24);
        out.secondAddr = le32(b + 28);
        out.tagsAddr = le32(b + 32);
        out.pageSize = le32(b + 36);
        out.osVersionRaw = le32(b + 44);
        out.name = cstr(h.constData() + 48, 16);
        const QString cmd1 = cstr(h.constData() + 64, 512);
        const QString cmd2 = cstr(h.constData() + 608, 1024);
        out.cmdline = cmd1.isEmpty() ? cmd2 : (cmd2.isEmpty() ? cmd1 : cmd1 + QLatin1Char(' ') + cmd2);
        out.storedIdHex = QString::fromLatin1(h.mid(576, 32).toHex());
        if (out.headerVersion == 0) {
            out.headerSize = 1632;
        } else {
            out.recoveryDtboSize = le32(b + 1632);
            out.recoveryDtboDeclaredOffset = le64(b + 1636);
            out.headerSize = le32(b + 1644);
            if (out.headerVersion >= 2) {
                out.dtbSize = le32(b + 1648);
                out.dtbAddr = le64(b + 1652);
            }
            if (out.headerSize < minHeader) {
                out.error = trEs("Android boot image v%1 declares header_size %2 below the structural minimum %3.")
                                .arg(out.headerVersion)
                                .arg(out.headerSize)
                                .arg(minHeader);
                return out;
            }
        }
        const bool pagePowerOfTwo = out.pageSize >= 2048 && out.pageSize <= (1u << 20) && (out.pageSize & (out.pageSize - 1)) == 0;
        out.pageSizeValid = pagePowerOfTwo && out.headerSize <= out.pageSize;
    } else {
        out.kernelSize = le32(b + 8);
        out.ramdiskSize = le32(b + 12);
        out.osVersionRaw = le32(b + 16);
        out.headerSize = le32(b + 20);
        out.pageSize = 4096;
        out.cmdline = cstr(h.constData() + 44, 1536);
        if (out.headerVersion == 4)
            out.signatureSize = le32(b + 1580);
        if (out.headerSize < minHeader) {
            out.error = trEs("Android boot image v%1 declares header_size %2 below the structural minimum %3.")
                            .arg(out.headerVersion)
                            .arg(out.headerSize)
                            .arg(minHeader);
            return out;
        }
        out.pageSizeValid = out.headerSize <= out.pageSize;
    }
    if (!out.pageSizeValid) {
        out.error = trEs("Android boot image has an invalid page_size/header_size layout (page_size=%1, header_size=%2).")
                        .arg(out.pageSize)
                        .arg(out.headerSize);
        return out;
    }
    if (out.osVersionRaw != 0) {
        const uint32_t major = (out.osVersionRaw >> 25) & 0x7fu;
        const uint32_t minor = (out.osVersionRaw >> 18) & 0x7fu;
        const uint32_t patch = (out.osVersionRaw >> 11) & 0x7fu;
        const uint32_t year = ((out.osVersionRaw >> 4) & 0x7fu) + 2000u;
        const uint32_t month = out.osVersionRaw & 0x0fu;
        out.osVersion = QStringLiteral("%1.%2.%3").arg(major).arg(minor).arg(patch);
        if (month >= 1 && month <= 12)
            out.securityPatchLevel = QStringLiteral("%1-%2").arg(year).arg(month, 2, 10, QLatin1Char('0'));
        out.warnings.append(trEs("Android os_version and security patch fields are declared header metadata, not proof of the running OS or patch state."));
    }
    const uint64_t page = out.pageSize;
    const uint64_t maxU64 = std::numeric_limits<uint64_t>::max();
    auto alignPage = [&](uint64_t value, bool &ok) -> uint64_t {
        if (value > maxU64 - (page - 1)) {
            ok = false;
            return 0;
        }
        return (value + page - 1) & ~(page - 1);
    };
    bool layoutOk = true;
    uint64_t cursor = 0;
    uint64_t relKernel = 0, relRamdisk = 0, relSecond = 0, relRecovery = 0, relDtb = 0, relSignature = 0;
    if (out.headerVersion <= 2) {
        relKernel = page; // header occupies one page
        relRamdisk = alignPage(relKernel + out.kernelSize, layoutOk);
        relSecond = alignPage(relRamdisk + out.ramdiskSize, layoutOk);
        uint64_t afterSecond = 0;
        if (!layoutOk || !checkedAdd(relSecond, out.secondSize, afterSecond))
            layoutOk = false;
        if (layoutOk && out.headerVersion >= 1 && out.recoveryDtboSize > 0) {
            relRecovery = alignPage(afterSecond, layoutOk);
            if (out.recoveryDtboDeclaredOffset != 0 && out.recoveryDtboDeclaredOffset != relRecovery) {
                out.warnings.append(trEs("Android boot image recovery_dtbo_offset %1 differs from computed page-aligned offset %2; declared offset is used with validation.")
                                        .arg(hexOffset(out.recoveryDtboDeclaredOffset), hexOffset(relRecovery)));
                if (out.recoveryDtboDeclaredOffset < afterSecond)
                    layoutOk = false;
                else
                    relRecovery = out.recoveryDtboDeclaredOffset;
            }
            if (layoutOk && !checkedAdd(relRecovery, out.recoveryDtboSize, afterSecond))
                layoutOk = false;
        }
        cursor = afterSecond;
        if (layoutOk && out.headerVersion >= 2 && out.dtbSize > 0) {
            relDtb = alignPage(cursor, layoutOk);
            if (layoutOk && !checkedAdd(relDtb, out.dtbSize, cursor))
                layoutOk = false;
        }
    } else {
        relKernel = page;
        relRamdisk = alignPage(relKernel + out.kernelSize, layoutOk);
        if (layoutOk && !checkedAdd(relRamdisk, out.ramdiskSize, cursor))
            layoutOk = false;
        if (layoutOk && out.headerVersion == 4 && out.signatureSize > 0) {
            relSignature = alignPage(cursor, layoutOk);
            if (layoutOk && !checkedAdd(relSignature, out.signatureSize, cursor))
                layoutOk = false;
        }
    }
    uint64_t requiredTotal = 0;
    if (layoutOk)
        requiredTotal = alignPage(cursor, layoutOk);
    if (!layoutOk) {
        out.error = trEs("Android boot image component layout overflows checked arithmetic.");
        return out;
    }
    out.layoutValid = true;
    out.totalSize = requiredTotal;
    auto addComponent = [&](const QString &key, const QString &label, uint64_t rel, uint64_t size) {
        if (size == 0)
            return;
        AndroidBootComponent c;
        c.key = key;
        c.label = label;
        c.key = key;
        c.relativeOffset = rel;
        uint64_t abs = 0;
        uint64_t absEnd = 0;
        if (!checkedAdd(offset, rel, abs) || !checkedAdd(abs, size, absEnd)) {
            out.warnings.append(trEs("Android boot image component '%1' lies outside addressable bounds.").arg(key));
            return;
        }
        c.offset = abs;
        c.size = size;
        c.present = true;
        c.inBounds = rel <= available && size <= available - rel;
        if (!c.inBounds) {
            out.truncated = true;
            addWarn(out.warnings, 32, trEs("Android boot image component '%1' (%2 bytes at %3) extends beyond the available %4 bytes.").arg(key).arg(size).arg(hexOffset(rel)).arg(available));
        } else if (hashComponents && size > 0 && size <= maxComponentHashBytes) {
            try {
                c.sha256 = sha256HexRange(source, c.offset, c.size, token);
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &) {
                // Hashing failure leaves the digest empty rather than claiming identity.
            }
        } else if (hashComponents && size > maxComponentHashBytes) {
            addWarn(out.warnings, 32, trEs("Android boot image component '%1' exceeds the bounded hash limit %2; digest omitted.").arg(key).arg(maxComponentHashBytes));
        }
        out.components.append(std::move(c));
    };
    addComponent(QStringLiteral("kernel"), QLatin1String("Kernel"), relKernel, out.kernelSize);
    addComponent(QStringLiteral("ramdisk"), QLatin1String("Ramdisk"), relRamdisk, out.ramdiskSize);
    if (out.headerVersion <= 2) {
        addComponent(QStringLiteral("second"), QLatin1String("Second stage"), relSecond, out.secondSize);
        if (out.headerVersion >= 1)
            addComponent(QStringLiteral("recovery_dtbo"), QLatin1String("Recovery DTBO"), relRecovery, out.recoveryDtboSize);
        if (out.headerVersion >= 2)
            addComponent(QStringLiteral("dtb"), QLatin1String("DTB"), relDtb, out.dtbSize);
    }
    if (out.headerVersion == 4)
        addComponent(QStringLiteral("signature"), QLatin1String("Boot signature"), relSignature, out.signatureSize);
    if (out.truncated) {
        out.warnings.append(trEs("Android boot image declares a page-aligned total of %1 bytes but only %2 bytes are available; metadata is retained and truncated components are not parsed.")
                                .arg(requiredTotal)
                                .arg(available));
    }
    out.ok = true;
    return out;
}

QJsonObject androidBootInfoToJson(const AndroidBootInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.android-boot.v1"));
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("headerOffset"), hexOffset(info.headerOffset));
    o.insert(QStringLiteral("totalSize"), static_cast<double>(info.totalSize));
    o.insert(QStringLiteral("headerVersion"), static_cast<int>(info.headerVersion));
    o.insert(QStringLiteral("headerSize"), static_cast<int>(info.headerSize));
    o.insert(QStringLiteral("pageSize"), static_cast<int>(info.pageSize));
    o.insert(QStringLiteral("osVersionRaw"), hex32(info.osVersionRaw));
    o.insert(QStringLiteral("osVersion"), info.osVersion);
    o.insert(QStringLiteral("securityPatchLevel"), info.securityPatchLevel);
    o.insert(QStringLiteral("name"), info.name);
    o.insert(QStringLiteral("cmdline"), info.cmdline);
    o.insert(QStringLiteral("storedIdHex"), info.storedIdHex);
    o.insert(QStringLiteral("kernelSize"), static_cast<double>(info.kernelSize));
    o.insert(QStringLiteral("ramdiskSize"), static_cast<double>(info.ramdiskSize));
    o.insert(QStringLiteral("secondSize"), static_cast<double>(info.secondSize));
    o.insert(QStringLiteral("recoveryDtboSize"), static_cast<double>(info.recoveryDtboSize));
    o.insert(QStringLiteral("dtbSize"), static_cast<double>(info.dtbSize));
    o.insert(QStringLiteral("signatureSize"), static_cast<double>(info.signatureSize));
    o.insert(QStringLiteral("kernelAddr"), hex64(info.kernelAddr));
    o.insert(QStringLiteral("ramdiskAddr"), hex64(info.ramdiskAddr));
    o.insert(QStringLiteral("secondAddr"), hex64(info.secondAddr));
    o.insert(QStringLiteral("tagsAddr"), hex64(info.tagsAddr));
    o.insert(QStringLiteral("dtbAddr"), hex64(info.dtbAddr));
    o.insert(QStringLiteral("recoveryDtboDeclaredOffset"), hex64(info.recoveryDtboDeclaredOffset));
    o.insert(QStringLiteral("pageSizeValid"), info.pageSizeValid);
    o.insert(QStringLiteral("layoutValid"), info.layoutValid);
    o.insert(QStringLiteral("truncated"), info.truncated);
    QJsonArray components;
    for (const AndroidBootComponent &c : info.components) {
        components.append(QJsonObject{{QStringLiteral("key"), c.key},
                                      {QStringLiteral("label"), c.label},
                                      {QStringLiteral("offset"), hexOffset(c.offset)},
                                      {QStringLiteral("relativeOffset"), hexOffset(c.relativeOffset)},
                                      {QStringLiteral("size"), static_cast<double>(c.size)},
                                      {QStringLiteral("present"), c.present},
                                      {QStringLiteral("inBounds"), c.inBounds},
                                      {QStringLiteral("sha256"), c.sha256}});
    }
    o.insert(QStringLiteral("components"), components);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    o.insert(QStringLiteral("limitations"),
             trEs("Android boot header fields, command line, addresses and OS version are static declarations. Magic/header validation does not establish bootability, signature validity, verification state or runtime behavior; stored id bytes are not verified as a signature."));
    return o;
}

namespace {

QString androidSparseChunkTypeName(uint32_t type)
{
    switch (type) {
    case 0xCAC1u: return QStringLiteral("raw");
    case 0xCAC2u: return QStringLiteral("fill");
    case 0xCAC3u: return QStringLiteral("dont_care");
    case 0xCAC4u: return QStringLiteral("crc32");
    default: return QStringLiteral("unknown");
    }
}

} // namespace

AndroidSparseInfo parseAndroidSparseImage(const ByteSource &source, uint64_t offset, uint64_t available,
                                          const CancellationToken &token, int maxChunks)
{
    AndroidSparseInfo out;
    out.headerOffset = offset;
    if (offset > source.size() || available > source.size() - offset) {
        out.error = trEs("Android sparse image view lies outside the backing byte source.");
        return out;
    }
    if (available < 28) {
        out.error = trEs("Android sparse image header is shorter than 28 bytes.");
        return out;
    }
    token.throwIfCancelled();
    const Bytes h = source.read(offset, 28);
    const uint32_t magic = le32(h.data());
    if (magic != 0xED26FF3Au) {
        out.error = trEs("Android sparse image magic 0xED26FF3A was not found.");
        return out;
    }
    out.majorVersion = le16(h.data() + 4);
    out.minorVersion = le16(h.data() + 6);
    out.fileHeaderSize = le16(h.data() + 8);
    out.chunkHeaderSize = le16(h.data() + 10);
    out.blockSize = le32(h.data() + 12);
    out.totalBlocks = le32(h.data() + 16);
    out.totalChunks = le32(h.data() + 20);
    out.imageChecksum = le32(h.data() + 24);
    out.imageChecksumPresent = out.imageChecksum != 0;
    if (out.majorVersion != 1) {
        out.error = trEs("Android sparse image major version %1 is not supported (expected 1).").arg(out.majorVersion);
        return out;
    }
    if (out.fileHeaderSize < 28 || out.fileHeaderSize > 4096 || out.chunkHeaderSize < 12 || out.chunkHeaderSize > 4096) {
        out.error = trEs("Android sparse image header sizes are invalid (file=%1, chunk=%2).").arg(out.fileHeaderSize).arg(out.chunkHeaderSize);
        return out;
    }
    if (out.fileHeaderSize > available) {
        out.error = trEs("Android sparse image file header (%1 bytes) exceeds available bytes (%2).").arg(out.fileHeaderSize).arg(available);
        return out;
    }
    if (out.blockSize == 0 || (out.blockSize % 4) != 0 || out.blockSize > 16u * 1024u * 1024u) {
        out.error = trEs("Android sparse image block size %1 is invalid.").arg(out.blockSize);
        return out;
    }
    uint64_t expanded = 0;
    if (!checkedMul(out.totalBlocks, out.blockSize, expanded)) {
        out.error = trEs("Android sparse image expanded size overflows checked arithmetic.");
        return out;
    }
    out.expandedSize = expanded;
    const int cap = std::clamp(maxChunks <= 0 ? 4096 : maxChunks, 1, 65536);
    uint64_t pos = out.fileHeaderSize;
    uint64_t outputBlocks = 0;
    uint32_t parsedChunks = 0;
    for (; parsedChunks < out.totalChunks && static_cast<int>(parsedChunks) < cap; ++parsedChunks) {
        token.throwIfCancelled();
        uint64_t chunkAbs = 0;
        if (!checkedAdd(offset, pos, chunkAbs) || !checkedAdd(pos, out.chunkHeaderSize, pos) || pos > available) {
            out.truncated = true;
            addWarn(out.warnings, 64, trEs("Android sparse image chunk header %1 extends beyond the available bytes; remaining chunks were not parsed.").arg(parsedChunks));
            break;
        }
        // Recompute chunk header start before pos advanced.
        const uint64_t chunkHeaderOffset = chunkAbs;
        const Bytes ch = source.read(chunkHeaderOffset, 12);
        const uint32_t type = le16(ch.data());
        const uint32_t chunkBlocks = le32(ch.data() + 4);
        const uint32_t totalSize = le32(ch.data() + 8);
        if (totalSize < out.chunkHeaderSize) {
            out.error = trEs("Android sparse image chunk %1 total_sz %2 is smaller than the chunk header size %3.").arg(parsedChunks).arg(totalSize).arg(out.chunkHeaderSize);
            return out;
        }
        uint64_t chunkEndRel = 0;
        if (!checkedAdd(chunkHeaderOffset == offset ? out.fileHeaderSize : chunkHeaderOffset - offset, totalSize, chunkEndRel) ||
            chunkEndRel > available) {
            out.truncated = true;
            addWarn(out.warnings, 64, trEs("Android sparse image chunk %1 (%2 bytes) extends beyond the available image; remaining chunks were not parsed.").arg(parsedChunks).arg(totalSize));
            break;
        }
        const bool isRaw = type == 0xCAC1u;
        const bool isFill = type == 0xCAC2u;
        const bool isDontCare = type == 0xCAC3u;
        const bool isCrc = type == 0xCAC4u;
        if (!(isRaw || isFill || isDontCare || isCrc)) {
            out.error = trEs("Android sparse image chunk %1 uses unsupported type 0x%2.").arg(parsedChunks).arg(type, 8, 16, QLatin1Char('0'));
            return out;
        }
        const uint64_t payloadSize = static_cast<uint64_t>(totalSize) - out.chunkHeaderSize;
        AndroidSparseChunk c;
        c.index = static_cast<int>(parsedChunks);
        c.headerOffset = chunkHeaderOffset;
        c.dataOffset = out.chunkHeaderSize > 0 ? chunkHeaderOffset + out.chunkHeaderSize : chunkHeaderOffset;
        c.type = type;
        c.typeName = androidSparseChunkTypeName(type);
        c.blockCount = chunkBlocks;
        c.totalSize = totalSize;
        uint64_t blocksBytes = 0;
        if (!checkedMul(chunkBlocks, out.blockSize, blocksBytes)) {
            out.error = trEs("Android sparse image chunk %1 block count overflows checked arithmetic.").arg(parsedChunks);
            return out;
        }
        if (isRaw) {
            if (payloadSize != blocksBytes) {
                out.error = trEs("Android sparse RAW chunk %1 payload %2 does not match chunk_sz*block_sz %3.").arg(parsedChunks).arg(payloadSize).arg(blocksBytes);
                return out;
            }
            c.outputSize = blocksBytes;
        } else if (isFill) {
            if (payloadSize != 4) {
                out.error = trEs("Android sparse FILL chunk %1 payload is %2 bytes (expected 4).").arg(parsedChunks).arg(payloadSize);
                return out;
            }
            const Bytes fill = source.read(c.dataOffset, 4);
            c.fillValue = le32(fill.data());
            c.hasFillValue = true;
            c.outputSize = blocksBytes;
        } else if (isDontCare) {
            if (payloadSize != 0) {
                out.error = trEs("Android sparse DONT_CARE chunk %1 has unexpected payload %2 bytes.").arg(parsedChunks).arg(payloadSize);
                return out;
            }
            c.outputSize = blocksBytes;
        } else {
            if (payloadSize != 4 || chunkBlocks != 0) {
                out.error = trEs("Android sparse CRC32 chunk %1 must carry a 4-byte checksum and zero block count.").arg(parsedChunks);
                return out;
            }
            const Bytes crcBytes = source.read(c.dataOffset, 4);
            c.crc32 = le32(crcBytes.data());
        }
        if (!isCrc) {
            if (outputBlocks > out.totalBlocks || chunkBlocks > out.totalBlocks - outputBlocks) {
                out.error = trEs("Android sparse image chunk %1 declares more output blocks than total_blks %2.").arg(parsedChunks).arg(out.totalBlocks);
                return out;
            }
            if (!checkedMul(outputBlocks, out.blockSize, c.outputOffset)) {
                out.error = trEs("Android sparse image output offset overflows checked arithmetic.");
                return out;
            }
            outputBlocks += chunkBlocks;
        }
        out.chunkTypeCounts[c.typeName] = out.chunkTypeCounts.value(c.typeName) + 1;
        out.chunks.append(std::move(c));
        pos = chunkEndRel;
        if (parsedChunks + 1 == out.totalChunks)
            break;
    }
    if (static_cast<uint32_t>(out.chunks.size()) < out.totalChunks) {
        if (!out.truncated) {
            out.truncated = true;
            addWarn(out.warnings, 64, trEs("Android sparse image chunk parsing capped at %1 of %2 chunks.").arg(out.chunks.size()).arg(out.totalChunks));
        }
    } else if (outputBlocks != out.totalBlocks) {
        out.error = trEs("Android sparse image chunks account for %1 output blocks but the header declares %2.").arg(outputBlocks).arg(out.totalBlocks);
        return out;
    }
    out.totalSize = pos;
    out.layoutValid = true;
    out.ok = true;
    if (out.truncated)
        out.warnings.append(trEs("Android sparse image is truncated or capped; only parsed chunk metadata is reported."));
    if (out.imageChecksumPresent && !out.imageChecksumChecked)
        out.warnings.append(trEs("Android sparse image header image_checksum is present; verification requires bounded expansion."));
    return out;
}

QJsonObject androidSparseInfoToJson(const AndroidSparseInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.android-sparse.v1"));
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("headerOffset"), hexOffset(info.headerOffset));
    o.insert(QStringLiteral("totalSize"), static_cast<double>(info.totalSize));
    o.insert(QStringLiteral("majorVersion"), static_cast<int>(info.majorVersion));
    o.insert(QStringLiteral("minorVersion"), static_cast<int>(info.minorVersion));
    o.insert(QStringLiteral("fileHeaderSize"), static_cast<int>(info.fileHeaderSize));
    o.insert(QStringLiteral("chunkHeaderSize"), static_cast<int>(info.chunkHeaderSize));
    o.insert(QStringLiteral("blockSize"), static_cast<int>(info.blockSize));
    o.insert(QStringLiteral("totalBlocks"), static_cast<double>(info.totalBlocks));
    o.insert(QStringLiteral("totalChunks"), static_cast<int>(info.totalChunks));
    o.insert(QStringLiteral("expandedSize"), static_cast<double>(info.expandedSize));
    o.insert(QStringLiteral("imageChecksum"), hex32(info.imageChecksum));
    o.insert(QStringLiteral("imageChecksumPresent"), info.imageChecksumPresent);
    o.insert(QStringLiteral("imageChecksumChecked"), info.imageChecksumChecked);
    o.insert(QStringLiteral("imageChecksumValid"), info.imageChecksumValid);
    o.insert(QStringLiteral("chunkCrcChecked"), info.chunkCrcChecked);
    o.insert(QStringLiteral("chunkCrcValid"), info.chunkCrcValid);
    o.insert(QStringLiteral("layoutValid"), info.layoutValid);
    o.insert(QStringLiteral("truncated"), info.truncated);
    QJsonObject counts;
    for (auto it = info.chunkTypeCounts.constBegin(); it != info.chunkTypeCounts.constEnd(); ++it)
        counts.insert(it.key(), it.value());
    o.insert(QStringLiteral("chunkTypeCounts"), counts);
    QJsonArray chunks;
    for (const AndroidSparseChunk &c : info.chunks) {
        QJsonObject co{{QStringLiteral("index"), c.index},
                       {QStringLiteral("type"), c.typeName},
                       {QStringLiteral("typeValue"), hex32(c.type)},
                       {QStringLiteral("headerOffset"), hexOffset(c.headerOffset)},
                       {QStringLiteral("dataOffset"), hexOffset(c.dataOffset)},
                       {QStringLiteral("totalSize"), static_cast<double>(c.totalSize)},
                       {QStringLiteral("blockCount"), static_cast<double>(c.blockCount)},
                       {QStringLiteral("outputOffset"), hexOffset(c.outputOffset)},
                       {QStringLiteral("outputSize"), static_cast<double>(c.outputSize)}};
        if (c.hasFillValue)
            co.insert(QStringLiteral("fillValue"), hex32(c.fillValue));
        if (c.type == 0xCAC4u)
            co.insert(QStringLiteral("crc32"), hex32(c.crc32));
        chunks.append(co);
    }
    o.insert(QStringLiteral("chunks"), chunks);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    o.insert(QStringLiteral("limitations"),
             trEs("Android sparse metadata is structural only; expansion is bounded and derived bytes are never presented as original physical bytes. Checksum verification is reported only when expansion actually checks it."));
    return o;
}

bool expandAndroidSparseImage(const ByteSource &source, uint64_t offset, uint64_t available, uint64_t maxOutputBytes,
                              double maxRatio, QByteArray &out, const CancellationToken &token, QString *error,
                              AndroidSparseInfo *infoOut)
{
    out.clear();
    if (error)
        error->clear();
    AndroidSparseInfo info = parseAndroidSparseImage(source, offset, available, token, 65536);
    if (!info.ok) {
        if (error)
            *error = info.error;
        if (infoOut)
            *infoOut = info;
        return false;
    }
    if (info.truncated) {
        if (error)
            *error = trEs("Android sparse image is truncated or exceeds the chunk parsing cap; expansion was refused.");
        if (infoOut)
            *infoOut = info;
        return false;
    }
    if (info.expandedSize > maxOutputBytes) {
        if (error)
            *error = trEs("Android sparse expanded size %1 exceeds the configured bound %2.").arg(info.expandedSize).arg(maxOutputBytes);
        if (infoOut)
            *infoOut = info;
        return false;
    }
    if (maxRatio > 0.0 && available > 0) {
        const double ratio = static_cast<double>(info.expandedSize) / static_cast<double>(available);
        if (ratio > maxRatio) {
            if (error)
                *error = trEs("Android sparse expansion ratio %1 exceeds the configured ratio limit %2.").arg(ratio, 0, 'f', 2).arg(maxRatio, 0, 'f', 2);
            if (infoOut)
                *infoOut = info;
            return false;
        }
    }
    if (info.expandedSize > static_cast<uint64_t>(std::numeric_limits<qsizetype>::max())) {
        if (error)
            *error = trEs("Android sparse expanded size is not addressable.");
        if (infoOut)
            *infoOut = info;
        return false;
    }
    out.resize(static_cast<qsizetype>(info.expandedSize));
    uLong crc = crc32(0L, Z_NULL, 0);
    uint64_t pos = 0;
    auto feedCrc = [&](const uint8_t *data, size_t size) {
        size_t done = 0;
        while (done < size) {
            const size_t take = std::min<size_t>(size - done, 1u << 20);
            crc = crc32(crc, data + done, static_cast<uInt>(take));
            done += take;
        }
    };
    for (const AndroidSparseChunk &c : info.chunks) {
        token.throwIfCancelled();
        if (c.type == 0xCAC4u) {
            info.chunkCrcChecked = true;
            const uint32_t current = static_cast<uint32_t>(crc & 0xFFFFFFFFu);
            if (current != c.crc32) {
                info.chunkCrcValid = false;
                info.warnings.append(trEs("Android sparse CRC32 chunk %1 mismatch (stored 0x%2, computed 0x%3).")
                                         .arg(c.index)
                                         .arg(c.crc32, 8, 16, QLatin1Char('0'))
                                         .arg(current, 8, 16, QLatin1Char('0')));
                out.clear();
                if (error) {
                    *error = trEs("Android sparse image CRC32 chunk %1 mismatch (stored 0x%2, computed 0x%3).")
                                 .arg(c.index)
                                 .arg(c.crc32, 8, 16, QLatin1Char('0'))
                                 .arg(current, 8, 16, QLatin1Char('0'));
                }
                if (infoOut)
                    *infoOut = info;
                return false;
            }
            continue;
        }
        if (c.outputOffset > info.expandedSize || c.outputSize > info.expandedSize - c.outputOffset) {
            out.clear();
            if (error)
                *error = trEs("Android sparse chunk %1 output range exceeds the expanded size.").arg(c.index);
            if (infoOut)
                *infoOut = info;
            return false;
        }
        const uint64_t outPos = c.outputOffset;
        const uint64_t len = c.outputSize;
        if (c.type == 0xCAC1u) {
            uint64_t done = 0;
            while (done < len) {
                const uint64_t take = std::min<uint64_t>(len - done, 1u << 20);
                const Bytes part = source.read(c.dataOffset + done, take);
                std::memcpy(out.data() + outPos + done, part.data(), static_cast<size_t>(take));
                feedCrc(part.data(), part.size());
                done += take;
            }
        } else if (c.type == 0xCAC2u) {
            uint8_t fillBytes[4] = {static_cast<uint8_t>(c.fillValue & 0xFF), static_cast<uint8_t>((c.fillValue >> 8) & 0xFF),
                                    static_cast<uint8_t>((c.fillValue >> 16) & 0xFF), static_cast<uint8_t>((c.fillValue >> 24) & 0xFF)};
            QByteArray pattern(64 * 1024, '\0');
            for (qsizetype i = 0; i < pattern.size(); ++i)
                pattern[i] = static_cast<char>(fillBytes[i % 4]);
            uint64_t done = 0;
            while (done < len) {
                const uint64_t take = std::min<uint64_t>(len - done, static_cast<uint64_t>(pattern.size()));
                std::memcpy(out.data() + outPos + done, pattern.constData(), static_cast<size_t>(take));
                feedCrc(reinterpret_cast<const uint8_t *>(pattern.constData()), static_cast<size_t>(take));
                done += take;
            }
        } else if (c.type == 0xCAC3u) {
            uint64_t done = 0;
            const std::vector<uint8_t> zeros(64 * 1024, 0);
            while (done < len) {
                const uint64_t take = std::min<uint64_t>(len - done, zeros.size());
                std::memset(out.data() + outPos + done, 0, static_cast<size_t>(take));
                feedCrc(zeros.data(), static_cast<size_t>(take));
                done += take;
            }
        }
        pos = std::max(pos, outPos + len);
    }
    if (info.imageChecksumPresent) {
        info.imageChecksumChecked = true;
        const uint32_t current = static_cast<uint32_t>(crc & 0xFFFFFFFFu);
        if (current != info.imageChecksum) {
            info.imageChecksumValid = false;
            info.warnings.append(trEs("Android sparse header image_checksum mismatch (stored 0x%1, computed 0x%2).")
                                     .arg(info.imageChecksum, 8, 16, QLatin1Char('0'))
                                     .arg(current, 8, 16, QLatin1Char('0')));
            out.clear();
            if (error) {
                *error = trEs("Android sparse image header checksum mismatch (stored 0x%1, computed 0x%2).")
                             .arg(info.imageChecksum, 8, 16, QLatin1Char('0'))
                             .arg(current, 8, 16, QLatin1Char('0'));
            }
            if (infoOut)
                *infoOut = info;
            return false;
        }
    }
    if (pos != info.expandedSize) {
        out.clear();
        if (error)
            *error = trEs("Android sparse expansion produced %1 bytes but the header declares %2.").arg(pos).arg(info.expandedSize);
        if (infoOut)
            *infoOut = info;
        return false;
    }
    if (infoOut)
        *infoOut = info;
    return true;
}

// ---------------------------------------------------------------------------
// FIT
// ---------------------------------------------------------------------------

namespace {

const DtNode *findChild(const DeviceTreeDocument &tree, int parent, const QString &name)
{
    if (parent < 0 || parent >= tree.nodes.size())
        return nullptr;
    for (int c : tree.nodes[static_cast<size_t>(parent)].children) {
        if (c >= 0 && c < tree.nodes.size() && tree.nodes[static_cast<size_t>(c)].name == name)
            return &tree.nodes[static_cast<size_t>(c)];
    }
    return nullptr;
}

const DtNode *findChildPrefix(const DeviceTreeDocument &tree, int parent, const QString &prefix)
{
    if (parent < 0 || parent >= tree.nodes.size())
        return nullptr;
    for (int c : tree.nodes[static_cast<size_t>(parent)].children) {
        if (c >= 0 && c < tree.nodes.size() && tree.nodes[static_cast<size_t>(c)].name.startsWith(prefix))
            return &tree.nodes[static_cast<size_t>(c)];
    }
    return nullptr;
}

const DtProperty *findProp(const DtNode &node, const QString &name)
{
    for (const DtProperty &p : node.properties)
        if (p.name == name)
            return &p;
    return nullptr;
}

QString propString(const DeviceTreeDocument &tree, const DtNode &node, const QString &name)
{
    const DtProperty *p = findProp(node, name);
    if (!p)
        return {};
    if (p->rawTruncated)
        return {};
    if (p->raw.isEmpty()) {
        const QStringList list = tree.stringListProperty(node.index, name);
        return list.isEmpty() ? QString() : list.front();
    }
    const QStringList list = tree.stringListProperty(node.index, name);
    if (!list.isEmpty())
        return list.front();
    return QString::fromUtf8(p->raw.constData()).trimmed().left(256);
}

std::optional<uint64_t> propInteger(const DtNode &node, const QString &name)
{
    const DtProperty *p = findProp(node, name);
    if (!p || p->rawTruncated || !p->cellsValid || p->cells.isEmpty())
        return std::nullopt;
    if (p->cells.size() == 1)
        return p->cells[0];
    if (p->cells.size() == 2)
        return (uint64_t(p->cells[0]) << 32) | p->cells[1];
    return std::nullopt;
}

QString addrHex(const DtNode &node, const QString &name)
{
    const DtProperty *p = findProp(node, name);
    if (!p || p->rawTruncated || !p->cellsValid || p->cells.isEmpty())
        return {};
    QStringList cells;
    for (uint32_t c : p->cells)
        cells << QStringLiteral("0x%1").arg(c, 8, 16, QLatin1Char('0'));
    return cells.join(QLatin1Char(':'));
}

bool readablePropValue(const DtProperty *p)
{
    return p && !p->rawTruncated && p->length == static_cast<uint32_t>(p->raw.size());
}

bool computeHashBytes(const ByteSource *source, uint64_t offset, uint64_t length, const QString &algorithm,
                      QString &outHex, const CancellationToken &token)
{
    if (!source)
        return false;
    if (offset > source->size() || length > source->size() - offset)
        return false;
    QByteArray alg = algorithm.trimmed().toLower().toLatin1();
    if (alg == "crc32") {
        uLong crc = crc32(0L, Z_NULL, 0);
        uint64_t done = 0;
        while (done < length) {
            token.throwIfCancelled();
            const uint64_t take = std::min<uint64_t>(length - done, 1ULL << 20);
            const Bytes b = source->read(offset + done, take);
            if (b.size() != take)
                return false;
            crc = crc32(crc, b.data(), static_cast<uInt>(b.size()));
            done += take;
        }
        const uint32_t v = static_cast<uint32_t>(crc & 0xFFFFFFFFu);
        outHex = QStringLiteral("%1").arg(v, 8, 16, QLatin1Char('0'));
        return true;
    }
    if (alg == "sha1" || alg == "sha256" || alg == "sha512" || alg == "md5") {
        QCryptographicHash hash(alg == "sha1"     ? QCryptographicHash::Sha1
                                : alg == "sha256" ? QCryptographicHash::Sha256
                                : alg == "sha512" ? QCryptographicHash::Sha512
                                                  : QCryptographicHash::Md5);
        uint64_t done = 0;
        while (done < length) {
            token.throwIfCancelled();
            const uint64_t take = std::min<uint64_t>(length - done, 1ULL << 20);
            const Bytes b = source->read(offset + done, take);
            if (b.size() != take)
                return false;
            hash.addData(reinterpret_cast<const char *>(b.data()), static_cast<qsizetype>(b.size()));
            done += take;
        }
        outHex = QString::fromLatin1(hash.result().toHex());
        return true;
    }
    return false;
}

void parseHashesAndSignatures(const DeviceTreeDocument &tree, const DtNode &parent, uint64_t fitOffset,
                              uint64_t dataOffset, uint64_t dataSize, const ByteSource *source, FitImageEntry *imageOut,
                              QVector<FitHashInfo> &hashes, QVector<FitSignatureInfo> &signatures, bool &anySignature,
                              const CancellationToken &token)
{
    for (int childIndex : parent.children) {
        const DtNode &child = tree.nodes[static_cast<size_t>(childIndex)];
        const DtProperty *algoProp = findProp(child, QStringLiteral("algo"));
        const DtProperty *valueProp = findProp(child, QStringLiteral("value"));
        if (!algoProp && !valueProp)
            continue;
        const QString algo = algoProp && !algoProp->rawTruncated
                                 ? QString::fromUtf8(algoProp->raw.constData()).trimmed().left(64)
                                 : QString();
        if (child.name.startsWith(QStringLiteral("signature"))) {
            FitSignatureInfo sig;
            sig.algorithm = algo;
            if (const DtProperty *key = findProp(child, QStringLiteral("key-name-hint")); key && !key->rawTruncated)
                sig.keyNameHint = QString::fromUtf8(key->raw.constData()).trimmed().left(128);
            sig.valueSize = valueProp ? static_cast<int>(valueProp->length) : 0;
            sig.verified = false;
            sig.note = trEs("Signature presence and metadata were recorded; cryptographic verification is not performed in this static parser.");
            signatures.append(std::move(sig));
            anySignature = true;
            continue;
        }
        if (!child.name.startsWith(QStringLiteral("hash")) && child.name != QStringLiteral("hash"))
            continue;
        FitHashInfo h;
        h.algorithm = algo;
        if (readablePropValue(valueProp) && !valueProp->raw.isEmpty()) {
            h.expectedHex = QString::fromLatin1(QByteArray::fromRawData(valueProp->raw.constData(), valueProp->raw.size()).toHex());
        } else if (valueProp) {
            h.present = true;
            h.note = trEs("Hash value property is truncated or unreadable within metadata bounds.");
        }
        if (!algo.isEmpty() && imageOut && imageOut->dataResolved && source) {
            QString actual;
            if (computeHashBytes(source, fitOffset + dataOffset, dataSize, algo, actual, token)) {
                h.actualHex = actual;
                h.checked = true;
                h.supported = true;
                h.verified = !h.expectedHex.isEmpty() && actual.compare(h.expectedHex, Qt::CaseInsensitive) == 0;
                if (!h.expectedHex.isEmpty() && !h.verified)
                    h.note = trEs("FIT hash mismatch: declared value does not match the payload bytes.");
            } else {
                h.supported = false;
                h.checked = false;
                h.note = trEs("Hash algorithm '%1' is not supported by the bounded FIT hash verifier.").arg(algo);
            }
        } else {
            h.note = trEs("Hash was not verified because payload data could not be resolved or no backing source was supplied.");
        }
        hashes.append(std::move(h));
    }
    (void)hashes;
    (void)signatures;
}

} // namespace

FitInfo parseFitImage(const DeviceTreeDocument &tree, uint64_t availableBytes, const ByteSource *source,
                      const CancellationToken &token)
{
    FitInfo out;
    if (!tree.ok) {
        out.error = trEs("FIT metadata requires a valid parsed device tree.");
        return out;
    }
    out.tree = tree;
    out.fitSize = tree.totalsize;
    const int root = 0;
    if (!tree.nodes.isEmpty())
        out.description = tree.stringProperty(root, QStringLiteral("description"));
    const int imagesNode = tree.findPath(QStringLiteral("/images"));
    const int configsNode = tree.findPath(QStringLiteral("/configurations"));
    if (imagesNode < 0) {
        out.error = trEs("FIT device tree has no /images node.");
        return out;
    }
    if (configsNode >= 0 && configsNode < tree.nodes.size())
        out.defaultConfiguration = tree.stringProperty(configsNode, QStringLiteral("default"));
    if (out.defaultConfiguration.isEmpty() && !tree.nodes.isEmpty())
        out.defaultConfiguration = tree.stringProperty(root, QStringLiteral("default"));
    const uint64_t fitOffset = tree.sourceOffset;
    const uint64_t fitView = std::min<uint64_t>(tree.totalsize, availableBytes);
    const int maxImages = 64;
    for (int imageNodeIndex : tree.nodes[static_cast<size_t>(imagesNode)].children) {
        if (out.images.size() >= maxImages) {
            out.truncated = true;
            out.warnings.append(trEs("FIT image list was capped at %1 entries.").arg(maxImages));
            break;
        }
        const DtNode &im = tree.nodes[static_cast<size_t>(imageNodeIndex)];
        FitImageEntry e;
        e.index = out.images.size();
        e.nodeIndex = imageNodeIndex;
        e.name = im.name;
        e.path = im.path;
        e.description = propString(tree, im, QStringLiteral("description"));
        e.type = propString(tree, im, QStringLiteral("type"));
        e.arch = propString(tree, im, QStringLiteral("arch"));
        e.os = propString(tree, im, QStringLiteral("os"));
        e.compression = propString(tree, im, QStringLiteral("compression"));
        if (e.compression.isEmpty())
            e.compression = QStringLiteral("none");
        e.loadAddress = addrHex(im, QStringLiteral("load"));
        e.entryPoint = addrHex(im, QStringLiteral("entry"));
        if (const DtProperty *ph = findProp(im, QStringLiteral("phandle")); ph && !ph->rawTruncated && ph->raw.size() == 4) {
            e.hasPhandle = true;
            e.phandle = be32(reinterpret_cast<const uint8_t *>(ph->raw.constData()));
        }
        const DtProperty *inlineData = findProp(im, QStringLiteral("data"));
        const DtProperty *dataPos = findProp(im, QStringLiteral("data-position"));
        const DtProperty *dataOff = findProp(im, QStringLiteral("data-offset"));
        const DtProperty *dataSize = findProp(im, QStringLiteral("data-size"));
        if (inlineData) {
            e.hasInlineData = true;
            if (readablePropValue(inlineData) && inlineData->valueOffset >= fitOffset) {
                const uint64_t rel = inlineData->valueOffset - fitOffset;
                if (rel <= tree.totalsize && inlineData->length <= tree.totalsize - rel) {
                    e.dataOffset = rel;
                    e.dataSize = inlineData->length;
                    e.dataResolved = true;
                } else {
                    e.warnings.append(trEs("Inline FIT data property lies outside the device tree blob."));
                }
            } else {
                e.warnings.append(trEs("Inline FIT data property exceeds metadata bounds and its payload offset could not be resolved."));
            }
        } else if (dataSize) {
            const std::optional<uint64_t> sizeOpt = propInteger(im, QStringLiteral("data-size"));
            if (!sizeOpt) {
                e.warnings.append(trEs("FIT data-size property is missing or malformed."));
            } else {
                e.dataSize = *sizeOpt;
                if (dataPos) {
                    e.hasExternalData = true;
                    const std::optional<uint64_t> posOpt = propInteger(im, QStringLiteral("data-position"));
                    if (posOpt && *posOpt <= availableBytes && e.dataSize <= availableBytes - *posOpt) {
                        e.dataOffset = *posOpt;
                        e.dataResolved = true;
                    } else {
                        e.warnings.append(trEs("FIT data-position/data-size lies outside the available image view."));
                    }
                } else if (dataOff) {
                    e.hasExternalData = true;
                    const std::optional<uint64_t> offOpt = propInteger(im, QStringLiteral("data-offset"));
                    if (offOpt && fitView <= availableBytes && *offOpt <= availableBytes - fitView &&
                        e.dataSize <= availableBytes - fitView - *offOpt) {
                        e.dataOffset = fitView + *offOpt;
                        e.dataResolved = true;
                    } else {
                        e.warnings.append(trEs("FIT data-offset/data-size lies outside the available image view."));
                    }
                } else {
                    e.warnings.append(trEs("FIT data-size is present without data-position or data-offset."));
                }
            }
        } else if (!inlineData) {
            // Not every FIT image entry carries data (some references are metadata-only).
            e.warnings.append(trEs("FIT image node has no inline data or external data descriptors."));
        }
        bool anySig = false;
        parseHashesAndSignatures(tree, im, fitOffset, e.dataOffset, e.dataSize, source, &e, e.hashes, e.signatures, anySig, token);
        if (anySig) {
            out.signaturePresent = true;
            e.warnings.append(trEs("Signature node(s) were observed; verification was not performed."));
        }
        out.images.append(std::move(e));
    }
    auto resolveImage = [&](const QString &value) -> int {
        if (value.isEmpty())
            return -1;
        const QString target = value.section(QLatin1Char(' '), 0, 0).trimmed();
        for (const FitImageEntry &im : out.images) {
            if (im.name == target || im.path == target || im.path == QStringLiteral("/images/") + target)
                return im.index;
        }
        return -1;
    };
    if (configsNode >= 0 && configsNode < tree.nodes.size()) {
        const int maxConfigs = 64;
        for (int configNodeIndex : tree.nodes[static_cast<size_t>(configsNode)].children) {
            if (out.configurations.size() >= maxConfigs) {
                out.truncated = true;
                out.warnings.append(trEs("FIT configuration list was capped at %1 entries.").arg(maxConfigs));
                break;
            }
            const DtNode &cn = tree.nodes[static_cast<size_t>(configNodeIndex)];
            FitConfigEntry c;
            c.index = out.configurations.size();
            c.nodeIndex = configNodeIndex;
            c.name = cn.name;
            c.path = cn.path;
            c.description = propString(tree, cn, QStringLiteral("description"));
            c.kernel = propString(tree, cn, QStringLiteral("kernel"));
            c.fdt = propString(tree, cn, QStringLiteral("fdt"));
            c.ramdisk = propString(tree, cn, QStringLiteral("ramdisk"));
            c.loadables = propString(tree, cn, QStringLiteral("loadables"));
            c.kernelImage = resolveImage(c.kernel);
            c.fdtImage = resolveImage(c.fdt);
            c.ramdiskImage = resolveImage(c.ramdisk);
            c.loadableImage = resolveImage(c.loadables);
            if (!c.kernel.isEmpty() && c.kernelImage < 0)
                c.warnings.append(trEs("FIT configuration %1 references kernel '%2' which is not present under /images.").arg(c.name, c.kernel));
            if (!c.fdt.isEmpty() && c.fdtImage < 0)
                c.warnings.append(trEs("FIT configuration %1 references fdt '%2' which is not present under /images.").arg(c.name, c.fdt));
            if (!c.ramdisk.isEmpty() && c.ramdiskImage < 0)
                c.warnings.append(trEs("FIT configuration %1 references ramdisk '%2' which is not present under /images.").arg(c.name, c.ramdisk));
            if (!c.loadables.isEmpty() && c.loadableImage < 0)
                c.warnings.append(trEs("FIT configuration %1 references loadable '%2' which is not present under /images.").arg(c.name, c.loadables));
            bool anySig = false;
            parseHashesAndSignatures(tree, cn, fitOffset, 0, 0, nullptr, nullptr, c.hashes, c.signatures, anySig, token);
            if (anySig) {
                out.signaturePresent = true;
                c.warnings.append(trEs("Configuration signature metadata was observed; verification was not performed."));
            }
            out.configurations.append(std::move(c));
        }
    } else {
        out.warnings.append(trEs("FIT device tree has no /configurations node; only image nodes are reported."));
    }
    out.signaturesVerified = false;
    out.ok = true;
    return out;
}

QJsonObject fitInfoToJson(const FitInfo &info)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), info.ok);
    if (!info.error.isEmpty())
        o.insert(QStringLiteral("error"), info.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.fit.v1"));
    o.insert(QStringLiteral("truncated"), info.truncated);
    o.insert(QStringLiteral("description"), info.description);
    o.insert(QStringLiteral("defaultConfiguration"), info.defaultConfiguration);
    o.insert(QStringLiteral("fitSize"), static_cast<double>(info.fitSize));
    o.insert(QStringLiteral("signaturePresent"), info.signaturePresent);
    o.insert(QStringLiteral("signaturesVerified"), info.signaturesVerified);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings));
    auto hashesJson = [](const QVector<FitHashInfo> &hashes) {
        QJsonArray arr;
        for (const FitHashInfo &h : hashes) {
            arr.append(QJsonObject{{QStringLiteral("algorithm"), h.algorithm},
                                   {QStringLiteral("expectedHex"), h.expectedHex},
                                   {QStringLiteral("actualHex"), h.actualHex},
                                   {QStringLiteral("checked"), h.checked},
                                   {QStringLiteral("verified"), h.verified},
                                   {QStringLiteral("supported"), h.supported},
                                   {QStringLiteral("note"), h.note}});
        }
        return arr;
    };
    auto signaturesJson = [](const QVector<FitSignatureInfo> &sigs) {
        QJsonArray arr;
        for (const FitSignatureInfo &s : sigs) {
            arr.append(QJsonObject{{QStringLiteral("algorithm"), s.algorithm},
                                   {QStringLiteral("keyNameHint"), s.keyNameHint},
                                   {QStringLiteral("valueSize"), s.valueSize},
                                   {QStringLiteral("verified"), s.verified},
                                   {QStringLiteral("note"), s.note}});
        }
        return arr;
    };
    QJsonArray images;
    for (const FitImageEntry &im : info.images) {
        QJsonObject io;
        io.insert(QStringLiteral("index"), im.index);
        io.insert(QStringLiteral("nodeIndex"), im.nodeIndex);
        io.insert(QStringLiteral("name"), im.name);
        io.insert(QStringLiteral("path"), im.path);
        io.insert(QStringLiteral("description"), im.description);
        io.insert(QStringLiteral("type"), im.type);
        io.insert(QStringLiteral("arch"), im.arch);
        io.insert(QStringLiteral("os"), im.os);
        io.insert(QStringLiteral("compression"), im.compression);
        io.insert(QStringLiteral("loadAddress"), im.loadAddress);
        io.insert(QStringLiteral("entryPoint"), im.entryPoint);
        io.insert(QStringLiteral("hasPhandle"), im.hasPhandle);
        if (im.hasPhandle)
            io.insert(QStringLiteral("phandle"), static_cast<double>(im.phandle));
        io.insert(QStringLiteral("hasInlineData"), im.hasInlineData);
        io.insert(QStringLiteral("hasExternalData"), im.hasExternalData);
        io.insert(QStringLiteral("dataResolved"), im.dataResolved);
        if (im.dataResolved) {
            io.insert(QStringLiteral("dataOffset"), static_cast<double>(im.dataOffset));
            io.insert(QStringLiteral("dataSize"), static_cast<double>(im.dataSize));
        }
        io.insert(QStringLiteral("hashes"), hashesJson(im.hashes));
        io.insert(QStringLiteral("signatures"), signaturesJson(im.signatures));
        io.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(im.warnings));
        images.append(io);
    }
    o.insert(QStringLiteral("images"), images);
    QJsonArray configs;
    for (const FitConfigEntry &c : info.configurations) {
        QJsonObject co;
        co.insert(QStringLiteral("index"), c.index);
        co.insert(QStringLiteral("nodeIndex"), c.nodeIndex);
        co.insert(QStringLiteral("name"), c.name);
        co.insert(QStringLiteral("path"), c.path);
        co.insert(QStringLiteral("description"), c.description);
        co.insert(QStringLiteral("kernel"), c.kernel);
        co.insert(QStringLiteral("kernelImage"), c.kernelImage);
        co.insert(QStringLiteral("fdt"), c.fdt);
        co.insert(QStringLiteral("fdtImage"), c.fdtImage);
        co.insert(QStringLiteral("ramdisk"), c.ramdisk);
        co.insert(QStringLiteral("ramdiskImage"), c.ramdiskImage);
        co.insert(QStringLiteral("loadables"), c.loadables);
        co.insert(QStringLiteral("loadableImage"), c.loadableImage);
        co.insert(QStringLiteral("hashes"), hashesJson(c.hashes));
        co.insert(QStringLiteral("signatures"), signaturesJson(c.signatures));
        co.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(c.warnings));
        configs.append(co);
    }
    o.insert(QStringLiteral("configurations"), configs);
    o.insert(QStringLiteral("limitations"),
             trEs("FIT metadata is parsed statically. Data references and hashes are checked within bounds; signature nodes are recorded but never treated as verified, and no image is executed."));
    return o;
}

} // namespace fs
