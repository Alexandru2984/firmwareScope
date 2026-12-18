#include "core/FormatDetection.h"

#include "core/Guid.h"

#include <QCoreApplication>

#include <algorithm>
#include <array>
#include <cstring>

namespace fs {
namespace {

bool isPowerOfTwo(uint32_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

bool isAsciiId(Bytes b)
{
    for (uint8_t c : b) {
        if (c == 0)
            continue;
        if (c < 0x20 || c > 0x7E)
            return false;
    }
    return true;
}

struct FvCandidate {
    bool plausible = false;
    bool checksumValid = false;
    uint64_t headerLength = 0;
    uint64_t volumeLength = 0;
};

FvCandidate probeFv(const ByteSource &src, uint64_t off, uint64_t remaining)
{
    FvCandidate c;
    if (remaining < 0x38 || off + 0x38 > src.size())
        return c;
    const Bytes head = src.read(off, std::min<uint64_t>(remaining, 0x100));
    if (head.size() < 0x38 || std::memcmp(head.data() + 0x28, "_FVH", 4) != 0)
        return c;

    const uint64_t fvLength = loadU64(head.data() + 0x20, Endian::Little);
    const uint64_t headerLength = loadU16(head.data() + 0x30, Endian::Little);
    const uint16_t checksum = loadU16(head.data() + 0x32, Endian::Little);
    if (headerLength < 0x38 || headerLength > remaining || headerLength > 0x10000)
        return c;
    if (fvLength < headerLength || fvLength > remaining)
        return c;
    if (headerLength > head.size()) {
        // Extremely large header: probe only structure, not checksum.
        if (headerLength > 0x10000)
            return c;
    }
    const Guid fsGuid = Guid::fromRaw(head.data() + 0x10);
    if (fsGuid.isNil() || fsGuid.isErased())
        return c;

    // Block map: at least one (numBlocks, blockLength) pair before the header ends.
    uint64_t pos = 0x38;
    uint64_t mapped = 0;
    int entries = 0;
    bool terminated = false;
    while (pos + 8 <= std::min<uint64_t>(headerLength, head.size()) && entries < 64) {
        const uint32_t blocks = loadU32(head.data() + pos, Endian::Little);
        const uint32_t blockLen = loadU32(head.data() + pos + 4, Endian::Little);
        pos += 8;
        ++entries;
        if (blocks == 0 && blockLen == 0) {
            terminated = true;
            break;
        }
        if (!isPowerOfTwo(blockLen))
            return c;
        uint64_t part = 0;
        if (!checkedMul(blocks, blockLen, part) || !checkedAdd(mapped, part, mapped))
            return c;
    }
    if (!terminated || mapped == 0)
        return c;
    // The sum of blocks should cover the volume; a mismatch is a strong malformed signal.
    if (mapped != fvLength)
        return c;

    bool sumOk = false;
    if (headerLength <= head.size()) {
        uint32_t sum = 0;
        for (uint64_t i = 0; i + 1 < headerLength; i += 2)
            sum += head[static_cast<size_t>(i)] | (uint32_t(head[static_cast<size_t>(i + 1)]) << 8);
        sumOk = (sum & 0xFFFFu) == 0;
    }
    (void)checksum;

    c.plausible = true;
    c.checksumValid = sumOk;
    c.headerLength = headerLength;
    c.volumeLength = fvLength;
    return c;
}

bool validPe(const Bytes &b, uint64_t totalSize, bool &strong)
{
    strong = false;
    if (b.size() < 64 || b[0] != 'M' || b[1] != 'Z')
        return false;
    const uint32_t peOff = loadU32(b.data() + 0x3C, Endian::Little);
    if (peOff < 64 || peOff > 16 * 1024 * 1024 || !checkedRange(peOff, 24, b.size()))
        return false;
    if (std::memcmp(b.data() + peOff, "PE\0\0", 4) != 0)
        return false;
    const uint16_t machine = loadU16(b.data() + peOff + 4, Endian::Little);
    const uint16_t sections = loadU16(b.data() + peOff + 6, Endian::Little);
    const uint16_t optSize = loadU16(b.data() + peOff + 20, Endian::Little);
    if (sections == 0 || sections > 96)
        return false;
    if (optSize != 0 && optSize < 64)
        return false;
    const uint64_t optOff = peOff + 24;
    if (optSize != 0) {
        if (!checkedRange(optOff, optSize, b.size()))
            return false;
        const uint16_t magic = loadU16(b.data() + optOff, Endian::Little);
        if (magic != 0x10B && magic != 0x20B)
            return false;
    }
    (void)machine;
    (void)totalSize;
    strong = true;
    return true;
}

bool validElf(const Bytes &b, uint64_t sourceSize, bool &strong)
{
    strong = false;
    if (b.size() < 52 || std::memcmp(b.data(), "\x7F"
                                               "ELF",
                                     4) != 0)
        return false;
    const uint8_t cls = b[4];
    const uint8_t data = b[5];
    const uint8_t ver = b[6];
    if ((cls != 1 && cls != 2) || (data != 1 && data != 2) || ver != 1)
        return false;
    const Endian e = data == 1 ? Endian::Little : Endian::Big;
    const uint16_t type = loadU16(b.data() + 16, e);
    const uint16_t machine = loadU16(b.data() + 18, e);
    const uint32_t version = loadU32(b.data() + 20, e);
    if (type == 0 || machine == 0 || version != 1)
        return false;
    const uint64_t need = cls == 1 ? 52 : 64;
    if (sourceSize < need)
        return false;
    if (cls == 1) {
        const uint32_t shoff = loadU32(b.data() + 32, e);
        const uint16_t shentsize = loadU16(b.data() + 46, e);
        const uint16_t shnum = loadU16(b.data() + 48, e);
        if (shnum > 0 && shoff > 0 && shentsize >= 40 && checkedRange(shoff, uint64_t(shentsize) * shnum, sourceSize))
            strong = true;
    } else {
        if (b.size() < 64)
            return false;
        const uint64_t shoff = loadU64(b.data() + 40, e);
        const uint16_t shentsize = loadU16(b.data() + 58, e);
        const uint16_t shnum = loadU16(b.data() + 60, e);
        if (shnum > 0 && shoff > 0 && shentsize >= 64 && checkedRange(shoff, uint64_t(shentsize) * shnum, sourceSize))
            strong = true;
    }
    return true;
}

bool validTe(const Bytes &b, bool &strong)
{
    strong = false;
    if (b.size() < 40 || b[0] != 'V' || b[1] != 'Z')
        return false;
    const uint8_t sections = b[4];
    const uint16_t stripped = static_cast<uint16_t>(b[6] | (b[7] << 8));
    const uint32_t entry = loadU32(b.data() + 8, Endian::Little);
    if (sections == 0 || sections > 96)
        return false;
    const uint64_t tableEnd = 40 + uint64_t(sections) * 40;
    if (tableEnd > b.size())
        return false;
    strong = true;
    (void)stripped;
    (void)entry;
    return true;
}

bool validAcpiTable(const ByteSource &src, uint64_t off, uint64_t &lengthOut)
{
    if (src.size() < off + 36)
        return false;
    const Bytes h = src.read(off, 36);
    static const char *sigs[] = {"FACP", "APIC", "MCFG", "SRAT", "SLIT", "DSDT", "SSDT", "RSDT", "XSDT"};
    bool known = false;
    for (const char *s : sigs) {
        if (std::memcmp(h.data(), s, 4) == 0) {
            known = true;
            break;
        }
    }
    if (!known)
        return false;
    const uint32_t len = loadU32(h.data() + 4, Endian::Little);
    if (len < 36 || !src.inRange(off, len))
        return false;
    if (!isAsciiId(src.read(off + 10, 6)) || !isAsciiId(src.read(off + 16, 8)))
        return false;
    const uint8_t rev = h[8];
    if (rev == 0 || rev > 6)
        return false;
    const Bytes full = src.read(off, len);
    uint32_t sum = 0;
    for (uint8_t c : full)
        sum += c;
    if ((sum & 0xFFu) != 0)
        return false;
    lengthOut = len;
    return true;
}

const Guid &fmpCapsuleGuid()
{
    static const Guid g = *Guid::parse("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A");
    return g;
}

uint64_t scanFv(const ByteSource &src, const CancellationToken &token, uint64_t &lengthOut)
{
    const uint64_t limit = std::min<uint64_t>(src.size(), 32ULL * 1024 * 1024);
    if (limit < 0x40)
        return kInvalidOffset;
    const Bytes prefix = src.read(0, limit);
    for (uint64_t off = 8; off + 0x38 <= limit; off += 8) {
        if ((off & 0xFFFFF) == 0)
            token.throwIfCancelled();
        if (prefix[static_cast<size_t>(off + 0x28)] == '_' && std::memcmp(prefix.data() + off + 0x28, "_FVH", 4) == 0) {
            const FvCandidate c = probeFv(src, off, src.size() - off);
            if (c.plausible) {
                lengthOut = c.volumeLength;
                return off;
            }
        }
    }
    return kInvalidOffset;
}

} // namespace

const char *confidenceKey(Confidence confidence) noexcept
{
    switch (confidence) {
    case Confidence::Confirmed:
        return "confirmed";
    case Confidence::Probable:
        return "probable";
    case Confidence::Heuristic:
        return "heuristic";
    }
    return "heuristic";
}

FormatDetection detectFormat(const ByteSource &src, const CancellationToken &token)
{
    FormatDetection d;
    FormatDetection result;
    if (src.size() == 0) {
        result.kind = FormatKind::Unknown;
        result.id = QStringLiteral("unknown");
        result.description = QCoreApplication::translate("Format", "Empty file");
        result.evidence = QCoreApplication::translate("Format", "The file contains no bytes.");
        return result;
    }
    token.throwIfCancelled();

    const uint64_t probeLen = std::min<uint64_t>(src.size(), 64 * 1024);
    const Bytes head = src.read(0, probeLen);

    // UEFI firmware volume at offset zero (validated signature, block map, length and GUID).
    {
        const FvCandidate c = probeFv(src, 0, src.size());
        if (c.plausible) {
            result.kind = FormatKind::FirmwareVolume;
            result.confidence = c.checksumValid ? Confidence::Confirmed : Confidence::Probable;
            result.id = QStringLiteral("uefi.fv");
            result.description = QCoreApplication::translate("Format", "UEFI firmware volume");
            result.evidence = c.checksumValid
                                  ? QCoreApplication::translate("Format", "Valid _FVH signature, firmware volume header checksum, block map and file-system GUID.")
                                  : QCoreApplication::translate("Format", "Valid _FVH signature, block map and file-system GUID; header checksum is not valid.");
            result.embeddedFvOffset = 0;
            result.embeddedFvLength = c.volumeLength;
            return result;
        }
    }

    // ACPI RSDP.
    if (src.size() >= 20 && std::memcmp(head.data(), "RSD PTR ", 8) == 0) {
        const uint8_t rev = head[15];
        uint32_t len = 20;
        bool ok = rev <= 2;
        if (rev >= 2 && src.size() >= 36) {
            const uint32_t declared = loadU32(head.data() + 20, Endian::Little);
            if (declared >= 36 && declared <= 4096 && src.inRange(0, declared))
                len = declared;
            else
                ok = false;
        }
        if (ok) {
            const Bytes rsdp = src.read(0, len);
            uint32_t sum = 0;
            for (uint64_t i = 0; i < 20; ++i)
                sum += rsdp[static_cast<size_t>(i)];
            bool sumOk = (sum & 0xFF) == 0;
            if (rev >= 2 && len >= 36) {
                uint32_t sum2 = 0;
                for (uint8_t c : rsdp)
                    sum2 += c;
                sumOk = sumOk && ((sum2 & 0xFF) == 0);
            }
            result.kind = FormatKind::AcpiRsdp;
            result.confidence = sumOk ? Confidence::Confirmed : Confidence::Probable;
            result.id = QStringLiteral("acpi.rsdp");
            result.description = QCoreApplication::translate("Format", "ACPI Root System Description Pointer");
            result.evidence = sumOk
                                  ? QCoreApplication::translate("Format", "RSD PTR signature with valid checksum(s).")
                                  : QCoreApplication::translate("Format", "RSD PTR signature; checksum validation failed.");
            return result;
        }
    }

    // ACPI table at offset zero.
    {
        uint64_t length = 0;
        if (validAcpiTable(src, 0, length)) {
            const QByteArray sig = toQByteArray(src.read(0, 4));
            result.kind = FormatKind::AcpiTable;
            result.confidence = Confidence::Confirmed;
            result.id = QStringLiteral("acpi.table");
            result.description = QCoreApplication::translate("Format", "ACPI table (%1)").arg(QString::fromLatin1(sig));
            result.evidence = QCoreApplication::translate("Format", "Recognized ACPI signature, valid declared length and valid header checksum.");
            return result;
        }
    }

    // PE/COFF.
    {
        bool strong = false;
        if (validPe(head, src.size(), strong)) {
            result.kind = FormatKind::Pe;
            result.confidence = strong ? Confidence::Confirmed : Confidence::Probable;
            result.id = QStringLiteral("executable.pe");
            result.description = QCoreApplication::translate("Format", "PE/COFF executable image");
            result.evidence = QCoreApplication::translate("Format", "MZ header, in-bounds PE signature, COFF header and optional header magic.");
            return result;
        }
    }

    // UEFI TE.
    {
        bool strong = false;
        if (validTe(head, strong)) {
            result.kind = FormatKind::Te;
            result.confidence = Confidence::Confirmed;
            result.id = QStringLiteral("executable.te");
            result.description = QCoreApplication::translate("Format", "UEFI Terse Executable (TE) image");
            result.evidence = QCoreApplication::translate("Format", "VZ signature, section count and in-bounds section table.");
            return result;
        }
    }

    // ELF.
    {
        bool strong = false;
        if (validElf(head, src.size(), strong)) {
            result.kind = FormatKind::Elf;
            result.confidence = strong ? Confidence::Confirmed : Confidence::Probable;
            result.id = QStringLiteral("executable.elf");
            result.description = QCoreApplication::translate("Format", "ELF executable image");
            result.evidence = QCoreApplication::translate("Format", "ELF identification, endianness and version, with plausible type/machine fields.");
            return result;
        }
    }

    // UEFI capsules.
    if (src.size() >= 28) {
        const Guid capsuleGuid = Guid::fromRaw(head.data());
        const uint32_t headerSize = loadU32(head.data() + 16, Endian::Little);
        const uint32_t flags = loadU32(head.data() + 20, Endian::Little);
        const uint32_t imageSize = loadU32(head.data() + 24, Endian::Little);
        // CapsuleImageSize includes the capsule header (UEFI EFI_CAPSULE_HEADER semantics).
        const bool structural = (headerSize >= 28) && (headerSize % 4 == 0) && (imageSize >= headerSize) && (imageSize > 0) && (imageSize <= src.size()) && !capsuleGuid.isNil() && !capsuleGuid.isErased();
        if (structural) {
            const bool fmp = capsuleGuid == fmpCapsuleGuid();
            const bool flagsKnown = (flags & ~0x00070000u) == 0;
            if (fmp) {
                result.kind = FormatKind::FmpCapsule;
                result.confidence = flagsKnown ? Confidence::Confirmed : Confidence::Probable;
                result.id = QStringLiteral("uefi.fmp-capsule");
                result.description = QCoreApplication::translate("Format", "UEFI Firmware Management Protocol capsule");
                result.evidence = QCoreApplication::translate("Format", "FMP capsule GUID, bounded header/image sizes (image size includes header) and documented flags.");
                return result;
            }
            if (flagsKnown) {
                result.kind = FormatKind::Capsule;
                result.confidence = Confidence::Probable;
                result.id = QStringLiteral("uefi.capsule");
                result.description = QCoreApplication::translate("Format", "UEFI capsule (format-validated, vendor GUID)");
                result.evidence = QCoreApplication::translate("Format", "Capsule header sizes (image size includes header) and documented flag bits are consistent; GUID is not otherwise identified.");
                return result;
            }
        }
    }

    // Raw firmware image with an embedded firmware volume after a descriptor/other region.
    {
        uint64_t fvLen = 0;
        const uint64_t fvOff = scanFv(src, token, fvLen);
        if (fvOff != kInvalidOffset) {
            result.kind = FormatKind::RawFirmware;
            result.confidence = Confidence::Probable;
            result.id = QStringLiteral("uefi.raw");
            result.description = QCoreApplication::translate("Format", "Raw firmware image containing an embedded UEFI firmware volume");
            result.evidence = QCoreApplication::translate("Format", "Validated _FVH structure found at offset %1, not at offset zero.").arg(formatOffset(fvOff));
            result.embeddedFvOffset = fvOff;
            result.embeddedFvLength = fvLen;
            return result;
        }
    }

    // LZMA-alone stream header candidate (never treated as trusted decoded data).
    if (src.size() >= 13 && head[0] == 0x5D) {
        const uint32_t dict = loadU32(head.data() + 1, Endian::Little);
        if (dict == 0x00800000u || dict == 0x01000000u || dict == 0x00400000u || dict == 0x00010000u || dict == 0x00008000u || dict == 0x00004000u) {
            result.kind = FormatKind::CompressedCandidate;
            result.confidence = Confidence::Heuristic;
            result.id = QStringLiteral("compressed.lzma-candidate");
            result.description = QCoreApplication::translate("Format", "Possible LZMA-alone compressed stream");
            result.evidence = QCoreApplication::translate("Format", "LZMA properties byte 0x5D and a common dictionary size; not decompressed or confirmed.");
            return result;
        }
    }

    result.kind = FormatKind::Unknown;
    result.confidence = Confidence::Heuristic;
    result.id = QStringLiteral("unknown");
    result.description = QCoreApplication::translate("Format", "Unrecognized binary data");
    result.evidence = QCoreApplication::translate("Format", "No supported firmware, executable or ACPI structure was validated. Raw byte inspection remains available.");
    (void)d;
    return result;
}

} // namespace fs
