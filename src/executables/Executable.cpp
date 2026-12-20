#include "executables/Executable.h"

#include <QCoreApplication>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Executable", text);
}

bool rangeOk(uint64_t off, uint64_t len, uint64_t limit) noexcept
{
    return checkedRange(off, len, limit);
}

QString boundedCString(Bytes data, uint64_t off, size_t maxLen = 512, bool *terminated = nullptr)
{
    if (terminated)
        *terminated = false;
    if (off >= data.size() || maxLen == 0)
        return {};
    const uint64_t avail = std::min<uint64_t>(maxLen, data.size() - off);
    std::string out;
    out.reserve(static_cast<size_t>(std::min<uint64_t>(avail, 64)));
    for (uint64_t i = 0; i < avail; ++i) {
        const uint8_t c = data[static_cast<size_t>(off + i)];
        if (c == 0) {
            if (terminated)
                *terminated = true;
            break;
        }
        out.push_back((c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?');
    }
    return QString::fromLatin1(out.data(), static_cast<qsizetype>(out.size()));
}

void addWarningOnce(ExecutableInfo &info, const QString &text)
{
    if (info.warnings.size() < 48 && !info.warnings.contains(text))
        info.warnings.append(text);
}

QString subsystemLabel(uint16_t subsystem)
{
    switch (subsystem) {
    case 0: return QStringLiteral("Unknown");
    case 1: return QStringLiteral("Native");
    case 2: return QStringLiteral("Windows GUI");
    case 3: return QStringLiteral("Windows console");
    case 5: return QStringLiteral("OS/2 console");
    case 7: return QStringLiteral("POSIX console");
    case 8: return QStringLiteral("Native Windows");
    case 9: return QStringLiteral("Windows CE GUI");
    case 10: return QStringLiteral("EFI application");
    case 11: return QStringLiteral("EFI boot service driver");
    case 12: return QStringLiteral("EFI runtime driver");
    case 13: return QStringLiteral("EFI ROM");
    case 14: return QStringLiteral("Xbox");
    case 16: return QStringLiteral("Windows boot application");
    default: return tr("Subsystem %1").arg(subsystem);
    }
}

QStringList coffCharacteristicLabels(uint32_t chars)
{
    struct Flag {
        uint32_t bit;
        const char *label;
    };
    static constexpr Flag flags[] = {
        {0x0001, "relocs stripped"},
        {0x0002, "executable image"},
        {0x0004, "line numbers stripped"},
        {0x0008, "local symbols stripped"},
        {0x0010, "aggressive trim"},
        {0x0020, "large address aware"},
        {0x0100, "32-bit machine"},
        {0x0200, "debug stripped"},
        {0x0400, "removable run from swap"},
        {0x0800, "net run from swap"},
        {0x1000, "system"},
        {0x2000, "DLL"},
        {0x4000, "up-system-only"},
        {0x8000, "bytes reversed"},
    };
    QStringList out;
    for (const Flag &f : flags) {
        if ((chars & f.bit) != 0)
            out << QString::fromLatin1(f.label);
    }
    return out;
}

QStringList dllCharacteristicLabels(uint16_t chars)
{
    struct Flag {
        uint16_t bit;
        const char *label;
    };
    static constexpr Flag flags[] = {
        {0x0020, "high entropy VA"},
        {0x0040, "dynamic base / ASLR"},
        {0x0080, "force integrity"},
        {0x0100, "NX compatible"},
        {0x0200, "no isolation"},
        {0x0400, "no SEH"},
        {0x0800, "no bind"},
        {0x1000, "app container"},
        {0x2000, "WDM driver"},
        {0x4000, "guard CF"},
        {0x8000, "terminal server aware"},
    };
    QStringList out;
    for (const Flag &f : flags) {
        if ((chars & f.bit) != 0)
            out << QString::fromLatin1(f.label);
    }
    return out;
}

QString elfOsAbiLabel(uint8_t abi)
{
    switch (abi) {
    case 0: return QStringLiteral("System V");
    case 1: return QStringLiteral("HP-UX");
    case 2: return QStringLiteral("NetBSD");
    case 3: return QStringLiteral("Linux");
    case 6: return QStringLiteral("Solaris");
    case 7: return QStringLiteral("AIX");
    case 8: return QStringLiteral("IRIX");
    case 9: return QStringLiteral("FreeBSD");
    case 12: return QStringLiteral("OpenBSD");
    case 64: return QStringLiteral("ARM EABI");
    case 97: return QStringLiteral("ARM");
    case 255: return tr("Standalone / embedded");
    default: return tr("ELF OS/ABI %1").arg(abi);
    }
}

void sectionCharacteristics(ExecutableInfo &info, ExecutableSection &s, uint32_t chars, bool peStyle)
{
    s.characteristics = chars;
    s.executable = (chars & 0x20000000u) != 0;
    s.readable = (chars & 0x40000000u) != 0;
    s.writable = (chars & 0x80000000u) != 0;
    QStringList parts;
    if (s.executable)
        parts << tr("execute");
    if (s.readable)
        parts << tr("read");
    if (s.writable)
        parts << tr("write");
    if (peStyle) {
        if (chars & 0x20u)
            parts << tr("code");
        if (chars & 0x40u)
            parts << tr("initialized data");
        if (chars & 0x80u)
            parts << tr("uninitialized data");
    }
    s.characteristicsText = QStringLiteral("0x%1").arg(chars, 8, 16, QLatin1Char('0'));
    if (!parts.isEmpty())
        s.characteristicsText += QStringLiteral(" (") + parts.join(QStringLiteral(", ")) + QStringLiteral(")");
    (void)info;
}

bool sectionExtentOk(uint64_t off, uint64_t len, uint64_t total)
{
    return len == 0 || rangeOk(off, len, total);
}

void parseRelocations(ExecutableInfo &info, Bytes data, uint32_t dirRva, uint32_t dirSize, const CancellationToken &token)
{
    if (dirSize == 0)
        return;
    info.relocationTablePresent = true;
    if (dirRva == 0) {
        addWarningOnce(info, tr("Base relocation directory has a non-zero size but a zero RVA."));
        return;
    }
    uint64_t pos = 0;
    int blocks = 0;
    uint64_t total = 0;
    constexpr uint64_t kMaxRelocationEntries = 1'000'000;
    bool entryCapWarned = false;
    while (pos + 8 <= dirSize && blocks < 4096) {
        token.throwIfCancelled();
        const auto off = info.rvaToOffset(uint64_t(dirRva) + pos);
        if (!off) {
            addWarningOnce(info, tr("Base relocation directory references bytes outside file-backed section data."));
            break;
        }
        if (!rangeOk(*off, 8, data.size()))
            break;
        const uint32_t blockSize = loadU32(data.data() + *off + 4, Endian::Little);
        if (blockSize < 8 || blockSize > dirSize - pos) {
            addWarningOnce(info, tr("Base relocation block at directory offset %1 has an invalid size (%2).").arg(pos).arg(blockSize));
            break;
        }
        if (!rangeOk(*off, blockSize, data.size())) {
            addWarningOnce(info, tr("Base relocation block at directory offset %1 extends outside file-backed section data.").arg(pos));
            break;
        }
        const uint64_t entries = (blockSize - 8) / 2;
        const uint64_t scanEntries = std::min<uint64_t>(entries, kMaxRelocationEntries - std::min(total, kMaxRelocationEntries));
        for (uint64_t i = 0; i < scanEntries; ++i) {
            if ((i & 0x3FF) == 0)
                token.throwIfCancelled();
            const uint16_t entry = loadU16(data.data() + *off + 8 + i * 2, Endian::Little);
            const uint16_t type = static_cast<uint16_t>(entry & 0x000Fu);
            info.relocationTypeCounts[type] += 1;
        }
        if (entries > scanEntries && !entryCapWarned) {
            entryCapWarned = true;
            info.truncated = true;
            addWarningOnce(info, tr("Base relocation entry inspection exceeded %1 entries; type statistics are capped.").arg(kMaxRelocationEntries));
        }
        total += entries;
        info.relocationBlockCount++;
        if ((blockSize & 1u) != 0)
            addWarningOnce(info, tr("Base relocation block at directory offset %1 has an odd byte size.").arg(pos));
        pos += blockSize;
        ++blocks;
    }
    if (blocks >= 4096)
        addWarningOnce(info, tr("Base relocation block count limit reached; remaining blocks were not counted."));
    info.relocationCount = total;
}

void parseDebugDirectory(ExecutableInfo &info, Bytes data, uint32_t dirRva, uint32_t dirSize, const CancellationToken &token)
{
    if (dirSize == 0)
        return;
    info.debugPresent = true;
    if (dirRva == 0) {
        addWarningOnce(info, tr("Debug directory has a non-zero size but a zero RVA."));
        return;
    }
    const uint64_t entries = dirSize / 28;
    const uint64_t count = std::min<uint64_t>(entries, 64);
    for (uint64_t i = 0; i < count; ++i) {
        token.throwIfCancelled();
        const auto off = info.rvaToOffset(uint64_t(dirRva) + i * 28);
        if (!off || !rangeOk(*off, 28, data.size())) {
            addWarningOnce(info, tr("Debug directory entry lies outside file-backed section data."));
            break;
        }
        const uint8_t *e = data.data() + *off;
        const uint32_t type = loadU32(e + 12, Endian::Little);
        const uint32_t size = loadU32(e + 16, Endian::Little);
        const uint32_t address = loadU32(e + 20, Endian::Little);
        const uint32_t pointer = loadU32(e + 24, Endian::Little);
        if (type == 0 && size == 0 && address == 0 && pointer == 0) {
            // A terminating zero entry ends the useful entries.
            if (i == 0)
                break;
            continue;
        }
        ++info.debugEntryCount;
        QString desc = tr("Type %1: size %2 bytes").arg(type).arg(size);
        if (pointer != 0)
            desc += tr(", file offset 0x%1").arg(pointer, 0, 16);
        else if (address != 0)
            desc += tr(", RVA 0x%1").arg(address, 0, 16);
        info.debugReferences.append(desc);
    }
    if (entries > 64)
        addWarningOnce(info, tr("Debug directory has more than 64 entries; only the first 64 were inspected."));
}

bool parsePe(Bytes data, ExecutableInfo &info, const CancellationToken &token)
{
    if (data.size() < 2 || data[0] != 'M' || data[1] != 'Z')
        return false;
    info.parseStatus = QStringLiteral("malformed");
    if (data.size() < 64) {
        info.format = QStringLiteral("PE");
        info.formatKey = QStringLiteral("pe");
        addWarningOnce(info, tr("DOS/PE header is truncated (%1 bytes).").arg(data.size()));
        return false;
    }
    const uint32_t peOff = loadU32(data.data() + 0x3C, Endian::Little);
    if (peOff < 64 || !rangeOk(peOff, 24, data.size())) {
        addWarningOnce(info, tr("e_lfanew (0x%1) points outside the image.").arg(peOff, 0, 16));
        return false;
    }
    if (std::memcmp(data.data() + peOff, "PE\0\0", 4) != 0)
        return false;

    info.recognizedMagic = true;
    const uint8_t *coff = data.data() + peOff + 4;
    info.machine = loadU16(coff, Endian::Little);
    const uint16_t sectionCount = loadU16(coff + 2, Endian::Little);
    info.timeDateStamp = loadU32(coff + 4, Endian::Little);
    info.coffCharacteristics = loadU16(coff + 18, Endian::Little);
    info.coffCharacteristicsLabels = coffCharacteristicLabels(info.coffCharacteristics);
    const uint16_t optSize = loadU16(coff + 16, Endian::Little);
    info.sectionCount = sectionCount;
    info.arch = executableArchLabel(static_cast<uint16_t>(info.machine));
    info.archKey = executableArchKey(static_cast<uint16_t>(info.machine));

    if (sectionCount == 0 || sectionCount > 96) {
        addWarningOnce(info, tr("COFF section count %1 is outside the supported range (1..96).").arg(sectionCount));
        return false;
    }
    if (optSize < 64) {
        addWarningOnce(info, tr("Optional header is too small (%1 bytes).").arg(optSize));
        return false;
    }
    const uint64_t optOff = peOff + 24;
    if (!rangeOk(optOff, optSize, data.size())) {
        addWarningOnce(info, tr("Optional header extends beyond the image."));
        return false;
    }
    const uint16_t magic = loadU16(data.data() + optOff, Endian::Little);
    const bool pe32plus = magic == 0x20B;
    if (magic != 0x10B && magic != 0x20B) {
        info.parseStatus = QStringLiteral("unsupported");
        addWarningOnce(info, tr("Unsupported optional header magic 0x%1.").arg(magic, 4, 16, QLatin1Char('0')));
        return false;
    }
    const uint64_t minOpt = pe32plus ? 112 : 96;
    if (optSize < minOpt) {
        addWarningOnce(info, tr("Optional header is shorter than required for PE32%1 (%2 bytes).").arg(pe32plus ? QStringLiteral("+") : QString()).arg(optSize));
        return false;
    }
    info.format = pe32plus ? QStringLiteral("PE32+") : QStringLiteral("PE32");
    info.formatKey = pe32plus ? QStringLiteral("pe32plus") : QStringLiteral("pe32");
    info.bits = pe32plus ? 64 : 32;
    info.endianness = QStringLiteral("little");
    info.linkerVersionMajor = data[static_cast<size_t>(optOff + 2)];
    info.linkerVersionMinor = data[static_cast<size_t>(optOff + 3)];
    info.entryPoint = loadU32(data.data() + optOff + 16, Endian::Little);
    info.baseOfCode = loadU32(data.data() + optOff + 20, Endian::Little);
    info.imageBase = pe32plus ? loadU64(data.data() + optOff + 24, Endian::Little)
                              : uint64_t(loadU32(data.data() + optOff + 28, Endian::Little));
    info.hasImageBase = true;
    info.sectionAlignment = loadU32(data.data() + optOff + 32, Endian::Little);
    info.fileAlignment = loadU32(data.data() + optOff + 36, Endian::Little);
    info.sizeOfImage = loadU32(data.data() + optOff + 56, Endian::Little);
    info.sizeOfHeaders = loadU32(data.data() + optOff + 60, Endian::Little);
    info.peChecksum = loadU32(data.data() + optOff + 64, Endian::Little);
    info.subsystemRaw = loadU16(data.data() + optOff + 68, Endian::Little);
    info.dllCharacteristics = loadU16(data.data() + optOff + 70, Endian::Little);
    info.dllCharacteristicsLabels = dllCharacteristicLabels(info.dllCharacteristics);
    info.subsystem = subsystemLabel(static_cast<uint16_t>(info.subsystemRaw));

    // Cross-field consistency observations (warnings, not vulnerability claims).
    const bool isKnown32Machine = info.machine == 0x014C || info.machine == 0x01C0 || info.machine == 0x01C2 || info.machine == 0x01C4 || info.machine == 0x0162 || info.machine == 0x0166 || info.machine == 0x0168 || info.machine == 0x0169 || info.machine == 0x5032;
    const bool isKnown64Machine = info.machine == 0x8664 || info.machine == 0xAA64 || info.machine == 0x0200 || info.machine == 0x5064;
    if (pe32plus && isKnown32Machine)
        addWarningOnce(info, tr("PE32+ optional header is paired with a 32-bit COFF machine value."));
    if (!pe32plus && isKnown64Machine)
        addWarningOnce(info, tr("PE32 optional header is paired with a 64-bit COFF machine value."));
    if (info.fileAlignment == 0 || (info.fileAlignment & (info.fileAlignment - 1)) != 0)
        addWarningOnce(info, tr("PE file alignment (%1) is zero or not a power of two.").arg(info.fileAlignment));
    if (info.sectionAlignment == 0 || (info.sectionAlignment & (info.sectionAlignment - 1)) != 0)
        addWarningOnce(info, tr("PE section alignment (%1) is zero or not a power of two.").arg(info.sectionAlignment));
    if (info.sectionAlignment != 0 && info.fileAlignment != 0 && info.sectionAlignment < info.fileAlignment)
        addWarningOnce(info, tr("PE section alignment is smaller than file alignment."));
    const uint64_t rvaCountField = loadU32(data.data() + optOff + (pe32plus ? 108 : 92), Endian::Little);
    const uint64_t dirBase = optOff + minOpt;
    const uint64_t maxDirsBySize = (optSize - minOpt) / 8;
    const uint64_t dirCount = std::min<uint64_t>({uint64_t(rvaCountField), maxDirsBySize, 16});
    struct Dir {
        uint32_t rva = 0;
        uint32_t size = 0;
    };
    std::array<Dir, 16> dirs{};
    for (uint64_t i = 0; i < dirCount; ++i) {
        dirs[static_cast<size_t>(i)].rva = loadU32(data.data() + dirBase + i * 8, Endian::Little);
        dirs[static_cast<size_t>(i)].size = loadU32(data.data() + dirBase + i * 8 + 4, Endian::Little);
    }

    const uint64_t secTableOff = optOff + optSize;
    if (!rangeOk(secTableOff, uint64_t(sectionCount) * 40, data.size())) {
        addWarningOnce(info, tr("Section table extends beyond the image."));
        return false;
    }
    info.sectionTableOffset = secTableOff;
    info.headerSize = std::min<uint64_t>(data.size(), secTableOff + uint64_t(sectionCount) * 40);

    info.sections.reserve(sectionCount);
    for (uint16_t i = 0; i < sectionCount; ++i) {
        const uint8_t *sh = data.data() + secTableOff + uint64_t(i) * 40;
        ExecutableSection s;
        s.name = QString::fromLatin1(reinterpret_cast<const char *>(sh), 8);
        while (s.name.endsWith(QChar('\0')))
            s.name.chop(1);
        s.virtualSize = loadU32(sh + 8, Endian::Little);
        s.virtualAddress = loadU32(sh + 12, Endian::Little);
        s.rawSize = loadU32(sh + 16, Endian::Little);
        s.rawOffset = loadU32(sh + 20, Endian::Little);
        const uint32_t chars = loadU32(sh + 36, Endian::Little);
        sectionCharacteristics(info, s, chars, true);
        if (s.rawSize > 0 && !sectionExtentOk(s.rawOffset, s.rawSize, data.size())) {
            const uint64_t avail = s.rawOffset < data.size() ? data.size() - s.rawOffset : 0;
            addWarningOnce(info, tr("Section '%1' raw data extends beyond the image; mapping was clamped.").arg(s.name));
            s.rawSize = std::min<uint64_t>(s.rawSize, avail);
            info.truncated = true;
        }
        info.sections.push_back(std::move(s));
    }
    info.size = data.size();
    info.valid = true;

    auto rvaBytes = [&](uint64_t rva, uint64_t len) -> std::optional<Bytes> {
        const auto off = info.rvaToOffset(rva);
        if (!off || !rangeOk(*off, len, data.size()))
            return std::nullopt;
        return data.subspan(static_cast<size_t>(*off), static_cast<size_t>(len));
    };

    // Exports.
    if (dirCount > 0 && dirs[0].rva != 0 && dirs[0].size >= 40) {
        if (const auto dir = rvaBytes(dirs[0].rva, 40)) {
            const uint8_t *e = dir->data();
            const uint32_t ordinalBase = loadU32(e + 16, Endian::Little);
            const uint32_t functionCount = loadU32(e + 20, Endian::Little);
            const uint32_t nameCount = loadU32(e + 24, Endian::Little);
            const uint32_t funcsRva = loadU32(e + 28, Endian::Little);
            const uint32_t namesRva = loadU32(e + 32, Endian::Little);
            const uint32_t ordinalsRva = loadU32(e + 36, Endian::Little);
            const uint64_t cappedNames = std::min<uint64_t>(nameCount, 2048);
            if (nameCount > 2048)
                addWarningOnce(info, tr("Export name count %1 exceeds the inspection limit; only 2048 names were inspected.").arg(nameCount));
            struct NameRec {
                uint32_t ordinalIndex;
                QString name;
            };
            std::vector<NameRec> names;
            names.reserve(static_cast<size_t>(cappedNames));
            for (uint64_t i = 0; i < cappedNames; ++i) {
                token.throwIfCancelled();
                const auto nameRvaBytes = rvaBytes(uint64_t(namesRva) + i * 4, 4);
                const auto ordBytes = rvaBytes(uint64_t(ordinalsRva) + i * 2, 2);
                if (!nameRvaBytes || !ordBytes) {
                    addWarningOnce(info, tr("Export name table references bytes outside file-backed section data."));
                    break;
                }
                const uint32_t nameRva = loadU32(nameRvaBytes->data(), Endian::Little);
                const uint16_t ordIndex = loadU16(ordBytes->data(), Endian::Little);
                if (ordIndex >= functionCount) {
                    addWarningOnce(info, tr("Export ordinal index %1 is outside the function table.").arg(ordIndex));
                    continue;
                }
                const auto nameOff = info.rvaToOffset(nameRva);
                if (!nameOff)
                    continue;
                const QString name = boundedCString(data, *nameOff, 256);
                if (!name.isEmpty())
                    names.push_back({ordIndex, name});
            }
            for (const NameRec &rec : names) {
                token.throwIfCancelled();
                const auto fnBytes = rvaBytes(uint64_t(funcsRva) + uint64_t(rec.ordinalIndex) * 4, 4);
                if (!fnBytes) {
                    addWarningOnce(info, tr("Export function table references bytes outside file-backed section data."));
                    break;
                }
                ExecutableExport ex;
                ex.name = rec.name;
                ex.ordinal = ordinalBase + rec.ordinalIndex;
                ex.rva = loadU32(fnBytes->data(), Endian::Little);
                const uint64_t dirEnd = uint64_t(dirs[0].rva) + dirs[0].size;
                if (ex.rva >= dirs[0].rva && uint64_t(ex.rva) < dirEnd) {
                    if (const auto fwdOff = info.rvaToOffset(ex.rva)) {
                        const QString fwd = boundedCString(data, *fwdOff, 256);
                        if (!fwd.isEmpty()) {
                            ex.forwarder = true;
                            ex.forwarderTarget = fwd;
                        }
                    }
                }
                info.exports.push_back(std::move(ex));
                if (info.exports.size() >= 2048)
                    break;
            }
        } else {
            addWarningOnce(info, tr("Export directory does not point to 40 readable file-backed bytes."));
        }
    }

    // Imports.
    if (dirCount > 1 && dirs[1].rva != 0 && dirs[1].size >= 20) {
        const uint64_t thunkSize = pe32plus ? 8 : 4;
        const uint64_t ordinalFlag = pe32plus ? 0x8000000000000000ULL : 0x80000000ULL;
        for (uint64_t i = 0; i < 512; ++i) {
            token.throwIfCancelled();
            const auto desc = rvaBytes(uint64_t(dirs[1].rva) + i * 20, 20);
            if (!desc) {
                addWarningOnce(info, tr("Import descriptor table extends outside file-backed section data."));
                break;
            }
            const uint8_t *d = desc->data();
            const uint32_t originalFirstThunk = loadU32(d, Endian::Little);
            const uint32_t nameRva = loadU32(d + 12, Endian::Little);
            const uint32_t firstThunk = loadU32(d + 16, Endian::Little);
            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                break;
            if (nameRva == 0) {
                addWarningOnce(info, tr("Import descriptor %1 has no library name.").arg(i));
                continue;
            }
            const auto nameOff = info.rvaToOffset(nameRva);
            if (!nameOff) {
                addWarningOnce(info, tr("Import library name RVA 0x%1 is not file-backed.").arg(nameRva, 0, 16));
                continue;
            }
            const QString library = boundedCString(data, *nameOff, 256);
            const uint32_t thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            if (thunkRva == 0)
                continue;
            for (uint64_t t = 0; t < 1024; ++t) {
                uint64_t entryRva = 0;
                if (!checkedAdd(thunkRva, t * thunkSize, entryRva))
                    break;
                const auto thunkBytes = rvaBytes(entryRva, thunkSize);
                if (!thunkBytes) {
                    addWarningOnce(info, tr("Import thunk array for '%1' extends outside file-backed section data.").arg(library));
                    break;
                }
                const uint64_t value = pe32plus ? loadU64(thunkBytes->data(), Endian::Little)
                                                : uint64_t(loadU32(thunkBytes->data(), Endian::Little));
                if (value == 0)
                    break;
                ExecutableImport imp;
                imp.library = library;
                imp.addressRva = 0;
                if (firstThunk != 0)
                    (void)checkedAdd(firstThunk, t * thunkSize, imp.addressRva);
                if (value & ordinalFlag) {
                    imp.byOrdinal = true;
                    imp.ordinal = static_cast<uint32_t>(value & 0xFFFFu);
                    imp.name = tr("Ordinal %1").arg(imp.ordinal);
                } else {
                    const uint64_t hintNameRva = value & (ordinalFlag - 1);
                    const auto nameEntry = rvaBytes(hintNameRva, 2);
                    if (!nameEntry) {
                        addWarningOnce(info, tr("Import name RVA 0x%1 for '%2' is not file-backed.").arg(hintNameRva, 0, 16).arg(library));
                        break;
                    }
                    imp.hint = loadU16(nameEntry->data(), Endian::Little);
                    imp.hasHint = true;
                    const auto strOff = info.rvaToOffset(hintNameRva + 2);
                    imp.name = strOff ? boundedCString(data, *strOff, 256) : QString();
                    if (imp.name.isEmpty())
                        imp.name = tr("<unreadable import name>");
                }
                info.imports.push_back(std::move(imp));
                if (info.imports.size() >= 8192) {
                    addWarningOnce(info, tr("Import count limit (8192) reached; remaining imports were not inspected."));
                    break;
                }
            }
            if (info.imports.size() >= 8192)
                break;
        }
    }

    if (dirCount > 4) {
        const uint32_t certOffset = dirs[4].rva;
        const uint32_t certSize = dirs[4].size;
        if (certOffset != 0 || certSize != 0) {
            if (rangeOk(certOffset, certSize, data.size()) && certSize > 0) {
                info.hasCertificateTable = true;
                info.certificateOffset = certOffset;
                info.certificateSize = certSize;
            } else {
                addWarningOnce(info, tr("Certificate table location/size lies outside the image."));
            }
        }
    }
    if (dirCount > 5)
        parseRelocations(info, data, dirs[5].rva, dirs[5].size, token);
    if (dirCount > 6)
        parseDebugDirectory(info, data, dirs[6].rva, dirs[6].size, token);

    if (info.entryPoint != 0 && !info.rvaToOffset(info.entryPoint))
        addWarningOnce(info, tr("PE entry point RVA is not file-backed by a validated section."));
    info.parseStatus = QStringLiteral("valid");
    return true;
}

bool parseTe(Bytes data, ExecutableInfo &info, const CancellationToken &token)
{
    if (data.size() < 2 || data[0] != 'V' || data[1] != 'Z')
        return false;
    info.parseStatus = QStringLiteral("malformed");
    info.recognizedMagic = data.size() >= 40;
    info.format = QStringLiteral("TE");
    info.formatKey = QStringLiteral("te");
    if (data.size() < 40) {
        addWarningOnce(info, tr("TE header is truncated (%1 bytes).").arg(data.size()));
        return false;
    }
    info.machine = loadU16(data.data() + 2, Endian::Little);
    const uint8_t sectionCount = data[4];
    const uint16_t strippedSize = loadU16(data.data() + 6, Endian::Little);
    info.sectionCount = sectionCount;
    info.arch = executableArchLabel(static_cast<uint16_t>(info.machine));
    info.archKey = executableArchKey(static_cast<uint16_t>(info.machine));
    info.bits = (info.machine == 0x8664 || info.machine == 0xAA64 || info.machine == 0x200 || info.machine == 0x5064 || info.machine == 0x01F1 || info.machine == 0x0284) ? 64 : 32;
    info.endianness = QStringLiteral("little");
    info.entryPoint = loadU32(data.data() + 8, Endian::Little);
    const uint32_t baseOfCode = loadU32(data.data() + 12, Endian::Little);
    info.baseOfCode = baseOfCode;
    info.imageBase = loadU64(data.data() + 16, Endian::Little);
    info.hasImageBase = true;
    const uint32_t relocRva = loadU32(data.data() + 24, Endian::Little);
    const uint32_t relocSize = loadU32(data.data() + 28, Endian::Little);
    const uint32_t debugRva = loadU32(data.data() + 32, Endian::Little);
    const uint32_t debugSize = loadU32(data.data() + 36, Endian::Little);
    info.subsystemRaw = data[5];
    info.subsystem = subsystemLabel(static_cast<uint16_t>(info.subsystemRaw));

    if (sectionCount == 0 || sectionCount > 96) {
        addWarningOnce(info, tr("TE section count %1 is outside the supported range (1..96).").arg(sectionCount));
        return false;
    }
    const uint64_t secTableOff = 40;
    const uint64_t headersEnd = secTableOff + uint64_t(sectionCount) * 40;
    if (!rangeOk(secTableOff, uint64_t(sectionCount) * 40, data.size())) {
        addWarningOnce(info, tr("TE section table extends beyond the image."));
        return false;
    }
    info.sectionTableOffset = secTableOff;
    info.headerSize = std::min<uint64_t>(data.size(), 40 + uint64_t(sectionCount) * 40);
    if (strippedSize < 40) {
        addWarningOnce(info, tr("TE StrippedSize (%1) is smaller than the TE header (40 bytes).").arg(strippedSize));
    }
    const uint64_t adjust = strippedSize >= 40 ? uint64_t(strippedSize) - 40 : 0;
    // TE header offsets in the file cover only the 40-byte header and section table. The loaded
    // image may pad up to the first section (SizeOfHeaders = 40 + BaseOfCode - StrippedSize),
    // but those padding bytes are not file-backed; section mapping uses adjusted section RVAs.
    (void)baseOfCode;
    info.sectionAlignment = 0;
    info.fileAlignment = 0;

    info.sections.reserve(sectionCount);
    for (uint8_t i = 0; i < sectionCount; ++i) {
        const uint8_t *sh = data.data() + secTableOff + uint64_t(i) * 40;
        ExecutableSection s;
        s.name = QString::fromLatin1(reinterpret_cast<const char *>(sh), 8);
        while (s.name.endsWith(QChar('\0')))
            s.name.chop(1);
        s.virtualSize = loadU32(sh + 8, Endian::Little);
        const uint32_t rawVa = loadU32(sh + 12, Endian::Little);
        s.rawSize = loadU32(sh + 16, Endian::Little);
        const uint32_t rawPtr = loadU32(sh + 20, Endian::Little);
        const uint32_t chars = loadU32(sh + 36, Endian::Little);
        sectionCharacteristics(info, s, chars, true);
        if (rawVa < adjust) {
            addWarningOnce(info, tr("TE section '%1' virtual address is smaller than the TE adjustment.").arg(s.name));
            s.virtualAddress = 0;
        } else {
            s.virtualAddress = rawVa - adjust;
        }
        if (rawPtr < adjust) {
            addWarningOnce(info, tr("TE section '%1' raw pointer is smaller than the TE adjustment.").arg(s.name));
            s.rawOffset = 0;
            s.rawSize = 0;
        } else {
            s.rawOffset = rawPtr - adjust;
            if (s.rawSize > 0 && !sectionExtentOk(s.rawOffset, s.rawSize, data.size())) {
                const uint64_t avail = s.rawOffset < data.size() ? data.size() - s.rawOffset : 0;
                addWarningOnce(info, tr("TE section '%1' raw data extends beyond the image; mapping was clamped.").arg(s.name));
                s.rawSize = std::min<uint64_t>(s.rawSize, avail);
                info.truncated = true;
            }
        }
        info.sections.push_back(std::move(s));
    }
    info.size = data.size();
    info.valid = true;
    parseRelocations(info, data, relocRva, relocSize, token);
    parseDebugDirectory(info, data, debugRva, debugSize, token);
    if (info.entryPoint != 0 && !info.rvaToOffset(info.entryPoint))
        addWarningOnce(info, tr("TE entry point RVA is not file-backed by a validated section."));
    info.parseStatus = QStringLiteral("valid");
    return true;
}

struct ElfSectionRaw {
    uint32_t name = 0;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t addr = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t link = 0;
    uint32_t info = 0;
    uint64_t entsize = 0;
};

bool parseElf(Bytes data, ExecutableInfo &info, const CancellationToken &token)
{
    if (data.size() < 4 || std::memcmp(data.data(), "\x7F"
                                                    "ELF",
                                       4) != 0)
        return false;
    info.recognizedMagic = true;
    info.parseStatus = QStringLiteral("malformed");
    if (data.size() < 52) {
        info.format = QStringLiteral("ELF");
        info.formatKey = QStringLiteral("elf");
        addWarningOnce(info, tr("ELF identification is present but the header is truncated."));
        return false;
    }
    const uint8_t cls = data[4];
    const uint8_t enc = data[5];
    if ((cls != 1 && cls != 2) || (enc != 1 && enc != 2)) {
        info.parseStatus = QStringLiteral("unsupported");
        addWarningOnce(info, tr("Unsupported ELF class or data encoding."));
        return false;
    }
    if (data[6] != 1) {
        addWarningOnce(info, tr("Unsupported ELF identification version."));
        return false;
    }
    const bool is64 = cls == 2;
    const Endian e = enc == 1 ? Endian::Little : Endian::Big;
    const uint64_t ehsizeNeeded = is64 ? 64 : 52;
    if (data.size() < ehsizeNeeded) {
        addWarningOnce(info, tr("ELF header is truncated for its class."));
        return false;
    }
    auto u16 = [&](uint64_t off) { return loadU16(data.data() + off, e); };
    auto u32 = [&](uint64_t off) { return loadU32(data.data() + off, e); };
    auto u64 = [&](uint64_t off) { return loadU64(data.data() + off, e); };

    const uint16_t type = u16(16);
    info.elfType = type;
    info.elfFlags = is64 ? u32(48) : u32(36);
    info.elfOsAbi = data[7];
    info.elfOsAbiLabel = elfOsAbiLabel(info.elfOsAbi);
    info.machine = u16(18);
    info.bits = is64 ? 64 : 32;
    info.endianness = e == Endian::Little ? QStringLiteral("little") : QStringLiteral("big");
    info.format = is64 ? QStringLiteral("ELF64") : QStringLiteral("ELF32");
    info.formatKey = is64 ? QStringLiteral("elf64") : QStringLiteral("elf32");
    info.entryPoint = is64 ? u64(24) : uint64_t(u32(24));
    const uint64_t phoff = is64 ? u64(32) : uint64_t(u32(28));
    const uint64_t shoff = is64 ? u64(40) : uint64_t(u32(32));
    const uint16_t ehsize = u16(is64 ? 52 : 40);
    const uint16_t phentsize = u16(is64 ? 54 : 42);
    const uint16_t phnum = u16(is64 ? 56 : 44);
    info.programHeaderOffset = phoff;
    info.programHeaderEntrySize = phentsize;
    info.programHeaderCount = phnum;
    const uint16_t shentsize = u16(is64 ? 58 : 46);
    uint64_t shnum = u16(is64 ? 60 : 48);
    uint64_t shstrndx = u16(is64 ? 62 : 50);
    if (ehsize < ehsizeNeeded) {
        addWarningOnce(info, tr("ELF header size field (%1) is smaller than the structure.").arg(ehsize));
        return false;
    }
    info.arch = tr("ELF machine %1").arg(info.machine);
    info.archKey = QStringLiteral("unknown");
    switch (info.machine) {
    case 3:
        info.arch = QStringLiteral("x86");
        info.archKey = QStringLiteral("x86");
        break;
    case 62:
        info.arch = QStringLiteral("x86-64");
        info.archKey = QStringLiteral("x64");
        break;
    case 40:
        info.arch = QStringLiteral("ARM");
        info.archKey = QStringLiteral("arm");
        break;
    case 183:
        info.arch = QStringLiteral("AArch64");
        info.archKey = QStringLiteral("arm64");
        break;
    case 243:
        info.arch = is64 ? QStringLiteral("RISC-V 64") : QStringLiteral("RISC-V 32");
        info.archKey = is64 ? QStringLiteral("riscv64") : QStringLiteral("riscv32");
        break;
    case 8:
        info.arch = QStringLiteral("MIPS");
        info.archKey = QStringLiteral("mips");
        break;
    case 20:
        info.arch = QStringLiteral("PowerPC");
        info.archKey = QStringLiteral("ppc");
        break;
    case 21:
        info.arch = QStringLiteral("PowerPC64");
        info.archKey = QStringLiteral("ppc64");
        break;
    }
    info.subsystem = type == 2 ? QStringLiteral("ELF executable") : type == 3 ? QStringLiteral("ELF shared object / PIE")
                                                                : type == 1   ? QStringLiteral("ELF relocatable object")
                                                                              : tr("ELF type %1").arg(type);
    info.headerSize = ehsizeNeeded;
    info.size = data.size();

    if (phnum > 0 && (phentsize < (is64 ? 56 : 32) || !rangeOk(phoff, uint64_t(phnum) * phentsize, data.size()))) {
        addWarningOnce(info, tr("ELF program header table is malformed or outside the image."));
        info.truncated = true;
    }
    if (shnum == 0 && shoff != 0 && rangeOk(shoff, is64 ? 64 : 40, data.size())) {
        // Extended section count is stored in section header 0's sh_size.
        if (is64)
            shnum = u64(shoff + 32);
        else
            shnum = u32(shoff + 20);
        if (shnum > 4096) {
            addWarningOnce(info, tr("ELF extended section count %1 exceeds the inspection limit.").arg(shnum));
            shnum = 0;
        }
    }
    if (shstrndx == 0xFFFF && shnum > 0 && rangeOk(shoff, is64 ? 64 : 40, data.size())) {
        shstrndx = is64 ? u64(shoff + 40) : u32(shoff + 24);
    }
    if (shnum > 4096) {
        addWarningOnce(info, tr("ELF section count %1 exceeds the inspection limit (4096).").arg(shnum));
        return false;
    }
    const uint64_t shEntMin = is64 ? 64 : 40;
    if (shnum > 0 && (shentsize < shEntMin || !rangeOk(shoff, shnum * shentsize, data.size()))) {
        addWarningOnce(info, tr("ELF section header table is malformed or outside the image."));
        return false;
    }

    std::vector<ElfSectionRaw> rawSections;
    rawSections.reserve(static_cast<size_t>(shnum));
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint64_t base = shoff + i * shentsize;
        ElfSectionRaw s;
        s.name = u32(base);
        s.type = u32(base + 4);
        if (is64) {
            s.flags = u64(base + 8);
            s.addr = u64(base + 16);
            s.offset = u64(base + 24);
            s.size = u64(base + 32);
            s.link = u32(base + 40);
            s.info = u32(base + 44);
            s.entsize = u64(base + 56);
        } else {
            s.flags = u32(base + 8);
            s.addr = u32(base + 12);
            s.offset = u32(base + 16);
            s.size = u32(base + 20);
            s.link = u32(base + 24);
            s.info = u32(base + 28);
            s.entsize = u32(base + 36);
        }
        rawSections.push_back(s);
    }

    Bytes shstr{};
    if (shstrndx < rawSections.size()) {
        const auto &strSec = rawSections[static_cast<size_t>(shstrndx)];
        if (strSec.size > 0 && rangeOk(strSec.offset, strSec.size, data.size()))
            shstr = data.subspan(static_cast<size_t>(strSec.offset), static_cast<size_t>(std::min<uint64_t>(strSec.size, 16 * 1024 * 1024)));
        else
            addWarningOnce(info, tr("ELF section-name string table lies outside the image."));
    }
    auto sectionName = [&](uint64_t offset) -> QString {
        if (offset >= shstr.size())
            return {};
        return boundedCString(shstr, offset, 256);
    };

    info.sectionCount = static_cast<unsigned>(rawSections.size());
    info.sections.reserve(rawSections.size());
    for (const auto &rs : rawSections) {
        ExecutableSection s;
        s.name = sectionName(rs.name);
        if (s.name.isEmpty() && rs.type == 0)
            s.name = QStringLiteral("(null)");
        s.virtualAddress = rs.addr;
        s.virtualSize = rs.size;
        s.rawOffset = rs.offset;
        s.rawSize = rs.size;
        const uint64_t fl = rs.flags;
        s.characteristics = fl;
        s.executable = (fl & 0x4u) != 0; // SHF_EXECINSTR
        s.readable = (fl & 0x2u) != 0; // SHF_ALLOC
        s.writable = (fl & 0x1u) != 0; // SHF_WRITE
        QStringList parts;
        if (s.executable)
            parts << tr("execute");
        if (s.readable)
            parts << tr("allocated");
        if (s.writable)
            parts << tr("write");
        s.characteristicsText = QStringLiteral("0x%1").arg(fl, 0, 16);
        if (!parts.isEmpty())
            s.characteristicsText += QStringLiteral(" (") + parts.join(QStringLiteral(", ")) + QStringLiteral(")");
        if (rs.type != 8 /* SHT_NOBITS */ && rs.size > 0 && !rangeOk(rs.offset, rs.size, data.size())) {
            addWarningOnce(info, tr("ELF section '%1' data extends beyond the image; mapping was clamped.").arg(s.name));
            s.rawSize = rs.offset < data.size() ? std::min<uint64_t>(rs.size, data.size() - rs.offset) : 0;
            info.truncated = true;
        }
        info.sections.push_back(std::move(s));
    }
    info.valid = true;

    // Program headers/segments (bounded).
    if (phnum > 0 && phentsize >= (is64 ? 56 : 32) && rangeOk(phoff, uint64_t(phnum) * phentsize, data.size())) {
        const uint64_t segCount = std::min<uint64_t>(phnum, 256);
        if (phnum > 256)
            addWarningOnce(info, tr("ELF program header count %1 exceeds the inspection limit (256).").arg(phnum));
        info.segments.reserve(static_cast<size_t>(segCount));
        for (uint64_t i = 0; i < segCount; ++i) {
            const uint64_t base = phoff + i * phentsize;
            ExecutableSegment seg;
            seg.type = u32(base);
            if (is64) {
                seg.flags = u32(base + 4);
                seg.offset = u64(base + 8);
                seg.virtualAddress = u64(base + 16);
                seg.fileSize = u64(base + 32);
                seg.memorySize = u64(base + 40);
                seg.alignment = u64(base + 48);
            } else {
                seg.offset = u32(base + 4);
                seg.virtualAddress = u32(base + 8);
                seg.fileSize = u32(base + 16);
                seg.memorySize = u32(base + 20);
                seg.flags = u32(base + 24);
                seg.alignment = u32(base + 28);
            }
            seg.readable = (seg.flags & 0x4u) != 0; // PF_R
            seg.writable = (seg.flags & 0x2u) != 0; // PF_W
            seg.executable = (seg.flags & 0x1u) != 0; // PF_X
            if (seg.fileSize > 0 && !rangeOk(seg.offset, seg.fileSize, data.size())) {
                addWarningOnce(info, tr("ELF segment %1 file range extends beyond the image.").arg(i));
                info.truncated = true;
            }
            info.segments.push_back(std::move(seg));
        }
    }

    // Dynamic and static symbol tables (bounded).
    for (size_t si = 0; si < rawSections.size(); ++si) {
        const auto &rs = rawSections[si];
        if (rs.type != 2 && rs.type != 11)
            continue;
        const uint64_t entSize = std::max<uint64_t>(rs.entsize, is64 ? 24 : 16);
        const uint64_t count = std::min<uint64_t>(rs.size / entSize, 4096);
        if (rs.size / entSize > 4096)
            addWarningOnce(info, tr("ELF symbol table '%1' exceeds the inspection limit (4096 entries).").arg(info.sections[si].name));
        if (!rangeOk(rs.offset, count * entSize, data.size())) {
            addWarningOnce(info, tr("ELF symbol table '%1' lies outside the image.").arg(info.sections[si].name));
            continue;
        }
        Bytes strtab{};
        if (rs.link < rawSections.size()) {
            const auto &strSec = rawSections[rs.link];
            if (strSec.size > 0 && rangeOk(strSec.offset, strSec.size, data.size()))
                strtab = data.subspan(static_cast<size_t>(strSec.offset), static_cast<size_t>(std::min<uint64_t>(strSec.size, 16 * 1024 * 1024)));
        }
        for (uint64_t i = 0; i < count; ++i) {
            token.throwIfCancelled();
            const uint64_t base = rs.offset + i * entSize;
            const uint32_t nameOff = loadU32(data.data() + base, e);
            const uint32_t shndx = is64 ? u16(base + 6) : u16(base + 14);
            const uint64_t value = is64 ? loadU64(data.data() + base + 8, e) : uint64_t(loadU32(data.data() + base + 4, e));
            const uint8_t bind = is64 ? (data[static_cast<size_t>(base + 4)] >> 4) : (data[static_cast<size_t>(base + 12)] >> 4);
            if (nameOff == 0 || nameOff >= strtab.size())
                continue;
            const QString name = boundedCString(strtab, nameOff, 256);
            if (name.isEmpty())
                continue;
            if (shndx == 0) {
                if (info.imports.size() < 2048) {
                    ExecutableImport imp;
                    imp.library = QStringLiteral("<ELF undefined>");
                    imp.name = name;
                    imp.addressRva = 0;
                    info.imports.push_back(std::move(imp));
                }
            } else if (bind == 1 || bind == 2) { // STB_GLOBAL, STB_WEAK
                if (info.exports.size() < 2048) {
                    ExecutableExport ex;
                    ex.name = name;
                    ex.ordinal = static_cast<uint32_t>(i);
                    ex.rva = value;
                    info.exports.push_back(std::move(ex));
                }
            }
        }
    }

    // Relocation sections: count total entries, parse types for a bounded prefix.
    for (const auto &rs : rawSections) {
        if (rs.type != 4 /* SHT_RELA */ && rs.type != 9 /* SHT_REL */)
            continue;
        info.relocationTablePresent = true;
        info.relocationBlockCount++;
        const uint64_t minEnt = rs.type == 4 ? (is64 ? 24 : 12) : (is64 ? 16 : 8);
        const uint64_t entSize = std::max<uint64_t>(rs.entsize, minEnt);
        const uint64_t count = rs.size / entSize;
        if (!rangeOk(rs.offset, count * entSize, data.size())) {
            addWarningOnce(info, tr("ELF relocation section extends outside the image."));
            info.truncated = true;
            continue;
        }
        info.relocationCount += count;
        const uint64_t scanCount = std::min<uint64_t>(count, 65536);
        if (count > scanCount)
            addWarningOnce(info, tr("ELF relocation type scan was capped at %1 entries in one section.").arg(scanCount));
        for (uint64_t i = 0; i < scanCount; ++i) {
            if ((i & 0x3FF) == 0)
                token.throwIfCancelled();
            const uint64_t base = rs.offset + i * entSize;
            uint64_t infoWord = 0;
            if (is64) {
                infoWord = loadU64(data.data() + base + 8, e);
                info.relocationTypeCounts[static_cast<uint16_t>(infoWord & 0xFFFFFFFFu)] += 1;
            } else {
                infoWord = loadU32(data.data() + base + 4, e);
                info.relocationTypeCounts[static_cast<uint16_t>(infoWord & 0xFFu)] += 1;
            }
        }
    }

    if (info.entryPoint != 0 && !info.rvaToOffset(info.entryPoint))
        addWarningOnce(info, tr("ELF entry point is not file-backed by a validated section."));
    info.parseStatus = QStringLiteral("valid");
    return true;
}

void finalizeExecutable(ExecutableInfo &info)
{
    if (info.valid) {
        const auto off = info.rvaToOffset(info.entryPoint);
        if (off)
            info.entryPointOffset = *off;
    }
}

} // namespace

ExecutableMapping ExecutableInfo::mapRva(uint64_t rva) const
{
    ExecutableMapping result;
    if (!valid) {
        result.note = QStringLiteral("executable header was not validated");
        return result;
    }
    if (rva < headerSize && rva < size) {
        result.mapped = true;
        result.offset = rva;
        result.note = QStringLiteral("header file range");
        return result;
    }
    std::optional<uint64_t> offset;
    bool virtualTail = false;
    for (const auto &s : sections) {
        if (rva < s.virtualAddress)
            continue;
        const uint64_t delta = rva - s.virtualAddress;
        const uint64_t virtualExtent = std::max(s.virtualSize, s.rawSize);
        if (delta >= virtualExtent)
            continue;
        if (delta >= s.rawSize) {
            virtualTail = true;
            continue;
        }
        uint64_t fileOff = 0;
        if (!checkedAdd(s.rawOffset, delta, fileOff) || fileOff >= size)
            continue;
        if (!offset) {
            offset = fileOff;
        } else if (*offset != fileOff) {
            result.ambiguous = true;
            result.note = QStringLiteral("virtual address lies in overlapping file-backed sections mapping to different file offsets");
            return result;
        }
    }
    if (offset) {
        result.mapped = true;
        result.offset = *offset;
        result.note = result.ambiguous ? QStringLiteral("ambiguous section mapping") : QStringLiteral("validated section raw-data mapping");
        return result;
    }
    result.virtualTail = virtualTail;
    result.note = virtualTail ? QStringLiteral("virtual-only tail without file-backed bytes")
                              : QStringLiteral("address is outside validated file-backed sections");
    return result;
}

ExecutableMapping ExecutableInfo::mapVa(uint64_t va) const
{
    ExecutableMapping result;
    if (!valid) {
        result.note = QStringLiteral("executable header was not validated");
        return result;
    }
    if (!hasImageBase) {
        result.note = QStringLiteral("image base is not declared; VA mapping is unavailable");
        return result;
    }
    if (va < imageBase) {
        result.note = QStringLiteral("address is below the declared image base");
        return result;
    }
    return mapRva(va - imageBase);
}

std::optional<uint64_t> ExecutableInfo::rvaToOffset(uint64_t rva) const
{
    const ExecutableMapping mapping = mapRva(rva);
    return mapping.mapped ? std::optional<uint64_t>(mapping.offset) : std::nullopt;
}

std::optional<uint64_t> ExecutableInfo::vaToOffset(uint64_t va) const
{
    if (!hasImageBase || va < imageBase)
        return std::nullopt;
    return rvaToOffset(va - imageBase);
}

std::optional<uint64_t> ExecutableInfo::entryPointFileOffset() const
{
    return rvaToOffset(entryPoint);
}

QString executableArchLabel(uint16_t machine)
{
    switch (machine) {
    case 0x0000: return QStringLiteral("Unknown");
    case 0x014C: return QStringLiteral("x86");
    case 0x0162:
    case 0x0166:
    case 0x0168:
    case 0x0169: return QStringLiteral("MIPS");
    case 0x01C0: return QStringLiteral("ARM");
    case 0x01C2: return QStringLiteral("Thumb");
    case 0x01C4: return QStringLiteral("ARM Thumb-2");
    case 0x01F0:
    case 0x01F1: return QStringLiteral("PowerPC");
    case 0x0200: return QStringLiteral("IA-64");
    case 0x0284: return QStringLiteral("Alpha64");
    case 0x5032: return QStringLiteral("RISC-V 32");
    case 0x5064: return QStringLiteral("RISC-V 64");
    case 0x8664: return QStringLiteral("x86-64");
    case 0xAA64: return QStringLiteral("AArch64");
    case 0xEBC: return QStringLiteral("EFI Byte Code");
    default: return QStringLiteral("Machine 0x%1").arg(machine, 4, 16, QLatin1Char('0'));
    }
}

QString executableArchKey(uint16_t machine)
{
    switch (machine) {
    case 0x014C: return QStringLiteral("x86");
    case 0x0162:
    case 0x0166:
    case 0x0168:
    case 0x0169: return QStringLiteral("mips");
    case 0x01C0: return QStringLiteral("arm");
    case 0x01C2:
    case 0x01C4: return QStringLiteral("thumb");
    case 0x01F0:
    case 0x01F1: return QStringLiteral("ppc");
    case 0x0200: return QStringLiteral("ia64");
    case 0x5032: return QStringLiteral("riscv32");
    case 0x5064: return QStringLiteral("riscv64");
    case 0x8664: return QStringLiteral("x64");
    case 0xAA64: return QStringLiteral("arm64");
    case 0xEBC: return QStringLiteral("ebc");
    default: return QStringLiteral("unknown");
    }
}

ExecutableInfo inspectExecutable(Bytes data, const CancellationToken &token)
{
    ExecutableInfo info;
    token.throwIfCancelled();
    if (data.size() >= 2 && data[0] == 'M' && data[1] == 'Z') {
        if (parsePe(data, info, token)) {
            finalizeExecutable(info);
            return info;
        }
    } else if (data.size() >= 2 && data[0] == 'V' && data[1] == 'Z') {
        if (parseTe(data, info, token)) {
            finalizeExecutable(info);
            return info;
        }
    } else if (data.size() >= 4 && std::memcmp(data.data(), "\x7F"
                                                            "ELF",
                                               4) == 0) {
        if (parseElf(data, info, token)) {
            finalizeExecutable(info);
            return info;
        }
    }
    info.valid = false;
    return info;
}

namespace {
void collectExecutableNodes(const FirmwareNode *node, std::vector<const FirmwareNode *> &out)
{
    if (!node)
        return;
    if ((node->type == NodeType::Section || node->type == NodeType::CompressedSection || node->type == NodeType::GuidDefinedSection) && node->source && node->payloadSize() >= 4 && node->source->inRange(node->payloadOffset(), node->payloadSize())) {
        out.push_back(node);
    }
    for (const auto &child : node->children)
        collectExecutableNodes(child.get(), out);
}
} // namespace

std::vector<ExecutableInfo> discoverFirmwareExecutables(const FirmwareImage &image, const CancellationToken &token)
{
    std::vector<ExecutableInfo> out;
    if (!image.root)
        return out;
    const FormatKind rootKind = image.detection.kind;
    if (rootKind == FormatKind::Pe || rootKind == FormatKind::Te || rootKind == FormatKind::Elf) {
        token.throwIfCancelled();
        ExecutableInfo e = inspectExecutable(image.source->all(), token);
        if (e.valid) {
            e.containerNodeId = 0;
            out.push_back(std::move(e));
        }
        return out;
    }
    std::vector<const FirmwareNode *> nodes;
    collectExecutableNodes(image.root.get(), nodes);
    constexpr size_t kMaxExecutableNodes = 1024;
    for (const FirmwareNode *node : nodes) {
        if (out.size() >= kMaxExecutableNodes)
            break;
        token.throwIfCancelled();
        const uint64_t payloadSize = node->payloadSize();
        // Explicit bound for executable analysis: larger payloads remain available in the hex viewer
        // and can be disassembled in selected ranges without full executable parsing.
        if (payloadSize > 64ULL * 1024 * 1024)
            continue;
        const Bytes payload = node->source->read(node->payloadOffset(), payloadSize);
        if (payload.size() < 4)
            continue;
        const bool magic = (payload[0] == 'M' && payload[1] == 'Z') || (payload[0] == 'V' && payload[1] == 'Z') || (payload[0] == 0x7F && payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F');
        if (!magic)
            continue;
        ExecutableInfo e = inspectExecutable(payload, token);
        if (e.valid) {
            e.containerNodeId = 0;
            out.push_back(std::move(e));
        }
    }
    return out;
}

} // namespace fs
