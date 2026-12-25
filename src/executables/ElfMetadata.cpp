#include "formats/EmbeddedFirmware.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonObject>

#include <algorithm>
#include <cstring>
#include <vector>

namespace fs {
namespace {

QString trElf(const char *text)
{
    return QCoreApplication::translate("ElfMetadata", text);
}

class ElfReader {
public:
    ElfReader(Bytes data, Endian endian, bool elf64)
        : data_(data), endian_(endian), elf64_(elf64) {}

    bool inRange(uint64_t off, uint64_t len) const { return checkedRange(off, len, data_.size()); }
    uint16_t u16(uint64_t off) const { return loadU16(data_.data() + off, endian_); }
    uint32_t u32(uint64_t off) const { return loadU32(data_.data() + off, endian_); }
    uint64_t u64(uint64_t off) const { return loadU64(data_.data() + off, endian_); }
    QByteArray bytes(uint64_t off, uint64_t len) const
    {
        return toQByteArray(data_.subspan(static_cast<size_t>(off), static_cast<size_t>(len)));
    }
    QString cstring(uint64_t off, uint64_t limit, uint64_t maxLen = 512) const
    {
        QString out;
        if (off >= limit)
            return out;
        const uint64_t end = std::min<uint64_t>(limit, std::min<uint64_t>(data_.size(), off + maxLen));
        for (uint64_t p = off; p < end; ++p) {
            const uint8_t c = data_[static_cast<size_t>(p)];
            if (c == 0)
                break;
            if (c < 0x20 || c > 0x7E) {
                out.append(QLatin1Char('?'));
            } else {
                out.append(QChar(c));
            }
        }
        return out;
    }

private:
    Bytes data_;
    Endian endian_;
    bool elf64_;
};

QString archName(uint16_t machine)
{
    switch (machine) {
    case 3: return QStringLiteral("x86");
    case 8: return QStringLiteral("mips");
    case 20: return QStringLiteral("powerpc");
    case 21: return QStringLiteral("powerpc64");
    case 40: return QStringLiteral("arm");
    case 62: return QStringLiteral("x86-64");
    case 183: return QStringLiteral("aarch64");
    case 243: return QStringLiteral("riscv");
    default: return QStringLiteral("machine-%1").arg(machine);
    }
}

struct SectionRec {
    uint32_t nameOff = 0;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t link = 0;
    uint64_t entsize = 0;
    QString name;
};

struct ProgramRec {
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t offset = 0;
    uint64_t vaddr = 0;
    uint64_t filesz = 0;
};

} // namespace

ElfMetadata parseElfMetadata(Bytes data, const CancellationToken &token)
{
    ElfMetadata out;
    if (data.size() < 52 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        out.warnings.append(trElf("Not an ELF image (bad magic)."));
        return out;
    }
    const uint8_t cls = data[4];
    const uint8_t enc = data[5];
    if ((cls != 1 && cls != 2) || (enc != 1 && enc != 2) || data[6] != 1) {
        out.warnings.append(trElf("Unsupported ELF class/endianness/version identification."));
        return out;
    }
    const bool elf64 = cls == 2;
    const Endian e = enc == 1 ? Endian::Little : Endian::Big;
    const uint64_t ehsize = elf64 ? 64 : 52;
    if (!checkedRange(0, ehsize, data.size())) {
        out.warnings.append(trElf("ELF header is truncated."));
        return out;
    }
    ElfReader r(data, e, elf64);
    out.elf64 = elf64;
    out.endian = e;
    out.endianness = e == Endian::Little ? QStringLiteral("little") : QStringLiteral("big");
    out.bits = elf64 ? 64 : 32;
    out.type = r.u16(16);
    out.machine = r.u16(18);
    out.arch = archName(out.machine);
    if (r.u32(20) != 1) {
        out.warnings.append(trElf("ELF header version field is not 1."));
        return out;
    }
    uint64_t phoff = 0, shoff = 0;
    uint16_t phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;
    if (elf64) {
        phoff = r.u64(32);
        shoff = r.u64(40);
        phentsize = r.u16(54);
        phnum = r.u16(56);
        shentsize = r.u16(58);
        shnum = r.u16(60);
    } else {
        phoff = r.u32(28);
        shoff = r.u32(32);
        phentsize = r.u16(42);
        phnum = r.u16(44);
        shentsize = r.u16(46);
        shnum = r.u16(48);
    }
    if (phnum > 4096) {
        out.warnings.append(trElf("ELF program/section header count exceeds parser bounds."));
        return out;
    }
    const uint64_t minPh = elf64 ? 56 : 32;
    const uint64_t minSh = elf64 ? 64 : 40;
    std::vector<ProgramRec> programs;
    if (phnum > 0) {
        if (phentsize < minPh || !checkedRange(phoff, uint64_t(phentsize) * phnum, data.size())) {
            out.warnings.append(trElf("ELF program header table is truncated or out of bounds."));
        } else {
            programs.reserve(phnum);
            for (uint16_t i = 0; i < phnum; ++i) {
                token.throwIfCancelled();
                const uint64_t off = phoff + uint64_t(i) * phentsize;
                ProgramRec p;
                p.type = r.u32(off);
                if (elf64) {
                    p.flags = r.u32(off + 4);
                    p.offset = r.u64(off + 8);
                    p.vaddr = r.u64(off + 16);
                    p.filesz = r.u64(off + 32);
                } else {
                    p.offset = r.u32(off + 4);
                    p.vaddr = r.u32(off + 8);
                    p.filesz = r.u32(off + 16);
                    p.flags = r.u32(off + 24);
                }
                if (p.offset <= data.size() && p.filesz <= data.size() - p.offset)
                    programs.push_back(p);
                else
                    out.warnings.append(trElf("Skipped out-of-bounds ELF program header."));
            }
        }
    }
    out.segmentCount = programs.size();
    for (const ProgramRec &p : programs) {
        if (out.segments.size() >= 64)
            break;
        if (p.type != 1 || p.filesz == 0 || p.filesz > 64ULL * 1024 * 1024 || p.offset > data.size() ||
            p.filesz > data.size() - p.offset)
            continue;
        ElfSegmentSummary seg;
        seg.type = p.type;
        seg.flags = p.flags;
        seg.offset = p.offset;
        seg.virtualAddress = p.vaddr;
        seg.fileSize = p.filesz;
        seg.sha256 = sha256Hex(Bytes(data.data() + p.offset, static_cast<size_t>(p.filesz))).left(64);
        out.segments.append(seg);
    }
    for (const ProgramRec &p : programs) {
        if (p.type == 3 && p.filesz > 0 && p.filesz <= 4096) { // PT_INTERP
            out.hasInterpreter = true;
            out.interpreter = r.cstring(p.offset, std::min<uint64_t>(data.size(), p.offset + p.filesz), 512);
            break;
        }
    }
    const auto vaddrToOffset = [&](uint64_t vaddr) -> std::optional<uint64_t> {
        for (const ProgramRec &p : programs) {
            if (p.type != 1 || p.vaddr > vaddr || vaddr - p.vaddr >= p.filesz)
                continue;
            const uint64_t off = p.offset + (vaddr - p.vaddr);
            if (off < data.size())
                return off;
        }
        return std::nullopt;
    };
    std::vector<SectionRec> sections;
    uint32_t shstrndx = 0;
    if (shnum > 0) {
        if (shentsize < minSh || !checkedRange(shoff, uint64_t(shentsize) * shnum, data.size())) {
            out.warnings.append(trElf("ELF section header table is truncated or out of bounds."));
            shnum = 0;
        }
    }
    if (shnum > 0) {
        if (elf64) {
            // e_shstrndx is at 62; extended section count/index not supported beyond bounds.
            shstrndx = r.u16(62);
        } else {
            shstrndx = r.u16(50);
        }
        sections.reserve(shnum);
        for (uint16_t i = 0; i < shnum; ++i) {
            token.throwIfCancelled();
            const uint64_t off = shoff + uint64_t(i) * shentsize;
            SectionRec s;
            s.nameOff = r.u32(off);
            s.type = r.u32(off + 4);
            if (elf64) {
                s.flags = r.u64(off + 8);
                s.offset = r.u64(off + 24);
                s.size = r.u64(off + 32);
                s.link = r.u32(off + 40);
                s.entsize = r.u64(off + 56);
            } else {
                s.flags = r.u32(off + 8);
                s.offset = r.u32(off + 16);
                s.size = r.u32(off + 20);
                s.link = r.u32(off + 24);
                s.entsize = r.u32(off + 36);
            }
            sections.push_back(s);
        }
        if (shstrndx < sections.size()) {
            const SectionRec &str = sections[shstrndx];
            if (str.offset <= data.size() && str.size <= data.size() - str.offset && str.size > 0) {
                for (SectionRec &s : sections)
                    s.name = r.cstring(str.offset + s.nameOff, str.offset + str.size, 128);
            }
        }
        out.sectionCount = sections.size();
    }
    auto sectionData = [&](const SectionRec &s) -> QByteArray {
        if (s.offset > data.size() || s.size > data.size() - s.offset || s.size > 64ULL * 1024 * 1024)
            return {};
        return r.bytes(s.offset, s.size);
    };
    auto sectionString = [&](uint32_t strSectionIndex, uint64_t off, uint64_t maxLen = 512) -> QString {
        if (strSectionIndex >= sections.size())
            return {};
        const SectionRec &str = sections[static_cast<size_t>(strSectionIndex)];
        if (str.offset > data.size() || str.size > data.size() - str.offset || off >= str.size)
            return {};
        return r.cstring(str.offset + off, str.offset + str.size, maxLen);
    };
    // Parse SHT_DYNAMIC using linked string table.
    for (const SectionRec &s : sections) {
        token.throwIfCancelled();
        if (s.type == 6 && s.entsize >= (elf64 ? 16u : 8u)) { // SHT_DYNAMIC
            const uint64_t count = std::min<uint64_t>(s.size / s.entsize, 8192);
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t off = s.offset + i * s.entsize;
                if (!r.inRange(off, s.entsize))
                    break;
                const uint64_t tag = elf64 ? r.u64(off) : r.u32(off);
                const uint64_t val = elf64 ? r.u64(off + 8) : r.u32(off + 4);
                if (tag == 0)
                    break;
                if (tag == 1 && out.needed.size() < 256) { // DT_NEEDED
                    const QString lib = sectionString(s.link, val, 256);
                    if (!lib.isEmpty())
                        out.needed.append(lib);
                } else if (tag == 14 && out.soname.isEmpty()) { // DT_SONAME
                    out.soname = sectionString(s.link, val, 256);
                } else if (tag == 15 && out.rpath.size() < 16) { // DT_RPATH
                    const QString p = sectionString(s.link, val, 512);
                    if (!p.isEmpty())
                        out.rpath.append(p);
                } else if (tag == 29 && out.runpath.size() < 16) { // DT_RUNPATH
                    const QString p = sectionString(s.link, val, 512);
                    if (!p.isEmpty())
                        out.runpath.append(p);
                }
            }
        }
    }
    // Fallback dynamic parsing through PT_DYNAMIC if no section headers.
    if (out.needed.isEmpty() && shnum == 0) {
        for (const ProgramRec &p : programs) {
            if (p.type != 2 || p.filesz < 16 || p.filesz > 4 * 1024 * 1024)
                continue;
            uint64_t strtab = 0, strsz = 0;
            struct Dyn {
                uint64_t tag, val;
            };
            std::vector<Dyn> dyns;
            const uint64_t ent = elf64 ? 16 : 8;
            for (uint64_t off = p.offset; off + ent <= p.offset + p.filesz && dyns.size() < 4096; off += ent) {
                const uint64_t tag = elf64 ? r.u64(off) : r.u32(off);
                const uint64_t val = elf64 ? r.u64(off + 8) : r.u32(off + 4);
                if (tag == 0)
                    break;
                dyns.push_back({tag, val});
                if (tag == 5)
                    strtab = val;
                if (tag == 10)
                    strsz = val;
            }
            const auto strOff = vaddrToOffset(strtab);
            if (!strOff)
                continue;
            const uint64_t strLimit = std::min<uint64_t>(data.size(), *strOff + std::min<uint64_t>(strsz, 4 * 1024 * 1024));
            for (const Dyn &d : dyns) {
                if (d.tag == 1 && out.needed.size() < 256 && d.val < (strLimit - *strOff)) {
                    const QString lib = r.cstring(*strOff + d.val, strLimit, 256);
                    if (!lib.isEmpty())
                        out.needed.append(lib);
                } else if (d.tag == 14 && out.soname.isEmpty() && d.val < (strLimit - *strOff)) {
                    out.soname = r.cstring(*strOff + d.val, strLimit, 256);
                } else if (d.tag == 15 && out.rpath.size() < 16 && d.val < (strLimit - *strOff)) {
                    out.rpath.append(r.cstring(*strOff + d.val, strLimit, 512));
                } else if (d.tag == 29 && out.runpath.size() < 16 && d.val < (strLimit - *strOff)) {
                    out.runpath.append(r.cstring(*strOff + d.val, strLimit, 512));
                }
            }
            break;
        }
    }
    // Summarize sections with content hashes (bounded by already-parsed section offsets).
    for (const SectionRec &s : sections) {
        token.throwIfCancelled();
        ElfSectionSummary summary;
        summary.name = s.name;
        summary.type = s.type;
        summary.flags = s.flags;
        summary.address = 0;
        summary.offset = s.offset;
        summary.size = s.size;
        summary.entrySize = s.entsize;
        summary.executable = (s.flags & 0x4ULL) != 0; // SHF_EXECINSTR
        summary.writable = (s.flags & 0x1ULL) != 0; // SHF_WRITE
        summary.allocated = (s.flags & 0x2ULL) != 0; // SHF_ALLOC
        if (s.type != 8 && s.size > 0 && s.size <= 64ULL * 1024 * 1024 && s.offset <= data.size() &&
            s.size <= data.size() - s.offset) {
            summary.sha256 = sha256Hex(Bytes(data.data() + s.offset, static_cast<size_t>(s.size))).left(64);
        }
        out.sections.append(summary);
    }
    // Populate section virtual addresses from the raw section headers (not kept in SectionRec).
    if (shnum > 0 && shentsize >= minSh) {
        for (uint16_t i = 0; i < shnum && i < out.sections.size(); ++i) {
            const uint64_t off = shoff + uint64_t(i) * shentsize;
            out.sections[static_cast<qsizetype>(i)].address = elf64 ? r.u64(off + 16) : r.u32(off + 12);
        }
    }
    bool hasSymtab = false;
    for (const SectionRec &s : sections) {
        token.throwIfCancelled();
        if (s.type == 2 || s.type == 11) { // SHT_SYMTAB / SHT_DYNSYM
            const uint64_t ent = s.entsize > 0 ? s.entsize : (elf64 ? 24 : 16);
            const uint64_t minEnt = elf64 ? 24 : 16;
            if (ent < minEnt || ent > 512)
                continue;
            const uint64_t count = std::min<uint64_t>(s.size / ent, 500000);
            if (s.type == 2) {
                hasSymtab = true;
                out.symbolCount += count;
            } else {
                out.dynamicSymbolCount += count;
            }
            for (uint64_t i = 0; i < count; ++i) {
                if ((i & 0x3FF) == 0)
                    token.throwIfCancelled();
                const uint64_t off = s.offset + i * ent;
                if (!r.inRange(off, minEnt))
                    break;
                const uint32_t nameOff = elf64 ? r.u32(off) : r.u32(off);
                const uint8_t info = elf64 ? data[static_cast<size_t>(off + 4)] : data[static_cast<size_t>(off + 12)];
                const uint16_t shndx = elf64 ? r.u16(off + 6) : r.u16(off + 14);
                if ((info & 0x0Fu) == 2) { // STT_FUNC
                    ++out.functionSymbolCount;
                    if (shndx != 0)
                        ++out.definedFunctionCount;
                }
                if (nameOff == 0)
                    continue;
                const QString sym = sectionString(s.link, nameOff, 240);
                if (sym.isEmpty())
                    continue;
                const uint8_t bind = static_cast<uint8_t>(info >> 4);
                if (shndx == 0) {
                    ++out.undefinedSymbolCount;
                    if (bind != 0 && out.importedSymbols.size() < 4096 && !out.importedSymbols.contains(sym))
                        out.importedSymbols.append(sym);
                } else if ((info & 0x0Fu) == 2 && bind != 0 && out.exportedSymbols.size() < 4096 &&
                           !out.exportedSymbols.contains(sym)) {
                    out.exportedSymbols.append(sym);
                }
            }
        } else if (s.type == 7) { // SHT_NOTE
            const QByteArray notes = sectionData(s);
            if (notes.isEmpty())
                continue;
            const uint64_t n = static_cast<uint64_t>(notes.size());
            const Endian ne = e; // note endianness follows ELF endianness
            uint64_t p = 0;
            while (p + 12 <= n) {
                const uint32_t namesz = loadU32(reinterpret_cast<const uint8_t *>(notes.constData()) + p, ne);
                const uint32_t descsz = loadU32(reinterpret_cast<const uint8_t *>(notes.constData()) + p + 4, ne);
                const uint32_t ntype = loadU32(reinterpret_cast<const uint8_t *>(notes.constData()) + p + 8, ne);
                if (namesz > 4096 || descsz > 4096)
                    break;
                p += 12;
                const uint64_t namePadded = (namesz + 3) & ~3ULL;
                const uint64_t descPadded = (descsz + 3) & ~3ULL;
                if (p + namePadded + descPadded > n)
                    break;
                if (namesz == 4 && std::memcmp(notes.constData() + p, "GNU", 4) == 0 && ntype == 3 && out.buildId.isEmpty()) {
                    out.buildId = bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(notes.constData() + p + namePadded), descsz));
                }
                p += namePadded + descPadded;
            }
        } else if (s.name == QStringLiteral(".comment")) {
            const QByteArray comments = sectionData(s);
            if (!comments.isEmpty() && out.compilerComment.isEmpty()) {
                QStringList parts;
                const QByteArray bounded = comments.left(4096);
                const QList<QByteArray> chunks = bounded.split('\0');
                for (const QByteArray &chunk : chunks) {
                    if (chunk.isEmpty())
                        continue;
                    bool printable = true;
                    for (char c : chunk) {
                        const unsigned char u = static_cast<unsigned char>(c);
                        if (u < 0x20 || u > 0x7E) {
                            printable = false;
                            break;
                        }
                    }
                    if (printable)
                        parts << QString::fromLatin1(chunk.left(160));
                    if (parts.size() >= 4)
                        break;
                }
                out.compilerComment = parts.join(QStringLiteral(" | "));
            }
        }
    }
    out.strippedForSymbols = !hasSymtab || out.symbolCount == 0;
    out.relocatable = out.type == 1;
    out.pie = out.type == 3 && out.hasInterpreter;
    out.sharedObject = out.type == 3 && !out.pie;
    out.executable = out.type == 2 || out.pie;
    out.ok = true;
    return out;
}

QJsonObject elfMetadataToJson(const ElfMetadata &m)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), m.ok);
    o.insert(QStringLiteral("elf64"), m.elf64);
    o.insert(QStringLiteral("bits"), m.bits);
    o.insert(QStringLiteral("endianness"), m.endianness);
    o.insert(QStringLiteral("type"), static_cast<int>(m.type));
    o.insert(QStringLiteral("machine"), static_cast<int>(m.machine));
    o.insert(QStringLiteral("architecture"), m.arch);
    o.insert(QStringLiteral("pie"), m.pie);
    o.insert(QStringLiteral("sharedObject"), m.sharedObject);
    o.insert(QStringLiteral("executable"), m.executable);
    o.insert(QStringLiteral("relocatable"), m.relocatable);
    o.insert(QStringLiteral("strippedForSymbols"), m.strippedForSymbols);
    o.insert(QStringLiteral("hasInterpreter"), m.hasInterpreter);
    o.insert(QStringLiteral("interpreter"), m.interpreter);
    o.insert(QStringLiteral("soname"), m.soname);
    o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(m.needed));
    o.insert(QStringLiteral("rpath"), QJsonArray::fromStringList(m.rpath));
    o.insert(QStringLiteral("runpath"), QJsonArray::fromStringList(m.runpath));
    o.insert(QStringLiteral("buildId"), m.buildId);
    o.insert(QStringLiteral("compilerComment"), m.compilerComment);
    o.insert(QStringLiteral("symbolCount"), static_cast<double>(m.symbolCount));
    o.insert(QStringLiteral("dynamicSymbolCount"), static_cast<double>(m.dynamicSymbolCount));
    o.insert(QStringLiteral("functionSymbolCount"), static_cast<double>(m.functionSymbolCount));
    o.insert(QStringLiteral("segmentCount"), static_cast<double>(m.segmentCount));
    o.insert(QStringLiteral("sectionCount"), static_cast<double>(m.sectionCount));
    o.insert(QStringLiteral("undefinedSymbolCount"), static_cast<double>(m.undefinedSymbolCount));
    o.insert(QStringLiteral("definedFunctionCount"), static_cast<double>(m.definedFunctionCount));
    o.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(m.importedSymbols));
    o.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(m.exportedSymbols));
    QJsonArray secs;
    for (const ElfSectionSummary &sec : m.sections) {
        QJsonObject so;
        so.insert(QStringLiteral("name"), sec.name);
        so.insert(QStringLiteral("type"), static_cast<int>(sec.type));
        so.insert(QStringLiteral("flags"), static_cast<double>(sec.flags));
        so.insert(QStringLiteral("address"), QStringLiteral("0x%1").arg(sec.address, 0, 16));
        so.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(sec.offset, 0, 16));
        so.insert(QStringLiteral("size"), static_cast<double>(sec.size));
        so.insert(QStringLiteral("sha256"), sec.sha256);
        so.insert(QStringLiteral("executable"), sec.executable);
        so.insert(QStringLiteral("writable"), sec.writable);
        so.insert(QStringLiteral("allocated"), sec.allocated);
        secs.append(so);
    }
    o.insert(QStringLiteral("sections"), secs);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(m.warnings));
    return o;
}

} // namespace fs
