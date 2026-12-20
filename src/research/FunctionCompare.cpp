#include "research/FunctionCompare.h"

#include "executables/Disassembler.h"
#include "executables/Executable.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <QSqlQuery>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <vector>

namespace fs {
namespace {

QString trFunc(const char *text)
{
    return QCoreApplication::translate("FunctionCompare", text);
}

QString sha256Bytes(const uint8_t *data, size_t size)
{
    return QString::fromLatin1(QCryptographicHash::hash(QByteArrayView(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size)),
                                                        QCryptographicHash::Sha256)
                                   .toHex());
}

QString normalizedNumeric(const QString &text)
{
    QString s = text.trimmed().toLower();
    bool ok = false;
    if (s.startsWith(QStringLiteral("0x")) || s.startsWith(QStringLiteral("-0x"))) {
        const bool neg = s.startsWith(QLatin1Char('-'));
        const QString body = neg ? s.mid(3) : s.mid(2);
        const qulonglong v = body.toULongLong(&ok, 16);
        if (ok)
            return QStringLiteral("%1%2").arg(neg ? QStringLiteral("-") : QString(), QString::number(v, 16));
    } else {
        const qlonglong v = s.toLongLong(&ok, 10);
        if (ok)
            return QStringLiteral("%1").arg(v);
    }
    return s.left(80);
}

struct NormalizedInstruction {
    QString shape;
    QString normalized;
    QString mnemonic;
    QString constant;
    bool isCall = false;
    QString callTarget;
};

NormalizedInstruction normalizeInstruction(const Instruction &ins, const QHash<quint64, QString> &symbolAt,
                                           bool collectConstants)
{
    static const QRegularExpression ripRe(QStringLiteral("\\brip\\s*[+-]\\s*(?:0x[0-9a-fA-F]+|\\d+)"),
                                          QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression numRe(QStringLiteral("(?<![a-z0-9_])-?(?:0x[0-9a-fA-F]+|\\d+)(?![a-z0-9_])"),
                                          QRegularExpression::CaseInsensitiveOption);
    NormalizedInstruction out;
    out.mnemonic = ins.mnemonic.trimmed().toLower().left(40);
    QString shapeOperands;
    QString normOperands;
    if (ins.call) {
        out.isCall = true;
        if (ins.indirect) {
            shapeOperands = QStringLiteral("<call:indirect>");
            out.callTarget = QStringLiteral("indirect");
        } else if (ins.hasTarget && ins.targetResolved && symbolAt.contains(ins.target)) {
            const QString n = symbolAt.value(ins.target).left(120);
            shapeOperands = QStringLiteral("<call:%1>").arg(n);
            out.callTarget = n;
        } else {
            shapeOperands = QStringLiteral("<call:external>");
            out.callTarget = QStringLiteral("external");
        }
        normOperands = shapeOperands;
    } else if (ins.returnInstruction) {
        shapeOperands.clear();
        normOperands.clear();
    } else if (ins.branch) {
        shapeOperands = QStringLiteral("<target>");
        normOperands = QStringLiteral("<target>");
    } else {
        QString ops = ins.operands.trimmed().toLower();
        ops.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" "));
        QString norm = ops;
        norm.replace(ripRe, QStringLiteral("rip"));
        shapeOperands = norm;
        if (collectConstants) {
            auto it = numRe.globalMatch(norm);
            while (it.hasNext()) {
                const QRegularExpressionMatch m = it.next();
                if (out.constant.isEmpty() && !m.captured(0).isEmpty())
                    out.constant = normalizedNumeric(m.captured(0));
                else if (!m.captured(0).isEmpty() && out.constant != normalizedNumeric(m.captured(0)))
                    out.constant = normalizedNumeric(m.captured(0));
            }
        }
        shapeOperands.replace(numRe, QStringLiteral("IMM"));
        normOperands = norm;
    }
    shapeOperands = shapeOperands.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" ")).trimmed();
    normOperands = normOperands.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" ")).trimmed();
    out.shape = (out.mnemonic + (shapeOperands.isEmpty() ? QString() : QLatin1Char(' ') + shapeOperands)).left(260);
    out.normalized = (out.mnemonic + (normOperands.isEmpty() ? QString() : QLatin1Char(' ') + normOperands)).left(260);
    return out;
}

QString hashLines(const QStringList &lines)
{
    QCryptographicHash h(QCryptographicHash::Sha256);
    for (const QString &l : lines) {
        h.addData(l.toUtf8());
        h.addData("\n");
    }
    return QString::fromLatin1(h.result().toHex());
}

void collectInlineStrings(const uint8_t *data, size_t size, FunctionFeature &f, int maxStrings)
{
    QString current;
    auto flush = [&]() {
        if (current.size() >= 5 && f.referencedStrings.size() < maxStrings && !f.referencedStrings.contains(current))
            f.referencedStrings.append(current.left(120));
        current.clear();
    };
    for (size_t i = 0; i < size; ++i) {
        const unsigned char c = data[i];
        if (c >= 0x20 && c <= 0x7E && current.size() < 160) {
            current.append(QChar(static_cast<ushort>(c)));
        } else {
            flush();
        }
    }
    flush();
}

void collectRipReferencedStrings(const Instruction &ins, const ExecutableInfo &info, const QByteArray &payload,
                                 FunctionFeature &f, int maxStrings)
{
    if (info.formatKey != QStringLiteral("elf64") && info.formatKey != QStringLiteral("elf32"))
        return;
    const QString ops = ins.operands.toLower();
    if (!ops.contains(QStringLiteral("rip")))
        return;
    static const QRegularExpression ripRef(QStringLiteral("rip\\s*([+-])\\s*(0x[0-9a-f]+|\\d+)"));
    const QRegularExpressionMatch m = ripRef.match(ops);
    if (!m.hasMatch())
        return;
    bool ok = false;
    const qulonglong disp = m.captured(2).startsWith(QStringLiteral("0x")) ? m.captured(2).mid(2).toULongLong(&ok, 16)
                                                                           : m.captured(2).toULongLong(&ok, 10);
    if (!ok || disp > 0x7FFFFFFFULL)
        return;
    const quint64 next = ins.address + static_cast<quint64>(ins.bytes.size());
    const quint64 target = m.captured(1) == QStringLiteral("-") ? next - disp : next + disp;
    for (const ExecutableSection &sec : info.sections) {
        if (sec.rawSize == 0 || sec.rawSize > static_cast<uint64_t>(payload.size()) || sec.rawOffset > static_cast<uint64_t>(payload.size()) - sec.rawSize)
            continue;
        if (target < sec.virtualAddress || target >= sec.virtualAddress + sec.virtualSize || target >= sec.virtualAddress + sec.rawSize)
            continue;
        const uint64_t delta = target - sec.virtualAddress;
        if (delta >= sec.rawSize)
            return;
        const uint64_t fileOff = sec.rawOffset + delta;
        if (fileOff >= static_cast<uint64_t>(payload.size()))
            return;
        const char *p = payload.constData() + fileOff;
        const qsizetype maxLen = static_cast<qsizetype>(std::min<uint64_t>(160, std::min<uint64_t>(sec.rawSize - delta, static_cast<uint64_t>(payload.size()) - fileOff)));
        qsizetype n = 0;
        while (n < maxLen && p[n] != '\0') {
            const unsigned char c = static_cast<unsigned char>(p[n]);
            if (c < 0x20 || c > 0x7E)
                return;
            ++n;
        }
        if (n >= 4 && f.referencedStrings.size() < maxStrings) {
            const QString value = QString::fromLatin1(p, n).left(120);
            if (!f.referencedStrings.contains(value))
                f.referencedStrings.append(value);
        }
        return;
    }
}

void disassembleFunction(FunctionFeature &f, const QByteArray &payload, const QString &architecture,
                         const QHash<quint64, QString> &symbolAt, const FunctionCompareOptions &options,
                         const ExecutableInfo &info, const CancellationToken &token)
{
    if (f.fileOffset == kInvalidOffset || f.size == 0 || f.fileOffset >= static_cast<uint64_t>(payload.size())) {
        f.disassemblyError = trFunc("Function bytes are not mapped to a file offset.");
        return;
    }
    const uint64_t available = static_cast<uint64_t>(payload.size()) - f.fileOffset;
    const uint64_t take = std::min<uint64_t>({f.size, available, options.maxFunctionBytes});
    if (take == 0) {
        f.disassemblyError = trFunc("Function body is empty or outside the payload.");
        return;
    }
    const uint8_t *ptr = reinterpret_cast<const uint8_t *>(payload.constData()) + f.fileOffset;
    Bytes span(ptr, static_cast<size_t>(take));
    f.rawSha256 = sha256Bytes(ptr, static_cast<size_t>(take));
    collectInlineStrings(ptr, static_cast<size_t>(take), f, options.maxStringsPerFunction);
    DisasmOptions dopts;
    dopts.arch = architecture;
    dopts.offset = 0;
    dopts.length = take;
    dopts.baseAddress = f.entry;
    dopts.maxInstructions = static_cast<uint64_t>(std::clamp(options.maxInstructionsPerFunction, 16, 100000));
    const DisasmResult dr = disassemble(span, dopts, token);
    if (!dr.ok) {
        f.disassemblyError = dr.error.left(300);
        return;
    }
    f.disassembled = true;
    f.instructionCount = static_cast<int>(dr.instructions.size());
    QStringList shapes;
    QStringList normalized;
    QStringList mnemonics;
    QSet<QString> constantSet;
    int branches = 0;
    QSet<QString> calleeSet;
    for (const Instruction &ins : dr.instructions) {
        token.throwIfCancelled();
        const NormalizedInstruction ni = normalizeInstruction(ins, symbolAt, true);
        if (ni.mnemonic.isEmpty())
            continue;
        if (!ins.call && !ins.branch && !ins.returnInstruction)
            collectRipReferencedStrings(ins, info, payload, f, options.maxStringsPerFunction);
        shapes.append(ni.shape);
        normalized.append(ni.normalized);
        mnemonics.append(ni.mnemonic);
        if (ni.isCall && !ni.callTarget.isEmpty()) {
            const QString callee = ni.callTarget == QStringLiteral("external")   ? QStringLiteral("<external>")
                                   : ni.callTarget == QStringLiteral("indirect") ? QStringLiteral("<indirect>")
                                                                                 : ni.callTarget;
            if (calleeSet.size() < 64)
                calleeSet.insert(callee);
        }
        if (ins.branch || ins.returnInstruction)
            ++branches;
        if (ni.mnemonic == QStringLiteral("endbr64") || ni.mnemonic == QStringLiteral("endbr32"))
            continue;
        // Record immediate constants for evidence (bounded). Calls/branches carry no immediate constant.
        if (!ins.call && !ins.branch && !ins.returnInstruction) {
            static const QRegularExpression immRe(QStringLiteral("(?<![a-z0-9_])-?(?:0x[0-9a-fA-F]+|\\d+)(?![a-z0-9_])"));
            auto it = immRe.globalMatch(ins.operands);
            while (it.hasNext() && constantSet.size() < options.maxConstantsPerFunction) {
                const QString c = normalizedNumeric(it.next().captured(0));
                if (!c.isEmpty() && c != QStringLiteral("0") && c.size() <= 24)
                    constantSet.insert(c);
            }
        }
    }
    if (dr.truncated)
        f.warnings.append(trFunc("Function disassembly reached the instruction bound or undecodable trailing bytes; evidence is partial."));
    f.instructionShapes = shapes;
    f.instructionNormalized = normalized;
    f.mnemonics = mnemonics;
    f.structureHash = hashLines(shapes);
    f.normalizedHash = hashLines(normalized);
    f.basicBlockCount = 1 + branches;
    f.constants = QStringList(constantSet.cbegin(), constantSet.cend());
    f.constants.sort();
    f.callees = QStringList(calleeSet.cbegin(), calleeSet.cend());
    f.callees.sort();
}

struct ElfSymRaw {
    QString name;
    uint64_t value = 0;
    uint64_t size = 0;
    uint8_t type = 0;
    uint8_t bind = 0;
    uint16_t shndx = 0;
    bool fromDynsym = false;
};

class ElfReader {
public:
    ElfReader(const QByteArray &bytes, bool elf64, bool little)
        : bytes_(bytes), elf64_(elf64), little_(little)
    {
    }
    bool inRange(uint64_t offset, uint64_t length) const
    {
        return offset <= static_cast<uint64_t>(bytes_.size()) && length <= static_cast<uint64_t>(bytes_.size()) - offset;
    }
    uint8_t u8(uint64_t off) const
    {
        if (!inRange(off, 1))
            return 0;
        return static_cast<uint8_t>(bytes_[static_cast<qsizetype>(off)]);
    }
    uint16_t u16(uint64_t off) const
    {
        if (!inRange(off, 2))
            return 0;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes_.constData()) + off;
        quint16 v = 0;
        std::memcpy(&v, p, 2);
        return little_ ? v : static_cast<quint16>((v >> 8) | (v << 8));
    }
    uint32_t u32(uint64_t off) const
    {
        if (!inRange(off, 4))
            return 0;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes_.constData()) + off;
        quint32 v = 0;
        std::memcpy(&v, p, 4);
        if (little_)
            return v;
        return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
    }
    uint64_t u64(uint64_t off) const
    {
        if (!inRange(off, 8))
            return 0;
        const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes_.constData()) + off;
        quint64 v = 0;
        std::memcpy(&v, p, 8);
        if (little_)
            return v;
        return (static_cast<quint64>(u32(off)) << 32) | static_cast<quint64>(u32(off + 4));
    }
    QString cString(uint64_t off, uint64_t maxLen, int limit) const
    {
        if (!inRange(off, 1) || limit <= 0)
            return {};
        const uint64_t bound = std::min<uint64_t>(maxLen, static_cast<uint64_t>(limit));
        const char *p = bytes_.constData() + off;
        uint64_t n = 0;
        while (n < bound && off + n < static_cast<uint64_t>(bytes_.size()) && p[n] != '\0')
            ++n;
        if (n == 0)
            return {};
        return QString::fromUtf8(p, static_cast<qsizetype>(n));
    }

private:
    const QByteArray &bytes_;
    bool elf64_ = false;
    bool little_ = true;
};

struct ElfSectionRange {
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t addr = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t entsize = 0;
    uint32_t link = 0;
};

bool parseElfFunctionSymbols(const QByteArray &payload, const FunctionCompareOptions &options, FunctionInventory &inv,
                             QVector<FunctionFeature> &functions, const CancellationToken &token)
{
    if (payload.size() < 52 || !payload.startsWith("\x7F"
                                                   "ELF"))
        return false;
    const uint8_t cls = static_cast<uint8_t>(payload[4]);
    const uint8_t dataEnc = static_cast<uint8_t>(payload[5]);
    if ((cls != 1 && cls != 2) || (dataEnc != 1 && dataEnc != 2))
        return false;
    const bool elf64 = cls == 2;
    const bool little = dataEnc == 1;
    ElfReader rd(payload, elf64, little);
    const uint64_t shoff = elf64 ? rd.u64(0x28) : rd.u32(0x20);
    const uint16_t shentsize = rd.u16(elf64 ? 0x3A : 0x2E);
    const uint16_t shnum = rd.u16(elf64 ? 0x3C : 0x30);
    if (shoff == 0 || shnum == 0) {
        inv.warnings.append(trFunc("ELF contains no section header table; function symbols are unavailable."));
        return true;
    }
    const uint16_t minEnt = elf64 ? 64 : 40;
    if (shentsize < minEnt || shnum > 4096 || !rd.inRange(shoff, static_cast<uint64_t>(shentsize) * shnum)) {
        inv.warnings.append(trFunc("ELF section header table is malformed or exceeds bounds; function symbols are unavailable."));
        return true;
    }
    QVector<ElfSectionRange> sections;
    sections.reserve(shnum);
    for (int i = 0; i < shnum; ++i) {
        const uint64_t off = shoff + static_cast<uint64_t>(i) * shentsize;
        ElfSectionRange s;
        if (elf64) {
            s.type = rd.u32(off + 4);
            s.flags = rd.u64(off + 8);
            s.addr = rd.u64(off + 16);
            s.offset = rd.u64(off + 24);
            s.size = rd.u64(off + 32);
            s.link = rd.u32(off + 40);
            s.entsize = rd.u64(off + 56);
        } else {
            s.type = rd.u32(off + 4);
            s.flags = rd.u32(off + 8);
            s.addr = rd.u32(off + 12);
            s.offset = rd.u32(off + 16);
            s.size = rd.u32(off + 20);
            s.link = rd.u32(off + 24);
            s.entsize = rd.u32(off + 36);
        }
        sections.append(s);
    }
    auto vaddrToOffset = [&](uint64_t addr) -> uint64_t {
        for (const ElfSectionRange &s : sections) {
            if (s.type == 8 || s.type == 0 || s.size == 0 || (s.flags & 0x2) == 0)
                continue;
            if (addr >= s.addr && addr < s.addr + s.size) {
                const uint64_t delta = addr - s.addr;
                if (delta < s.size && rd.inRange(s.offset + delta, 1))
                    return s.offset + delta;
            }
        }
        return kInvalidOffset;
    };
    QMap<quint64, int> byEntry;
    QVector<FunctionFeature> defined;
    QSet<QString> importedSet;
    QSet<QString> exportedSet;
    bool hasSymtab = false;
    int symbolVisited = 0;
    static constexpr int kMaxSym = 100000;
    const int maxSym = std::clamp(options.maxSymbols, 1000, kMaxSym);
    for (int si = 0; si < sections.size(); ++si) {
        const ElfSectionRange &sec = sections[si];
        if (sec.type != 2 && sec.type != 11)
            continue;
        const bool dynsym = sec.type == 11;
        if (!dynsym)
            hasSymtab = true;
        if (sec.link >= static_cast<uint32_t>(sections.size()))
            continue;
        const ElfSectionRange &strtab = sections[static_cast<int>(sec.link)];
        if (strtab.type == 8 || !rd.inRange(strtab.offset, strtab.size))
            continue;
        const uint64_t entSize = sec.entsize >= (elf64 ? 24u : 16u) ? sec.entsize : (elf64 ? 24u : 16u);
        if (entSize == 0 || !rd.inRange(sec.offset, sec.size))
            continue;
        const uint64_t count = std::min<uint64_t>(sec.size / entSize, static_cast<uint64_t>(maxSym));
        for (uint64_t idx = 1; idx < count; ++idx) {
            token.throwIfCancelled();
            if (++symbolVisited > maxSym) {
                inv.truncated = true;
                break;
            }
            const uint64_t off = sec.offset + idx * entSize;
            ElfSymRaw sym;
            uint32_t nameOff = 0;
            if (elf64) {
                nameOff = rd.u32(off);
                const uint8_t info = rd.u8(off + 4);
                sym.type = info & 0xFu;
                sym.bind = info >> 4;
                sym.shndx = rd.u16(off + 6);
                sym.value = rd.u64(off + 8);
                sym.size = rd.u64(off + 16);
            } else {
                nameOff = rd.u32(off);
                sym.value = rd.u32(off + 4);
                sym.size = rd.u32(off + 8);
                const uint8_t info = rd.u8(off + 12);
                sym.type = info & 0xFu;
                sym.bind = info >> 4;
                sym.shndx = rd.u16(off + 14);
            }
            sym.fromDynsym = dynsym;
            if (sym.type != 2 && sym.type != 10)
                continue;
            if (nameOff >= strtab.size)
                continue;
            sym.name = rd.cString(strtab.offset + nameOff, strtab.size - nameOff, 240);
            if (sym.name.isEmpty() || sym.name.size() > 240)
                continue;
            if (sym.shndx == 0) {
                if (sym.bind != 0 && importedSet.size() < 4096)
                    importedSet.insert(sym.name);
                continue;
            }
            if (sym.value == 0)
                continue;
            if (sym.bind != 0 && exportedSet.size() < 4096)
                exportedSet.insert(sym.name);
            const int existing = byEntry.value(sym.value, -1);
            if (existing >= 0) {
                FunctionFeature &f = defined[existing];
                if (sym.size > f.size) {
                    f.size = sym.size;
                    f.sizeInferred = false;
                }
                if (sym.name != f.name && f.aliases.size() < options.maxAliasesPerFunction && !f.aliases.contains(sym.name))
                    f.aliases.append(sym.name);
                f.exported = f.exported || sym.bind != 0;
                continue;
            }
            FunctionFeature fn;
            fn.name = sym.name;
            fn.entry = sym.value;
            fn.size = sym.size;
            fn.fileOffset = vaddrToOffset(sym.value);
            fn.exported = sym.bind != 0;
            if (fn.fileOffset == kInvalidOffset) {
                // Non-allocated or non-file-backed symbol (for example BSS); keep metadata but skip body.
                fn.warnings.append(trFunc("Function symbol address does not map to file-backed section bytes."));
            }
            byEntry.insert(sym.value, defined.size());
            defined.append(fn);
            if (defined.size() >= maxSym) {
                inv.truncated = true;
                break;
            }
        }
    }
    // Infer sizes for zero-size function symbols using the next entry or containing section end.
    if (options.inferZeroSizes) {
        QVector<int> zeroIdx;
        for (int i = 0; i < defined.size(); ++i) {
            if (defined[i].size == 0 && defined[i].fileOffset != kInvalidOffset)
                zeroIdx.append(i);
        }
        for (int idx : zeroIdx) {
            FunctionFeature &f = defined[idx];
            uint64_t nextEntry = std::numeric_limits<uint64_t>::max();
            for (const FunctionFeature &other : defined) {
                if (other.entry > f.entry && other.entry < nextEntry)
                    nextEntry = other.entry;
            }
            uint64_t limit = nextEntry;
            if (limit == std::numeric_limits<uint64_t>::max()) {
                for (const ElfSectionRange &s : sections) {
                    if (s.type == 8 || s.type == 0 || (s.flags & 0x2) == 0 || s.size == 0)
                        continue;
                    if (f.entry >= s.addr && f.entry < s.addr + s.size) {
                        limit = s.addr + s.size;
                        break;
                    }
                }
            }
            if (limit != std::numeric_limits<uint64_t>::max() && limit > f.entry) {
                f.size = std::min<uint64_t>(limit - f.entry, options.maxFunctionBytes);
                f.sizeInferred = true;
            }
        }
    }
    // Stable deterministic order by entry then name.
    std::sort(defined.begin(), defined.end(), [](const FunctionFeature &a, const FunctionFeature &b) {
        if (a.entry != b.entry)
            return a.entry < b.entry;
        return a.name < b.name;
    });
    inv.symbolsAvailable = !defined.isEmpty();
    inv.stripped = !hasSymtab;
    inv.importedFunctions = QStringList(importedSet.cbegin(), importedSet.cend());
    inv.importedFunctions.sort();
    inv.exportedFunctions = QStringList(exportedSet.cbegin(), exportedSet.cend());
    inv.exportedFunctions.sort();
    functions = defined;
    return true;
}

void parsePeTeFunctions(const QByteArray &payload, const ExecutableInfo &info, const FunctionCompareOptions &options,
                        FunctionInventory &inv, QVector<FunctionFeature> &functions)
{
    QVector<FunctionFeature> raw;
    QVector<QPair<uint64_t, int>> byRva;
    for (const ExecutableExport &exp : info.exports) {
        if (exp.forwarder || exp.name.isEmpty())
            continue;
        const ExecutableMapping mapped = info.mapRva(exp.rva);
        if (!mapped.mapped || mapped.offset == kInvalidOffset || mapped.offset >= static_cast<uint64_t>(payload.size()))
            continue;
        FunctionFeature f;
        f.name = exp.name.left(240);
        f.entry = exp.rva;
        f.fileOffset = mapped.offset;
        f.exported = true;
        if (inv.exportedFunctions.size() < 4096)
            inv.exportedFunctions.append(f.name);
        raw.append(f);
        byRva.append({mapped.offset, raw.size() - 1});
    }
    for (const ExecutableImport &imp : info.imports) {
        if (inv.importedFunctions.size() >= 4096)
            break;
        const QString n = imp.name.isEmpty() ? QStringLiteral("ordinal:%1").arg(imp.ordinal) : imp.name.left(200);
        if (!inv.importedFunctions.contains(n))
            inv.importedFunctions.append(n);
    }
    std::sort(byRva.begin(), byRva.end(), [](const QPair<uint64_t, int> &a, const QPair<uint64_t, int> &b) { return a.first < b.first; });
    for (int i = 0; i < byRva.size(); ++i) {
        const uint64_t off = byRva[i].first;
        uint64_t end = static_cast<uint64_t>(payload.size());
        if (i + 1 < byRva.size() && byRva[i + 1].first > off)
            end = byRva[i + 1].first;
        uint64_t size = end > off ? end - off : 0;
        if (size > options.maxFunctionBytes)
            size = options.maxFunctionBytes;
        raw[byRva[i].second].size = size;
        raw[byRva[i].second].sizeInferred = true;
    }
    std::sort(raw.begin(), raw.end(), [](const FunctionFeature &a, const FunctionFeature &b) {
        if (a.entry != b.entry)
            return a.entry < b.entry;
        return a.name < b.name;
    });
    functions = raw;
    inv.symbolsAvailable = !functions.isEmpty();
    inv.stripped = functions.isEmpty();
}

FunctionInventory inventoryFromGhidra(const GhidraAnalysisResult &analysis, const FunctionCompareOptions &options)
{
    FunctionInventory inv;
    inv.ok = analysis.ok;
    inv.error = analysis.error;
    inv.analysisAvailable = analysis.ok;
    inv.analysisOrigin = QStringLiteral("ghidra-headless-export");
    inv.formatKey = analysis.executableFormat;
    inv.formatLabel = analysis.executableFormat;
    inv.architecture = analysis.architecture;
    inv.rawSha256 = analysis.payloadSha256;
    inv.symbolsAvailable = !analysis.functions.empty();
    inv.stripped = !inv.symbolsAvailable;
    QHash<quint64, QString> symbolAt;
    for (const GhidraFunction &gf : analysis.functions) {
        if (!gf.external && gf.entry != 0)
            symbolAt.insert(gf.entry, gf.name);
    }
    int count = 0;
    for (const GhidraFunction &gf : analysis.functions) {
        if (static_cast<int>(inv.functions.size()) >= std::clamp(options.maxFunctions, 1, 100000))
            break;
        if (gf.external) {
            if (inv.importedFunctions.size() < 4096 && !gf.name.isEmpty())
                inv.importedFunctions.append(gf.name.left(200));
            continue;
        }
        FunctionFeature f;
        f.name = gf.name.left(240);
        f.entry = gf.entry;
        f.size = gf.bodySize;
        f.exported = true;
        if (gf.fileOffset)
            f.fileOffset = *gf.fileOffset;
        QByteArray rawBytes;
        QStringList shapes;
        QStringList normalized;
        QStringList mnemonics;
        QSet<QString> constants;
        QSet<QString> callees;
        for (const GhidraInstruction &gi : gf.instructions) {
            if (++count > 200000)
                break;
            rawBytes.append(gi.bytes);
            Instruction ins;
            ins.mnemonic = gi.mnemonic;
            ins.operands = gi.operands;
            ins.call = gi.mnemonic.compare(QStringLiteral("call"), Qt::CaseInsensitive) == 0;
            ins.branch = gi.mnemonic.startsWith(QStringLiteral("j"), Qt::CaseInsensitive);
            ins.returnInstruction = gi.mnemonic.compare(QStringLiteral("ret"), Qt::CaseInsensitive) == 0 ||
                                    gi.mnemonic.compare(QStringLiteral("retq"), Qt::CaseInsensitive) == 0;
            const NormalizedInstruction ni = normalizeInstruction(ins, symbolAt, true);
            if (ni.mnemonic.isEmpty())
                continue;
            shapes.append(ni.shape);
            normalized.append(ni.normalized);
            mnemonics.append(ni.mnemonic);
            if (ni.isCall && !ni.callTarget.isEmpty() && callees.size() < 64)
                callees.insert(ni.callTarget);
            (void)constants;
        }
        if (!rawBytes.isEmpty())
            f.rawSha256 = sha256Bytes(reinterpret_cast<const uint8_t *>(rawBytes.constData()), static_cast<size_t>(rawBytes.size()));
        f.instructionShapes = shapes;
        f.instructionNormalized = normalized;
        f.mnemonics = mnemonics;
        f.instructionCount = static_cast<int>(normalized.size());
        f.basicBlockCount = static_cast<int>(gf.basicBlocks.size());
        f.structureHash = shapes.isEmpty() ? QString() : hashLines(shapes);
        f.normalizedHash = normalized.isEmpty() ? QString() : hashLines(normalized);
        for (const QString &c : gf.constants) {
            if (f.constants.size() < 48 && c.size() <= 80)
                f.constants.append(c);
        }
        for (const GhidraReference &callee : gf.callees) {
            if (f.callees.size() < 64 && !callee.name.isEmpty() && callee.name != f.name)
                f.callees.append(callee.name.left(200));
        }
        for (const QString &n : callees) {
            if (f.callees.size() < 64 && !f.callees.contains(n))
                f.callees.append(n);
        }
        f.disassembled = !normalized.isEmpty();
        f.analysisOrigin = QStringLiteral("ghidra-headless-export");
        inv.functions.append(f);
        if (inv.exportedFunctions.size() < 4096)
            inv.exportedFunctions.append(f.name);
    }
    return inv;
}

int lcsLength(const QStringList &a, const QStringList &b, bool *approximateOut = nullptr)
{
    if (approximateOut)
        *approximateOut = false;
    if (a.isEmpty() || b.isEmpty())
        return 0;
    const qint64 cells = static_cast<qint64>(a.size()) * static_cast<qint64>(b.size());
    if (cells > 4000000) {
        if (approximateOut)
            *approximateOut = true;
        QHash<QString, int> ca;
        for (const QString &s : a)
            ca[s] += 1;
        int common = 0;
        for (const QString &s : b) {
            auto it = ca.find(s);
            if (it != ca.end() && it.value() > 0) {
                --it.value();
                ++common;
            }
        }
        return std::min(common, static_cast<int>(std::min(a.size(), b.size())));
    }
    const int n = static_cast<int>(a.size());
    const int m = static_cast<int>(b.size());
    std::vector<int> prev(static_cast<size_t>(m + 1), 0);
    std::vector<int> cur(static_cast<size_t>(m + 1), 0);
    for (int i = 1; i <= n; ++i) {
        cur[0] = 0;
        for (int j = 1; j <= m; ++j) {
            if (a[i - 1] == b[j - 1])
                cur[j] = prev[j - 1] + 1;
            else
                cur[j] = std::max(prev[j], cur[j - 1]);
        }
        prev.swap(cur);
    }
    return prev[m];
}

struct PairMetrics {
    int fullLcs = 0;
    int mnemonicLcs = 0;
    int maxLen = 0;
    double fullRatio = 0.0;
    double mnemonicRatio = 0.0;
    int sharedConstants = 0;
    int sharedStrings = 0;
    int sharedCallees = 0;
    double sizeRatio = 0.0;
    bool approximateLcs = false;
};

PairMetrics computeMetrics(const FunctionFeature &a, const FunctionFeature &b)
{
    PairMetrics m;
    m.maxLen = std::max(a.instructionCount, b.instructionCount);
    if (m.maxLen > 0) {
        m.fullLcs = lcsLength(a.instructionNormalized, b.instructionNormalized, &m.approximateLcs);
        m.fullRatio = static_cast<double>(m.fullLcs) / static_cast<double>(m.maxLen);
        m.mnemonicLcs = lcsLength(a.mnemonics, b.mnemonics);
        m.mnemonicRatio = static_cast<double>(m.mnemonicLcs) / static_cast<double>(m.maxLen);
    }
    auto countShared = [](const QStringList &x, const QStringList &y) {
        QSet<QString> sx(x.cbegin(), x.cend());
        int n = 0;
        for (const QString &s : y) {
            if (sx.contains(s))
                ++n;
        }
        return n;
    };
    m.sharedConstants = countShared(a.constants, b.constants);
    m.sharedStrings = countShared(a.referencedStrings, b.referencedStrings);
    m.sharedCallees = countShared(a.callees, b.callees);
    const uint64_t minSize = std::min(a.size, b.size);
    const uint64_t maxSize = std::max(a.size, b.size);
    m.sizeRatio = maxSize > 0 ? static_cast<double>(minSize) / static_cast<double>(maxSize) : 0.0;
    return m;
}

bool plausibleMetrics(const FunctionFeature &a, const FunctionFeature &b, const PairMetrics &m)
{
    if (!a.disassembled || !b.disassembled || m.maxLen < 3)
        return false;
    if (m.fullRatio >= 0.70 && m.sizeRatio >= 0.45)
        return true;
    if (m.mnemonicRatio >= 0.85 && m.sizeRatio >= 0.75 &&
        (m.sharedConstants + m.sharedStrings + m.sharedCallees > 0 || m.maxLen <= 6))
        return true;
    return false;
}

void fillEvidence(FunctionMatch &match, const FunctionFeature &a, const FunctionFeature &b, const PairMetrics &m)
{
    match.oldInstructionCount = a.instructionCount;
    match.newInstructionCount = b.instructionCount;
    match.oldSize = a.size;
    match.newSize = b.size;
    match.matchedInstructionCount = m.fullLcs;
    match.fullLcs = m.fullLcs;
    match.mnemonicLcs = m.mnemonicLcs;
    match.sharedConstants = m.sharedConstants;
    match.sharedStrings = m.sharedStrings;
    match.sharedCallees = m.sharedCallees;
    match.oldNormalizedExcerpt = a.instructionNormalized.mid(0, 8).join(QStringLiteral(" | ")).left(600);
    match.newNormalizedExcerpt = b.instructionNormalized.mid(0, 8).join(QStringLiteral(" | ")).left(600);
    match.similarity = m.maxLen > 0 ? std::clamp(m.fullRatio, 0.0, 1.0) : 0.0;
    if (a.instructionNormalized != b.instructionNormalized) {
        match.evidence.append(trFunc("Normalized instruction sequence differs: longest common subsequence %1 of %2 instruction positions (mnemonic-only LCS %3).")
                                  .arg(m.fullLcs)
                                  .arg(m.maxLen)
                                  .arg(m.mnemonicLcs));
        if (m.approximateLcs)
            match.evidence.append(trFunc("Longest-common-subsequence dynamic programming was bounded for this pair; sequence evidence is an approximate bag-overlap count."));
    }
    if (m.sharedConstants > 0) {
        QStringList shared;
        QSet<QString> sb(b.constants.cbegin(), b.constants.cend());
        for (const QString &c : a.constants) {
            if (sb.contains(c) && shared.size() < 6)
                shared.append(c);
        }
        match.evidence.append(trFunc("Shared immediate constants (%1): %2.").arg(m.sharedConstants).arg(shared.join(QStringLiteral(", "))));
    }
    if (m.sharedStrings > 0) {
        QStringList shared;
        for (const QString &s : a.referencedStrings) {
            if (b.referencedStrings.contains(s) && shared.size() < 4)
                shared.append(s.left(60));
        }
        match.evidence.append(trFunc("Shared inline referenced strings (%1): %2.").arg(m.sharedStrings).arg(shared.join(QStringLiteral(" | "))));
    }
    if (m.sharedCallees > 0) {
        QStringList shared;
        for (const QString &c : a.callees) {
            if (b.callees.contains(c) && shared.size() < 6)
                shared.append(c);
        }
        match.evidence.append(trFunc("Shared call targets (%1): %2.").arg(m.sharedCallees).arg(shared.join(QStringLiteral(", "))));
    }
    if (!a.callees.isEmpty() || !b.callees.isEmpty()) {
        const bool sameCalls = QSet<QString>(a.callees.cbegin(), a.callees.cend()) == QSet<QString>(b.callees.cbegin(), b.callees.cend());
        match.callRelationshipsChanged = !sameCalls;
        if (!sameCalls)
            match.evidence.append(trFunc("Call-target sets differ (old %1, new %2; shared %3).").arg(a.callees.size()).arg(b.callees.size()).arg(m.sharedCallees));
    }
    match.basicBlocksChanged = a.basicBlockCount != b.basicBlockCount;
    if (match.basicBlocksChanged)
        match.evidence.append(trFunc("Linear-scan basic-block estimate differs (old %1, new %2; heuristic).").arg(a.basicBlockCount).arg(b.basicBlockCount));
}

FunctionMatch makeMatch(FunctionMatchKind kind, const FunctionFeature &a, const FunctionFeature &b, const PairMetrics &m)
{
    FunctionMatch match;
    match.kind = kind;
    match.oldName = a.name;
    match.newName = b.name;
    match.oldEntry = a.entry;
    match.newEntry = b.entry;
    match.symbolIdentity = !a.name.isEmpty() && a.name == b.name;
    match.renamedFunction = !match.symbolIdentity && !a.name.isEmpty() && !b.name.isEmpty();
    fillEvidence(match, a, b, m);
    if (match.symbolIdentity)
        match.evidence.prepend(trFunc("Same function symbol name '%1' in both builds.").arg(a.name.left(200)));
    else if (match.renamedFunction)
        match.evidence.prepend(trFunc("Function names differ ('%1' vs '%2'); match is based on instruction/evidence comparison, not symbol identity.")
                                   .arg(a.name.left(120), b.name.left(120)));
    if (kind == FunctionMatchKind::ExactContent) {
        match.confidenceLabel = QStringLiteral("exact_evidence");
        match.similarity = 1.0;
        match.classificationKey = QStringLiteral("exact_content");
        match.classificationLabel = trFunc("Exact function content match");
        match.evidence.prepend(trFunc("Function body bytes have identical SHA-256 (%1) and size (%2 bytes).").arg(a.rawSha256.left(64)).arg(a.size));
        match.limitation = trFunc("Identical function bytes establish content identity only, not source revision or behavioral context.");
    } else if (kind == FunctionMatchKind::ExactNormalizedContent) {
        match.confidenceLabel = QStringLiteral("exact_evidence");
        match.similarity = 1.0;
        match.classificationKey = QStringLiteral("exact_normalized_content");
        match.classificationLabel = trFunc("Exact normalized instruction match");
        match.evidence.prepend(trFunc("Normalized instruction sequences are identical (hash %1) while raw body bytes differ (layout/address or prefix difference).").arg(a.normalizedHash.left(64)));
        match.limitation = trFunc("Normalized instruction equality ignores relocated addresses and call-target encoding; it is strong code-structure evidence but not source proof.");
    } else if (kind == FunctionMatchKind::PlausibleMatch) {
        match.confidenceLabel = m.fullRatio >= 0.85 ? QStringLiteral("high_similarity_candidate") : QStringLiteral("weak_candidate_or_partial_similarity");
        match.instructionContentChanged = a.rawSha256 != b.rawSha256 && a.normalizedHash != b.normalizedHash;
        if (match.symbolIdentity && match.instructionContentChanged) {
            match.classificationKey = QStringLiteral("symbol_identity_changed_content");
            match.classificationLabel = trFunc("Plausible match: same symbol, changed instruction content");
        } else if (match.renamedFunction) {
            match.classificationKey = QStringLiteral("instruction_sequence_plausible");
            match.classificationLabel = trFunc("Plausible match: instruction/constant evidence");
        } else {
            match.classificationKey = QStringLiteral("instruction_sequence_plausible");
            match.classificationLabel = trFunc("Plausible instruction-sequence match");
        }
        match.limitation = trFunc("Plausibility thresholds are heuristic static evidence checks, not semantic equivalence proof; compiler optimization, inlining and shared helper patterns can change instruction sequences.");
    } else if (kind == FunctionMatchKind::AmbiguousCandidate) {
        match.confidenceLabel = QStringLiteral("ambiguous");
        match.classificationKey = QStringLiteral("ambiguous_multiple_candidates");
        match.classificationLabel = trFunc("Ambiguous function candidate");
        match.limitation = trFunc("Multiple candidate functions have equivalent evidence; no unique match was selected.");
    }
    return match;
}

} // namespace

QString functionMatchKindKey(FunctionMatchKind kind)
{
    switch (kind) {
    case FunctionMatchKind::ExactContent: return QStringLiteral("exact_content");
    case FunctionMatchKind::ExactNormalizedContent: return QStringLiteral("exact_normalized_content");
    case FunctionMatchKind::PlausibleMatch: return QStringLiteral("plausible_match");
    case FunctionMatchKind::AmbiguousCandidate: return QStringLiteral("ambiguous_candidate");
    case FunctionMatchKind::OnlyOld: return QStringLiteral("only_old");
    case FunctionMatchKind::OnlyNew: return QStringLiteral("only_new");
    }
    return QStringLiteral("only_old");
}

QString functionMatchKindLabel(FunctionMatchKind kind)
{
    switch (kind) {
    case FunctionMatchKind::ExactContent: return trFunc("Exact content match");
    case FunctionMatchKind::ExactNormalizedContent: return trFunc("Exact normalized match");
    case FunctionMatchKind::PlausibleMatch: return trFunc("Plausible match");
    case FunctionMatchKind::AmbiguousCandidate: return trFunc("Ambiguous candidate");
    case FunctionMatchKind::OnlyOld: return trFunc("Only in old build");
    case FunctionMatchKind::OnlyNew: return trFunc("Only in new build");
    }
    return trFunc("Only in old build");
}

FunctionInventory analyzeFunctions(const QByteArray &payload, const FunctionCompareOptions &options, const CancellationToken &token)
{
    FunctionInventory inv;
    token.throwIfCancelled();
    if (payload.size() < 4) {
        inv.error = trFunc("Executable payload is empty or truncated.");
        return inv;
    }
    const Bytes span(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size()));
    const ExecutableInfo info = inspectExecutable(span, token);
    if (!info.valid) {
        inv.error = trFunc("Function analysis supports structurally parsed ELF, PE and TE executables only.");
        return inv;
    }
    inv.formatKey = info.formatKey;
    inv.formatLabel = info.format;
    inv.architecture = info.archKey;
    inv.endianness = info.endianness;
    inv.bits = info.bits;
    inv.rawSha256 = sha256Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size()));
    inv.analysisAvailable = true;
    QVector<FunctionFeature> functions;
    if (payload.startsWith("\x7F"
                           "ELF")) {
        parseElfFunctionSymbols(payload, options, inv, functions, token);
    } else if (info.formatKey.startsWith(QStringLiteral("pe")) || info.formatKey == QStringLiteral("te")) {
        parsePeTeFunctions(payload, info, options, inv, functions);
    }
    const int maxFunctions = std::clamp(options.maxFunctions, 1, 100000);
    if (functions.size() > maxFunctions) {
        functions.resize(maxFunctions);
        inv.truncated = true;
        inv.warnings.append(trFunc("Function count exceeded the configured bound (%1); remaining functions were not analyzed.").arg(maxFunctions));
    }
    QHash<quint64, QString> symbolAt;
    for (const FunctionFeature &f : functions) {
        if (f.entry != 0 && !f.name.isEmpty() && !symbolAt.contains(f.entry))
            symbolAt.insert(f.entry, f.name);
    }
    bool supportedArch = true;
    if (inv.architecture == QStringLiteral("x64") || inv.architecture == QStringLiteral("x86") ||
        inv.architecture == QStringLiteral("arm") || inv.architecture == QStringLiteral("thumb") ||
        inv.architecture == QStringLiteral("arm64")) {
        supportedArch = true;
    } else if (!inv.architecture.isEmpty()) {
        supportedArch = false;
        inv.warnings.append(trFunc("Instruction disassembly is unavailable for architecture '%1'; only symbol metadata is reported.").arg(inv.architecture));
    }
    if (supportedArch) {
        for (FunctionFeature &f : functions) {
            token.throwIfCancelled();
            disassembleFunction(f, payload, inv.architecture, symbolAt, options, info, token);
        }
    }
    // Populate callers from callees (symbol-name based; heuristic).
    QHash<QString, QStringList> callers;
    for (const FunctionFeature &f : functions) {
        for (const QString &callee : f.callees) {
            if (callee.startsWith(QLatin1Char('<')))
                continue;
            if (callers[callee].size() < 32 && !callers[callee].contains(f.name))
                callers[callee].append(f.name);
        }
    }
    for (FunctionFeature &f : functions) {
        f.callers = callers.value(f.name);
        if (f.analysisOrigin.isEmpty()) {
            if (inv.formatKey.startsWith(QStringLiteral("elf")))
                f.analysisOrigin = QStringLiteral("capstone-elf-static");
            else if (inv.formatKey.startsWith(QStringLiteral("pe")) || inv.formatKey == QStringLiteral("te"))
                f.analysisOrigin = QStringLiteral("capstone-pete-static");
            else
                f.analysisOrigin = QStringLiteral("capstone-unknown-static");
        }
    }
    inv.analysisOrigin = inv.formatKey.startsWith(QStringLiteral("elf")) ? QStringLiteral("capstone-elf-static")
                         : (inv.formatKey.startsWith(QStringLiteral("pe")) || inv.formatKey == QStringLiteral("te"))
                             ? QStringLiteral("capstone-pete-static")
                             : QStringLiteral("capstone-unknown-static");
    inv.functions = functions;
    inv.ok = true;
    return inv;
}

FunctionCompareResult compareFunctions(const QByteArray &oldPayload, const QByteArray &newPayload,
                                       const FunctionCompareOptions &options, const CancellationToken &token)
{
    const FunctionInventory oldInv = analyzeFunctions(oldPayload, options, token);
    const FunctionInventory newInv = analyzeFunctions(newPayload, options, token);
    FunctionCompareResult result;
    result.oldFormat = oldInv.formatKey;
    result.newFormat = newInv.formatKey;
    result.oldArchitecture = oldInv.architecture;
    result.newArchitecture = newInv.architecture;
    result.oldSha256 = oldInv.rawSha256;
    result.newSha256 = newInv.rawSha256;
    result.oldFunctionCount = static_cast<int>(oldInv.functions.size());
    result.newFunctionCount = static_cast<int>(newInv.functions.size());
    result.oldAnalysisAvailable = oldInv.analysisAvailable;
    result.newAnalysisAvailable = newInv.analysisAvailable;
    result.limitation = trFunc("Function matching uses symbol metadata, function-body hashes and bounded Capstone static disassembly. Scores are explainable evidence counts only; matches are static indicators, not proof of source identity or runtime behavior.");
    if (!oldInv.ok || !newInv.ok) {
        result.error = !oldInv.ok ? oldInv.error : newInv.error;
        return result;
    }
    result.sameArchitecture = oldInv.formatKey == newInv.formatKey && oldInv.architecture == newInv.architecture &&
                              oldInv.bits == newInv.bits && oldInv.endianness == newInv.endianness;
    if (!result.sameArchitecture) {
        result.incomparable = true;
        result.incomparableReason = QStringLiteral("architecture_or_format_boundary");
        result.error = trFunc("Function-level comparison refused/incomparable for different executable formats or architectures (%1 %2 vs %3 %4); machine instruction sequences are not directly comparable. Only metadata/interface comparison is permitted across this boundary.")
                           .arg(oldInv.formatKey, oldInv.architecture, newInv.formatKey, newInv.architecture);
        return result;
    }
    result.instructionComparisonPerformed = true;
    result.warnings = oldInv.warnings + newInv.warnings;
    if (oldInv.functions.isEmpty() || newInv.functions.isEmpty()) {
        result.ok = true;
        result.limitation += QLatin1Char(' ') + trFunc("At least one binary exposes no function symbols or exports; function-level matching cannot identify functions in that binary. Whole-executable comparison remains available through executable similarity.");
        for (const FunctionFeature &f : oldInv.functions) {
            FunctionMatch m;
            m.kind = FunctionMatchKind::OnlyOld;
            m.classificationKey = functionMatchKindKey(m.kind);
            m.classificationLabel = functionMatchKindLabel(m.kind);
            m.oldName = f.name;
            m.oldEntry = f.entry;
            m.oldSize = f.size;
            result.entries.append(m);
            ++result.onlyOld;
        }
        for (const FunctionFeature &f : newInv.functions) {
            FunctionMatch m;
            m.kind = FunctionMatchKind::OnlyNew;
            m.classificationKey = functionMatchKindKey(m.kind);
            m.classificationLabel = functionMatchKindLabel(m.kind);
            m.newName = f.name;
            m.newEntry = f.entry;
            m.newSize = f.size;
            result.entries.append(m);
            ++result.onlyNew;
        }
        return result;
    }
    const int nOld = static_cast<int>(oldInv.functions.size());
    const int nNew = static_cast<int>(newInv.functions.size());
    QVector<bool> oldUsed(nOld, false);
    QVector<bool> newUsed(nNew, false);
    QVector<FunctionMatch> matches;

    // 1. Exact raw function body identity.
    QHash<QString, QVector<int>> newByRaw;
    for (int j = 0; j < nNew; ++j) {
        if (!newInv.functions[j].rawSha256.isEmpty())
            newByRaw[newInv.functions[j].rawSha256].append(j);
    }
    for (int i = 0; i < nOld; ++i) {
        token.throwIfCancelled();
        const FunctionFeature &a = oldInv.functions[i];
        if (a.rawSha256.isEmpty())
            continue;
        const QVector<int> &cands = newByRaw[a.rawSha256];
        for (int j : cands) {
            if (newUsed[j])
                continue;
            const FunctionFeature &b = newInv.functions[j];
            if (a.size != b.size)
                continue;
            // Prefer same symbol name when several identical bodies exist.
            int chosen = j;
            for (int k : cands) {
                if (!newUsed[k] && newInv.functions[k].name == a.name) {
                    chosen = k;
                    break;
                }
            }
            oldUsed[i] = true;
            newUsed[chosen] = true;
            const FunctionFeature &bb = newInv.functions[chosen];
            PairMetrics pm = computeMetrics(a, bb);
            matches.append(makeMatch(FunctionMatchKind::ExactContent, a, bb, pm));
            break;
        }
    }
    // 2. Exact normalized instruction identity (relocated/layout-changed or symbol/prefix differences).
    QHash<QString, QVector<int>> newByNorm;
    for (int j = 0; j < nNew; ++j) {
        if (!newUsed[j] && !newInv.functions[j].normalizedHash.isEmpty())
            newByNorm[newInv.functions[j].normalizedHash].append(j);
    }
    for (int i = 0; i < nOld; ++i) {
        token.throwIfCancelled();
        if (oldUsed[i])
            continue;
        const FunctionFeature &a = oldInv.functions[i];
        if (a.normalizedHash.isEmpty())
            continue;
        const QVector<int> &cands = newByNorm.value(a.normalizedHash);
        int chosen = -1;
        for (int j : cands) {
            if (newUsed[j])
                continue;
            if (chosen < 0)
                chosen = j;
            if (newInv.functions[j].name == a.name) {
                chosen = j;
                break;
            }
        }
        if (chosen >= 0) {
            oldUsed[i] = true;
            newUsed[chosen] = true;
            const FunctionFeature &b = newInv.functions[chosen];
            PairMetrics pm = computeMetrics(a, b);
            matches.append(makeMatch(FunctionMatchKind::ExactNormalizedContent, a, b, pm));
        }
    }
    // 3. Same symbol name with changed instruction content (plausible match by symbol identity + evidence).
    QHash<QString, QVector<int>> newByName;
    for (int j = 0; j < nNew; ++j) {
        if (!newUsed[j] && !newInv.functions[j].name.isEmpty())
            newByName[newInv.functions[j].name].append(j);
    }
    for (int i = 0; i < nOld; ++i) {
        token.throwIfCancelled();
        if (oldUsed[i])
            continue;
        const FunctionFeature &a = oldInv.functions[i];
        const QVector<int> &cands = newByName.value(a.name);
        int chosen = -1;
        double bestSize = -1.0;
        for (int j : cands) {
            if (newUsed[j])
                continue;
            const FunctionFeature &b = newInv.functions[j];
            const double minS = static_cast<double>(std::min(a.size, b.size));
            const double maxS = static_cast<double>(std::max<uint64_t>(1, std::max(a.size, b.size)));
            const double ratioSize = minS / maxS;
            if (chosen < 0 || ratioSize > bestSize) {
                chosen = j;
                bestSize = ratioSize;
            }
        }
        if (chosen >= 0) {
            oldUsed[i] = true;
            newUsed[chosen] = true;
            const FunctionFeature &b = newInv.functions[chosen];
            PairMetrics pm = computeMetrics(a, b);
            matches.append(makeMatch(FunctionMatchKind::PlausibleMatch, a, b, pm));
        }
    }
    // 4. Content-based plausible/ambiguous matching for remaining functions (renamed or stripped).
    QHash<QString, QVector<int>> newByMnemonic;
    for (int j = 0; j < nNew; ++j) {
        if (newUsed[j] || !newInv.functions[j].disassembled)
            continue;
        QSet<QString> seen;
        for (const QString &mn : newInv.functions[j].mnemonics) {
            if (seen.size() >= 96)
                break;
            if (seen.contains(mn))
                continue;
            seen.insert(mn);
            newByMnemonic[mn].append(j);
        }
    }
    for (int i = 0; i < nOld; ++i) {
        token.throwIfCancelled();
        if (oldUsed[i] || !oldInv.functions[i].disassembled)
            continue;
        const FunctionFeature &a = oldInv.functions[i];
        QHash<int, int> overlap;
        QSet<QString> seen;
        for (const QString &mn : a.mnemonics) {
            if (seen.size() >= 96)
                break;
            if (seen.contains(mn))
                continue;
            seen.insert(mn);
            const QVector<int> postings = newByMnemonic.value(mn);
            if (postings.size() > 128)
                continue; // common instruction; not discriminative
            for (int j : postings) {
                if (!newUsed[j])
                    overlap[j] += 1;
            }
        }
        struct Candidate {
            int index = -1;
            PairMetrics m;
        };
        QVector<Candidate> candidates;
        QVector<QPair<int, int>> pre;
        for (auto it = overlap.constBegin(); it != overlap.constEnd(); ++it)
            pre.append({it.key(), it.value()});
        std::sort(pre.begin(), pre.end(), [](const QPair<int, int> &x, const QPair<int, int> &y) {
            if (x.second != y.second)
                return x.second > y.second;
            return x.first < y.first;
        });
        if (pre.size() > 12)
            pre.resize(12);
        for (const auto &pr : pre) {
            const FunctionFeature &b = newInv.functions[pr.first];
            const uint64_t minS = std::min(a.size, b.size);
            const uint64_t maxS = std::max(a.size, b.size);
            const double sr = maxS > 0 ? static_cast<double>(minS) / static_cast<double>(maxS) : 0.0;
            if (sr < 0.40)
                continue;
            PairMetrics pm = computeMetrics(a, b);
            if (!plausibleMetrics(a, b, pm))
                continue;
            candidates.append({pr.first, pm});
        }
        if (candidates.isEmpty())
            continue;
        std::sort(candidates.begin(), candidates.end(), [](const Candidate &x, const Candidate &y) {
            if (x.m.fullLcs != y.m.fullLcs)
                return x.m.fullLcs > y.m.fullLcs;
            if (x.m.mnemonicLcs != y.m.mnemonicLcs)
                return x.m.mnemonicLcs > y.m.mnemonicLcs;
            const int ex = x.m.sharedConstants + x.m.sharedStrings + x.m.sharedCallees;
            const int ey = y.m.sharedConstants + y.m.sharedStrings + y.m.sharedCallees;
            if (ex != ey)
                return ex > ey;
            return x.index < y.index;
        });
        auto sameStrength = [](const Candidate &x, const Candidate &y) {
            return x.m.fullLcs == y.m.fullLcs && x.m.mnemonicLcs == y.m.mnemonicLcs &&
                   x.m.sharedConstants == y.m.sharedConstants && x.m.sharedStrings == y.m.sharedStrings &&
                   x.m.sharedCallees == y.m.sharedCallees;
        };
        const int top = candidates.first().index;
        bool ambiguous = false;
        if (candidates.size() > 1 && sameStrength(candidates[0], candidates[1]))
            ambiguous = true;
        if (candidates.size() > options.maxAmbiguousCandidates && candidates[0].m.fullLcs <= 4)
            ambiguous = true;
        if (ambiguous) {
            FunctionMatch m = makeMatch(FunctionMatchKind::AmbiguousCandidate, a, newInv.functions[top], candidates[0].m);
            m.evidence.prepend(trFunc("Ambiguous: %1 candidate functions share equivalent evidence metrics (top candidate '%2').")
                                   .arg(candidates.size())
                                   .arg(newInv.functions[top].name.left(160)));
            matches.append(m);
            // Keep the new candidate available for stronger evidence from another old function.
            oldUsed[i] = true;
            continue;
        }
        oldUsed[i] = true;
        newUsed[top] = true;
        matches.append(makeMatch(FunctionMatchKind::PlausibleMatch, a, newInv.functions[top], candidates[0].m));
    }
    // 5. Remaining unmatched.
    for (int i = 0; i < nOld; ++i) {
        if (oldUsed[i])
            continue;
        const FunctionFeature &a = oldInv.functions[i];
        FunctionMatch m;
        m.kind = FunctionMatchKind::OnlyOld;
        m.classificationKey = functionMatchKindKey(m.kind);
        m.classificationLabel = functionMatchKindLabel(m.kind);
        m.oldName = a.name;
        m.oldEntry = a.entry;
        m.oldSize = a.size;
        m.oldInstructionCount = a.instructionCount;
        m.symbolIdentity = false;
        m.renamedFunction = false;
        m.limitation = trFunc("No matching function evidence was found in the new build; this does not prove the behavior was removed.");
        matches.append(m);
    }
    for (int j = 0; j < nNew; ++j) {
        if (newUsed[j])
            continue;
        const FunctionFeature &b = newInv.functions[j];
        FunctionMatch m;
        m.kind = FunctionMatchKind::OnlyNew;
        m.classificationKey = functionMatchKindKey(m.kind);
        m.classificationLabel = functionMatchKindLabel(m.kind);
        m.newName = b.name;
        m.newEntry = b.entry;
        m.newSize = b.size;
        m.newInstructionCount = b.instructionCount;
        m.limitation = trFunc("No matching function evidence was found in the old build; this does not prove the behavior was added.");
        matches.append(m);
    }
    std::sort(matches.begin(), matches.end(), [](const FunctionMatch &x, const FunctionMatch &y) {
        const auto rank = [](FunctionMatchKind k) {
            switch (k) {
            case FunctionMatchKind::ExactContent: return 0;
            case FunctionMatchKind::ExactNormalizedContent: return 1;
            case FunctionMatchKind::PlausibleMatch: return 2;
            case FunctionMatchKind::AmbiguousCandidate: return 3;
            case FunctionMatchKind::OnlyOld: return 4;
            case FunctionMatchKind::OnlyNew: return 5;
            }
            return 6;
        };
        const int rx = rank(x.kind);
        const int ry = rank(y.kind);
        if (rx != ry)
            return rx < ry;
        if (x.oldName != y.oldName)
            return x.oldName < y.oldName;
        return x.newName < y.newName;
    });
    for (FunctionMatch &m : matches) {
        if (m.kind == FunctionMatchKind::OnlyOld) {
            m.confidenceLabel = QStringLiteral("unmatched");
            ++result.unmatchedOld;
        } else if (m.kind == FunctionMatchKind::OnlyNew) {
            m.confidenceLabel = QStringLiteral("unmatched");
            ++result.unmatchedNew;
        }
        switch (m.kind) {
        case FunctionMatchKind::ExactContent: ++result.exactContentMatches; break;
        case FunctionMatchKind::ExactNormalizedContent: ++result.exactNormalizedMatches; break;
        case FunctionMatchKind::PlausibleMatch: ++result.plausibleMatches; break;
        case FunctionMatchKind::AmbiguousCandidate: ++result.ambiguousCandidates; break;
        case FunctionMatchKind::OnlyOld: ++result.onlyOld; break;
        case FunctionMatchKind::OnlyNew: ++result.onlyNew; break;
        }
    }
    result.entries = matches;
    result.ok = true;
    return result;
}

FunctionCompareResult compareFunctionsFromGhidra(const GhidraAnalysisResult &oldAnalysis, const GhidraAnalysisResult &newAnalysis,
                                                 const FunctionCompareOptions &options, const CancellationToken &token)
{
    FunctionCompareResult result;
    result.oldFormat = oldAnalysis.executableFormat;
    result.newFormat = newAnalysis.executableFormat;
    result.oldArchitecture = oldAnalysis.architecture;
    result.newArchitecture = newAnalysis.architecture;
    result.oldSha256 = oldAnalysis.payloadSha256;
    result.newSha256 = newAnalysis.payloadSha256;
    result.oldAnalysisAvailable = oldAnalysis.ok;
    result.newAnalysisAvailable = newAnalysis.ok;
    result.limitation = trFunc("Ghidra-derived function comparison uses exported function names, instruction listings, block metadata and call references; pseudocode is not executed or semantically proven.");
    if (!oldAnalysis.ok || !newAnalysis.ok) {
        result.incomparable = true;
        result.incomparableReason = QStringLiteral("analysis_unavailable");
        result.error = trFunc("Both Ghidra analyses must be valid before function comparison.");
        return result;
    }
    const FunctionInventory oldInv = inventoryFromGhidra(oldAnalysis, options);
    const FunctionInventory newInv = inventoryFromGhidra(newAnalysis, options);
    result.oldFunctionCount = static_cast<int>(oldInv.functions.size());
    result.newFunctionCount = static_cast<int>(newInv.functions.size());
    result.sameArchitecture = oldInv.architecture == newInv.architecture && oldInv.formatKey == newInv.formatKey;
    if (!result.sameArchitecture) {
        result.incomparable = true;
        result.incomparableReason = QStringLiteral("architecture_or_format_boundary");
        result.error = trFunc("Function-level comparison refused for different architectures (%1 vs %2).").arg(oldInv.architecture, newInv.architecture);
        return result;
    }
    result.instructionComparisonPerformed = !oldInv.functions.isEmpty() && !newInv.functions.isEmpty();
    const int nOld = static_cast<int>(oldInv.functions.size());
    const int nNew = static_cast<int>(newInv.functions.size());
    QVector<bool> oldUsed(nOld, false);
    QVector<bool> newUsed(nNew, false);
    QVector<FunctionMatch> matches;
    QHash<QString, QVector<int>> newByRaw;
    QHash<QString, QVector<int>> newByNorm;
    QHash<QString, QVector<int>> newByName;
    for (int j = 0; j < nNew; ++j) {
        const FunctionFeature &b = newInv.functions[j];
        if (!b.rawSha256.isEmpty())
            newByRaw[b.rawSha256].append(j);
        if (!b.normalizedHash.isEmpty())
            newByNorm[b.normalizedHash].append(j);
        if (!b.name.isEmpty())
            newByName[b.name].append(j);
    }
    for (int i = 0; i < nOld; ++i) {
        const FunctionFeature &a = oldInv.functions[i];
        int chosen = -1;
        FunctionMatchKind kind = FunctionMatchKind::OnlyOld;
        if (!a.rawSha256.isEmpty()) {
            for (int j : newByRaw.value(a.rawSha256)) {
                if (!newUsed[j] && newInv.functions[j].size == a.size) {
                    chosen = j;
                    kind = FunctionMatchKind::ExactContent;
                    break;
                }
            }
        }
        if (chosen < 0 && !a.normalizedHash.isEmpty()) {
            for (int j : newByNorm.value(a.normalizedHash)) {
                if (!newUsed[j]) {
                    chosen = j;
                    kind = FunctionMatchKind::ExactNormalizedContent;
                    break;
                }
            }
        }
        if (chosen < 0) {
            for (int j : newByName.value(a.name)) {
                if (!newUsed[j]) {
                    chosen = j;
                    kind = FunctionMatchKind::PlausibleMatch;
                    break;
                }
            }
        }
        if (chosen >= 0) {
            oldUsed[i] = true;
            newUsed[chosen] = true;
            PairMetrics pm = computeMetrics(a, newInv.functions[chosen]);
            matches.append(makeMatch(kind, a, newInv.functions[chosen], pm));
        }
    }
    for (int i = 0; i < nOld; ++i) {
        if (oldUsed[i])
            continue;
        FunctionMatch m;
        m.kind = FunctionMatchKind::OnlyOld;
        m.classificationKey = functionMatchKindKey(m.kind);
        m.classificationLabel = functionMatchKindLabel(m.kind);
        m.oldName = oldInv.functions[i].name;
        m.oldEntry = oldInv.functions[i].entry;
        m.oldSize = oldInv.functions[i].size;
        matches.append(m);
    }
    for (int j = 0; j < nNew; ++j) {
        if (newUsed[j])
            continue;
        FunctionMatch m;
        m.kind = FunctionMatchKind::OnlyNew;
        m.classificationKey = functionMatchKindKey(m.kind);
        m.classificationLabel = functionMatchKindLabel(m.kind);
        m.newName = newInv.functions[j].name;
        m.newEntry = newInv.functions[j].entry;
        m.newSize = newInv.functions[j].size;
        matches.append(m);
    }
    for (FunctionMatch &m : matches) {
        if (m.kind == FunctionMatchKind::OnlyOld) {
            m.confidenceLabel = QStringLiteral("unmatched");
            ++result.unmatchedOld;
        } else if (m.kind == FunctionMatchKind::OnlyNew) {
            m.confidenceLabel = QStringLiteral("unmatched");
            ++result.unmatchedNew;
        }
        switch (m.kind) {
        case FunctionMatchKind::ExactContent: ++result.exactContentMatches; break;
        case FunctionMatchKind::ExactNormalizedContent: ++result.exactNormalizedMatches; break;
        case FunctionMatchKind::PlausibleMatch: ++result.plausibleMatches; break;
        case FunctionMatchKind::AmbiguousCandidate: ++result.ambiguousCandidates; break;
        case FunctionMatchKind::OnlyOld: ++result.onlyOld; break;
        case FunctionMatchKind::OnlyNew: ++result.onlyNew; break;
        }
    }
    result.entries = matches;
    result.ok = true;
    return result;
}

QJsonObject functionInventoryToJson(const FunctionInventory &inv)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), inv.ok);
    o.insert(QStringLiteral("error"), inv.error);
    o.insert(QStringLiteral("formatKey"), inv.formatKey);
    o.insert(QStringLiteral("formatLabel"), inv.formatLabel);
    o.insert(QStringLiteral("architecture"), inv.architecture);
    o.insert(QStringLiteral("endianness"), inv.endianness);
    o.insert(QStringLiteral("bits"), inv.bits);
    o.insert(QStringLiteral("rawSha256"), inv.rawSha256);
    o.insert(QStringLiteral("symbolsAvailable"), inv.symbolsAvailable);
    o.insert(QStringLiteral("stripped"), inv.stripped);
    o.insert(QStringLiteral("importedFunctions"), QJsonArray::fromStringList(inv.importedFunctions.mid(0, 1024)));
    o.insert(QStringLiteral("exportedFunctions"), QJsonArray::fromStringList(inv.exportedFunctions.mid(0, 1024)));
    o.insert(QStringLiteral("functionCount"), static_cast<int>(inv.functions.size()));
    o.insert(QStringLiteral("truncated"), inv.truncated);
    o.insert(QStringLiteral("analysisAvailable"), inv.analysisAvailable);
    o.insert(QStringLiteral("analysisOrigin"), inv.analysisOrigin);
    o.insert(QStringLiteral("featureSchema"), inv.featureSchema);
    o.insert(QStringLiteral("featureAlgorithm"), inv.featureAlgorithm);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(inv.warnings));
    QJsonArray arr;
    for (const FunctionFeature &f : inv.functions) {
        QJsonObject fo;
        fo.insert(QStringLiteral("name"), f.name);
        fo.insert(QStringLiteral("aliases"), QJsonArray::fromStringList(f.aliases));
        fo.insert(QStringLiteral("entry"), QStringLiteral("0x%1").arg(f.entry, 0, 16));
        fo.insert(QStringLiteral("size"), static_cast<double>(f.size));
        fo.insert(QStringLiteral("sizeInferred"), f.sizeInferred);
        fo.insert(QStringLiteral("exported"), f.exported);
        fo.insert(QStringLiteral("rawSha256"), f.rawSha256);
        fo.insert(QStringLiteral("normalizedHash"), f.normalizedHash);
        fo.insert(QStringLiteral("structureHash"), f.structureHash);
        fo.insert(QStringLiteral("instructionCount"), f.instructionCount);
        fo.insert(QStringLiteral("basicBlockCountEstimate"), f.basicBlockCount);
        fo.insert(QStringLiteral("constants"), QJsonArray::fromStringList(f.constants.mid(0, 64)));
        fo.insert(QStringLiteral("referencedStrings"), QJsonArray::fromStringList(f.referencedStrings.mid(0, 32)));
        fo.insert(QStringLiteral("callees"), QJsonArray::fromStringList(f.callees.mid(0, 64)));
        fo.insert(QStringLiteral("callers"), QJsonArray::fromStringList(f.callers.mid(0, 32)));
        fo.insert(QStringLiteral("disassembled"), f.disassembled);
        fo.insert(QStringLiteral("analysisOrigin"), f.analysisOrigin);
        fo.insert(QStringLiteral("featureSchema"), f.featureSchema);
        fo.insert(QStringLiteral("disassemblyError"), f.disassemblyError);
        fo.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(f.warnings));
        arr.append(fo);
    }
    o.insert(QStringLiteral("functions"), arr);
    return o;
}

QJsonObject functionCompareToJson(const FunctionCompareResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.function-compare.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("oldFormat"), r.oldFormat);
    o.insert(QStringLiteral("newFormat"), r.newFormat);
    o.insert(QStringLiteral("oldArchitecture"), r.oldArchitecture);
    o.insert(QStringLiteral("newArchitecture"), r.newArchitecture);
    o.insert(QStringLiteral("sameArchitecture"), r.sameArchitecture);
    o.insert(QStringLiteral("instructionComparisonPerformed"), r.instructionComparisonPerformed);
    o.insert(QStringLiteral("oldSha256"), r.oldSha256);
    o.insert(QStringLiteral("newSha256"), r.newSha256);
    o.insert(QStringLiteral("oldFunctionCount"), r.oldFunctionCount);
    o.insert(QStringLiteral("newFunctionCount"), r.newFunctionCount);
    o.insert(QStringLiteral("exactContentMatches"), r.exactContentMatches);
    o.insert(QStringLiteral("exactNormalizedMatches"), r.exactNormalizedMatches);
    o.insert(QStringLiteral("plausibleMatches"), r.plausibleMatches);
    o.insert(QStringLiteral("ambiguousCandidates"), r.ambiguousCandidates);
    o.insert(QStringLiteral("onlyOld"), r.onlyOld);
    o.insert(QStringLiteral("onlyNew"), r.onlyNew);
    o.insert(QStringLiteral("unmatchedOld"), r.unmatchedOld);
    o.insert(QStringLiteral("unmatchedNew"), r.unmatchedNew);
    o.insert(QStringLiteral("oldAnalysisAvailable"), r.oldAnalysisAvailable);
    o.insert(QStringLiteral("newAnalysisAvailable"), r.newAnalysisAvailable);
    o.insert(QStringLiteral("incomparable"), r.incomparable);
    o.insert(QStringLiteral("incomparableReason"), r.incomparableReason);
    o.insert(QStringLiteral("featureSchema"), r.featureSchema);
    o.insert(QStringLiteral("featureAlgorithm"), r.featureAlgorithm);
    o.insert(QStringLiteral("correspondenceAlgorithm"), r.correspondenceAlgorithm);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("limitation"), r.limitation);
    QJsonArray arr;
    for (const FunctionMatch &m : r.entries) {
        QJsonObject mo;
        mo.insert(QStringLiteral("kind"), functionMatchKindKey(m.kind));
        mo.insert(QStringLiteral("kindLabel"), functionMatchKindLabel(m.kind));
        mo.insert(QStringLiteral("classification"), m.classificationKey);
        mo.insert(QStringLiteral("classificationLabel"), m.classificationLabel);
        mo.insert(QStringLiteral("oldName"), m.oldName);
        mo.insert(QStringLiteral("newName"), m.newName);
        mo.insert(QStringLiteral("oldEntry"), QStringLiteral("0x%1").arg(m.oldEntry, 0, 16));
        mo.insert(QStringLiteral("newEntry"), QStringLiteral("0x%1").arg(m.newEntry, 0, 16));
        mo.insert(QStringLiteral("oldSize"), static_cast<double>(m.oldSize));
        mo.insert(QStringLiteral("newSize"), static_cast<double>(m.newSize));
        mo.insert(QStringLiteral("symbolIdentity"), m.symbolIdentity);
        mo.insert(QStringLiteral("renamedFunction"), m.renamedFunction);
        mo.insert(QStringLiteral("instructionContentChanged"), m.instructionContentChanged);
        mo.insert(QStringLiteral("oldInstructionCount"), m.oldInstructionCount);
        mo.insert(QStringLiteral("newInstructionCount"), m.newInstructionCount);
        mo.insert(QStringLiteral("matchedInstructionCount"), m.matchedInstructionCount);
        mo.insert(QStringLiteral("mnemonicLcs"), m.mnemonicLcs);
        mo.insert(QStringLiteral("sharedConstants"), m.sharedConstants);
        mo.insert(QStringLiteral("sharedStrings"), m.sharedStrings);
        mo.insert(QStringLiteral("sharedCallees"), m.sharedCallees);
        mo.insert(QStringLiteral("similarity"), m.similarity);
        mo.insert(QStringLiteral("similarityBasis"), m.similarityBasis);
        mo.insert(QStringLiteral("confidenceLabel"), m.confidenceLabel);
        mo.insert(QStringLiteral("callRelationshipsChanged"), m.callRelationshipsChanged);
        mo.insert(QStringLiteral("basicBlocksChanged"), m.basicBlocksChanged);
        mo.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(m.evidence));
        mo.insert(QStringLiteral("limitation"), m.limitation);
        mo.insert(QStringLiteral("oldNormalizedExcerpt"), m.oldNormalizedExcerpt);
        mo.insert(QStringLiteral("newNormalizedExcerpt"), m.newNormalizedExcerpt);
        arr.append(mo);
    }
    o.insert(QStringLiteral("entries"), arr);
    return o;
}

namespace {

QString fnMdEscape(const QString &text)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(600);
}

} // namespace

QByteArray renderFunctionCompareMarkdown(const FunctionCompareResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope function correspondence report\n\n");
    out += QStringLiteral("- Schema: `firmwarescope.function-compare.v1`; algorithm: `%1`; feature schema: `%2`\n- Old: `%3` %4 `%5`\n- New: `%6` %7 `%8`\n- Tool: FirmwareScope\n\n").arg(r.correspondenceAlgorithm).arg(r.featureSchema).arg(r.oldSha256).arg(fnMdEscape(r.oldFormat)).arg(fnMdEscape(r.oldArchitecture)).arg(r.newSha256).arg(fnMdEscape(r.newFormat)).arg(fnMdEscape(r.newArchitecture));
    if (!r.ok) {
        out += QStringLiteral("Comparison unavailable/incomparable: %1\n\n").arg(r.error);
    } else {
        out += QStringLiteral("- Functions: %1 old, %2 new\n- Exact content: %3; exact normalized: %4; plausible: %5; ambiguous: %6; unmatched old: %7; unmatched new: %8\n\n").arg(r.oldFunctionCount).arg(r.newFunctionCount).arg(r.exactContentMatches).arg(r.exactNormalizedMatches).arg(r.plausibleMatches).arg(r.ambiguousCandidates).arg(r.unmatchedOld).arg(r.unmatchedNew);
    }
    if (!r.warnings.isEmpty()) {
        out += QStringLiteral("## Warnings\n\n");
        for (const QString &w : r.warnings.mid(0, 64))
            out += QStringLiteral("- %1\n").arg(fnMdEscape(w));
        out += QLatin1Char('\n');
    }
    if (!r.entries.isEmpty()) {
        out += QStringLiteral("## Correspondence entries\n\n| Kind | Old function | New function | Similarity | Confidence | Evidence |\n| --- | --- | --- | --- | --- | --- |\n");
        for (const FunctionMatch &m : r.entries.mid(0, 2000)) {
            out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 |\n")
                       .arg(fnMdEscape(functionMatchKindKey(m.kind)))
                       .arg(fnMdEscape(m.oldName))
                       .arg(fnMdEscape(m.newName))
                       .arg(QString::number(m.similarity, 'f', 3))
                       .arg(fnMdEscape(m.confidenceLabel))
                       .arg(fnMdEscape(m.evidence.join(QStringLiteral("; "))));
        }
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Limitations\n\n%1\n").arg(r.limitation);
    return out.toUtf8();
}

} // namespace fs
