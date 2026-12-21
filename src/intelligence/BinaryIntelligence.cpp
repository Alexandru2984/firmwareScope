#include "intelligence/BinaryIntelligence.h"

#include "core/Hash.h"
#include "executables/Executable.h"

#include <QCoreApplication>
#include <QHash>
#include <QSet>

#include <algorithm>
#include <cmath>
#include <QSharedPointer>

namespace fs {
namespace {

QString trIntelBin(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

FirmwareHardeningIndicator indicator(const QString &id, const QString &label, const QString &status,
                                     const QString &confidence, const QString &detail, const QString &evidence,
                                     uint64_t offset = 0)
{
    FirmwareHardeningIndicator h;
    h.id = id;
    h.label = label;
    h.status = status;
    h.confidence = confidence;
    h.detail = detail.left(512);
    h.evidence = evidence.left(256);
    h.offset = offset;
    return h;
}

void addOnce(QStringList &list, const QString &value, int maxItems = 64)
{
    if (list.size() < maxItems && !value.isEmpty() && !list.contains(value))
        list.append(value);
}

QString elfSectionFlagsText(uint64_t flags)
{
    QStringList parts;
    if ((flags & 0x1) != 0)
        parts << QStringLiteral("WRITE");
    if ((flags & 0x2) != 0)
        parts << QStringLiteral("ALLOC");
    if ((flags & 0x4) != 0)
        parts << QStringLiteral("EXEC");
    if (parts.isEmpty())
        parts << QStringLiteral("NONE");
    return parts.join(QLatin1Char('|'));
}

QStringList uniqueStrings(const QStringList &values, int maxItems)
{
    QStringList out;
    QSet<QString> seen;
    for (const QString &v : values) {
        if (out.size() >= maxItems)
            break;
        if (v.trimmed().isEmpty() || seen.contains(v))
            continue;
        seen.insert(v);
        out.append(v);
    }
    return out;
}

void sampleEntropy(const QByteArray &payload, uint64_t offset, uint64_t length, uint64_t maxSample,
                   double &entropyOut, uint64_t &sampledOut)
{
    entropyOut = 0.0;
    sampledOut = 0;
    if (length == 0 || offset >= static_cast<uint64_t>(payload.size()) || maxSample == 0)
        return;
    const uint64_t available = std::min<uint64_t>(length, static_cast<uint64_t>(payload.size()) - offset);
    const uint64_t sample = std::min<uint64_t>(available, maxSample);
    if (sample == 0)
        return;
    quint64 counts[256] = {};
    const auto *bytes = reinterpret_cast<const uint8_t *>(payload.constData()) + offset;
    for (uint64_t i = 0; i < sample; ++i) {
        const uint64_t idx = sample == available ? i : (i * available) / sample;
        ++counts[bytes[idx]];
    }
    double h = 0.0;
    const double total = static_cast<double>(sample);
    for (int i = 0; i < 256; ++i) {
        if (counts[i] == 0)
            continue;
        const double p = static_cast<double>(counts[i]) / total;
        h -= p * std::log2(p);
    }
    entropyOut = h;
    sampledOut = sample;
}

bool hasLegacyImport(const QString &sym)
{
    return sym == QStringLiteral("__stack_chk_fail") || sym == QStringLiteral("__stack_chk_guard");
}

} // namespace

FirmwareBinaryRecord inspectFirmwareBinaryPayload(int nodeIndex, const QString &path, const QByteArray &payload,
                                                  const QString &sha256, const QString &provenance,
                                                  uint64_t sectionHashBudget, const CancellationToken &token)
{
    FirmwareBinaryRecord rec;
    rec.nodeIndex = nodeIndex;
    rec.path = path;
    rec.sha256 = sha256;
    rec.size = static_cast<uint64_t>(payload.size());
    rec.provenance = provenance;
    token.throwIfCancelled();
    const Bytes bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size()));
    const ExecutableInfo info = inspectExecutable(bytes, token);
    if (!info.valid) {
        rec.warnings.append(trIntelBin("Executable payload could not be parsed as PE/TE/ELF."));
        return rec;
    }
    rec.format = info.format;
    rec.formatKey = info.formatKey;
    sampleEntropy(payload, 0, static_cast<uint64_t>(payload.size()), 65536ULL, rec.fileEntropy, rec.fileEntropySampledBytes);
    rec.fileEntropyComputed = rec.fileEntropySampledBytes > 0;
    if (payload.size() >= 4) {
        rec.magicHex = QString::fromLatin1(payload.left(4).toHex());
    }
    // Bounded embedded ASCII string candidates for traceable binary evidence (not proof of use).
    {
        QByteArray run;
        QSet<QString> seen;
        const qsizetype scanLimit = std::min<qsizetype>(payload.size(), 8 * 1024 * 1024);
        for (qsizetype i = 0; i <= scanLimit && rec.embeddedStrings.size() < 64; ++i) {
            const unsigned char c = i < scanLimit ? static_cast<unsigned char>(payload.at(i)) : 0;
            if (c >= 0x20 && c < 0x7f && run.size() < 128) {
                run.append(static_cast<char>(c));
            } else {
                if (run.size() >= 4) {
                    const QString s = QString::fromLatin1(run);
                    if (!seen.contains(s)) {
                        seen.insert(s);
                        rec.embeddedStrings.append(s.left(160));
                    }
                }
                run.clear();
            }
        }
    }
    rec.architecture = info.arch;
    rec.archKey = info.archKey;
    rec.endianness = info.endianness;
    rec.bits = info.bits;
    rec.entryPoint = info.entryPoint;
    rec.entryPointValid = info.entryPoint > 0 || info.entryPointFileOffset().has_value();
    if (const auto off = info.entryPointFileOffset()) {
        rec.entryPointOffset = *off;
        rec.hasEntryPointOffset = true;
    }
    rec.subsystem = info.subsystem;
    rec.dllCharacteristics = info.dllCharacteristics;
    rec.peTimestamp = info.timeDateStamp;
    rec.hasCertificateTable = info.hasCertificateTable;
    rec.relocationCount = info.relocationCount;
    rec.warnings = info.warnings;
    rec.truncated = info.truncated;
    rec.path = path;

    const bool isElf = info.formatKey == QStringLiteral("elf64") || info.formatKey == QStringLiteral("elf32");
    if (isElf) {
        const ElfMetadata meta = parseElfMetadata(bytes, token);
        if (meta.ok) {
            rec.architecture = meta.arch.isEmpty() ? rec.architecture : meta.arch;
            rec.endianness = meta.endianness;
            rec.bits = meta.bits;
            rec.isPie = meta.pie;
            rec.isDynamic = meta.hasInterpreter || !meta.needed.isEmpty() || meta.dynamicSymbolCount > 0;
            rec.isSharedLibrary = meta.sharedObject;
            rec.isRelocatable = meta.relocatable;
            rec.strippedForSymbols = meta.strippedForSymbols;
            rec.hasInterpreter = meta.hasInterpreter;
            rec.interpreter = meta.interpreter;
            rec.soname = meta.soname;
            rec.buildId = meta.buildId;
            rec.compilerComment = meta.compilerComment;
            rec.neededLibraries = uniqueStrings(meta.needed, 512);
            rec.rpath = uniqueStrings(meta.rpath + meta.runpath, 64);
            rec.importedSymbols = uniqueStrings(meta.importedSymbols, 2048);
            rec.exportedSymbols = uniqueStrings(meta.exportedSymbols, 2048);
            rec.importedSymbolCount = static_cast<int>(std::min<uint64_t>(static_cast<uint64_t>(meta.importedSymbols.size()), 100000));
            rec.exportedSymbolCount = static_cast<int>(std::min<uint64_t>(static_cast<uint64_t>(meta.exportedSymbols.size()), 100000));

            for (const ElfSectionSummary &s : meta.sections) {
                if (rec.sections.size() >= 512)
                    break;
                FirmwareSectionRecord out;
                out.name = s.name.left(160);
                out.virtualAddress = s.address;
                out.virtualSize = s.size;
                out.rawOffset = s.offset;
                out.rawSize = s.size;
                out.flags = s.flags;
                out.flagsText = elfSectionFlagsText(s.flags);
                out.executable = s.executable;
                out.writable = s.writable;
                out.readable = s.allocated;
                out.sha256 = s.sha256;
                sampleEntropy(payload, s.offset, s.size, 32768ULL, out.entropy, out.entropySampledBytes);
                out.entropyComputed = out.entropySampledBytes > 0;
                rec.sections.append(std::move(out));
            }
            for (const ElfSegmentSummary &s : meta.segments) {
                if (rec.segments.size() >= 256)
                    break;
                FirmwareSegmentRecord out;
                out.type = s.type;
                out.flags = s.flags;
                out.offset = s.offset;
                out.virtualAddress = s.virtualAddress;
                out.fileSize = s.fileSize;
                out.memorySize = s.fileSize;
                out.readable = (s.flags & 4u) != 0;
                out.writable = (s.flags & 2u) != 0;
                out.executable = (s.flags & 1u) != 0;
                rec.segments.append(out);
            }

            // ELF hardening and risk indicators (static header/segment/symbol metadata only).
            bool gnuStackSeen = false;
            uint64_t gnuStackOff = 0;
            uint32_t gnuStackFlags = 0;
            bool relroSeen = false;
            uint64_t relroOff = 0;
            bool wxSeg = false;
            uint64_t wxSegOff = 0;
            for (const ElfSegmentSummary &seg : meta.segments) {
                if (seg.type == 0x6474e551u) {
                    gnuStackSeen = true;
                    gnuStackFlags = seg.flags;
                    gnuStackOff = seg.offset;
                }
                if (seg.type == 0x6474e552u) {
                    relroSeen = true;
                    relroOff = seg.offset;
                }
                if ((seg.flags & 2u) != 0 && (seg.flags & 1u) != 0) {
                    wxSeg = true;
                    wxSegOff = seg.offset;
                }
            }
            if (gnuStackSeen) {
                const bool execStack = (gnuStackFlags & 1u) != 0;
                rec.hardening.append(indicator(QStringLiteral("nx"), trIntelBin("Non-executable stack (NX)"),
                                               execStack ? QStringLiteral("absent") : QStringLiteral("present"),
                                               QStringLiteral("confirmed"),
                                               execStack ? trIntelBin("PT_GNU_STACK segment requests an executable stack (PF_X set).")
                                                         : trIntelBin("PT_GNU_STACK segment is present without execute permission."),
                                               trIntelBin("ELF program header PT_GNU_STACK"), gnuStackOff));
            } else {
                rec.hardening.append(indicator(QStringLiteral("nx"), trIntelBin("Non-executable stack (NX)"), QStringLiteral("unknown"),
                                               QStringLiteral("heuristic"),
                                               trIntelBin("No PT_GNU_STACK program header was observed; stack executability defaults depend on architecture and toolchain and are not inferred."),
                                               trIntelBin("ELF program-header table")));
            }
            if (meta.sharedObject || meta.relocatable) {
                rec.hardening.append(indicator(QStringLiteral("pie"), trIntelBin("Position-independent executable (PIE)"), QStringLiteral("not_applicable"),
                                               QStringLiteral("confirmed"),
                                               meta.relocatable ? trIntelBin("Relocatable object (ET_REL); PIE does not apply.") : trIntelBin("Shared object (ET_DYN); PIE executable classification does not apply."),
                                               trIntelBin("ELF header e_type")));
            } else {
                rec.hardening.append(indicator(QStringLiteral("pie"), trIntelBin("Position-independent executable (PIE)"), meta.pie ? QStringLiteral("present") : QStringLiteral("absent"),
                                               QStringLiteral("probable"),
                                               meta.pie ? trIntelBin("ELF type is ET_DYN for an executable-like image; PIE is probable and should be confirmed with toolchain/build metadata.")
                                                        : trIntelBin("ELF type is ET_EXEC (fixed load address); PIE is absent."),
                                               trIntelBin("ELF header e_type")));
            }
            if (meta.relocatable) {
                rec.hardening.append(indicator(QStringLiteral("relro"), trIntelBin("Relocation read-only (RELRO)"), QStringLiteral("not_applicable"),
                                               QStringLiteral("confirmed"), trIntelBin("Relocatable object (ET_REL); RELRO program headers do not apply."),
                                               trIntelBin("ELF program-header table")));
            } else if (!meta.segments.isEmpty()) {
                rec.hardening.append(indicator(QStringLiteral("relro"), trIntelBin("Relocation read-only (RELRO)"),
                                               relroSeen ? QStringLiteral("present") : QStringLiteral("absent"), QStringLiteral("confirmed"),
                                               relroSeen ? trIntelBin("PT_GNU_RELRO segment present; eager/lazy binding (BIND_NOW) was not separately confirmed from dynamic tags.")
                                                         : trIntelBin("No PT_GNU_RELRO program header was observed."),
                                               trIntelBin("ELF program-header table"), relroOff));
            } else {
                rec.hardening.append(indicator(QStringLiteral("relro"), trIntelBin("Relocation read-only (RELRO)"), QStringLiteral("unknown"),
                                               QStringLiteral("heuristic"), trIntelBin("Program-header table is unavailable or empty; RELRO status unknown."),
                                               trIntelBin("ELF program-header table")));
            }
            const bool hasCanary = std::any_of(rec.importedSymbols.cbegin(), rec.importedSymbols.cend(), hasLegacyImport);
            const bool symbolsKnown = !rec.importedSymbols.isEmpty() || meta.dynamicSymbolCount > 0;
            if (hasCanary) {
                rec.hardening.append(indicator(QStringLiteral("canary"), trIntelBin("Stack protector (canary)"), QStringLiteral("present"),
                                               QStringLiteral("probable"), trIntelBin("Imported symbol __stack_chk_fail/__stack_chk_guard observed; actual per-function coverage not verified."),
                                               trIntelBin("ELF symbol table/dynamic symbols")));
            } else if (symbolsKnown) {
                rec.hardening.append(indicator(QStringLiteral("canary"), trIntelBin("Stack protector (canary)"), QStringLiteral("absent"),
                                               QStringLiteral("probable"), trIntelBin("No stack-check import symbol observed in available symbols; per-function compilation flags are not verified."),
                                               trIntelBin("ELF symbol table/dynamic symbols")));
            } else {
                rec.hardening.append(indicator(QStringLiteral("canary"), trIntelBin("Stack protector (canary)"), QStringLiteral("unknown"),
                                               QStringLiteral("heuristic"), trIntelBin("No dynamic symbols observed (stripped/static image); stack protector presence cannot be confirmed or excluded."),
                                               trIntelBin("ELF symbol table")));
            }
            bool fortify = false;
            for (const QString &sym : rec.importedSymbols) {
                if (sym.endsWith(QStringLiteral("_chk"))) {
                    fortify = true;
                    break;
                }
            }
            if (fortify) {
                rec.hardening.append(indicator(QStringLiteral("fortify"), trIntelBin("FORTIFY_SOURCE-style checked symbols"), QStringLiteral("present"),
                                               QStringLiteral("probable"), trIntelBin("One or more *_chk imported symbols observed; coverage across call sites is not verified."),
                                               trIntelBin("ELF symbol table/dynamic symbols")));
            } else if (symbolsKnown) {
                rec.hardening.append(indicator(QStringLiteral("fortify"), trIntelBin("FORTIFY_SOURCE-style checked symbols"), QStringLiteral("absent"),
                                               QStringLiteral("probable"), trIntelBin("No *_chk imported symbols observed in available symbols."),
                                               trIntelBin("ELF symbol table/dynamic symbols")));
            } else {
                rec.hardening.append(indicator(QStringLiteral("fortify"), trIntelBin("FORTIFY_SOURCE-style checked symbols"), QStringLiteral("unknown"),
                                               QStringLiteral("heuristic"), trIntelBin("Symbols unavailable; fortified libc wrapper usage not established."),
                                               trIntelBin("ELF symbol table")));
            }
            if (!rec.rpath.isEmpty()) {
                rec.hardening.append(indicator(QStringLiteral("rpath"), trIntelBin("RPATH/RUNPATH entries"), QStringLiteral("observation"),
                                               QStringLiteral("confirmed"), trIntelBin("DT_RPATH/DT_RUNPATH entries present: %1; search-path security depends on filesystem control.").arg(rec.rpath.join(QStringLiteral(", ")).left(240)),
                                               trIntelBin("ELF dynamic tags")));
            }
            if (wxSeg) {
                rec.hardening.append(indicator(QStringLiteral("wx_segment"), trIntelBin("Writable and executable segment"), QStringLiteral("present"),
                                               QStringLiteral("confirmed"), trIntelBin("ELF program headers include a segment with both PF_W and PF_X permissions."),
                                               trIntelBin("ELF program-header flags"), wxSegOff));
            }
            bool wxSec = false;
            uint64_t wxSecOff = 0;
            for (const FirmwareSectionRecord &sec : rec.sections) {
                if (sec.executable && sec.writable) {
                    wxSec = true;
                    wxSecOff = sec.rawOffset;
                    break;
                }
            }
            if (wxSec) {
                rec.hardening.append(indicator(QStringLiteral("wx_section"), trIntelBin("Writable and executable section"), QStringLiteral("present"),
                                               QStringLiteral("confirmed"), trIntelBin("ELF section headers include a section with both write and execute flags."),
                                               trIntelBin("ELF section-header flags"), wxSecOff));
            }
        } else {
            rec.warnings.append(trIntelBin("ELF metadata parser did not return a valid result; only generic executable metadata is available."));
        }
    } else {
        // PE32/PE32+/TE sections, segments and imports.
        for (const ExecutableSection &s : info.sections) {
            if (rec.sections.size() >= 512)
                break;
            FirmwareSectionRecord out;
            out.name = s.name.left(160);
            out.virtualAddress = s.virtualAddress;
            out.virtualSize = s.virtualSize;
            out.rawOffset = s.rawOffset;
            out.rawSize = s.rawSize;
            out.flags = s.characteristics;
            out.flagsText = s.characteristicsText.left(200);
            out.readable = s.readable;
            out.writable = s.writable;
            out.executable = s.executable;
            if (sectionHashBudget > 0 && s.rawSize > 0 && s.rawSize <= sectionHashBudget &&
                checkedRange(s.rawOffset, s.rawSize, static_cast<uint64_t>(payload.size()))) {
                out.sha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()) + s.rawOffset,
                                             static_cast<size_t>(s.rawSize)))
                                 .left(64);
                sectionHashBudget -= s.rawSize;
            }
            sampleEntropy(payload, s.rawOffset, s.rawSize, 32768ULL, out.entropy, out.entropySampledBytes);
            out.entropyComputed = out.entropySampledBytes > 0;
            rec.sections.append(std::move(out));
        }
        for (const ExecutableSegment &s : info.segments) {
            if (rec.segments.size() >= 256)
                break;
            FirmwareSegmentRecord out;
            out.type = s.type;
            out.flags = s.flags;
            out.offset = s.offset;
            out.virtualAddress = s.virtualAddress;
            out.fileSize = s.fileSize;
            out.memorySize = s.memorySize;
            out.readable = s.readable;
            out.writable = s.writable;
            out.executable = s.executable;
            rec.segments.append(out);
        }
        QStringList libs;
        QStringList imports;
        QSet<QString> seenImports;
        for (const ExecutableImport &imp : info.imports) {
            if (!imp.library.isEmpty())
                addOnce(libs, imp.library.left(240), 512);
            const QString sym = imp.name.left(240);
            if (!sym.isEmpty() && !seenImports.contains(sym)) {
                seenImports.insert(sym);
                if (imports.size() < 2048)
                    imports.append(sym);
            }
        }
        rec.neededLibraries = libs;
        rec.importedSymbols = imports;
        rec.importedSymbolCount = static_cast<int>(std::min<size_t>(info.imports.size(), 100000));
        for (const ExecutableExport &e : info.exports) {
            if (rec.exportedSymbols.size() >= 2048)
                break;
            if (!e.name.isEmpty())
                rec.exportedSymbols.append(e.name.left(240));
        }
        rec.exportedSymbolCount = static_cast<int>(std::min<size_t>(info.exports.size(), 100000));
        rec.isDynamic = !info.imports.empty();
        rec.isSharedLibrary = (info.coffCharacteristics & 0x2000u) != 0;
        rec.strippedForSymbols = (info.coffCharacteristics & 0x0008u) != 0;
        rec.isPie = false;
        rec.isRelocatable = false;
        const bool isTe = info.formatKey == QStringLiteral("te");
        if (isTe) {
            rec.hardening.append(indicator(QStringLiteral("nx"), trIntelBin("Non-executable stack (NX)"), QStringLiteral("not_applicable"),
                                           QStringLiteral("confirmed"), trIntelBin("UEFI TE headers do not carry PE DLL characteristics flags."),
                                           trIntelBin("TE header")));
            rec.hardening.append(indicator(QStringLiteral("aslr"), trIntelBin("Address space layout randomization (ASLR)"), QStringLiteral("not_applicable"),
                                           QStringLiteral("confirmed"), trIntelBin("UEFI TE headers do not carry PE DLL characteristics flags."),
                                           trIntelBin("TE header")));
        } else {
            const uint16_t dc = info.dllCharacteristics;
            rec.hardening.append(indicator(QStringLiteral("nx"), trIntelBin("Non-executable stack / DEP (NX)"),
                                           (dc & 0x0100u) != 0 ? QStringLiteral("present") : QStringLiteral("absent"), QStringLiteral("confirmed"),
                                           (dc & 0x0100u) != 0 ? trIntelBin("PE DLL characteristics flag NX_COMPAT (0x0100) is set.")
                                                               : trIntelBin("PE DLL characteristics flag NX_COMPAT (0x0100) is not set."),
                                           trIntelBin("PE optional header DLL characteristics")));
            rec.hardening.append(indicator(QStringLiteral("aslr"), trIntelBin("Address space layout randomization (ASLR)"),
                                           (dc & 0x0040u) != 0 ? QStringLiteral("present") : QStringLiteral("absent"), QStringLiteral("confirmed"),
                                           (dc & 0x0040u) != 0 ? trIntelBin("PE DLL characteristics flag DYNAMIC_BASE (0x0040) is set.")
                                                               : trIntelBin("PE DLL characteristics flag DYNAMIC_BASE (0x0040) is not set."),
                                           trIntelBin("PE optional header DLL characteristics")));
            rec.hardening.append(indicator(QStringLiteral("cfg"), trIntelBin("Control Flow Guard (CFG)"),
                                           (dc & 0x4000u) != 0 ? QStringLiteral("present") : QStringLiteral("absent"), QStringLiteral("confirmed"),
                                           (dc & 0x4000u) != 0 ? trIntelBin("PE DLL characteristics flag GUARD_CF (0x4000) is set.")
                                                               : trIntelBin("PE DLL characteristics flag GUARD_CF (0x4000) is not set."),
                                           trIntelBin("PE optional header DLL characteristics")));
            if (info.bits >= 64) {
                rec.hardening.append(indicator(QStringLiteral("high_entropy_va"), trIntelBin("High-entropy 64-bit address space (HIGH_ENTROPY_VA)"),
                                               (dc & 0x0020u) != 0 ? QStringLiteral("present") : QStringLiteral("absent"), QStringLiteral("confirmed"),
                                               (dc & 0x0020u) != 0 ? trIntelBin("PE DLL characteristics flag HIGH_ENTROPY_VA (0x0020) is set.")
                                                                   : trIntelBin("PE DLL characteristics flag HIGH_ENTROPY_VA (0x0020) is not set."),
                                               trIntelBin("PE optional header DLL characteristics")));
            } else {
                rec.hardening.append(indicator(QStringLiteral("high_entropy_va"), trIntelBin("High-entropy 64-bit address space (HIGH_ENTROPY_VA)"),
                                               QStringLiteral("not_applicable"), QStringLiteral("confirmed"),
                                               trIntelBin("32-bit PE image; HIGH_ENTROPY_VA applies to 64-bit images."),
                                               trIntelBin("PE optional header")));
            }
        }
        bool wxSec = false;
        uint64_t wxSecOff = 0;
        for (const FirmwareSectionRecord &sec : rec.sections) {
            if (sec.executable && sec.writable) {
                wxSec = true;
                wxSecOff = sec.rawOffset;
                break;
            }
        }
        if (wxSec) {
            rec.hardening.append(indicator(QStringLiteral("wx_section"), trIntelBin("Writable and executable section"), QStringLiteral("present"),
                                           QStringLiteral("confirmed"), trIntelBin("PE/TE sections include a section with both write and execute permissions."),
                                           trIntelBin("PE/TE section table"), wxSecOff));
        }
        bool wxSeg = false;
        uint64_t wxSegOff = 0;
        for (const FirmwareSegmentRecord &seg : rec.segments) {
            if (seg.executable && seg.writable) {
                wxSeg = true;
                wxSegOff = seg.offset;
                break;
            }
        }
        if (wxSeg) {
            rec.hardening.append(indicator(QStringLiteral("wx_segment"), trIntelBin("Writable and executable segment"), QStringLiteral("present"),
                                           QStringLiteral("confirmed"), trIntelBin("PE/TE segments include a segment with both write and execute permissions."),
                                           trIntelBin("PE/TE program headers"), wxSegOff));
        }
    }
    return rec;
}

BinaryInspectionResult buildFirmwareBinaryIntelligence(const EmbeddedImageResult &embedded, const EmbeddedAnalysisResult &analysis,
                                                       const BinaryInspectionOptions &options, const CancellationToken &token,
                                                       const ProgressFn &progress)
{
    BinaryInspectionResult out;
    out.limitations << trIntelBin("Binary inspection is static metadata parsing only; code semantics, control flow, reachability, exploitability and runtime use are not analyzed.");
    out.limitations << trIntelBin("Hardening indicators derive from header flags, segment/section permissions and available symbols; runtime loader/kernel enforcement is not verified.");
    out.limitations << trIntelBin("Stripped binaries and static images may lack symbol tables, so some indicators (for example canary/FORTIFY) remain unknown rather than absent.");
    out.limitations << trIntelBin("No disassembly, decompilation or execution is part of this ingestion pass; optional Ghidra/disassembly tooling remains separate and explicit.");
    out.limitations << trIntelBin("Identical executable payloads share one content-hash parse result with per-path provenance preserved; differential behavior is impossible for byte-identical content, but runtime context/use is not verified.");
    if (!options.includeBinaryInspection || options.maxRecords <= 0)
        return out;

    struct Candidate {
        int nodeIndex = -1;
        QString path;
        bool hasAnalysisMeta = false;
        EmbeddedExecutable meta;
    };
    QVector<Candidate> candidates;
    QHash<int, int> indexByNode;
    auto addCandidate = [&](int nodeIndex, const QString &rawPath, const EmbeddedExecutable *meta) {
        if (nodeIndex < 0 || nodeIndex >= embedded.nodes.size())
            return;
        if (indexByNode.contains(nodeIndex))
            return;
        const EmbeddedNode &node = embedded.nodes.at(nodeIndex);
        Candidate c;
        c.nodeIndex = nodeIndex;
        QString p = rawPath.trimmed();
        if (p.isEmpty())
            p = node.path.trimmed();
        if (p.isEmpty())
            p = node.name.trimmed();
        c.path = normalizeFirmwarePath(p);
        if (c.path == QStringLiteral("/"))
            c.path = QStringLiteral("/executable");
        if (meta) {
            c.hasAnalysisMeta = true;
            c.meta = *meta;
        }
        indexByNode.insert(nodeIndex, static_cast<int>(candidates.size()));
        candidates.append(std::move(c));
    };
    for (const EmbeddedExecutable &e : analysis.executables)
        addCandidate(e.nodeIndex, e.path, &e);
    for (const EmbeddedExecutable &e : analysis.sharedLibraries)
        addCandidate(e.nodeIndex, e.path, &e);
    for (const EmbeddedExecutable &e : analysis.kernelModules)
        addCandidate(e.nodeIndex, e.path, &e);
    for (const EmbeddedNode &node : embedded.nodes) {
        if (node.kind != EmbeddedNodeKind::File)
            continue;
        const bool exeNode = node.executable || node.fileType == QStringLiteral("elf") || node.fileType == QStringLiteral("pe") ||
                             node.fileType == QStringLiteral("te") || node.formatId.startsWith(QStringLiteral("executable."));
        if (!exeNode)
            continue;
        addCandidate(node.index, node.path.isEmpty() ? node.name : node.path, nullptr);
    }
    std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
        if (a.path != b.path)
            return a.path < b.path;
        return a.nodeIndex < b.nodeIndex;
    });

    uint64_t totalBudget = std::max<uint64_t>(0, options.maxTotalInspectBytes);
    uint64_t sectionHashBudget = std::min<uint64_t>(16ULL * 1024 * 1024, std::max<uint64_t>(0, options.maxSectionHashBytes));
    QHash<QString, FirmwareBinaryRecord> parsedByContentSha;
    auto reuseCached = [&](const QString &sha, int nodeIndex, const QString &path, const QString &provenance) -> bool {
        if (sha.size() != 64)
            return false;
        const auto it = parsedByContentSha.constFind(sha.toLower());
        if (it == parsedByContentSha.constEnd())
            return false;
        FirmwareBinaryRecord rec = it.value();
        // Content-derived metadata (format, sections, symbols, hardening, warnings) is identical for
        // identical bytes; only per-node provenance/location fields differ.
        rec.nodeIndex = nodeIndex;
        rec.path = path;
        rec.provenance = provenance;
        out.records.append(std::move(rec));
        ++out.reusedByContentHash;
        return true;
    };
    int done = 0;
    for (const Candidate &c : candidates) {
        token.throwIfCancelled();
        if (out.records.size() >= options.maxRecords) {
            addOnce(out.warnings, trIntelBin("Binary record limit (%1) reached; additional executable nodes were not inspected.").arg(options.maxRecords));
            break;
        }
        const EmbeddedNode &node = embedded.nodes.at(c.nodeIndex);
        if (progress && !candidates.isEmpty())
            progress(static_cast<uint64_t>(done), static_cast<uint64_t>(candidates.size()));
        ++done;
        if (options.maxInspectBytes == 0 || node.size > options.maxInspectBytes) {
            ++out.skippedBySize;
            FirmwareBinaryRecord rec;
            rec.nodeIndex = c.nodeIndex;
            rec.path = c.path;
            rec.sha256 = node.sha256;
            rec.size = node.size;
            rec.provenance = node.provenance;
            rec.truncated = true;
            if (c.hasAnalysisMeta) {
                rec.format = c.meta.format;
                rec.architecture = c.meta.arch;
                rec.endianness = c.meta.endianness;
                rec.bits = c.meta.bits;
                rec.isPie = c.meta.isPie;
                rec.isDynamic = c.meta.isDynamic;
                rec.isSharedLibrary = c.meta.isSharedLibrary;
                rec.isRelocatable = false;
                rec.strippedForSymbols = c.meta.isStrippedForSymbols;
                rec.soname = c.meta.soname;
                rec.interpreter = c.meta.interpreter;
                rec.hasInterpreter = !c.meta.interpreter.isEmpty();
                rec.neededLibraries = c.meta.needed;
                rec.rpath = c.meta.rpath;
                rec.buildId = c.meta.buildId;
                rec.compilerComment = c.meta.compilerComment;
                rec.importedSymbols = uniqueStrings(c.meta.importedSymbols, 2048);
                rec.exportedSymbols = uniqueStrings(c.meta.exportedSymbols, 2048);
                rec.importedSymbolCount = static_cast<int>(std::min<qsizetype>(rec.importedSymbols.size(), 100000));
                rec.exportedSymbolCount = static_cast<int>(std::min<qsizetype>(rec.exportedSymbols.size(), 100000));
            }
            rec.warnings.append(trIntelBin("Executable payload size %1 exceeds the single-binary inspection bound %2 bytes; only available metadata is reported.").arg(node.size).arg(options.maxInspectBytes));
            addOnce(out.warnings, trIntelBin("Skipped full binary inspection for '%1': payload exceeds the configured inspection bound.").arg(c.path.left(200)));
            out.records.append(std::move(rec));
            continue;
        }
        if (reuseCached(node.sha256, c.nodeIndex, c.path, node.provenance))
            continue;
        if (node.size > totalBudget) {
            ++out.skippedByBudget;
            addOnce(out.warnings, trIntelBin("Skipped binary inspection for '%1': total binary inspection byte budget reached.").arg(c.path.left(200)));
            continue;
        }
        QString err;
        const QByteArray payload = readEmbeddedNodeAll(node, &err, token, options.maxInspectBytes);
        if (!err.isEmpty()) {
            addOnce(out.warnings, trIntelBin("Could not read executable '%1' for binary inspection: %2").arg(c.path.left(200), err.left(160)));
            continue;
        }
        totalBudget -= static_cast<uint64_t>(payload.size());
        const QString payloadSha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size()))).left(64);
        if (reuseCached(payloadSha, c.nodeIndex, c.path, node.provenance))
            continue;
        FirmwareBinaryRecord rec = inspectFirmwareBinaryPayload(c.nodeIndex, c.path, payload,
                                                                node.sha256.isEmpty() ? payloadSha : node.sha256,
                                                                node.provenance, sectionHashBudget, token);
        if (rec.sha256.isEmpty())
            rec.sha256 = payloadSha;
        if (rec.format.isEmpty() && c.hasAnalysisMeta) {
            rec.format = c.meta.format;
            rec.architecture = c.meta.arch;
            rec.endianness = c.meta.endianness;
            rec.bits = c.meta.bits;
            rec.isPie = c.meta.isPie;
            rec.isDynamic = c.meta.isDynamic;
            rec.isSharedLibrary = c.meta.isSharedLibrary;
            rec.strippedForSymbols = c.meta.isStrippedForSymbols;
            rec.soname = c.meta.soname;
            rec.interpreter = c.meta.interpreter;
            rec.hasInterpreter = !c.meta.interpreter.isEmpty();
            rec.neededLibraries = c.meta.needed;
            rec.rpath = c.meta.rpath;
            rec.buildId = c.meta.buildId;
            rec.compilerComment = c.meta.compilerComment;
            rec.importedSymbols = c.meta.importedSymbols;
            rec.exportedSymbols = c.meta.exportedSymbols;
        }
        if (!rec.warnings.isEmpty())
            addOnce(out.warnings, trIntelBin("Binary '%1' parse warnings: %2").arg(c.path.left(160), rec.warnings.join(QStringLiteral("; ")).left(300)));
        if (rec.sha256.size() == 64 && !parsedByContentSha.contains(rec.sha256.toLower()))
            parsedByContentSha.insert(rec.sha256.toLower(), rec);
        out.records.append(std::move(rec));
    }
    std::sort(out.records.begin(), out.records.end(), [](const FirmwareBinaryRecord &a, const FirmwareBinaryRecord &b) {
        if (a.path != b.path)
            return a.path < b.path;
        return a.nodeIndex < b.nodeIndex;
    });
    if (out.skippedBySize > 0)
        addOnce(out.warnings, trIntelBin("%1 executable node(s) exceeded the single-binary inspection size limit.").arg(out.skippedBySize));
    if (out.skippedByBudget > 0)
        addOnce(out.warnings, trIntelBin("%1 executable node(s) were skipped because the total binary inspection byte budget was exhausted.").arg(out.skippedByBudget));
    if (progress)
        progress(static_cast<uint64_t>(candidates.size()), static_cast<uint64_t>(std::max(1, static_cast<int>(candidates.size()))));
    return out;
}

} // namespace fs
