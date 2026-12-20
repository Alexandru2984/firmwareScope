#include "comparison/ExecutableCompare.h"

#include "core/Hash.h"
#include "executables/Executable.h"
#include "formats/EmbeddedFirmware.h"

#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <cstring>

namespace fs {
namespace {

QString trExec(const char *text)
{
    return QCoreApplication::translate("ExecutableComparison", text);
}

QString escapeHtml(const QString &s)
{
    return s.toHtmlEscaped();
}

bool isMetadataSectionName(const QString &name)
{
    const QString n = name.toLower();
    return n.startsWith(QStringLiteral(".debug")) || n == QStringLiteral(".comment") || n == QStringLiteral(".symtab") ||
           n == QStringLiteral(".strtab") || n == QStringLiteral(".shstrtab") || n == QStringLiteral(".gnu_debuglink") ||
           n == QStringLiteral(".gnu_debugaltlink") || n == QStringLiteral(".note.gnu.build-id") ||
           n == QStringLiteral(".note.ABI-tag") || n.startsWith(QStringLiteral(".rela.debug")) ||
           n.startsWith(QStringLiteral(".rel.debug")) || n.startsWith(QStringLiteral(".llvm"));
}

bool isLinkageMetadataName(const QString &name)
{
    const QString n = name.toLower();
    return n == QStringLiteral(".dynstr") || n == QStringLiteral(".dynsym") || n == QStringLiteral(".hash") ||
           n == QStringLiteral(".gnu.hash") || n == QStringLiteral(".rela.dyn") || n == QStringLiteral(".rela.plt") ||
           n == QStringLiteral(".rel.dyn") || n == QStringLiteral(".rel.plt") || n == QStringLiteral(".plt") ||
           n == QStringLiteral(".got") || n == QStringLiteral(".got.plt") || n == QStringLiteral(".idata") ||
           n == QStringLiteral(".edata") || n == QStringLiteral(".rdata") || n == QStringLiteral(".idata$2") ||
           n == QStringLiteral(".idata$5") || n == QStringLiteral(".idata$6") || n == QStringLiteral(".idata$7");
}

NormalizedExecutable normalizeElf(Bytes data, const CancellationToken &token)
{
    NormalizedExecutable out;
    const ElfMetadata meta = parseElfMetadata(data, token);
    out.rawSha256 = sha256Hex(data);
    if (!meta.ok) {
        out.error = trExec("ELF metadata parsing failed: %1").arg(meta.warnings.join(QStringLiteral("; ")));
        out.warnings = meta.warnings;
        return out;
    }
    out.ok = true;
    out.formatKey = meta.elf64 ? QStringLiteral("elf64") : QStringLiteral("elf32");
    out.formatLabel = out.formatKey.toUpper();
    out.architecture = meta.arch;
    out.endianness = meta.endianness;
    out.bits = meta.bits;
    out.imageBase = 0;
    out.entryPoint = 0;
    // Entry point is preserved in inspectExecutable output; parse here from ELF header if needed.
    // Normalized comparison uses section/import/export evidence and build metadata.
    out.soname = meta.soname;
    out.interpreter = meta.interpreter;
    out.needed = meta.needed;
    out.rpath = meta.rpath;
    out.runpath = meta.runpath;
    out.pie = meta.pie;
    out.sharedObject = meta.sharedObject;
    out.buildId = meta.buildId;
    out.compilerComment = meta.compilerComment;
    out.symbolCount = meta.symbolCount + meta.dynamicSymbolCount;
    out.functionSymbolCount = meta.functionSymbolCount;
    out.strippedForSymbols = meta.strippedForSymbols;
    for (const QString &s : meta.importedSymbols) {
        if (out.importedSymbols.size() >= 4096)
            break;
        out.importedSymbols.append(QStringLiteral("sym:%1").arg(s.left(200)));
    }
    const QStringList libs = meta.needed;
    for (const QString &lib : libs) {
        if (out.importedSymbols.size() >= 4096)
            break;
        out.importedSymbols.append(QStringLiteral("lib:%1").arg(lib.left(200)));
    }
    for (const QString &s : meta.exportedSymbols) {
        if (out.exportedSymbols.size() >= 4096)
            break;
        out.exportedSymbols.append(s.left(200));
    }
    out.exportedSymbols.sort();
    out.importedSymbols.sort();
    out.exportedSymbols.removeDuplicates();
    out.importedSymbols.removeDuplicates();
    for (const ElfSegmentSummary &seg : meta.segments) {
        NormalizedSegment ns;
        ns.type = seg.type;
        ns.offset = seg.offset;
        ns.virtualAddress = seg.virtualAddress;
        ns.size = seg.fileSize;
        ns.sha256 = seg.sha256;
        ns.executable = (seg.flags & 1u) != 0; // PF_X
        ns.writable = (seg.flags & 2u) != 0; // PF_W
        out.segments.append(ns);
    }
    for (const ElfSectionSummary &s : meta.sections) {
        NormalizedSection ns;
        ns.name = s.name;
        ns.address = s.address;
        ns.offset = s.offset;
        ns.size = s.size;
        ns.flags = s.flags;
        ns.sha256 = s.sha256;
        ns.executable = s.executable;
        ns.writable = s.writable;
        ns.readable = s.allocated;
        ns.metadata = isMetadataSectionName(s.name) || s.type == 2 || s.type == 3 || s.type == 4 || s.type == 9 ||
                      isLinkageMetadataName(s.name);
        if (s.type == 8) // SHT_NOBITS has no file bytes
            ns.sha256 = QStringLiteral("nobits:%1:%2").arg(s.size).arg(s.flags);
        out.sections.append(ns);
    }
    out.warnings = meta.warnings;
    return out;
}

NormalizedExecutable normalizePeTe(Bytes data, const CancellationToken &token)
{
    NormalizedExecutable out;
    out.rawSha256 = sha256Hex(data);
    const ExecutableInfo info = inspectExecutable(data, token);
    if (!info.valid) {
        out.error = trExec("Executable inspection did not recognize a valid PE/TE image (%1).").arg(info.parseStatus);
        out.warnings = info.warnings;
        return out;
    }
    out.ok = true;
    out.formatKey = info.formatKey;
    out.formatLabel = info.format;
    out.architecture = info.arch;
    out.endianness = info.endianness;
    out.bits = info.bits;
    out.entryPoint = info.entryPoint;
    out.imageBase = info.imageBase;
    out.buildId = info.debugReferences.join(QStringLiteral("; ")).left(512);
    out.compilerComment = QStringLiteral("linker %1.%2").arg(info.linkerVersionMajor).arg(info.linkerVersionMinor);
    out.symbolCount = info.exports.size();
    out.functionSymbolCount = info.exports.size();
    out.strippedForSymbols = info.exports.empty();
    for (const ExecutableImport &imp : info.imports) {
        if (out.importedSymbols.size() >= 4096)
            break;
        const QString name = imp.byOrdinal ? QStringLiteral("ordinal:%1").arg(imp.ordinal) : imp.name.left(200);
        out.importedSymbols.append(imp.library.left(160) + QStringLiteral("!") + name);
    }
    for (const ExecutableExport &exp : info.exports) {
        if (out.exportedSymbols.size() >= 4096)
            break;
        out.exportedSymbols.append(exp.name.left(200));
    }
    out.importedSymbols.sort();
    out.importedSymbols.removeDuplicates();
    out.exportedSymbols.sort();
    out.exportedSymbols.removeDuplicates();
    for (const ExecutableSection &s : info.sections) {
        NormalizedSection ns;
        ns.name = s.name;
        ns.address = s.virtualAddress;
        ns.offset = s.rawOffset;
        ns.size = s.rawSize;
        ns.flags = s.characteristics;
        ns.executable = s.executable;
        ns.writable = s.writable;
        ns.readable = s.readable;
        ns.metadata = isMetadataSectionName(s.name);
        if (s.rawOffset <= data.size() && s.rawSize <= data.size() - s.rawOffset && s.rawSize > 0 && s.rawSize <= 64ULL * 1024 * 1024) {
            ns.sha256 = sha256Hex(data.subspan(static_cast<size_t>(s.rawOffset), static_cast<size_t>(s.rawSize)));
        } else if (s.rawSize > 0) {
            ns.sha256 = QStringLiteral("unmapped:%1").arg(s.rawSize);
            out.warnings.append(trExec("Section '%1' raw data lies outside the supplied executable bytes.").arg(s.name));
        }
        out.sections.append(ns);
    }
    out.warnings += info.warnings;
    return out;
}

} // namespace

QString executableChangeClassKey(ExecutableChangeClass cls)
{
    switch (cls) {
    case ExecutableChangeClass::Identical: return QStringLiteral("identical");
    case ExecutableChangeClass::MetadataOnly: return QStringLiteral("metadata_only");
    case ExecutableChangeClass::RelocatedUnchanged: return QStringLiteral("relocated_unchanged");
    case ExecutableChangeClass::SymbolTableOnly: return QStringLiteral("symbol_table_only");
    case ExecutableChangeClass::ImportsExportsChanged: return QStringLiteral("imports_exports_changed");
    case ExecutableChangeClass::SectionsModified: return QStringLiteral("sections_modified");
    case ExecutableChangeClass::DifferentImplementation: return QStringLiteral("different_implementation");
    case ExecutableChangeClass::DifferentFormatOrArchitecture: return QStringLiteral("different_format_or_architecture");
    case ExecutableChangeClass::Unsupported: return QStringLiteral("unsupported");
    }
    return QStringLiteral("unsupported");
}

QString executableChangeClassLabel(ExecutableChangeClass cls)
{
    switch (cls) {
    case ExecutableChangeClass::Identical: return trExec("Byte-identical executable");
    case ExecutableChangeClass::MetadataOnly: return trExec("Metadata-only difference");
    case ExecutableChangeClass::RelocatedUnchanged: return trExec("Relocated with unchanged section contents");
    case ExecutableChangeClass::SymbolTableOnly: return trExec("Symbol/debug table difference only (stripped state changed)");
    case ExecutableChangeClass::ImportsExportsChanged: return trExec("Imports/exports or linkage changed");
    case ExecutableChangeClass::SectionsModified: return trExec("One or more executable/data sections modified");
    case ExecutableChangeClass::DifferentImplementation: return trExec("Probable different implementation/rebuild (heuristic)");
    case ExecutableChangeClass::DifferentFormatOrArchitecture: return trExec("Different executable format, architecture or bitness");
    case ExecutableChangeClass::Unsupported: return trExec("Unsupported or unparseable executable");
    }
    return trExec("Unsupported or unparseable executable");
}

NormalizedExecutable normalizeExecutable(Bytes data, const CancellationToken &token)
{
    NormalizedExecutable out;
    if (data.size() < 4 || data.size() > 128ULL * 1024 * 1024) {
        out.error = trExec("Executable payload is empty or exceeds the 128 MiB normalization bound.");
        return out;
    }
    try {
        if (data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')
            return normalizeElf(data, token);
        if (data[0] == 'M' && data[1] == 'Z')
            return normalizePeTe(data, token);
        if (data[0] == 'V' && data[1] == 'Z')
            return normalizePeTe(data, token);
        out.error = trExec("Unrecognized executable magic; only ELF, PE/COFF and UEFI TE are supported.");
        return out;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        out.error = trExec("Executable normalization failed: %1").arg(QString::fromUtf8(e.what()));
        return out;
    }
}

ExecutableComparisonResult compareExecutablePayloads(Bytes oldData, Bytes newData, const CancellationToken &token)
{
    ExecutableComparisonResult result;
    try {
        result.oldExecutable = normalizeExecutable(oldData, token);
        token.throwIfCancelled();
        result.newExecutable = normalizeExecutable(newData, token);
        if (!result.oldExecutable.ok || !result.newExecutable.ok) {
            result.classification = ExecutableChangeClass::Unsupported;
            result.confidence = QStringLiteral("confirmed");
            result.limitation = trExec("At least one payload could not be normalized; no semantic comparison was performed.");
            result.summary = trExec("Executable comparison unavailable: %1 %2")
                                 .arg(result.oldExecutable.error, result.newExecutable.error)
                                 .trimmed();
            return result;
        }
        result.ok = true;
        result.limitation = trExec("Static section hashes, imports/exports, symbols and build metadata are compared. Classification is evidence-based but heuristic; identical sections do not prove behavioral equivalence and different section hashes do not prove malicious change.");
        const auto &a = result.oldExecutable;
        const auto &b = result.newExecutable;
        if (a.formatKey != b.formatKey || a.architecture != b.architecture || a.bits != b.bits || a.endianness != b.endianness) {
            result.classification = ExecutableChangeClass::DifferentFormatOrArchitecture;
            result.confidence = QStringLiteral("confirmed");
            result.details.append({QStringLiteral("header"), QStringLiteral("format"),
                                   QStringLiteral("modified"),
                                   QStringLiteral("%1 %2-bit %3 %4").arg(a.formatKey).arg(a.bits).arg(a.architecture, a.endianness),
                                   QStringLiteral("%1 %2-bit %3 %4").arg(b.formatKey).arg(b.bits).arg(b.architecture, b.endianness),
                                   trExec("Format/architecture/bitness/endianness differ.")});
            result.summary = trExec("Executables differ in format/architecture (%1 vs %2); section-level equivalence is not meaningful.")
                                 .arg(a.formatLabel, b.formatLabel);
            return result;
        }
        result.identical = a.rawSha256 == b.rawSha256;
        result.importsChanged = a.importedSymbols != b.importedSymbols;
        result.exportsChanged = a.exportedSymbols != b.exportedSymbols;
        result.buildIdChanged = a.buildId != b.buildId;
        result.strippedStateChanged = a.strippedForSymbols != b.strippedForSymbols;
        const bool headerLayoutChanged = a.entryPoint != b.entryPoint || a.imageBase != b.imageBase ||
                                         a.interpreter != b.interpreter || a.soname != b.soname;
        if (headerLayoutChanged) {
            result.layoutChanged = true;
            result.details.append({QStringLiteral("header"), QStringLiteral("address/entry metadata"),
                                   QStringLiteral("relocated"),
                                   QStringLiteral("entry=0x%1 imageBase=0x%2").arg(a.entryPoint, 0, 16).arg(a.imageBase, 0, 16),
                                   QStringLiteral("entry=0x%1 imageBase=0x%2").arg(b.entryPoint, 0, 16).arg(b.imageBase, 0, 16),
                                   trExec("Header address/entry metadata changed.")});
        }
        if (result.importsChanged) {
            QSet<QString> as(a.importedSymbols.cbegin(), a.importedSymbols.cend());
            QSet<QString> bs(b.importedSymbols.cbegin(), b.importedSymbols.cend());
            QStringList added;
            QStringList removed;
            for (const QString &s : bs) {
                if (!as.contains(s))
                    added.append(s);
            }
            for (const QString &s : as) {
                if (!bs.contains(s))
                    removed.append(s);
            }
            added.sort();
            removed.sort();
            result.details.append({QStringLiteral("imports"), QStringLiteral("imports"), QStringLiteral("modified"),
                                   removed.mid(0, 20).join(QStringLiteral(", ")), added.mid(0, 20).join(QStringLiteral(", ")),
                                   trExec("Import sets differ (%1 removed, %2 added).").arg(removed.size()).arg(added.size())});
        }
        if (result.exportsChanged) {
            QSet<QString> as(a.exportedSymbols.cbegin(), a.exportedSymbols.cend());
            QSet<QString> bs(b.exportedSymbols.cbegin(), b.exportedSymbols.cend());
            QStringList added;
            QStringList removed;
            for (const QString &s : bs) {
                if (!as.contains(s))
                    added.append(s);
            }
            for (const QString &s : as) {
                if (!bs.contains(s))
                    removed.append(s);
            }
            added.sort();
            removed.sort();
            result.details.append({QStringLiteral("exports"), QStringLiteral("exports"), QStringLiteral("modified"),
                                   removed.mid(0, 20).join(QStringLiteral(", ")), added.mid(0, 20).join(QStringLiteral(", ")),
                                   trExec("Export sets differ (%1 removed, %2 added).").arg(removed.size()).arg(added.size())});
        }
        if (result.buildIdChanged || result.strippedStateChanged || a.compilerComment != b.compilerComment ||
            a.symbolCount != b.symbolCount || a.functionSymbolCount != b.functionSymbolCount || a.needed != b.needed) {
            result.details.append({QStringLiteral("symbols"), QStringLiteral("build/symbol metadata"),
                                   QStringLiteral("modified"),
                                   QStringLiteral("buildId=%1 stripped=%2 symbols=%3 functions=%4 compiler=%5")
                                       .arg(a.buildId.left(40), a.strippedForSymbols ? QStringLiteral("yes") : QStringLiteral("no"))
                                       .arg(a.symbolCount)
                                       .arg(a.functionSymbolCount)
                                       .arg(a.compilerComment.left(80)),
                                   QStringLiteral("buildId=%1 stripped=%2 symbols=%3 functions=%4 compiler=%5")
                                       .arg(b.buildId.left(40), b.strippedForSymbols ? QStringLiteral("yes") : QStringLiteral("no"))
                                       .arg(b.symbolCount)
                                       .arg(b.functionSymbolCount)
                                       .arg(b.compilerComment.left(80)),
                                   trExec("Build identifier, symbol table or compiler metadata changed.")});
        }
        QHash<QString, const NormalizedSection *> oldByName;
        QHash<QString, const NormalizedSection *> newByName;
        for (const auto &s : a.sections)
            oldByName.insert(s.name, &s);
        for (const auto &s : b.sections)
            newByName.insert(s.name, &s);
        QSet<QString> names;
        for (const auto &s : a.sections)
            names.insert(s.name);
        for (const auto &s : b.sections)
            names.insert(s.name);
        QStringList sortedNames(names.cbegin(), names.cend());
        sortedNames.sort();
        bool nonMetadataSectionDiff = false;
        bool executableChanged = false;
        bool sharedExecutableSection = false;
        bool allExecutableChanged = true;
        int nonMetadataMatched = 0;
        for (const QString &name : sortedNames) {
            token.throwIfCancelled();
            const NormalizedSection *os = oldByName.value(name, nullptr);
            const NormalizedSection *ns = newByName.value(name, nullptr);
            if (!os && ns) {
                result.addedSections++;
                if (!ns->metadata) {
                    nonMetadataSectionDiff = true;
                    result.details.append({ns->executable ? QStringLiteral("code_section") : QStringLiteral("data_section"), name,
                                           QStringLiteral("added"), QString(), ns->sha256.left(16),
                                           trExec("Section added (%1 bytes).").arg(ns->size)});
                }
                continue;
            }
            if (os && !ns) {
                result.removedSections++;
                if (!os->metadata) {
                    nonMetadataSectionDiff = true;
                    result.details.append({os->executable ? QStringLiteral("code_section") : QStringLiteral("data_section"), name,
                                           QStringLiteral("removed"), os->sha256.left(16), QString(),
                                           trExec("Section removed (%1 bytes).").arg(os->size)});
                }
                continue;
            }
            if (!os || !ns)
                continue;
            result.matchedSections++;
            if (os->metadata || ns->metadata)
                continue;
            ++nonMetadataMatched;
            const bool contentSame = os->sha256 == ns->sha256 && os->size == ns->size;
            const bool execFlagsChanged = os->executable != ns->executable || os->writable != ns->writable;
            if (contentSame && !execFlagsChanged) {
                if (os->address != ns->address || os->offset != ns->offset) {
                    result.layoutChanged = true;
                    result.details.append({QStringLiteral("relocation"), name, QStringLiteral("relocated"),
                                           QStringLiteral("addr=0x%1 off=0x%2").arg(os->address, 0, 16).arg(os->offset, 0, 16),
                                           QStringLiteral("addr=0x%1 off=0x%2").arg(ns->address, 0, 16).arg(ns->offset, 0, 16),
                                           trExec("Section content hash is unchanged but layout address/offset changed.")});
                }
                if (os->executable)
                    sharedExecutableSection = true;
                continue;
            }
            nonMetadataSectionDiff = true;
            result.modifiedSections++;
            if (os->executable || ns->executable) {
                executableChanged = true;
                if (os->sha256 != ns->sha256) {
                    // keep tracking; allExecutableChanged starts true
                } else {
                    allExecutableChanged = false;
                }
                if (os->sha256 != ns->sha256 || execFlagsChanged)
                    sharedExecutableSection = sharedExecutableSection || (os->sha256 == ns->sha256);
            }
            result.details.append({(os->executable || ns->executable) ? QStringLiteral("code_section") : QStringLiteral("data_section"),
                                   name, QStringLiteral("modified"), os->sha256.left(16), ns->sha256.left(16),
                                   trExec("Section content or flags differ (old %1 bytes, new %2 bytes; flags 0x%3 -> 0x%4).")
                                       .arg(os->size)
                                       .arg(ns->size)
                                       .arg(os->flags, 0, 16)
                                       .arg(ns->flags, 0, 16)});
        }
        // Track whether at least one executable section is unchanged when some code changed.
        result.codeChanged = executableChanged;
        if (result.identical) {
            result.classification = ExecutableChangeClass::Identical;
            result.confidence = QStringLiteral("confirmed");
        } else if (!nonMetadataSectionDiff) {
            if (result.strippedStateChanged && !result.importsChanged && !result.exportsChanged && !result.buildIdChanged &&
                !result.layoutChanged) {
                result.classification = ExecutableChangeClass::SymbolTableOnly;
                result.confidence = QStringLiteral("probable");
            } else if (result.layoutChanged && !result.metadataOnly) {
                result.classification = ExecutableChangeClass::RelocatedUnchanged;
                result.confidence = QStringLiteral("probable");
            } else {
                result.classification = ExecutableChangeClass::MetadataOnly;
                result.confidence = QStringLiteral("probable");
            }
            result.metadataOnly = result.classification == ExecutableChangeClass::MetadataOnly;
            result.relocatedUnchanged = result.classification == ExecutableChangeClass::RelocatedUnchanged;
        } else if (!executableChanged) {
            if (result.importsChanged || result.exportsChanged) {
                result.classification = ExecutableChangeClass::ImportsExportsChanged;
                result.confidence = QStringLiteral("probable");
            } else {
                result.classification = ExecutableChangeClass::SectionsModified;
                result.confidence = QStringLiteral("probable");
            }
        } else {
            // Heuristic: if every executable section changed and metadata/build id also changed with no
            // shared export names, classify as probable different implementation; otherwise modified.
            QSet<QString> oldExports(a.exportedSymbols.cbegin(), a.exportedSymbols.cend());
            bool anySharedExport = false;
            for (const QString &s : b.exportedSymbols) {
                if (oldExports.contains(s)) {
                    anySharedExport = true;
                    break;
                }
            }
            const bool allChanged = allExecutableChanged && nonMetadataMatched > 0;
            if (allChanged && !anySharedExport && result.buildIdChanged && a.formatKey == b.formatKey) {
                result.classification = ExecutableChangeClass::DifferentImplementation;
                result.confidence = QStringLiteral("heuristic");
            } else {
                result.classification = ExecutableChangeClass::SectionsModified;
                result.confidence = QStringLiteral("probable");
            }
        }
        switch (result.classification) {
        case ExecutableChangeClass::Identical:
            result.summary = trExec("Executable payloads are byte-identical (SHA-256 %1).").arg(a.rawSha256.left(16));
            break;
        case ExecutableChangeClass::MetadataOnly:
            result.summary = trExec("Section contents are unchanged; only headers, build metadata or symbol metadata differ. This does not establish behavioral equivalence.");
            break;
        case ExecutableChangeClass::RelocatedUnchanged:
            result.summary = trExec("Section contents match but layout addresses/offsets differ; probable relocation or relink with unchanged section bytes.");
            break;
        case ExecutableChangeClass::SymbolTableOnly:
            result.summary = trExec("Section contents match; only symbol/debug table presence changed (probable strip/unstrip).");
            break;
        case ExecutableChangeClass::ImportsExportsChanged:
            result.summary = trExec("Executable code sections appear unchanged but import/export or linkage metadata changed.");
            break;
        case ExecutableChangeClass::SectionsModified:
            result.summary = trExec("One or more non-metadata sections changed (%1 code section(s), %2 section(s) total). Potential functional change requires further investigation; this is not proof of malicious modification.")
                                 .arg(executableChanged ? QStringLiteral("yes") : QStringLiteral("no"))
                                 .arg(result.modifiedSections);
            break;
        case ExecutableChangeClass::DifferentImplementation:
            result.summary = trExec("All matched executable section hashes differ, build metadata changed and no export names are shared; heuristic indication of a different implementation or full rebuild.");
            break;
        case ExecutableChangeClass::DifferentFormatOrArchitecture:
            result.summary = trExec("Executables use different formats or architectures.");
            break;
        case ExecutableChangeClass::Unsupported:
            break;
        }
        return result;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = trExec("Executable comparison failed: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
}

QJsonObject normalizedExecutableToJson(const NormalizedExecutable &e)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), e.ok);
    o.insert(QStringLiteral("error"), e.error);
    o.insert(QStringLiteral("formatKey"), e.formatKey);
    o.insert(QStringLiteral("formatLabel"), e.formatLabel);
    o.insert(QStringLiteral("architecture"), e.architecture);
    o.insert(QStringLiteral("bits"), e.bits);
    o.insert(QStringLiteral("endianness"), e.endianness);
    o.insert(QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(e.entryPoint, 0, 16));
    o.insert(QStringLiteral("imageBase"), QStringLiteral("0x%1").arg(e.imageBase, 0, 16));
    o.insert(QStringLiteral("rawSha256"), e.rawSha256);
    o.insert(QStringLiteral("soname"), e.soname);
    o.insert(QStringLiteral("interpreter"), e.interpreter);
    o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(e.needed));
    o.insert(QStringLiteral("rpath"), QJsonArray::fromStringList(e.rpath));
    o.insert(QStringLiteral("runpath"), QJsonArray::fromStringList(e.runpath));
    o.insert(QStringLiteral("pie"), e.pie);
    o.insert(QStringLiteral("sharedObject"), e.sharedObject);
    o.insert(QStringLiteral("buildId"), e.buildId);
    o.insert(QStringLiteral("compilerComment"), e.compilerComment);
    o.insert(QStringLiteral("strippedForSymbols"), e.strippedForSymbols);
    o.insert(QStringLiteral("symbolCount"), static_cast<double>(e.symbolCount));
    o.insert(QStringLiteral("functionSymbolCount"), static_cast<double>(e.functionSymbolCount));
    o.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(e.importedSymbols));
    o.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(e.exportedSymbols));
    QJsonArray secs;
    for (const NormalizedSection &s : e.sections) {
        QJsonObject so;
        so.insert(QStringLiteral("name"), s.name);
        so.insert(QStringLiteral("address"), QStringLiteral("0x%1").arg(s.address, 0, 16));
        so.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(s.offset, 0, 16));
        so.insert(QStringLiteral("size"), static_cast<double>(s.size));
        so.insert(QStringLiteral("flags"), QStringLiteral("0x%1").arg(s.flags, 0, 16));
        so.insert(QStringLiteral("sha256"), s.sha256);
        so.insert(QStringLiteral("executable"), s.executable);
        so.insert(QStringLiteral("writable"), s.writable);
        so.insert(QStringLiteral("metadata"), s.metadata);
        secs.append(so);
    }
    o.insert(QStringLiteral("sections"), secs);
    QJsonArray segs;
    for (const NormalizedSegment &s : e.segments) {
        segs.append(QJsonObject{{QStringLiteral("type"), static_cast<int>(s.type)},
                                {QStringLiteral("offset"), QStringLiteral("0x%1").arg(s.offset, 0, 16)},
                                {QStringLiteral("virtualAddress"), QStringLiteral("0x%1").arg(s.virtualAddress, 0, 16)},
                                {QStringLiteral("size"), static_cast<double>(s.size)},
                                {QStringLiteral("sha256"), s.sha256},
                                {QStringLiteral("executable"), s.executable},
                                {QStringLiteral("writable"), s.writable}});
    }
    o.insert(QStringLiteral("segments"), segs);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(e.warnings));
    return o;
}

QJsonObject executableComparisonToJson(const ExecutableComparisonResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.executable-comparison.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("classification"), executableChangeClassKey(r.classification));
    o.insert(QStringLiteral("classificationLabel"), executableChangeClassLabel(r.classification));
    o.insert(QStringLiteral("confidence"), r.confidence);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("limitation"), r.limitation);
    o.insert(QStringLiteral("identical"), r.identical);
    o.insert(QStringLiteral("codeChanged"), r.codeChanged);
    o.insert(QStringLiteral("importsChanged"), r.importsChanged);
    o.insert(QStringLiteral("exportsChanged"), r.exportsChanged);
    o.insert(QStringLiteral("buildIdChanged"), r.buildIdChanged);
    o.insert(QStringLiteral("strippedStateChanged"), r.strippedStateChanged);
    o.insert(QStringLiteral("layoutChanged"), r.layoutChanged);
    o.insert(QStringLiteral("matchedSections"), r.matchedSections);
    o.insert(QStringLiteral("addedSections"), r.addedSections);
    o.insert(QStringLiteral("removedSections"), r.removedSections);
    o.insert(QStringLiteral("modifiedSections"), r.modifiedSections);
    QJsonArray details;
    for (const auto &d : r.details) {
        QJsonObject jo;
        jo.insert(QStringLiteral("category"), d.category);
        jo.insert(QStringLiteral("name"), d.name);
        jo.insert(QStringLiteral("change"), d.change);
        jo.insert(QStringLiteral("oldValue"), d.oldValue);
        jo.insert(QStringLiteral("newValue"), d.newValue);
        jo.insert(QStringLiteral("note"), d.note);
        details.append(jo);
    }
    o.insert(QStringLiteral("details"), details);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("oldExecutable"), normalizedExecutableToJson(r.oldExecutable));
    o.insert(QStringLiteral("newExecutable"), normalizedExecutableToJson(r.newExecutable));
    return o;
}

QByteArray renderExecutableComparisonHtml(const ExecutableComparisonResult &r, const QString &oldName, const QString &newName)
{
    QString html;
    html += QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>FirmwareScope Executable Comparison</title>"
                           "<style>body{font-family:sans-serif;margin:2rem;color:#1b1f24;background:#fafbfc}table{border-collapse:collapse;width:100%}"
                           "th,td{border:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;vertical-align:top}th{background:#eef2f6}"
                           "code{font-family:monospace}.muted{color:#57606a}</style></head><body>");
    html += QStringLiteral("<h1>FirmwareScope Executable Comparison</h1>");
    html += QStringLiteral("<p><strong>Old:</strong> <code>%1</code><br><strong>New:</strong> <code>%2</code></p>")
                .arg(escapeHtml(oldName.left(300)), escapeHtml(newName.left(300)));
    html += QStringLiteral("<p><strong>Classification:</strong> <code>%1</code> — %2 (confidence: %3)</p>")
                .arg(escapeHtml(executableChangeClassKey(r.classification)), escapeHtml(executableChangeClassLabel(r.classification)),
                     escapeHtml(r.confidence));
    html += QStringLiteral("<p>%1</p>").arg(escapeHtml(r.summary));
    html += QStringLiteral("<p class=\"muted\">%1</p>").arg(escapeHtml(r.limitation));
    html += QStringLiteral("<h2>Differences</h2><table><thead><tr><th>Category</th><th>Name</th><th>Change</th><th>Old</th><th>New</th><th>Note</th></tr></thead><tbody>");
    for (const auto &d : r.details) {
        html += QStringLiteral("<tr><td>%1</td><td><code>%2</code></td><td>%3</td><td><code>%4</code></td><td><code>%5</code></td><td>%6</td></tr>")
                    .arg(escapeHtml(d.category), escapeHtml(d.name), escapeHtml(d.change), escapeHtml(d.oldValue),
                         escapeHtml(d.newValue), escapeHtml(d.note));
    }
    if (r.details.isEmpty())
        html += QStringLiteral("<tr><td colspan=\"6\">No details recorded.</td></tr>");
    html += QStringLiteral("</tbody></table>");
    html += QStringLiteral("<h2>Normalized Old Executable</h2><pre>%1</pre>")
                .arg(escapeHtml(QString::fromUtf8(QJsonDocument(normalizedExecutableToJson(r.oldExecutable)).toJson(QJsonDocument::Indented))).left(200000));
    html += QStringLiteral("<h2>Normalized New Executable</h2><pre>%1</pre>")
                .arg(escapeHtml(QString::fromUtf8(QJsonDocument(normalizedExecutableToJson(r.newExecutable)).toJson(QJsonDocument::Indented))).left(200000));
    html += QStringLiteral("</body></html>");
    return html.toUtf8();
}

} // namespace fs
