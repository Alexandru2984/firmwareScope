#include "comparison/SemanticCompare.h"

#include "acpi/Aml.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/Depex.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QMap>
#include <QSet>

#include <algorithm>
#include <map>
#include <set>

namespace fs {
namespace {

QString trSem(const char *text)
{
    return QCoreApplication::translate("SemanticCompare", text);
}

void bump(QHash<QString, int> &hash, const QString &key)
{
    hash.insert(key, hash.value(key) + 1);
}

QString layerFor(const QString &nodeTypeKey)
{
    if (nodeTypeKey == QStringLiteral("firmware-volume"))
        return QStringLiteral("firmware_volume");
    if (nodeTypeKey == QStringLiteral("file"))
        return QStringLiteral("ffs_file");
    if (nodeTypeKey == QStringLiteral("section"))
        return QStringLiteral("section");
    if (nodeTypeKey == QStringLiteral("compressed-section") || nodeTypeKey == QStringLiteral("guid-defined-section"))
        return QStringLiteral("compressed_section");
    if (nodeTypeKey == QStringLiteral("capsule") || nodeTypeKey == QStringLiteral("fmp-image"))
        return QStringLiteral("capsule");
    if (nodeTypeKey == QStringLiteral("executable"))
        return QStringLiteral("executable");
    return nodeTypeKey.isEmpty() ? QStringLiteral("other") : nodeTypeKey;
}

QString htmlEsc(const QString &s)
{
    return s.toHtmlEscaped();
}

struct ExecutableEntry {
    QString stableKey;
    QString label;
    uint64_t offset = kInvalidOffset;
    uint64_t size = 0;
    ExecutableInfo info;
};

QVector<ExecutableEntry> collectExecutables(const FirmwareImage &image, int maxExecutables, const CancellationToken &token)
{
    QVector<ExecutableEntry> out;
    if (!image.root || maxExecutables <= 0)
        return out;
    struct StackEntry {
        const FirmwareNode *node = nullptr;
        QString parentKey;
    };
    std::vector<StackEntry> stack;
    stack.push_back({image.root.get(), QString()});
    QSet<QString> seen;
    int visited = 0;
    while (!stack.empty() && visited++ < 12000 && out.size() < maxExecutables) {
        token.throwIfCancelled();
        const StackEntry e = stack.back();
        stack.pop_back();
        const FirmwareNode *n = e.node;
        if (!n)
            continue;
        const QString key = firmwareNodeStableKey(n, e.parentKey);
        if (n->source && n->payloadSize() >= 4 && n->payloadSize() <= 64ULL * 1024 * 1024 && !seen.contains(key)) {
            if (n->source->inRange(n->payloadOffset(), n->payloadSize())) {
                const Bytes head = n->source->read(n->payloadOffset(), 4);
                const bool magic = (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'V' && head[1] == 'Z') ||
                                   (head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F');
                if (magic) {
                    seen.insert(key);
                    const ExecutableInfo info = inspectExecutable(n->source->read(n->payloadOffset(), n->payloadSize()), token);
                    if (info.valid) {
                        ExecutableEntry entry;
                        entry.stableKey = key;
                        entry.label = !n->name.isEmpty() ? n->name : (n->guid ? QString::fromStdString(n->guid->toString()) : nodeTypeLabel(n->type));
                        entry.offset = n->physicalOffset;
                        entry.size = n->payloadSize();
                        entry.info = info;
                        out.push_back(std::move(entry));
                    }
                }
            }
        }
        for (auto it = n->children.rbegin(); it != n->children.rend(); ++it)
            stack.push_back({it->get(), key});
    }
    return out;
}

QStringList importKeys(const ExecutableInfo &e)
{
    QStringList out;
    for (const ExecutableImport &imp : e.imports) {
        if (out.size() >= 256)
            break;
        out.append(imp.library + QLatin1Char('!') + (imp.byOrdinal ? QStringLiteral("#%1").arg(imp.ordinal) : imp.name));
    }
    out.sort();
    return out;
}

QStringList exportKeys(const ExecutableInfo &e)
{
    QStringList out;
    for (const ExecutableExport &exp : e.exports) {
        if (out.size() >= 256)
            break;
        out.append(exp.name + (exp.forwarder ? QStringLiteral(" -> ") + exp.forwarderTarget : QString()));
    }
    out.sort();
    return out;
}

QStringList setDifference(const QStringList &a, const QStringList &b, int cap = 24)
{
    QSet<QString> bs(b.cbegin(), b.cend());
    QStringList out;
    for (const QString &s : a) {
        if (!bs.contains(s)) {
            out.append(s);
            if (out.size() >= cap)
                break;
        }
    }
    return out;
}

struct DepexEntry {
    QString stableKey;
    QString label;
    uint64_t offset = kInvalidOffset;
    QByteArray raw;
    DepexParseResult parsed;
    QStringList guids;
    QString beforeGuid, afterGuid;
};

QVector<DepexEntry> collectDepex(const FirmwareImage &image, const CancellationToken &token)
{
    QVector<DepexEntry> out;
    if (!image.root)
        return out;
    struct StackEntry {
        const FirmwareNode *node = nullptr;
        QString parentKey;
    };
    std::vector<StackEntry> stack;
    stack.push_back({image.root.get(), QString()});
    int visited = 0;
    while (!stack.empty() && visited++ < 12000 && out.size() < 1024) {
        token.throwIfCancelled();
        const StackEntry e = stack.back();
        stack.pop_back();
        const FirmwareNode *n = e.node;
        if (!n)
            continue;
        const QString key = firmwareNodeStableKey(n, e.parentKey);
        const bool isDepex = n->type == NodeType::Section &&
                             (n->sectionType == 0x13 || n->sectionType == 0x1B || n->sectionType == 0x1C);
        if (isDepex && n->source && n->payloadSize() > 0 && n->payloadSize() <= 1024 * 1024 &&
            n->source->inRange(n->payloadOffset(), n->payloadSize())) {
            const Bytes bytes = n->source->read(n->payloadOffset(), n->payloadSize());
            DepexEntry d;
            d.stableKey = key;
            d.label = n->name.isEmpty() ? sectionTypeLabel(static_cast<uint8_t>(n->sectionType)) : n->name;
            d.offset = n->physicalOffset;
            d.raw = QByteArray(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
            d.parsed = parseDepex(bytes);
            for (const Guid &g : d.parsed.referencedGuids)
                d.guids.append(QString::fromStdString(g.toString()));
            d.guids.sort();
            d.beforeGuid = d.parsed.expressions.empty() || !d.parsed.expressions.front().beforeGuid
                               ? QString()
                               : QString::fromStdString(d.parsed.expressions.front().beforeGuid->toString());
            d.afterGuid = d.parsed.expressions.empty() || !d.parsed.expressions.front().afterGuid
                              ? QString()
                              : QString::fromStdString(d.parsed.expressions.front().afterGuid->toString());
            out.push_back(std::move(d));
        }
        for (auto it = n->children.rbegin(); it != n->children.rend(); ++it)
            stack.push_back({it->get(), key});
    }
    return out;
}

QString payloadHash(const QByteArray &tableBytes)
{
    if (tableBytes.size() <= 36)
        return {};
    const QByteArray payload = tableBytes.mid(36);
    return sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())));
}

QStringList acpiObjectNames(const AmlAnalysisResult *aml, int tableIndex, const QString &kind,
                            const AcpiTable &table, int cap = 256)
{
    QStringList out;
    if (aml && tableIndex >= 0) {
        for (const AmlObject &obj : aml->objects) {
            if (obj.tableIndex == tableIndex && obj.kind == kind && !obj.external) {
                if (!out.contains(obj.name)) {
                    out.append(obj.name);
                    if (out.size() >= cap)
                        break;
                }
            }
        }
    }
    if (out.isEmpty()) {
        // Bounded internal fallback from byte-scan candidates when ACPICA disassembly is not available.
        const QString prefix = kind + QLatin1Char(' ');
        for (const QString &candidate : table.amlCandidates) {
            if (candidate.startsWith(prefix)) {
                const QString rest = candidate.mid(prefix.size());
                const QString name = rest.section(QLatin1Char(' '), 0, 0);
                if (!name.isEmpty() && !out.contains(name)) {
                    out.append(name);
                    if (out.size() >= cap)
                        break;
                }
            }
        }
    }
    out.sort();
    return out;
}

QStringList acpiPowerObjects(const AmlAnalysisResult *aml, int tableIndex)
{
    QStringList out;
    if (!aml || tableIndex < 0)
        return out;
    for (const AmlObject &obj : aml->objects) {
        if (obj.tableIndex == tableIndex && obj.powerRelated && !obj.external) {
            if (!out.contains(obj.name)) {
                out.append(obj.name);
                if (out.size() >= 256)
                    break;
            }
        }
    }
    out.sort();
    return out;
}

struct AcpiPairKey {
    QString signature;
    QString oemTableId;
    int occurrence = 0;
    bool operator<(const AcpiPairKey &o) const
    {
        if (signature != o.signature)
            return signature < o.signature;
        if (oemTableId != o.oemTableId)
            return oemTableId < o.oemTableId;
        return occurrence < o.occurrence;
    }
};

QString backendFor(const AmlAnalysisResult *aml, int tableIndex)
{
    if (!aml)
        return QStringLiteral("not-analyzed");
    for (const AcpiTableDisassembly &d : aml->disassemblies) {
        if (d.tableIndex == tableIndex)
            return d.backend + QLatin1Char(':') + d.status;
    }
    return QStringLiteral("unavailable");
}

} // namespace

SemanticComparisonResult compareSemantic(const SemanticComparisonInputs &inputs, const CancellationToken &token,
                                         const ProgressFn &progress)
{
    SemanticComparisonResult result;
    if (!inputs.oldImage || !inputs.newImage || !inputs.structural) {
        result.error = trSem("Semantic comparison requires both images and a structural comparison result.");
        return result;
    }
    const int maxEntries = std::clamp(inputs.maxEntries <= 0 ? 30000 : inputs.maxEntries, 1, 100000);
    auto addEntry = [&](SemanticComponentEntry entry) {
        if (result.entries.size() >= maxEntries) {
            result.truncated = true;
            return;
        }
        if (entry.changeClass == QStringLiteral("added"))
            ++result.added;
        else if (entry.changeClass == QStringLiteral("removed"))
            ++result.removed;
        else if (entry.changeClass == QStringLiteral("moved_unchanged"))
            ++result.movedUnchanged;
        else if (entry.changeClass == QStringLiteral("recompressed_equivalent"))
            ++result.recompressedEquivalent;
        else if (entry.changeClass == QStringLiteral("metadata_only"))
            ++result.metadataOnly;
        else if (entry.changeClass == QStringLiteral("structural_change"))
            ++result.structuralChanges;
        else if (entry.changeClass == QStringLiteral("potential_functional_change")) {
            ++result.potentialFunctionalChanges;
            entry.potentialFunctionalChange = true;
            entry.requiresFurtherInvestigation = true;
        }
        bump(result.countsByClass, entry.changeClass);
        bump(result.countsByLayer, entry.layer);
        entry.details = entry.details.left(1024);
        result.entries.push_back(std::move(entry));
    };

    // 1. Structural entries classified explicitly, never promoted to behavioral equivalence.
    int idx = 0;
    for (const StructuralDiffEntry &s : inputs.structural->entries) {
        token.throwIfCancelled();
        if (++idx % 250 == 0 && progress)
            progress(static_cast<uint64_t>(idx), static_cast<uint64_t>(std::max<uint64_t>(1, inputs.structural->entries.size())));
        SemanticComponentEntry entry;
        entry.layer = layerFor(s.nodeTypeKey);
        entry.nodeType = s.nodeTypeKey;
        entry.name = s.name;
        entry.guid = s.guid;
        entry.componentId = !s.newStableKey.isEmpty() ? s.newStableKey : (!s.oldStableKey.isEmpty() ? s.oldStableKey : s.key);
        entry.oldOffset = s.oldOffset;
        entry.newOffset = s.newOffset;
        entry.oldSize = s.oldSize;
        entry.newSize = s.newSize;
        entry.oldHash = s.oldHash;
        entry.newHash = s.newHash;
        entry.oldStableKey = s.oldStableKey;
        entry.newStableKey = s.newStableKey;
        entry.depth = s.depth;
        entry.confidence = s.confidence;
        entry.details = s.details;
        if (s.kind == StructuralChangeKind::Added) {
            entry.changeClass = QStringLiteral("added");
        } else if (s.kind == StructuralChangeKind::Removed) {
            entry.changeClass = QStringLiteral("removed");
        } else if (s.kind == StructuralChangeKind::Moved) {
            entry.changeClass = QStringLiteral("moved_unchanged");
            entry.movedUnchanged = true;
            if (entry.confidence == QStringLiteral("confirmed"))
                entry.confidence = QStringLiteral("probable");
            entry.details = trSem("Component moved but content is reported unchanged; positional move is an observation, not behavioral equivalence.") +
                            (entry.details.isEmpty() ? QString() : QLatin1Char(' ') + entry.details);
        } else if (s.kind == StructuralChangeKind::MetadataChanged) {
            entry.changeClass = QStringLiteral("metadata_only");
            entry.metadataOnly = true;
        } else {
            // ContentChanged classification.
            if (s.compressionOnly || s.category == QStringLiteral("compression")) {
                entry.changeClass = QStringLiteral("recompressed_equivalent");
                entry.recompressedEquivalent = true;
                entry.details = trSem("Content differs only in compression representation of equivalent raw bytes; classification is heuristic/probable.") +
                                (entry.details.isEmpty() ? QString() : QLatin1Char(' ') + entry.details);
            } else if (s.paddingOnly || s.relocationMetadataChanged || s.category == QStringLiteral("padding") ||
                       s.category == QStringLiteral("relocation") || s.category == QStringLiteral("metadata")) {
                entry.changeClass = QStringLiteral("metadata_only");
                entry.metadataOnly = true;
            } else if (entry.layer == QStringLiteral("firmware_volume") || entry.layer == QStringLiteral("capsule") ||
                       s.nodeTypeKey == QStringLiteral("free-space") || s.nodeTypeKey == QStringLiteral("padding") ||
                       s.nodeTypeKey == QStringLiteral("unknown")) {
                entry.changeClass = QStringLiteral("structural_change");
                entry.details = trSem("Container/layout structural content changed; impact requires further investigation.") +
                                (entry.details.isEmpty() ? QString() : QLatin1Char(' ') + entry.details);
            } else {
                entry.changeClass = QStringLiteral("potential_functional_change");
                entry.details = trSem("Content changed in a module/section/executable-bearing node; potential functional impact requires further investigation, not proof of vulnerability or behavior.") +
                                (entry.details.isEmpty() ? QString() : QLatin1Char(' ') + entry.details);
            }
        }
        addEntry(std::move(entry));
    }
    result.structuralEntriesClassified = static_cast<int>(result.entries.size());
    result.unchangedKnown = static_cast<int>(inputs.structural->unchangedCount);
    if (progress)
        progress(1, 4);

    // 2. Executable imports/exports/metadata comparison by stable tree key.
    const QVector<ExecutableEntry> oldExes = collectExecutables(*inputs.oldImage, inputs.maxExecutablesPerImage, token);
    const QVector<ExecutableEntry> newExes = collectExecutables(*inputs.newImage, inputs.maxExecutablesPerImage, token);
    QHash<QString, const ExecutableEntry *> newExeByKey;
    for (const ExecutableEntry &e : newExes)
        newExeByKey.insert(e.stableKey, &e);
    for (const ExecutableEntry &oe : oldExes) {
        token.throwIfCancelled();
        const ExecutableEntry *ne = newExeByKey.value(oe.stableKey);
        if (!ne)
            continue;
        const QStringList oldImports = importKeys(oe.info);
        const QStringList newImports = importKeys(ne->info);
        const QStringList oldExports = exportKeys(oe.info);
        const QStringList newExports = exportKeys(ne->info);
        const QStringList importsAdded = setDifference(newImports, oldImports);
        const QStringList importsRemoved = setDifference(oldImports, newImports);
        const QStringList exportsAdded = setDifference(newExports, oldExports);
        const QStringList exportsRemoved = setDifference(oldExports, newExports);
        QStringList metadataDiffs;
        if (oe.info.format != ne->info.format)
            metadataDiffs << trSem("format %1 -> %2").arg(oe.info.format, ne->info.format);
        if (oe.info.arch != ne->info.arch)
            metadataDiffs << trSem("arch %1 -> %2").arg(oe.info.arch, ne->info.arch);
        if (oe.info.entryPoint != ne->info.entryPoint)
            metadataDiffs << trSem("entry point %1 -> %2").arg(formatOffset(oe.info.entryPoint), formatOffset(ne->info.entryPoint));
        if (oe.info.imageBase != ne->info.imageBase)
            metadataDiffs << trSem("image base %1 -> %2").arg(formatOffset(oe.info.imageBase), formatOffset(ne->info.imageBase));
        if (oe.info.subsystem != ne->info.subsystem)
            metadataDiffs << trSem("subsystem %1 -> %2").arg(oe.info.subsystem, ne->info.subsystem);
        if (oe.info.sections.size() != ne->info.sections.size())
            metadataDiffs << trSem("section count %1 -> %2").arg(oe.info.sections.size()).arg(ne->info.sections.size());
        if (oe.info.relocationCount != ne->info.relocationCount)
            metadataDiffs << trSem("relocation count %1 -> %2").arg(oe.info.relocationCount).arg(ne->info.relocationCount);
        if (oe.info.timeDateStamp != ne->info.timeDateStamp)
            metadataDiffs << trSem("timestamp %1 -> %2").arg(oe.info.timeDateStamp).arg(ne->info.timeDateStamp);
        if (oe.info.linkerVersionMajor != ne->info.linkerVersionMajor || oe.info.linkerVersionMinor != ne->info.linkerVersionMinor)
            metadataDiffs << trSem("linker version changed");
        if (importsAdded.isEmpty() && importsRemoved.isEmpty() && exportsAdded.isEmpty() && exportsRemoved.isEmpty() && metadataDiffs.isEmpty())
            continue;
        SemanticComponentEntry entry;
        entry.componentId = QStringLiteral("executable:") + oe.stableKey;
        entry.layer = QStringLiteral("executable");
        entry.nodeType = QStringLiteral("executable");
        entry.name = oe.label;
        entry.guid = QString();
        entry.oldOffset = oe.offset;
        entry.newOffset = ne->offset;
        entry.oldSize = oe.size;
        entry.newSize = ne->size;
        entry.oldStableKey = oe.stableKey;
        entry.newStableKey = ne->stableKey;
        const bool importExportChanged = !importsAdded.isEmpty() || !importsRemoved.isEmpty() || !exportsAdded.isEmpty() || !exportsRemoved.isEmpty();
        entry.changeClass = importExportChanged ? QStringLiteral("potential_functional_change") : QStringLiteral("metadata_only");
        entry.confidence = QStringLiteral("confirmed");
        entry.metadataOnly = !importExportChanged;
        QStringList details;
        if (importExportChanged) {
            if (!importsAdded.isEmpty())
                details << trSem("imports added: %1").arg(importsAdded.join(QStringLiteral(", ")));
            if (!importsRemoved.isEmpty())
                details << trSem("imports removed: %1").arg(importsRemoved.join(QStringLiteral(", ")));
            if (!exportsAdded.isEmpty())
                details << trSem("exports added: %1").arg(exportsAdded.join(QStringLiteral(", ")));
            if (!exportsRemoved.isEmpty())
                details << trSem("exports removed: %1").arg(exportsRemoved.join(QStringLiteral(", ")));
            ++result.executableImportExportChanges;
        }
        if (!metadataDiffs.isEmpty()) {
            details << metadataDiffs.join(QStringLiteral("; "));
            ++result.executableMetadataChanges;
        }
        entry.details = trSem("Executable metadata/import/export changes: %1. Import/export differences are potential functional indicators only, not proof of behavior.").arg(details.join(QStringLiteral(" | ")));
        addEntry(std::move(entry));
    }
    if (progress)
        progress(2, 4);

    // 3. Dependency expression comparison (static GUID sets/before/after).
    const QVector<DepexEntry> oldDepex = collectDepex(*inputs.oldImage, token);
    const QVector<DepexEntry> newDepex = collectDepex(*inputs.newImage, token);
    QHash<QString, const DepexEntry *> newDepexByKey;
    for (const DepexEntry &d : newDepex)
        newDepexByKey.insert(d.stableKey, &d);
    for (const DepexEntry &od : oldDepex) {
        token.throwIfCancelled();
        const DepexEntry *nd = newDepexByKey.value(od.stableKey);
        if (!nd)
            continue;
        const QStringList addedGuids = setDifference(nd->guids, od.guids);
        const QStringList removedGuids = setDifference(od.guids, nd->guids);
        const bool beforeAfterChanged = od.beforeGuid != nd->beforeGuid || od.afterGuid != nd->afterGuid;
        const bool bytesChanged = od.raw != nd->raw;
        if (addedGuids.isEmpty() && removedGuids.isEmpty() && !beforeAfterChanged && !bytesChanged)
            continue;
        SemanticComponentEntry entry;
        entry.componentId = QStringLiteral("depex:") + od.stableKey;
        entry.layer = QStringLiteral("dependency_expression");
        entry.nodeType = QStringLiteral("depex");
        entry.name = od.label;
        entry.oldOffset = od.offset;
        entry.newOffset = nd->offset;
        entry.oldStableKey = od.stableKey;
        entry.newStableKey = nd->stableKey;
        const bool semanticChange = !addedGuids.isEmpty() || !removedGuids.isEmpty() || beforeAfterChanged ||
                                    od.parsed.ok != nd->parsed.ok || od.parsed.complete != nd->parsed.complete;
        entry.changeClass = semanticChange ? QStringLiteral("potential_functional_change") : QStringLiteral("metadata_only");
        entry.confidence = od.parsed.ok && nd->parsed.ok ? QStringLiteral("confirmed") : QStringLiteral("uncertain");
        entry.metadataOnly = !semanticChange;
        entry.details = trSem("Dependency expression changed: GUIDs added [%1], removed [%2], before/after changed: %3, parse status %4/%5 -> %6/%7. Raw byte change: %8; static expression only, never evaluated/executed.")
                            .arg(addedGuids.join(QStringLiteral(", ")), removedGuids.join(QStringLiteral(", ")),
                                 beforeAfterChanged ? trSem("yes") : trSem("no"))
                            .arg(od.parsed.ok ? trSem("valid") : trSem("invalid"), od.parsed.complete ? trSem("complete") : trSem("incomplete"),
                                 nd->parsed.ok ? trSem("valid") : trSem("invalid"), nd->parsed.complete ? trSem("complete") : trSem("incomplete"))
                            .arg(bytesChanged ? trSem("yes") : trSem("no"));
        ++result.depexChanges;
        addEntry(std::move(entry));
    }

    // 4. AMD directory structural observations (raw fields only).
    if (inputs.oldStructures && inputs.newStructures) {
        QHash<QString, const FirmwareStructure *> oldAmd, newAmd;
        for (const FirmwareStructure &s : inputs.oldStructures->structures) {
            if (s.kind.startsWith(QStringLiteral("amd")))
                oldAmd.insert(s.key, &s);
        }
        for (const FirmwareStructure &s : inputs.newStructures->structures) {
            if (s.kind.startsWith(QStringLiteral("amd")))
                newAmd.insert(s.key, &s);
        }
        auto addAmdChange = [&](const QString &key, const FirmwareStructure *o, const FirmwareStructure *n, const QString &details) {
            SemanticComponentEntry entry;
            entry.componentId = QStringLiteral("amd:") + key;
            entry.layer = QStringLiteral("amd_directory");
            entry.nodeType = o ? o->kind : (n ? n->kind : QStringLiteral("amd-directory"));
            entry.name = o ? o->name : (n ? n->name : key);
            entry.changeClass = (!o || !n) ? ((n && !o) ? QStringLiteral("added") : QStringLiteral("removed")) : QStringLiteral("structural_change");
            entry.confidence = o ? o->confidence : n->confidence;
            entry.oldOffset = o ? o->physicalOffset : kInvalidOffset;
            entry.newOffset = n ? n->physicalOffset : kInvalidOffset;
            entry.oldSize = o ? o->size : 0;
            entry.newSize = n ? n->size : 0;
            entry.details = trSem("AMD directory raw structural change: %1. Entry fields are raw observations and not assigned vendor semantics.").arg(details);
            ++result.amdDirectoryChanges;
            addEntry(std::move(entry));
        };
        QSet<QString> keys;
        for (auto it = oldAmd.constBegin(); it != oldAmd.constEnd(); ++it)
            keys.insert(it.key());
        for (auto it = newAmd.constBegin(); it != newAmd.constEnd(); ++it)
            keys.insert(it.key());
        QStringList sortedKeys = keys.values();
        sortedKeys.sort();
        for (const QString &key : sortedKeys) {
            const FirmwareStructure *o = oldAmd.value(key, nullptr);
            const FirmwareStructure *n = newAmd.value(key, nullptr);
            if (o && !n) {
                addAmdChange(key, o, nullptr, trSem("directory absent in new revision"));
                continue;
            }
            if (!o && n) {
                addAmdChange(key, nullptr, n, trSem("new directory observation"));
                continue;
            }
            QStringList fieldChanges;
            QMap<QString, QString> of, nf;
            for (const StructureField &f : o->fields)
                of.insert(f.name, f.value);
            for (const StructureField &f : n->fields)
                nf.insert(f.name, f.value);
            for (auto it = of.constBegin(); it != of.constEnd(); ++it) {
                const QString nv = nf.value(it.key());
                if (nv != it.value())
                    fieldChanges << QStringLiteral("%1: %2 -> %3").arg(it.key(), it.value().left(96), nv.left(96));
            }
            for (auto it = nf.constBegin(); it != nf.constEnd(); ++it) {
                if (!of.contains(it.key()))
                    fieldChanges << QStringLiteral("%1: (absent) -> %2").arg(it.key(), it.value().left(96));
            }
            if (!fieldChanges.isEmpty()) {
                std::sort(fieldChanges.begin(), fieldChanges.end());
                addAmdChange(key, o, n, fieldChanges.join(QStringLiteral("; ")));
            }
        }
    }

    // 5. ACPI table and method comparison (header, payload hash, namespace methods/devices/power objects).
    if (inputs.oldAcpi && inputs.newAcpi) {
        const int maxTables = std::clamp(inputs.maxAcpiTablesPerImage <= 0 ? 512 : inputs.maxAcpiTablesPerImage, 1, 2048);
        QMap<AcpiPairKey, int> oldMap, newMap;
        QMap<QString, int> occurrencesByKey;
        for (int i = 0; i < static_cast<int>(inputs.oldAcpi->tables.size()) && i < maxTables; ++i) {
            const AcpiTable &t = inputs.oldAcpi->tables[static_cast<size_t>(i)];
            const QString k = t.signature + QLatin1Char('|') + t.oemTableId;
            AcpiPairKey pk{t.signature, t.oemTableId, occurrencesByKey.value(k, 0)};
            occurrencesByKey[k] = pk.occurrence + 1;
            oldMap.insert(pk, i);
        }
        occurrencesByKey.clear();
        for (int i = 0; i < static_cast<int>(inputs.newAcpi->tables.size()) && i < maxTables; ++i) {
            const AcpiTable &t = inputs.newAcpi->tables[static_cast<size_t>(i)];
            const QString k = t.signature + QLatin1Char('|') + t.oemTableId;
            AcpiPairKey pk{t.signature, t.oemTableId, occurrencesByKey.value(k, 0)};
            occurrencesByKey[k] = pk.occurrence + 1;
            newMap.insert(pk, i);
        }
        if (inputs.oldAcpi->tables.size() > static_cast<size_t>(maxTables) ||
            inputs.newAcpi->tables.size() > static_cast<size_t>(maxTables)) {
            result.truncated = true;
            result.warnings.append(trSem("ACPI table comparison capped at %1 table(s) per image.").arg(maxTables));
        }
        std::set<AcpiPairKey> allKeys;
        for (auto it = oldMap.constBegin(); it != oldMap.constEnd(); ++it)
            allKeys.insert(it.key());
        for (auto it = newMap.constBegin(); it != newMap.constEnd(); ++it)
            allKeys.insert(it.key());
        for (const AcpiPairKey &pk : allKeys) {
            token.throwIfCancelled();
            const bool hasOld = oldMap.contains(pk), hasNew = newMap.contains(pk);
            const int oi = hasOld ? oldMap.value(pk) : -1;
            const int ni = hasNew ? newMap.value(pk) : -1;
            const AcpiTable *ot = hasOld ? &inputs.oldAcpi->tables[static_cast<size_t>(oi)] : nullptr;
            const AcpiTable *nt = hasNew ? &inputs.newAcpi->tables[static_cast<size_t>(ni)] : nullptr;
            AcpiTableComparison tcmp;
            tcmp.signature = pk.signature;
            tcmp.oemTableId = pk.oemTableId;
            tcmp.oldIndex = oi;
            tcmp.newIndex = ni;
            if (ot) {
                tcmp.oldOemId = ot->oemId;
                tcmp.oldLength = ot->availableLength;
                tcmp.oldChecksumValid = ot->checksumValid;
                tcmp.oldRevision = ot->revision;
                tcmp.oldBackend = backendFor(inputs.oldAml, oi);
                tcmp.oldMethods = acpiObjectNames(inputs.oldAml, oi, QStringLiteral("Method"), *ot);
                tcmp.oldDevices = acpiObjectNames(inputs.oldAml, oi, QStringLiteral("Device"), *ot);
                tcmp.oldPowerObjects = acpiPowerObjects(inputs.oldAml, oi);
                QByteArray bytes;
                if (extractAcpiTableBytes(*ot, bytes))
                    tcmp.oldPayloadHash = payloadHash(bytes);
            }
            if (nt) {
                tcmp.newOemId = nt->oemId;
                tcmp.newLength = nt->availableLength;
                tcmp.newChecksumValid = nt->checksumValid;
                tcmp.newRevision = nt->revision;
                tcmp.newBackend = backendFor(inputs.newAml, ni);
                tcmp.newMethods = acpiObjectNames(inputs.newAml, ni, QStringLiteral("Method"), *nt);
                tcmp.newDevices = acpiObjectNames(inputs.newAml, ni, QStringLiteral("Device"), *nt);
                tcmp.newPowerObjects = acpiPowerObjects(inputs.newAml, ni);
                QByteArray bytes;
                if (extractAcpiTableBytes(*nt, bytes))
                    tcmp.newPayloadHash = payloadHash(bytes);
            }
            QStringList details;
            if (!ot && nt) {
                tcmp.change = QStringLiteral("added");
                ++result.acpiTablesAdded;
                details << trSem("ACPI table added (%1 bytes, checksum %2)").arg(nt->availableLength).arg(nt->checksumValid ? trSem("valid") : trSem("mismatch"));
                SemanticComponentEntry e;
                e.componentId = QStringLiteral("acpi-table:%1:%2#%3").arg(pk.signature, pk.oemTableId).arg(pk.occurrence);
                e.layer = QStringLiteral("acpi_table");
                e.nodeType = pk.signature;
                e.name = pk.signature + QLatin1Char(' ') + pk.oemTableId;
                e.changeClass = QStringLiteral("added");
                e.confidence = nt->checksumValid ? QStringLiteral("confirmed") : QStringLiteral("probable");
                e.newOffset = nt->physicalOffset;
                e.newSize = nt->availableLength;
                e.newStableKey = QStringLiteral("acpi:%1").arg(ni);
                e.details = details.join(QStringLiteral("; "));
                addEntry(std::move(e));
            } else if (ot && !nt) {
                tcmp.change = QStringLiteral("removed");
                ++result.acpiTablesRemoved;
                details << trSem("ACPI table removed (%1 bytes)").arg(ot->availableLength);
                SemanticComponentEntry e;
                e.componentId = QStringLiteral("acpi-table:%1:%2#%3").arg(pk.signature, pk.oemTableId).arg(pk.occurrence);
                e.layer = QStringLiteral("acpi_table");
                e.nodeType = pk.signature;
                e.name = pk.signature + QLatin1Char(' ') + pk.oemTableId;
                e.changeClass = QStringLiteral("removed");
                e.confidence = ot->checksumValid ? QStringLiteral("confirmed") : QStringLiteral("probable");
                e.oldOffset = ot->physicalOffset;
                e.oldSize = ot->availableLength;
                e.oldStableKey = QStringLiteral("acpi:%1").arg(oi);
                e.details = details.join(QStringLiteral("; "));
                addEntry(std::move(e));
            } else {
                const bool headerChanged = ot->revision != nt->revision || ot->oemId != nt->oemId || ot->oemTableId != nt->oemTableId ||
                                           ot->creatorId != nt->creatorId || ot->creatorRevision != nt->creatorRevision ||
                                           ot->availableLength != nt->availableLength || ot->checksumValid != nt->checksumValid ||
                                           ot->declaredLength != nt->declaredLength;
                bool payloadChanged = false;
                if (!tcmp.oldPayloadHash.isEmpty() && !tcmp.newPayloadHash.isEmpty())
                    payloadChanged = tcmp.oldPayloadHash != tcmp.newPayloadHash;
                else
                    payloadChanged = ot->availableLength != nt->availableLength || ot->amlCandidates != nt->amlCandidates;
                tcmp.methodsAdded = setDifference(tcmp.newMethods, tcmp.oldMethods);
                tcmp.methodsRemoved = setDifference(tcmp.oldMethods, tcmp.newMethods);
                const QStringList powerAdded = setDifference(tcmp.newPowerObjects, tcmp.oldPowerObjects);
                const QStringList powerRemoved = setDifference(tcmp.oldPowerObjects, tcmp.newPowerObjects);
                result.acpiMethodsAdded += tcmp.methodsAdded.size();
                result.acpiMethodsRemoved += tcmp.methodsRemoved.size();
                if (payloadChanged && headerChanged)
                    tcmp.change = QStringLiteral("modified_header_and_payload");
                else if (payloadChanged)
                    tcmp.change = QStringLiteral("modified_payload");
                else if (headerChanged)
                    tcmp.change = QStringLiteral("metadata_only");
                else
                    tcmp.change = QStringLiteral("unchanged");
                if (!payloadChanged && !headerChanged && tcmp.methodsAdded.isEmpty() && tcmp.methodsRemoved.isEmpty()) {
                    ++result.acpiTablesUnchanged;
                } else {
                    ++result.acpiTablesModified;
                    if (payloadChanged || !tcmp.methodsAdded.isEmpty() || !tcmp.methodsRemoved.isEmpty())
                        details << trSem("payload hash %1 -> %2").arg(tcmp.oldPayloadHash.left(16), tcmp.newPayloadHash.left(16));
                    if (headerChanged)
                        details << trSem("header/revision/checksum/length metadata changed");
                    if (!tcmp.methodsAdded.isEmpty())
                        details << trSem("methods added: %1").arg(tcmp.methodsAdded.mid(0, 16).join(QStringLiteral(", ")));
                    if (!tcmp.methodsRemoved.isEmpty())
                        details << trSem("methods removed: %1").arg(tcmp.methodsRemoved.mid(0, 16).join(QStringLiteral(", ")));
                    if (!powerAdded.isEmpty() || !powerRemoved.isEmpty())
                        details << trSem("power-related objects added [%1] removed [%2]").arg(powerAdded.mid(0, 12).join(QStringLiteral(", ")), powerRemoved.mid(0, 12).join(QStringLiteral(", ")));
                    if (details.isEmpty())
                        details << trSem("table payload or header differs");
                    tcmp.details = details.join(QStringLiteral("; "));
                    SemanticComponentEntry e;
                    e.componentId = QStringLiteral("acpi-table:%1:%2#%3").arg(pk.signature, pk.oemTableId).arg(pk.occurrence);
                    e.layer = QStringLiteral("acpi_table");
                    e.nodeType = pk.signature;
                    e.name = pk.signature + QLatin1Char(' ') + pk.oemTableId;
                    e.changeClass = (payloadChanged || !tcmp.methodsAdded.isEmpty() || !tcmp.methodsRemoved.isEmpty())
                                        ? QStringLiteral("potential_functional_change")
                                        : (headerChanged ? (ot->availableLength != nt->availableLength ? QStringLiteral("structural_change") : QStringLiteral("metadata_only")) : QStringLiteral("metadata_only"));
                    e.confidence = ot->checksumValid && nt->checksumValid ? QStringLiteral("confirmed") : QStringLiteral("probable");
                    e.oldOffset = ot->physicalOffset;
                    e.newOffset = nt->physicalOffset;
                    e.oldSize = ot->availableLength;
                    e.newSize = nt->availableLength;
                    e.oldHash = tcmp.oldPayloadHash;
                    e.newHash = tcmp.newPayloadHash;
                    e.oldStableKey = QStringLiteral("acpi:%1").arg(oi);
                    e.newStableKey = QStringLiteral("acpi:%1").arg(ni);
                    e.details = trSem("ACPI table change (%1): %2. Method/power-object comparisons use %3/%4; hashes/names indicate structural evidence only, not behavioral equivalence.")
                                    .arg(tcmp.change, details.join(QStringLiteral("; ")), tcmp.oldBackend, tcmp.newBackend);
                    addEntry(std::move(e));
                    int addedObjCount = 0;
                    for (const QString &m : tcmp.methodsAdded) {
                        if (addedObjCount++ >= 32)
                            break;
                        SemanticComponentEntry me;
                        me.componentId = QStringLiteral("acpi-object:%1:%2#%3:%4").arg(pk.signature, pk.oemTableId).arg(pk.occurrence).arg(m);
                        me.layer = QStringLiteral("acpi_object");
                        me.nodeType = QStringLiteral("Method");
                        me.name = m;
                        me.changeClass = QStringLiteral("added");
                        me.confidence = (inputs.newAml && inputs.newAml->usedExternal) ? QStringLiteral("confirmed") : QStringLiteral("heuristic");
                        me.newOffset = nt->physicalOffset;
                        me.newStableKey = QStringLiteral("acpi:%1:%2").arg(ni).arg(m);
                        me.details = trSem("ACPI method added in table %1 %2 (%3 namespace). Static namespace evidence only; AML is never executed.").arg(pk.signature, pk.oemTableId, tcmp.newBackend);
                        addEntry(std::move(me));
                    }
                    addedObjCount = 0;
                    for (const QString &m : tcmp.methodsRemoved) {
                        if (addedObjCount++ >= 32)
                            break;
                        SemanticComponentEntry me;
                        me.componentId = QStringLiteral("acpi-object:%1:%2#%3:%4").arg(pk.signature, pk.oemTableId).arg(pk.occurrence).arg(m);
                        me.layer = QStringLiteral("acpi_object");
                        me.nodeType = QStringLiteral("Method");
                        me.name = m;
                        me.changeClass = QStringLiteral("removed");
                        me.confidence = (inputs.oldAml && inputs.oldAml->usedExternal) ? QStringLiteral("confirmed") : QStringLiteral("heuristic");
                        me.oldOffset = ot->physicalOffset;
                        me.oldStableKey = QStringLiteral("acpi:%1:%2").arg(oi).arg(m);
                        me.details = trSem("ACPI method removed from table %1 %2 (%3 namespace). Static namespace evidence only; AML is never executed.").arg(pk.signature, pk.oemTableId, tcmp.oldBackend);
                        addEntry(std::move(me));
                    }
                }
            }
            result.acpiTables.push_back(std::move(tcmp));
        }
    } else {
        result.warnings.append(trSem("ACPI tables were not supplied to semantic comparison; ACPI table/method differences were not evaluated."));
    }
    if (progress)
        progress(3, 4);

    if (inputs.structural->truncated)
        result.warnings.append(trSem("Structural comparison input was truncated; semantic classification covers retained entries only."));
    if (result.truncated)
        result.warnings.append(trSem("Semantic comparison reached its entry bound; further differences were omitted explicitly."));
    result.summary = trSem("Semantic comparison: %1 classified entries (%2 added, %3 removed, %4 moved-unchanged, %5 recompressed-equivalent, %6 metadata-only, %7 structural, %8 potential-functional requiring further investigation); %9 known unchanged structural item(s); ACPI %10 table(s) added/%11 removed/%12 modified/%13 unchanged, methods +%14/-%15; executable import/export changes %16, metadata-only %17; dependency-expression changes %18; AMD directory changes %19. Matching metadata/hashes do not prove behavioral equivalence.")
                         .arg(result.structuralEntriesClassified)
                         .arg(result.added)
                         .arg(result.removed)
                         .arg(result.movedUnchanged)
                         .arg(result.recompressedEquivalent)
                         .arg(result.metadataOnly)
                         .arg(result.structuralChanges)
                         .arg(result.potentialFunctionalChanges)
                         .arg(result.unchangedKnown)
                         .arg(result.acpiTablesAdded)
                         .arg(result.acpiTablesRemoved)
                         .arg(result.acpiTablesModified)
                         .arg(result.acpiTablesUnchanged)
                         .arg(result.acpiMethodsAdded)
                         .arg(result.acpiMethodsRemoved)
                         .arg(result.executableImportExportChanges)
                         .arg(result.executableMetadataChanges)
                         .arg(result.depexChanges)
                         .arg(result.amdDirectoryChanges);
    result.ok = true;
    if (progress)
        progress(4, 4);
    return result;
}

QJsonObject semanticComponentEntryToJson(const SemanticComponentEntry &entry)
{
    QJsonObject o;
    o.insert(QStringLiteral("componentId"), entry.componentId);
    o.insert(QStringLiteral("layer"), entry.layer);
    o.insert(QStringLiteral("nodeType"), entry.nodeType);
    o.insert(QStringLiteral("name"), entry.name);
    o.insert(QStringLiteral("guid"), entry.guid);
    o.insert(QStringLiteral("changeClass"), entry.changeClass);
    o.insert(QStringLiteral("confidence"), entry.confidence);
    o.insert(QStringLiteral("potentialFunctionalChange"), entry.potentialFunctionalChange);
    o.insert(QStringLiteral("requiresFurtherInvestigation"), entry.requiresFurtherInvestigation);
    o.insert(QStringLiteral("recompressedEquivalent"), entry.recompressedEquivalent);
    o.insert(QStringLiteral("metadataOnly"), entry.metadataOnly);
    o.insert(QStringLiteral("movedUnchanged"), entry.movedUnchanged);
    o.insert(QStringLiteral("oldOffset"), entry.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(entry.oldOffset));
    o.insert(QStringLiteral("newOffset"), entry.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(entry.newOffset));
    o.insert(QStringLiteral("oldSize"), static_cast<double>(entry.oldSize));
    o.insert(QStringLiteral("newSize"), static_cast<double>(entry.newSize));
    o.insert(QStringLiteral("oldHash"), entry.oldHash);
    o.insert(QStringLiteral("newHash"), entry.newHash);
    o.insert(QStringLiteral("oldStableKey"), entry.oldStableKey);
    o.insert(QStringLiteral("newStableKey"), entry.newStableKey);
    o.insert(QStringLiteral("details"), entry.details);
    o.insert(QStringLiteral("depth"), entry.depth);
    return o;
}

QJsonObject acpiTableComparisonToJson(const AcpiTableComparison &t)
{
    QJsonObject o;
    o.insert(QStringLiteral("signature"), t.signature);
    o.insert(QStringLiteral("oemTableId"), t.oemTableId);
    o.insert(QStringLiteral("oldOemId"), t.oldOemId);
    o.insert(QStringLiteral("newOemId"), t.newOemId);
    o.insert(QStringLiteral("oldIndex"), t.oldIndex);
    o.insert(QStringLiteral("newIndex"), t.newIndex);
    o.insert(QStringLiteral("change"), t.change);
    o.insert(QStringLiteral("oldPayloadHash"), t.oldPayloadHash);
    o.insert(QStringLiteral("newPayloadHash"), t.newPayloadHash);
    o.insert(QStringLiteral("oldLength"), static_cast<double>(t.oldLength));
    o.insert(QStringLiteral("newLength"), static_cast<double>(t.newLength));
    o.insert(QStringLiteral("oldChecksumValid"), t.oldChecksumValid);
    o.insert(QStringLiteral("newChecksumValid"), t.newChecksumValid);
    o.insert(QStringLiteral("oldRevision"), t.oldRevision);
    o.insert(QStringLiteral("newRevision"), t.newRevision);
    o.insert(QStringLiteral("oldBackend"), t.oldBackend);
    o.insert(QStringLiteral("newBackend"), t.newBackend);
    o.insert(QStringLiteral("oldMethods"), QJsonArray::fromStringList(t.oldMethods));
    o.insert(QStringLiteral("newMethods"), QJsonArray::fromStringList(t.newMethods));
    o.insert(QStringLiteral("methodsAdded"), QJsonArray::fromStringList(t.methodsAdded));
    o.insert(QStringLiteral("methodsRemoved"), QJsonArray::fromStringList(t.methodsRemoved));
    o.insert(QStringLiteral("oldDevices"), QJsonArray::fromStringList(t.oldDevices));
    o.insert(QStringLiteral("newDevices"), QJsonArray::fromStringList(t.newDevices));
    o.insert(QStringLiteral("powerAdded"), QJsonArray::fromStringList(t.powerAdded));
    o.insert(QStringLiteral("powerRemoved"), QJsonArray::fromStringList(t.powerRemoved));
    o.insert(QStringLiteral("details"), t.details);
    return o;
}

QJsonObject semanticComparisonToJson(const SemanticComparisonResult &result)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.semantic-comparison.v1"));
    root.insert(QStringLiteral("ok"), result.ok);
    root.insert(QStringLiteral("error"), result.error);
    root.insert(QStringLiteral("methodology"), result.methodology);
    root.insert(QStringLiteral("summary"), result.summary);
    root.insert(QStringLiteral("truncated"), result.truncated);
    root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    QJsonObject counts;
    counts.insert(QStringLiteral("structuralEntriesClassified"), result.structuralEntriesClassified);
    counts.insert(QStringLiteral("added"), result.added);
    counts.insert(QStringLiteral("removed"), result.removed);
    counts.insert(QStringLiteral("movedUnchanged"), result.movedUnchanged);
    counts.insert(QStringLiteral("recompressedEquivalent"), result.recompressedEquivalent);
    counts.insert(QStringLiteral("metadataOnly"), result.metadataOnly);
    counts.insert(QStringLiteral("structuralChanges"), result.structuralChanges);
    counts.insert(QStringLiteral("potentialFunctionalChanges"), result.potentialFunctionalChanges);
    counts.insert(QStringLiteral("unchangedKnown"), result.unchangedKnown);
    counts.insert(QStringLiteral("acpiTablesAdded"), result.acpiTablesAdded);
    counts.insert(QStringLiteral("acpiTablesRemoved"), result.acpiTablesRemoved);
    counts.insert(QStringLiteral("acpiTablesModified"), result.acpiTablesModified);
    counts.insert(QStringLiteral("acpiTablesUnchanged"), result.acpiTablesUnchanged);
    counts.insert(QStringLiteral("acpiMethodsAdded"), result.acpiMethodsAdded);
    counts.insert(QStringLiteral("acpiMethodsRemoved"), result.acpiMethodsRemoved);
    counts.insert(QStringLiteral("executableImportExportChanges"), result.executableImportExportChanges);
    counts.insert(QStringLiteral("executableMetadataChanges"), result.executableMetadataChanges);
    counts.insert(QStringLiteral("depexChanges"), result.depexChanges);
    counts.insert(QStringLiteral("amdDirectoryChanges"), result.amdDirectoryChanges);
    root.insert(QStringLiteral("counts"), counts);
    QJsonObject byClass;
    for (auto it = result.countsByClass.constBegin(); it != result.countsByClass.constEnd(); ++it)
        byClass.insert(it.key(), it.value());
    root.insert(QStringLiteral("countsByClass"), byClass);
    QJsonObject byLayer;
    for (auto it = result.countsByLayer.constBegin(); it != result.countsByLayer.constEnd(); ++it)
        byLayer.insert(it.key(), it.value());
    root.insert(QStringLiteral("countsByLayer"), byLayer);
    QJsonArray entries;
    for (const SemanticComponentEntry &e : result.entries)
        entries.append(semanticComponentEntryToJson(e));
    root.insert(QStringLiteral("entries"), entries);
    QJsonArray tables;
    for (const AcpiTableComparison &t : result.acpiTables)
        tables.append(acpiTableComparisonToJson(t));
    root.insert(QStringLiteral("acpiTables"), tables);
    root.insert(QStringLiteral("limits"), trSem("Raw hashes/metadata/structure changes are observations only; recompressed-equivalent and moved-unchanged are probabilistic; potential functional changes need further investigation and are not vulnerability or behavioral equivalence findings."));
    return root;
}

QByteArray renderSemanticComparisonHtml(const SemanticComparisonResult &result, const QString &oldLabel, const QString &newLabel)
{
    QString html;
    html += QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>FirmwareScope semantic comparison</title>"
                           "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111;background:#fff}table{border-collapse:collapse;width:100%;margin:12px 0}"
                           "th,td{border:1px solid #ccc;padding:4px 7px;font-size:12px;text-align:left;vertical-align:top}th{background:#eef2f6}"
                           "code{font-family:monospace}.summary{padding:10px;background:#f4f6f8;border:1px solid #ccd} .warn{color:#8a4b00}</style></head><body>");
    html += QStringLiteral("<h1>FirmwareScope semantic firmware comparison</h1>");
    html += QStringLiteral("<p><b>A (old):</b> <code>%1</code> &rarr; <b>B (new):</b> <code>%2</code></p>").arg(htmlEsc(oldLabel), htmlEsc(newLabel));
    html += QStringLiteral("<div class=\"summary\">%1</div>").arg(htmlEsc(result.summary));
    html += QStringLiteral("<p class=\"warn\">%1</p>").arg(htmlEsc(trSem("Hashes, metadata and structural similarity do not establish behavioral equivalence. Potential functional changes require further investigation; no vulnerability, exploitability or runtime behavior is asserted.")));
    html += QStringLiteral("<h2>Classified component entries</h2><table><tr><th>Class</th><th>Layer</th><th>Name / GUID</th><th>Old</th><th>New</th><th>Confidence</th><th>Details</th></tr>");
    int row = 0;
    for (const SemanticComponentEntry &e : result.entries) {
        if (++row > 2000) {
            html += QStringLiteral("<tr><td colspan=\"7\">... further semantic entries omitted (bounded HTML rendering)</td></tr>");
            break;
        }
        html += QStringLiteral("<tr><td>%1</td><td>%2</td><td>%3<br><code>%4</code></td><td>%5 / %6</td><td>%7 / %8</td><td>%9</td><td>%10</td></tr>")
                    .arg(htmlEsc(e.changeClass), htmlEsc(e.layer), htmlEsc(e.name), htmlEsc(e.guid),
                         e.oldOffset == kInvalidOffset ? QStringLiteral("-") : htmlEsc(formatOffset(e.oldOffset)), QString::number(e.oldSize),
                         e.newOffset == kInvalidOffset ? QStringLiteral("-") : htmlEsc(formatOffset(e.newOffset)), QString::number(e.newSize),
                         htmlEsc(e.confidence), htmlEsc(e.details));
    }
    html += QStringLiteral("</table><h2>ACPI table and method comparison</h2>");
    if (result.acpiTables.isEmpty()) {
        html += QStringLiteral("<p>ACPI comparison data was not available or contained no tables.</p>");
    } else {
        html += QStringLiteral("<table><tr><th>Signature / OEM Table ID</th><th>Change</th><th>Old/New length</th><th>Payload hashes</th><th>Methods added/removed</th><th>Backends</th></tr>");
        for (const AcpiTableComparison &t : result.acpiTables) {
            html += QStringLiteral("<tr><td>%1 / %2</td><td>%3</td><td>%4 / %5</td><td><code>%6</code> &rarr; <code>%7</code></td><td>+%8 / -%9</td><td>%10 &rarr; %11</td></tr>")
                        .arg(htmlEsc(t.signature), htmlEsc(t.oemTableId), htmlEsc(t.change))
                        .arg(t.oldLength)
                        .arg(t.newLength)
                        .arg(htmlEsc(t.oldPayloadHash.left(16)), htmlEsc(t.newPayloadHash.left(16)))
                        .arg(htmlEsc(t.methodsAdded.mid(0, 16).join(QStringLiteral(", "))), htmlEsc(t.methodsRemoved.mid(0, 16).join(QStringLiteral(", "))))
                        .arg(htmlEsc(t.oldBackend), htmlEsc(t.newBackend));
        }
        html += QStringLiteral("</table>");
    }
    if (!result.warnings.isEmpty()) {
        html += QStringLiteral("<h2>Warnings and limits</h2><ul>");
        for (const QString &w : result.warnings)
            html += QStringLiteral("<li>%1</li>").arg(htmlEsc(w));
        html += QStringLiteral("</ul>");
    }
    html += QStringLiteral("</body></html>\n");
    return html.toUtf8();
}

} // namespace fs
