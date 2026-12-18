#include "graph/RelationshipGraph.h"

#include "core/Guid.h"
#include "executables/Executable.h"

#include <QCoreApplication>
#include <QMap>
#include <QSet>
#include <QStringList>

#include <algorithm>
#include <map>
#include <utility>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("RelationshipGraph", text);
}

QString guidString(const std::optional<Guid> &guid)
{
    return guid ? QString::fromStdString(guid->toString()) : QString();
}

QString nodeKind(const FirmwareNode *node)
{
    switch (node->type) {
    case NodeType::Image: return QStringLiteral("image");
    case NodeType::FirmwareVolume: return QStringLiteral("firmware-volume");
    case NodeType::Capsule: return QStringLiteral("capsule");
    case NodeType::FmpImage: return QStringLiteral("fmp-image");
    case NodeType::File: return QStringLiteral("file");
    case NodeType::CompressedSection:
    case NodeType::GuidDefinedSection: return QStringLiteral("compressed-section");
    case NodeType::Section:
        if (node->sectionType == 0x10 || node->sectionType == 0x12 || node->sectionType == 0x11)
            return QStringLiteral("executable");
        return QStringLiteral("section");
    case NodeType::FreeSpace: return QStringLiteral("free-space");
    case NodeType::Padding: return QStringLiteral("padding");
    case NodeType::Unknown: return QStringLiteral("unknown");
    }
    return QStringLiteral("unknown");
}

QString nodeLabel(const FirmwareNode *node)
{
    if (!node->name.isEmpty())
        return node->name;
    if (node->type == NodeType::File)
        return fileTypeLabel(static_cast<uint8_t>(node->fileType));
    if (node->guid)
        return QString::fromStdString(node->guid->toString());
    if (node->type == NodeType::FirmwareVolume)
        return tr("Firmware volume");
    return nodeTypeLabel(node->type);
}

QString nodeSubtitle(const FirmwareNode *node)
{
    QStringList parts;
    parts << nodeTypeLabel(node->type);
    if (node->type == NodeType::File)
        parts << tr("type 0x%1").arg(node->fileType, 2, 16, QLatin1Char('0'));
    if (node->guid)
        parts << QString::fromStdString(node->guid->toString());
    parts << tr("size %1").arg(node->size);
    if (node->derived)
        parts << tr("derived/logical %1 (anchor %2)").arg(formatOffset(node->logicalOffset), formatOffset(node->physicalOffset));
    else
        parts << tr("physical %1").arg(formatOffset(node->physicalOffset));
    return parts.join(QStringLiteral(" · "));
}

struct NodeInfo {
    QVariantMap data;
    int depth = 0;
};

struct Builder {
    const RelationshipGraphInputs &inputs;
    const QSet<QString> &expanded;
    const CancellationToken &token;
    int maxNodes = 480;
    int maxEdges = 1000;
    bool truncated = false;
    QStringList warnings;
    QHash<QString, int> nodeIndex;
    std::vector<NodeInfo> nodes;
    QSet<QString> edgeKeys;
    QVariantList edges;
    QHash<const FirmwareNode *, QString> treeIds;
    QHash<const FirmwareNode *, QString> treeKeys;
    QHash<QString, QString> visibleKeyToId;
    QHash<QString, const FirmwareNode *> visibleIdToNode;
    QHash<const FirmwareNode *, QString> otherKeys;

    Builder(const RelationshipGraphInputs &in, const QSet<QString> &ex, const CancellationToken &tok)
        : inputs(in), expanded(ex), token(tok)
    {
        maxNodes = std::clamp(inputs.maxNodes, 16, 4000);
        maxEdges = std::clamp(inputs.maxEdges, 16, 12000);
    }

    QString addNode(const QString &id, const QString &kind, const QString &label, const QString &subtitle,
                    int depth, bool confirmed, const QString &confidence, const QString &provenance,
                    const QVariantMap &extra = {})
    {
        if (id.isEmpty())
            return {};
        const auto existing = nodeIndex.constFind(id);
        if (existing != nodeIndex.constEnd())
            return id;
        if (static_cast<int>(nodes.size()) >= maxNodes) {
            truncated = true;
            return {};
        }
        QVariantMap m = extra;
        m.insert(QStringLiteral("id"), id);
        m.insert(QStringLiteral("kind"), kind);
        m.insert(QStringLiteral("label"), label);
        m.insert(QStringLiteral("subtitle"), subtitle);
        m.insert(QStringLiteral("depth"), depth);
        m.insert(QStringLiteral("confirmed"), confirmed);
        m.insert(QStringLiteral("confidence"), confidence);
        m.insert(QStringLiteral("provenance"), provenance);
        nodeIndex.insert(id, static_cast<int>(nodes.size()));
        nodes.push_back({m, depth});
        return id;
    }

    void addEdge(const QString &from, const QString &to, const QString &kind, const QString &label,
                 bool confirmed, const QString &confidence)
    {
        if (from.isEmpty() || to.isEmpty() || !nodeIndex.contains(from) || !nodeIndex.contains(to))
            return;
        const QString key = from + QLatin1Char('|') + to + QLatin1Char('|') + kind;
        if (edgeKeys.contains(key))
            return;
        if (edges.size() >= maxEdges) {
            truncated = true;
            return;
        }
        edgeKeys.insert(key);
        QVariantMap e;
        e.insert(QStringLiteral("id"), QStringLiteral("edge:%1").arg(edges.size()));
        e.insert(QStringLiteral("from"), from);
        e.insert(QStringLiteral("to"), to);
        e.insert(QStringLiteral("kind"), kind);
        e.insert(QStringLiteral("label"), label);
        e.insert(QStringLiteral("confirmed"), confirmed);
        e.insert(QStringLiteral("confidence"), confidence);
        edges.append(e);
    }

    void indexTree(const FirmwareNode *node, const QString &parentKey, QString &outKey)
    {
        if (!node)
            return;
        const QString key = firmwareNodeStableKey(node, parentKey);
        treeKeys.insert(node, key);
        outKey = key;
        if (node->type == NodeType::Image) {
            token.throwIfCancelled();
            treeIds.insert(node, QStringLiteral("image:root"));
            for (const auto &child : node->children) {
                QString childKey;
                indexTree(child.get(), key, childKey);
            }
            return;
        }
        treeIds.insert(node, QStringLiteral("node:") + key);
        for (const auto &child : node->children) {
            QString childKey;
            indexTree(child.get(), key, childKey);
        }
    }

    QVariantMap treeNodeExtra(const FirmwareNode *node, const QString &id, const QString &imageSide,
                              const QString &imageSha)
    {
        QVariantMap extra;
        extra.insert(QStringLiteral("stableKey"), treeKeys.value(node));
        extra.insert(QStringLiteral("locator"), id);
        extra.insert(QStringLiteral("guid"), guidString(node->guid));
        extra.insert(QStringLiteral("sourceKind"), node->derived ? QStringLiteral("derived") : QStringLiteral("original"));
        extra.insert(QStringLiteral("derived"), node->derived);
        extra.insert(QStringLiteral("physicalOffset"), formatOffset(node->physicalOffset));
        extra.insert(QStringLiteral("logicalOffset"), formatOffset(node->logicalOffset));
        extra.insert(QStringLiteral("size"), static_cast<double>(node->size));
        extra.insert(QStringLiteral("integrity"), node->integrity);
        extra.insert(QStringLiteral("imageSide"), imageSide);
        extra.insert(QStringLiteral("imageSha256"), imageSha);
        return extra;
    }

    std::vector<std::pair<QString, const FirmwareNode *>> visibleOrdered() const
    {
        std::vector<std::pair<QString, const FirmwareNode *>> ordered;
        ordered.reserve(static_cast<size_t>(visibleIdToNode.size()));
        for (auto it = visibleIdToNode.constBegin(); it != visibleIdToNode.constEnd(); ++it)
            ordered.push_back({it.key(), it.value()});
        std::sort(ordered.begin(), ordered.end(),
                  [](const auto &a, const auto &b) { return a.first < b.first; });
        return ordered;
    }

    void addTreeChild(const FirmwareNode *parent, const FirmwareNode *child, int depth, const QString &parentId,
                      const QString &imageSide, const QString &imageSha, const QString &imageLabel)
    {
        const QString id = treeIds.value(child);
        if (id.isEmpty())
            return;
        const bool childConfirmed = child->integrity == QStringLiteral("valid") || child->integrity == QStringLiteral("unverified");
        const QString confidence = child->integrity == QStringLiteral("invalid") || child->integrity == QStringLiteral("unsupported")
                                       ? QStringLiteral("probable")
                                       : QStringLiteral("confirmed");
        const QString provenance = child->provenance.isEmpty()
                                       ? (child->derived ? tr("Derived/decoded stream") : tr("Original image bytes"))
                                       : child->provenance;
        const QString added = addNode(id, nodeKind(child), nodeLabel(child), nodeSubtitle(child), depth, childConfirmed,
                                      confidence, provenance, treeNodeExtra(child, id, imageSide, imageSha));
        if (added.isEmpty())
            return;
        visibleKeyToId.insert(treeKeys.value(child), id);
        visibleIdToNode.insert(id, child);
        const bool decodedLayer = (parent->type == NodeType::CompressedSection || parent->type == NodeType::GuidDefinedSection) &&
                                  child->derived;
        addEdge(parentId, id, decodedLayer ? QStringLiteral("decoded-layer") : QStringLiteral("contains"),
                decodedLayer ? tr("compressed/decoded content layer") : tr("contains"), true, QStringLiteral("confirmed"));
    }

    void expandTree()
    {
        const FirmwareNode *root = inputs.image ? inputs.image->root.get() : nullptr;
        if (!root)
            return;
        const QString rootId = QStringLiteral("image:root");
        QVariantMap rootExtra;
        rootExtra.insert(QStringLiteral("stableKey"), QString());
        rootExtra.insert(QStringLiteral("imageSide"), QStringLiteral("A"));
        rootExtra.insert(QStringLiteral("imageSha256"), inputs.imageSha256);
        rootExtra.insert(QStringLiteral("sourceKind"), QStringLiteral("original"));
        rootExtra.insert(QStringLiteral("derived"), false);
        rootExtra.insert(QStringLiteral("physicalOffset"), formatOffset(0));
        rootExtra.insert(QStringLiteral("logicalOffset"), formatOffset(0));
        rootExtra.insert(QStringLiteral("size"), static_cast<double>(root->size));
        QVariantMap rootData = rootExtra;
        rootData.insert(QStringLiteral("role"), QStringLiteral("artifact"));
        if (addNode(rootId, QStringLiteral("image"), inputs.imageLabel.isEmpty() ? tr("Firmware image") : inputs.imageLabel,
                    inputs.imageSha256.isEmpty() ? tr("Parsed firmware artifact") : tr("SHA-256 %1").arg(inputs.imageSha256),
                    0, true, QStringLiteral("confirmed"),
                    inputs.imageSha256.isEmpty() ? tr("Parsed firmware artifact") : tr("Parsed artifact %1").arg(inputs.imageSha256),
                    rootData)
                .isEmpty())
            return;
        if (!expanded.contains(rootId))
            return;
        const int childCap = std::clamp(inputs.maxChildrenPerExpansion, 1, 4096);
        QList<const FirmwareNode *> children;
        for (const auto &c : root->children)
            children.append(c.get());
        int shown = 0;
        for (const FirmwareNode *child : children) {
            token.throwIfCancelled();
            if (shown >= childCap)
                break;
            addTreeChild(root, child, 1, rootId, QStringLiteral("A"), inputs.imageSha256, inputs.imageLabel);
            ++shown;
        }
        if (shown < children.size()) {
            QVariantMap more;
            more.insert(QStringLiteral("expandable"), false);
            addNode(QStringLiteral("more:%1").arg(rootId), QStringLiteral("more"),
                    tr("+%1 more top-level entries (bounded rendering)").arg(children.size() - shown),
                    tr("Narrow the investigation or increase expansion bounds for more detail"), 1, true,
                    QStringLiteral("confirmed"), tr("Graph rendering bound"), more);
            addEdge(rootId, QStringLiteral("more:%1").arg(rootId), QStringLiteral("more"), tr("truncated children"), true,
                    QStringLiteral("confirmed"));
        }
        // Breadth-first expansion of nodes selected by the caller.
        struct Pending {
            const FirmwareNode *node;
            QString id;
            int depth;
        };
        std::vector<Pending> queue;
        for (const FirmwareNode *child : children) {
            const QString id = treeIds.value(child);
            if (!id.isEmpty() && visibleIdToNode.contains(id))
                queue.push_back({child, id, 1});
        }
        for (size_t qi = 0; qi < queue.size(); ++qi) {
            token.throwIfCancelled();
            const Pending cur = queue[qi];
            if (!expanded.contains(cur.id))
                continue;
            const int nextDepth = cur.depth + 1;
            if (cur.node->children.empty())
                continue;
            int shownChildren = 0;
            for (const auto &child : cur.node->children) {
                token.throwIfCancelled();
                if (shownChildren >= childCap)
                    break;
                const size_t nodeCountBefore = nodes.size();
                addTreeChild(cur.node, child.get(), nextDepth, cur.id, QStringLiteral("A"), inputs.imageSha256, inputs.imageLabel);
                if (nodes.size() > nodeCountBefore) {
                    ++shownChildren;
                    const QString cid = treeIds.value(child.get());
                    if (!cid.isEmpty() && visibleIdToNode.contains(cid))
                        queue.push_back({child.get(), cid, nextDepth});
                }
            }
            if (shownChildren < static_cast<int>(cur.node->children.size())) {
                const QString moreId = QStringLiteral("more:%1").arg(cur.id);
                QVariantMap more;
                more.insert(QStringLiteral("expandable"), false);
                if (!addNode(moreId, QStringLiteral("more"),
                             tr("+%1 more children (bounded rendering)").arg(cur.node->children.size() - shownChildren),
                             tr("Graph expansion cap reached for this parent"), nextDepth, true, QStringLiteral("confirmed"),
                             tr("Graph rendering bound"), more)
                         .isEmpty())
                    addEdge(cur.id, moreId, QStringLiteral("more"), tr("truncated children"), true, QStringLiteral("confirmed"));
            }
        }
    }

    void addAnnotations()
    {
        if (inputs.annotations.isEmpty())
            return;
        QStringList keys = inputs.annotations.keys();
        keys.sort();
        int added = 0;
        for (const QString &key : keys) {
            if (added >= 32)
                break;
            const QString target = visibleKeyToId.value(key, nodeIndex.contains(key) ? key : QString());
            if (target.isEmpty() || !nodeIndex.contains(target))
                continue;
            const QStringList lines = inputs.annotations.value(key);
            for (int i = 0; i < lines.size() && i < 4 && added < 32; ++i) {
                const QString text = lines.at(i).simplified().left(400);
                if (text.isEmpty())
                    continue;
                const QString id = QStringLiteral("annotation:%1:%2").arg(target).arg(i);
                QVariantMap extra;
                extra.insert(QStringLiteral("stableKey"), key);
                extra.insert(QStringLiteral("annotationText"), text);
                extra.insert(QStringLiteral("expandable"), false);
                addNode(id, QStringLiteral("annotation"), tr("User annotation"), text,
                        nodes[nodeIndex.value(target)].depth + 1, false, QStringLiteral("user_context"),
                        tr("Project annotation (user-provided context, not analyzed firmware evidence)"), extra);
                addEdge(target, id, QStringLiteral("annotated-by"), tr("has user annotation"), false, QStringLiteral("user_context"));
                ++added;
            }
        }
    }

    void addDuplicateGuidEdges()
    {
        std::map<QString, std::vector<std::pair<QString, const FirmwareNode *>>> groups;
        for (const auto &[id, node] : visibleOrdered()) {
            if (node->type != NodeType::File || !node->guid || node->guid->isNil() || node->guid->isErased())
                continue;
            const QString g = QString::fromStdString(node->guid->toString());
            if (g == QStringLiteral("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"))
                continue;
            groups[g].push_back({id, node});
        }
        int hubs = 0;
        for (const auto &[guid, entries] : groups) {
            if (entries.size() < 2 || hubs >= 64)
                continue;
            ++hubs;
            const QString hubId = QStringLiteral("guid:%1").arg(guid);
            int maxDepth = 1;
            for (const auto &e : entries)
                maxDepth = std::max(maxDepth, nodes[nodeIndex.value(e.first)].depth);
            QVariantMap extra;
            extra.insert(QStringLiteral("guid"), guid);
            extra.insert(QStringLiteral("expandable"), false);
            addNode(hubId, QStringLiteral("module-guid"), tr("Module GUID"), guid, maxDepth + 1, true,
                    QStringLiteral("confirmed"), tr("FFS file GUID values observed on parsed files"), extra);
            for (const auto &e : entries)
                addEdge(e.first, hubId, QStringLiteral("duplicate-guid"),
                        tr("duplicate module GUID instance (structural observation)"), true, QStringLiteral("confirmed"));
        }
    }

    void addExecutableSymbols()
    {
        int execNodes = 0;
        int symbolCount = 0;
        const auto ordered = visibleOrdered();
        for (const auto &[id, node] : ordered) {
            token.throwIfCancelled();
            if (execNodes >= 16 || symbolCount >= 96)
                break;
            if (!(node->type == NodeType::Section || node->type == NodeType::CompressedSection || node->type == NodeType::GuidDefinedSection))
                continue;
            if (node->sectionType != 0x10 && node->sectionType != 0x12 && node->sectionType != 0x11)
                continue;
            const uint64_t payloadSize = node->payloadSize();
            if (!node->source || payloadSize < 4 || payloadSize > 64ULL * 1024 * 1024)
                continue;
            if (!node->source->inRange(node->payloadOffset(), payloadSize))
                continue;
            const Bytes payload = node->source->read(node->payloadOffset(), payloadSize);
            const bool magic = (payload[0] == 'M' && payload[1] == 'Z') ||
                               (payload[0] == 'V' && payload[1] == 'Z') ||
                               (payload[0] == 0x7F && payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F');
            if (!magic)
                continue;
            ++execNodes;
            const ExecutableInfo exe = inspectExecutable(payload, token);
            if (!exe.valid)
                continue;
            int perExec = 0;
            for (int i = 0; i < static_cast<int>(exe.imports.size()) && i < 12 && perExec < 16 && symbolCount < 96; ++i) {
                const auto &imp = exe.imports[static_cast<size_t>(i)];
                const QString name = imp.name.trimmed().isEmpty() ? QStringLiteral("ordinal_%1").arg(imp.ordinal) : imp.name;
                if (name.isEmpty())
                    continue;
                const QString symId = QStringLiteral("symbol:%1:import:%2").arg(id).arg(i);
                QVariantMap extra;
                extra.insert(QStringLiteral("stableKey"), treeKeys.value(node));
                extra.insert(QStringLiteral("address"), formatOffset(imp.addressRva));
                extra.insert(QStringLiteral("expandable"), false);
                if (addNode(symId, QStringLiteral("imported-symbol"), name,
                            imp.library.isEmpty() ? tr("Imported symbol") : tr("Imported symbol · library %1").arg(imp.library),
                            nodes[nodeIndex.value(id)].depth + 1, true, QStringLiteral("confirmed"),
                            tr("Parsed executable import directory from %1").arg(nodeSubtitle(node)), extra)
                        .isEmpty())
                    break;
                addEdge(id, symId, QStringLiteral("imports"), tr("imports symbol"), true, QStringLiteral("confirmed"));
                ++perExec;
                ++symbolCount;
            }
            for (int i = 0; i < static_cast<int>(exe.exports.size()) && i < 8 && perExec < 16 && symbolCount < 96; ++i) {
                const auto &exp = exe.exports[static_cast<size_t>(i)];
                const QString name = exp.name.trimmed();
                if (name.isEmpty())
                    continue;
                const QString symId = QStringLiteral("symbol:%1:export:%2").arg(id).arg(i);
                QVariantMap extra;
                extra.insert(QStringLiteral("stableKey"), treeKeys.value(node));
                extra.insert(QStringLiteral("address"), formatOffset(exp.rva));
                extra.insert(QStringLiteral("expandable"), false);
                if (addNode(symId, QStringLiteral("exported-symbol"), name,
                            exp.forwarder ? tr("Forwarded export: %1").arg(exp.forwarderTarget) : tr("Exported symbol"),
                            nodes[nodeIndex.value(id)].depth + 1, true, QStringLiteral("confirmed"),
                            tr("Parsed executable export directory from %1").arg(nodeSubtitle(node)), extra)
                        .isEmpty())
                    break;
                addEdge(id, symId, QStringLiteral("exports"), tr("exports symbol"), true, QStringLiteral("confirmed"));
                ++perExec;
                ++symbolCount;
            }
        }
    }

    void addGhidraRelationships()
    {
        if (!inputs.ghidra || inputs.ghidra->empty())
            return;
        int analysesAdded = 0;
        int functionCount = 0;
        for (const GhidraAnalysisResult &analysis : *inputs.ghidra) {
            token.throwIfCancelled();
            if (!analysis.ok || analysesAdded >= 4 || functionCount >= 72)
                continue;
            QString moduleId;
            const QString moduleGuid = analysis.moduleGuid.trimmed().toUpper();
            if (!moduleGuid.isEmpty()) {
                for (const auto &[id, node] : visibleOrdered()) {
                    if (node->type == NodeType::File && node->guid &&
                        QString::fromStdString(node->guid->toString()).compare(moduleGuid, Qt::CaseInsensitive) == 0) {
                        moduleId = id;
                        break;
                    }
                }
            }
            if (moduleId.isEmpty()) {
                for (const auto &[id, node] : visibleOrdered()) {
                    if (node->physicalOffset == analysis.nodePhysicalOffset && node->logicalOffset == analysis.nodeLogicalOffset &&
                        !analysis.provenance.isEmpty() && node->type == NodeType::Section) {
                        moduleId = id;
                        break;
                    }
                }
            }
            if (moduleId.isEmpty())
                continue;
            ++analysesAdded;
            const int baseDepth = nodes[nodeIndex.value(moduleId)].depth + 1;
            QHash<QString, QString> functionIds;
            const int maxFunctions = std::min<int>(static_cast<int>(analysis.functions.size()), 24);
            for (int fi = 0; fi < maxFunctions && functionCount < 72; ++fi) {
                const GhidraFunction &fn = analysis.functions[static_cast<size_t>(fi)];
                if (fn.name.isEmpty())
                    continue;
                const QString fid = QStringLiteral("ghidra:%1:%2:%3").arg(moduleId).arg(fi).arg(fn.entry, 0, 16);
                QVariantMap extra;
                extra.insert(QStringLiteral("stableKey"), treeKeys.value(visibleIdToNode.value(moduleId)));
                extra.insert(QStringLiteral("functionName"), fn.name);
                extra.insert(QStringLiteral("entry"), formatOffset(fn.entry));
                extra.insert(QStringLiteral("address"), formatOffset(fn.entry));
                extra.insert(QStringLiteral("moduleGuid"), analysis.moduleGuid);
                extra.insert(QStringLiteral("expandable"), false);
                if (addNode(fid, QStringLiteral("ghidra-function"), fn.name,
                            tr("Ghidra function @ %1 · %2").arg(formatOffset(fn.entry), fn.signature), baseDepth, false,
                            QStringLiteral("tool_interpretation"),
                            tr("Imported Ghidra analysis (%1, %2); decompiler and symbol output are tool interpretations, not verified source")
                                .arg(analysis.ghidraVersion.isEmpty() ? tr("version unavailable") : analysis.ghidraVersion,
                                     analysis.moduleGuid.isEmpty() ? tr("module context") : analysis.moduleGuid),
                            extra)
                        .isEmpty())
                    break;
                addEdge(moduleId, fid, QStringLiteral("ghidra-function"), tr("analyzed function (tool interpretation)"), false,
                        QStringLiteral("tool_interpretation"));
                if (!functionIds.contains(fn.name))
                    functionIds.insert(fn.name, fid);
                ++functionCount;
            }
            // Function-to-function caller/callee edges only when both endpoints were rendered.
            for (int fi = 0; fi < maxFunctions; ++fi) {
                const GhidraFunction &fn = analysis.functions[static_cast<size_t>(fi)];
                const QString fromId = functionIds.value(fn.name);
                if (fromId.isEmpty())
                    continue;
                for (int ci = 0; ci < std::min<int>(static_cast<int>(fn.callees.size()), 16); ++ci) {
                    const QString callee = fn.callees[static_cast<size_t>(ci)].name;
                    const QString toId = functionIds.value(callee);
                    if (!toId.isEmpty() && toId != fromId)
                        addEdge(fromId, toId, QStringLiteral("calls"), tr("calls (Ghidra reference interpretation)"), false,
                                QStringLiteral("tool_interpretation"));
                }
                for (int ci = 0; ci < std::min<int>(static_cast<int>(fn.callers.size()), 8); ++ci) {
                    const QString caller = fn.callers[static_cast<size_t>(ci)].name;
                    const QString fromCaller = functionIds.value(caller);
                    if (!fromCaller.isEmpty() && fromCaller != fromId)
                        addEdge(fromCaller, fromId, QStringLiteral("calls"), tr("calls (Ghidra reference interpretation)"), false,
                                QStringLiteral("tool_interpretation"));
                }
            }
        }
    }

    void addAcpiRelationships()
    {
        if (!inputs.acpi || inputs.acpi->tables.empty() || !nodeIndex.contains(QStringLiteral("image:root")))
            return;
        const QString groupId = QStringLiteral("acpi:group");
        const int rootDepth = nodes[nodeIndex.value(QStringLiteral("image:root"))].depth;
        QVariantMap extra;
        extra.insert(QStringLiteral("expandable"), true);
        extra.insert(QStringLiteral("tableCount"), static_cast<int>(inputs.acpi->tables.size()));
        if (addNode(groupId, QStringLiteral("acpi-group"),
                    tr("ACPI tables (%1)").arg(inputs.acpi->tables.size()),
                    tr("Tables discovered in original and decoded streams; checksum-validated structure"),
                    rootDepth + 1, true, QStringLiteral("confirmed"), tr("ACPI scanner results"), extra)
                .isEmpty())
            return;
        addEdge(QStringLiteral("image:root"), groupId, QStringLiteral("contains"), tr("contains ACPI discovery group"), true,
                QStringLiteral("confirmed"));
        if (!expanded.contains(groupId))
            return;
        const int maxTables = std::min<int>(static_cast<int>(inputs.acpi->tables.size()), 64);
        for (int i = 0; i < maxTables; ++i) {
            token.throwIfCancelled();
            const AcpiTable &table = inputs.acpi->tables[static_cast<size_t>(i)];
            const QString id = QStringLiteral("acpi:%1").arg(i);
            QVariantMap e;
            e.insert(QStringLiteral("tableIndex"), i);
            e.insert(QStringLiteral("signature"), table.signature);
            e.insert(QStringLiteral("derived"), table.derived);
            e.insert(QStringLiteral("sourceKind"), table.sourceKind);
            e.insert(QStringLiteral("physicalOffset"), formatOffset(table.physicalOffset));
            e.insert(QStringLiteral("logicalOffset"), formatOffset(table.logicalOffset));
            e.insert(QStringLiteral("offset"), formatOffset(table.offset));
            e.insert(QStringLiteral("stableKey"), QString());
            e.insert(QStringLiteral("expandable"), false);
            const bool ok = table.checksumValid;
            if (addNode(id, QStringLiteral("acpi-table"),
                        QStringLiteral("%1 — %2").arg(table.signature, table.summary),
                        table.derived ? tr("logical %1 · physical anchor %2 · %3")
                                            .arg(formatOffset(table.logicalOffset), formatOffset(table.physicalOffset), table.provenance)
                                      : tr("physical %1 · %2").arg(formatOffset(table.offset), table.provenance),
                        rootDepth + 2, ok, ok ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                        table.provenance, e)
                    .isEmpty())
                break;
            addEdge(groupId, id, QStringLiteral("contains"), tr("discovered ACPI table"), ok,
                    ok ? QStringLiteral("confirmed") : QStringLiteral("probable"));
            const auto ordered = visibleOrdered();
            for (const auto &[visibleId, treeNode] : ordered) {
                if (treeNode->physicalOffset == table.physicalOffset && treeNode->type != NodeType::Image) {
                    addEdge(id, visibleId, QStringLiteral("located-in"),
                            table.derived ? tr("decoded stream anchored at this container") : tr("physical location"),
                            true, QStringLiteral("confirmed"));
                    break;
                }
            }
        }
        if (maxTables < static_cast<int>(inputs.acpi->tables.size())) {
            truncated = true;
            addNode(QStringLiteral("more:%1").arg(groupId), QStringLiteral("more"),
                    tr("+%1 more ACPI tables (bounded rendering)").arg(inputs.acpi->tables.size() - maxTables),
                    tr("Table rendering bound reached"), rootDepth + 2, true, QStringLiteral("confirmed"),
                    tr("Graph rendering bound"), {});
            addEdge(groupId, QStringLiteral("more:%1").arg(groupId), QStringLiteral("more"), tr("truncated ACPI tables"),
                    true, QStringLiteral("confirmed"));
        }
    }

    void indexOtherTree(const FirmwareNode *node, const QString &parentKey, QHash<const FirmwareNode *, QString> &keys)
    {
        if (!node)
            return;
        const QString key = firmwareNodeStableKey(node, parentKey);
        keys.insert(node, key);
        for (const auto &child : node->children)
            indexOtherTree(child.get(), key, keys);
    }

    void addRevisionRelationships()
    {
        if (!inputs.otherImage || !inputs.comparison || !inputs.comparison->ok || inputs.image == inputs.otherImage)
            return;
        QHash<const FirmwareNode *, QString> otherNodeKeys;
        indexOtherTree(inputs.otherImage->root.get(), QString(), otherNodeKeys);
        QHash<QString, const FirmwareNode *> byKey;
        for (auto it = otherNodeKeys.constBegin(); it != otherNodeKeys.constEnd(); ++it)
            byKey.insert(it.value(), it.key());
        int edgesAdded = 0;
        for (const StructuralDiffEntry &entry : inputs.comparison->entries) {
            token.throwIfCancelled();
            if (edgesAdded >= 32)
                break;
            if (entry.oldStableKey.isEmpty())
                continue;
            const QString visibleId = visibleKeyToId.value(entry.oldStableKey);
            if (visibleId.isEmpty())
                continue;
            const QString kind = structuralChangeKey(entry.kind);
            const bool confirmed = entry.confidence == QStringLiteral("confirmed");
            if (!entry.newStableKey.isEmpty()) {
                const FirmwareNode *otherNode = byKey.value(entry.newStableKey, nullptr);
                if (!otherNode)
                    continue;
                const QString otherId = QStringLiteral("revision:%1").arg(entry.newStableKey);
                QVariantMap extra;
                extra.insert(QStringLiteral("stableKey"), entry.newStableKey);
                extra.insert(QStringLiteral("imageSide"), QStringLiteral("B"));
                extra.insert(QStringLiteral("imageSha256"), inputs.otherImageSha256);
                extra.insert(QStringLiteral("sourceKind"), otherNode->derived ? QStringLiteral("derived") : QStringLiteral("original"));
                extra.insert(QStringLiteral("physicalOffset"), formatOffset(otherNode->physicalOffset));
                extra.insert(QStringLiteral("logicalOffset"), formatOffset(otherNode->logicalOffset));
                extra.insert(QStringLiteral("guid"), guidString(otherNode->guid));
                extra.insert(QStringLiteral("category"), entry.category);
                extra.insert(QStringLiteral("expandable"), false);
                if (addNode(otherId, nodeKind(otherNode),
                            inputs.otherImageLabel.isEmpty() ? tr("Revision B: %1").arg(nodeLabel(otherNode))
                                                             : tr("%1: %2").arg(inputs.otherImageLabel, nodeLabel(otherNode)),
                            entry.details.left(240), nodes[nodeIndex.value(visibleId)].depth + 1, confirmed,
                            entry.confidence, tr("Revision comparison counterpart; %1").arg(entry.details), extra)
                        .isEmpty())
                    break;
                addEdge(visibleId, otherId, QStringLiteral("revision-") + kind,
                        entry.category.isEmpty() ? kind : entry.category, confirmed, entry.confidence);
                ++edgesAdded;
            } else if (entry.kind == StructuralChangeKind::Removed) {
                const QString otherId = QStringLiteral("revision:removed:%1").arg(edgesAdded);
                QVariantMap extra;
                extra.insert(QStringLiteral("imageSide"), QStringLiteral("B"));
                extra.insert(QStringLiteral("imageSha256"), inputs.otherImageSha256);
                extra.insert(QStringLiteral("expandable"), false);
                if (addNode(otherId, QStringLiteral("revision-change"), tr("Removed in revision B"),
                            entry.details.left(240), nodes[nodeIndex.value(visibleId)].depth + 1, confirmed,
                            entry.confidence, tr("Revision comparison removed entry"), extra)
                        .isEmpty())
                    break;
                addEdge(visibleId, otherId, QStringLiteral("revision-removed"), tr("removed in comparison revision"),
                        confirmed, entry.confidence);
                ++edgesAdded;
            }
        }
    }

    void layoutAndAssign()
    {
        std::map<int, std::vector<int>> columns;
        for (int i = 0; i < static_cast<int>(nodes.size()); ++i)
            columns[nodes[static_cast<size_t>(i)].depth].push_back(i);
        for (auto &[depth, indices] : columns) {
            for (size_t row = 0; row < indices.size(); ++row) {
                const int idx = indices[row];
                nodes[static_cast<size_t>(idx)].data.insert(QStringLiteral("x"), 40.0 + depth * 270.0);
                nodes[static_cast<size_t>(idx)].data.insert(QStringLiteral("y"), 40.0 + static_cast<double>(row) * 88.0);
                nodes[static_cast<size_t>(idx)].data.insert(QStringLiteral("w"), 234.0);
                nodes[static_cast<size_t>(idx)].data.insert(QStringLiteral("h"), 66.0);
            }
        }
    }
};

} // namespace

QString relationshipNodeId(const FirmwareNode *node, const QString &parentKey)
{
    if (!node || node->type == NodeType::Image)
        return QStringLiteral("image:root");
    return QStringLiteral("node:") + firmwareNodeStableKey(node, parentKey);
}

QVariantMap buildRelationshipGraph(const RelationshipGraphInputs &inputs, const QSet<QString> &expandedIds,
                                   const CancellationToken &token)
{
    QVariantMap result;
    result.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.relationship-graph.v1"));
    result.insert(QStringLiteral("imageLabel"), inputs.imageLabel);
    result.insert(QStringLiteral("imageSha256"), inputs.imageSha256);
    result.insert(QStringLiteral("maxNodes"), inputs.maxNodes);
    result.insert(QStringLiteral("maxEdges"), inputs.maxEdges);
    if (!inputs.image || !inputs.image->root) {
        result.insert(QStringLiteral("nodes"), QVariantList{});
        result.insert(QStringLiteral("edges"), QVariantList{});
        result.insert(QStringLiteral("nodeCount"), 0);
        result.insert(QStringLiteral("edgeCount"), 0);
        result.insert(QStringLiteral("truncated"), false);
        result.insert(QStringLiteral("warnings"), QStringList{tr("No parsed firmware image is available.")});
        return result;
    }
    Builder builder(inputs, expandedIds, token);
    QString rootKey;
    builder.indexTree(inputs.image->root.get(), QString(), rootKey);
    builder.expandTree();
    if (builder.nodeIndex.contains(QStringLiteral("image:root"))) {
        builder.addAnnotations();
        builder.addDuplicateGuidEdges();
        builder.addExecutableSymbols();
        builder.addGhidraRelationships();
        builder.addAcpiRelationships();
        builder.addRevisionRelationships();
    }
    builder.layoutAndAssign();
    QVariantList nodeList;
    nodeList.reserve(static_cast<qsizetype>(builder.nodes.size()));
    for (const auto &info : builder.nodes)
        nodeList.append(info.data);
    result.insert(QStringLiteral("nodes"), nodeList);
    result.insert(QStringLiteral("edges"), builder.edges);
    result.insert(QStringLiteral("nodeCount"), static_cast<int>(nodeList.size()));
    result.insert(QStringLiteral("edgeCount"), static_cast<int>(builder.edges.size()));
    result.insert(QStringLiteral("truncated"), builder.truncated);
    result.insert(QStringLiteral("warnings"), builder.warnings);
    return result;
}

} // namespace fs
