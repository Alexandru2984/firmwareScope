#include "research/ResearchGraph.h"
#include "lab/LabEvidence.h"
#include "lab/LabCommon.h"

#include "core/Version.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QRegularExpression>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QQueue>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trGraph(const char *text)
{
    return QCoreApplication::translate("ResearchGraph", text);
}

QString deterministicKey(const QString &text, int length)
{
    return QString::fromLatin1(QCryptographicHash::hash(text.toUtf8(), QCryptographicHash::Sha256).toHex().left(length));
}

QString evidenceClassForAssociation(const QString &associationKey)
{
    if (associationKey == QStringLiteral("exact_reproducible_binary") || associationKey == QStringLiteral("source_explicitly_identified"))
        return QStringLiteral("reference");
    if (associationKey == QStringLiteral("strong_component_identification") || associationKey == QStringLiteral("probable_source_association"))
        return QStringLiteral("heuristic");
    if (associationKey == QStringLiteral("conflicting_evidence") || associationKey == QStringLiteral("external_reference_only") ||
        associationKey == QStringLiteral("insufficient_evidence"))
        return QStringLiteral("heuristic");
    return QStringLiteral("reference");
}

class GraphBuilder {
public:
    explicit GraphBuilder(const ResearchGraphOptions &options)
        : options_(options)
    {
    }

    bool addNode(const ResearchGraphNode &node)
    {
        if (node.id.isEmpty())
            return false;
        auto it = nodeIndex_.find(node.id);
        if (it != nodeIndex_.end()) {
            // Merge additional metadata into an existing content-addressed or shared node.
            ResearchGraphNode &existing = nodes_[it.value()];
            if (existing.firmwareSha.isEmpty() && !node.firmwareSha.isEmpty())
                existing.firmwareSha = node.firmwareSha;
            if (existing.artifactSha.isEmpty() && !node.artifactSha.isEmpty())
                existing.artifactSha = node.artifactSha;
            for (auto mt = node.metadata.constBegin(); mt != node.metadata.constEnd(); ++mt) {
                if (!existing.metadata.contains(mt.key()))
                    existing.metadata.insert(mt.key(), mt.value());
            }
            return true;
        }
        if (nodes_.size() >= std::max(1, options_.maxNodes)) {
            truncated_ = true;
            if (warnings_.size() < 32)
                warnings_.append(trGraph("Knowledge graph node bound (%1) reached; additional nodes were omitted.").arg(options_.maxNodes));
            return false;
        }
        nodeIndex_.insert(node.id, nodes_.size());
        nodes_.append(node);
        return true;
    }

    bool hasNode(const QString &id) const { return nodeIndex_.contains(id); }

    ResearchGraphNode *node(const QString &id)
    {
        auto it = nodeIndex_.find(id);
        return it == nodeIndex_.end() ? nullptr : &nodes_[it.value()];
    }

    bool addEdge(const QString &source, const QString &target, const QString &type, const QString &provenance,
                 const QString &evidenceClass, const QJsonObject &metadata = {})
    {
        if (!nodeIndex_.contains(source) || !nodeIndex_.contains(target) || source == target)
            return false;
        const QString id = source + QLatin1Char('|') + type + QLatin1Char('|') + target;
        if (edgeIds_.contains(id))
            return true;
        if (edges_.size() >= std::max(1, options_.maxEdges)) {
            truncated_ = true;
            if (warnings_.size() < 32)
                warnings_.append(trGraph("Knowledge graph edge bound (%1) reached; additional relationships were omitted.").arg(options_.maxEdges));
            return false;
        }
        ResearchGraphEdge e;
        e.id = id;
        e.source = source;
        e.target = target;
        e.type = type.left(64);
        e.provenance = provenance.left(500);
        bool authoritative = false;
        bool userDefined = false;
        bool heuristic = false;
        if (evidenceClass == QStringLiteral("authoritative_structural")) {
            authoritative = true;
        } else if (evidenceClass == QStringLiteral("user_defined")) {
            userDefined = true;
        } else if (evidenceClass == QStringLiteral("heuristic") || evidenceClass == QStringLiteral("reference")) {
            heuristic = true;
        }
        e.evidenceClass = evidenceClass.left(40);
        e.authoritative = authoritative;
        e.userDefined = userDefined;
        e.heuristic = heuristic;
        e.metadata = metadata;
        edgeIds_.insert(id);
        edges_.append(e);
        return true;
    }

    ResearchGraphResult finish(const QString &limitation, const QStringList &extraWarnings = {})
    {
        ResearchGraphResult r;
        r.ok = true;
        r.nodes = nodes_;
        r.edges = edges_;
        r.nodeCount = static_cast<int>(nodes_.size());
        r.edgeCount = static_cast<int>(edges_.size());
        r.truncated = truncated_;
        r.warnings = warnings_;
        for (const QString &w : extraWarnings) {
            if (r.warnings.size() < 64)
                r.warnings.append(w.left(500));
        }
        r.limitation = limitation;
        for (const ResearchGraphEdge &e : r.edges) {
            if (e.authoritative)
                ++r.authoritativeEdges;
            else if (e.userDefined)
                ++r.userDefinedEdges;
            else if (e.heuristic)
                ++r.heuristicEdges;
            else if (e.evidenceClass == QStringLiteral("tool_output"))
                ++r.toolOutputEdges;
            else
                ++r.observedMetadataEdges;
        }
        r.summary = trGraph("Research knowledge graph with %1 node(s) and %2 typed edge(s): %3 authoritative structural, %4 observed metadata, %5 tool output, %6 heuristic/reference, %7 user-defined%8.")
                        .arg(r.nodeCount)
                        .arg(r.edgeCount)
                        .arg(r.authoritativeEdges)
                        .arg(r.observedMetadataEdges)
                        .arg(r.toolOutputEdges)
                        .arg(r.heuristicEdges)
                        .arg(r.userDefinedEdges)
                        .arg(r.truncated ? trGraph("; truncated at configured bounds") : QString());
        return r;
    }

private:
    ResearchGraphOptions options_;
    QHash<QString, int> nodeIndex_;
    QSet<QString> edgeIds_;
    QVector<ResearchGraphNode> nodes_;
    QVector<ResearchGraphEdge> edges_;
    QStringList warnings_;
    bool truncated_ = false;
};

QString normalizeScopeLabel(const QString &scope)
{
    return scope.trimmed().left(200);
}

QStringList parseDependencyNames(const QString &depends)
{
    QStringList out;
    const QStringList parts = depends.split(QRegularExpression(QStringLiteral("[,;\\s]+")), Qt::SkipEmptyParts);
    for (QString p : parts) {
        p = p.trimmed();
        if (p.contains(QLatin1Char('(')))
            p = p.left(p.indexOf(QLatin1Char('(')));
        for (const QString &op : {QStringLiteral(">="), QStringLiteral("<="), QStringLiteral(">>"), QStringLiteral("<<"), QStringLiteral("="), QStringLiteral(">"), QStringLiteral("<")}) {
            if (p.contains(op)) {
                p = p.left(p.indexOf(op));
                break;
            }
        }
        p = p.trimmed().toLower();
        if (!p.isEmpty() && p.size() <= 200 && !out.contains(p))
            out.append(p);
    }
    return out;
}

} // namespace

ResearchGraphResult buildResearchKnowledgeGraph(const ResearchGraphInputs &inputs, const ResearchGraphOptions &options,
                                                const CancellationToken &token)
{
    ResearchGraphResult failResult;
    const bool corpusOpen = inputs.corpus && inputs.corpus->isOpen();
    if (!corpusOpen && !inputs.experiment) {
        failResult.error = trGraph("Corpus is not open for knowledge graph construction.");
        return failResult;
    }
    const CorpusIndex *corpusPtr = corpusOpen ? inputs.corpus : nullptr;
    ResearchGraphOptions opts = options;
    opts.maxNodes = std::clamp(opts.maxNodes, 16, 20000);
    opts.maxEdges = std::clamp(opts.maxEdges, 16, 60000);
    opts.focusDepth = std::clamp(opts.focusDepth, 0, opts.maxNeighborhoodDepth);
    GraphBuilder gb(opts);
    const QString limitation = trGraph("Corpus knowledge graph relationships carry explicit provenance and evidence class. Containment edges reflect parsed structure/paths; metadata/component/package edges reflect observed indexed metadata; dependency edges come only from declared package metadata; shared-content/similarity edges are heuristic candidates and never prove firmware ancestry or behavioral equivalence; explicit parent/replaced_by edges are user-supplied metadata and remain unverified. The graph is bounded and may omit nodes/relationships.");
    QVector<CorpusFirmwareRecord> firmwares;
    if (corpusPtr)
        firmwares = corpusPtr->firmwares();
    const int totalFirmwares = static_cast<int>(firmwares.size());
    std::sort(firmwares.begin(), firmwares.end(), [](const CorpusFirmwareRecord &a, const CorpusFirmwareRecord &b) {
        if (a.importedAt != b.importedAt)
            return a.importedAt < b.importedAt;
        return a.sha256 < b.sha256;
    });
    const int maxFirmwareNodes = std::max(1, opts.maxNodes / 6);
    if (firmwares.size() > maxFirmwareNodes) {
        firmwares.resize(maxFirmwareNodes);
        failResult.warnings.append(trGraph("Firmware count exceeded graph node budget; only %1 of %2 firmware records were included.").arg(maxFirmwareNodes).arg(totalFirmwares));
    }
    QVector<QString> includedFirmwareShas;
    QHash<QString, QSet<QString>> firmwareFilesystems;
    QHash<QString, QSet<QString>> firmwareContainers;
    QHash<QString, QSet<QString>> artifactKindsBySha;
    QHash<QString, QStringList> artifactNormalizedHashToNode;
    QHash<QString, QString> executableNodeBySha;
    int embeddedScopeCounter = 0;

    for (const CorpusFirmwareRecord &f : firmwares) {
        token.throwIfCancelled();
        includedFirmwareShas.append(f.sha256);
        const QString fwNodeId = QStringLiteral("firmware:") + f.sha256;
        ResearchGraphNode fwNode;
        fwNode.id = fwNodeId;
        fwNode.type = QStringLiteral("firmware");
        fwNode.label = f.label.isEmpty() ? f.sha256.left(16) : f.label.left(200);
        fwNode.firmwareSha = f.sha256;
        fwNode.provenance = trGraph("Indexed corpus firmware record (source provenance: %1)").arg(f.provenance.left(200));
        fwNode.evidenceClass = QStringLiteral("observed_metadata");
        fwNode.metadata = QJsonObject{
            {QStringLiteral("sha256"), f.sha256},
            {QStringLiteral("manufacturer"), f.manufacturer.left(160)},
            {QStringLiteral("deviceFamily"), f.deviceFamily.left(160)},
            {QStringLiteral("deviceModel"), f.deviceModel.left(160)},
            {QStringLiteral("hardwareRevision"), f.hardwareRevision.left(80)},
            {QStringLiteral("versionLabel"), f.versionLabel.left(80)},
            {QStringLiteral("releaseDate"), f.releaseDate.left(64)},
            {QStringLiteral("formatKey"), f.formatKey.left(80)},
            {QStringLiteral("architecture"), f.architecture.left(80)},
            {QStringLiteral("operatingSystem"), f.operatingSystem.left(120)},
            {QStringLiteral("importStatus"), f.importStatus.left(40)},
            {QStringLiteral("truncated"), f.truncated},
            {QStringLiteral("limitationCount"), static_cast<int>(f.limitations.size())},
            {QStringLiteral("parserVersion"), f.parserVersion.left(40)},
        };
        if (!gb.addNode(fwNode))
            break;
        // Device model node.
        const QString deviceLabel = QStringList{f.manufacturer, f.deviceFamily, f.deviceModel}.join(QLatin1Char(' ')).trimmed();
        if (!deviceLabel.isEmpty()) {
            const QString deviceKey = (f.manufacturer + QLatin1Char('|') + f.deviceFamily + QLatin1Char('|') + f.deviceModel).trimmed();
            ResearchGraphNode dn;
            dn.id = QStringLiteral("device:") + deviceKey.toLower().left(180);
            dn.type = QStringLiteral("device_model");
            dn.label = deviceLabel.left(200);
            dn.provenance = trGraph("Corpus firmware metadata (manufacturer/device family/device model)");
            dn.evidenceClass = QStringLiteral("observed_metadata");
            dn.metadata = QJsonObject{{QStringLiteral("manufacturer"), f.manufacturer.left(160)}, {QStringLiteral("deviceFamily"), f.deviceFamily.left(160)}, {QStringLiteral("deviceModel"), f.deviceModel.left(160)}, {QStringLiteral("hardwareRevision"), f.hardwareRevision.left(80)}};
            gb.addNode(dn);
            gb.addEdge(fwNodeId, dn.id, QStringLiteral("associated_with_device_model"), trGraph("Device metadata supplied with firmware corpus entry"), QStringLiteral("observed_metadata"));
        }
        // Firmware revision node (metadata grouping only).
        {
            const QString revKey = (f.manufacturer + QLatin1Char('|') + f.deviceFamily + QLatin1Char('|') + f.deviceModel + QLatin1Char('|') +
                                    (f.versionLabel.trimmed().isEmpty() ? f.sha256.left(16) : f.versionLabel.trimmed()))
                                       .toLower();
            ResearchGraphNode rn;
            rn.id = QStringLiteral("revision:") + revKey.left(240);
            rn.type = QStringLiteral("firmware_revision");
            rn.label = f.versionLabel.trimmed().isEmpty() ? trGraph("Revision metadata: %1").arg(f.sha256.left(16)) : f.versionLabel.left(120);
            rn.firmwareSha = f.sha256;
            rn.provenance = trGraph("Firmware revision grouping from explicit corpus metadata (version label/release date)");
            rn.evidenceClass = QStringLiteral("observed_metadata");
            rn.metadata = QJsonObject{{QStringLiteral("versionLabel"), f.versionLabel.left(80)}, {QStringLiteral("releaseDate"), f.releaseDate.left(64)}, {QStringLiteral("sha256"), f.sha256}};
            gb.addNode(rn);
            gb.addEdge(fwNodeId, rn.id, QStringLiteral("represents_revision"), trGraph("Explicit firmware metadata; version ordering does not prove ancestry"), QStringLiteral("observed_metadata"));
        }
        // Root container node.
        const QString containerId = QStringLiteral("container:") + f.sha256.left(16) + QStringLiteral(":root");
        ResearchGraphNode cn;
        cn.id = containerId;
        cn.type = QStringLiteral("container");
        cn.label = trGraph("Root container %1").arg(f.formatKey.isEmpty() ? f.sha256.left(12) : f.formatKey.left(60));
        cn.firmwareSha = f.sha256;
        cn.provenance = trGraph("Indexed firmware container/tree (parser %1)").arg(f.parserVersion.left(40));
        cn.evidenceClass = QStringLiteral("authoritative_structural");
        cn.metadata = QJsonObject{{QStringLiteral("formatKey"), f.formatKey.left(80)}, {QStringLiteral("nodeCount"), f.nodeCount}, {QStringLiteral("fileCount"), f.fileCount}};
        if (gb.addNode(cn))
            gb.addEdge(fwNodeId, containerId, QStringLiteral("contains"), trGraph("Firmware container root from indexed firmware record"), QStringLiteral("authoritative_structural"));
        else
            break;
        // Executable artifacts.
        auto queryArtifacts = [&](const QString &type, int limit) {
            CorpusQuery q;
            q.mode = QStringLiteral("artifacts");
            q.firmwareSha = f.sha256;
            q.artifactType = type;
            q.limit = limit;
            return corpusPtr ? corpusPtr->query(q, nullptr).artifacts : QVector<CorpusArtifactRecord>{};
        };
        const QVector<CorpusArtifactRecord> executables = queryArtifacts(QStringLiteral("executable"), opts.maxExecutablesPerFirmware);
        const QVector<CorpusSymbolRecord> fwSymbols = corpusPtr ? corpusPtr->symbolsForFirmware(f.sha256,
                                                                                                std::max(4000, opts.maxExecutablesPerFirmware * opts.maxFunctionsPerExecutable * 8))
                                                                : QVector<CorpusSymbolRecord>{};
        QHash<QString, QVector<CorpusSymbolRecord>> symbolsByArtifact;
        for (const CorpusSymbolRecord &s : fwSymbols) {
            if (s.kind == QStringLiteral("function_or_symbol") &&
                (s.direction == QStringLiteral("export") || s.direction == QStringLiteral("import")))
                symbolsByArtifact[s.artifactSha].append(s);
        }
        QSet<QString> executableArtifactShas;
        for (const CorpusArtifactRecord &a : executables) {
            token.throwIfCancelled();
            if (a.kind.isEmpty())
                continue;
            executableArtifactShas.insert(a.sha256);
            artifactKindsBySha[a.sha256].insert(a.kind);
            const QString artId = QStringLiteral("artifact:") + a.sha256;
            if (!gb.hasNode(artId)) {
                ResearchGraphNode an;
                an.id = artId;
                an.type = QStringLiteral("executable");
                an.label = (a.name.isEmpty() ? a.path.section(QLatin1Char('/'), -1) : a.name).left(200);
                an.firmwareSha = f.sha256;
                an.artifactSha = a.sha256;
                an.provenance = trGraph("Indexed executable artifact (%1) at %2; %3").arg(a.kind.left(60), a.path.left(240), a.provenance.left(200));
                an.evidenceClass = QStringLiteral("observed_metadata");
                an.metadata = QJsonObject{
                    {QStringLiteral("kind"), a.kind.left(80)},
                    {QStringLiteral("path"), a.path.left(500)},
                    {QStringLiteral("size"), static_cast<double>(a.size)},
                    {QStringLiteral("origin"), a.origin.left(40)},
                    {QStringLiteral("derived"), a.derived},
                    {QStringLiteral("normalizedContentSha256"), a.metadata.value(QStringLiteral("normalizedContentSha256")).toString()},
                    {QStringLiteral("architecture"), a.metadata.value(QStringLiteral("architecture")).toString()},
                    {QStringLiteral("formatKey"), a.metadata.value(QStringLiteral("formatKey")).toString()},
                    {QStringLiteral("buildId"), a.metadata.value(QStringLiteral("buildId")).toString().left(120)},
                    {QStringLiteral("firstFirmwareSha"), f.sha256},
                };
                gb.addNode(an);
            }
            executableNodeBySha.insert(a.sha256, artId);
            const QString norm = a.metadata.value(QStringLiteral("normalizedContentSha256")).toString();
            if (!norm.isEmpty() && !artifactNormalizedHashToNode[norm].contains(artId))
                artifactNormalizedHashToNode[norm].append(artId);
            const bool uefiScope = a.scope.startsWith(QStringLiteral("uefi")) || a.scope == QStringLiteral("acpi") || a.scope == QStringLiteral("security");
            QString parentNode;
            if (uefiScope) {
                parentNode = containerId;
            } else {
                const QString scope = normalizeScopeLabel(a.scope);
                const QString fsId = QStringLiteral("filesystem:") + f.sha256.left(16) + QLatin1Char(':') + deterministicKey(scope, 16);
                if (!firmwareFilesystems[f.sha256].contains(fsId)) {
                    firmwareFilesystems[f.sha256].insert(fsId);
                    if (embeddedScopeCounter++ < std::max(1, opts.maxNodes / 8)) {
                        ResearchGraphNode fsn;
                        fsn.id = fsId;
                        fsn.type = QStringLiteral("filesystem");
                        fsn.label = scope.isEmpty() ? trGraph("Embedded scope") : scope.left(200);
                        fsn.firmwareSha = f.sha256;
                        fsn.provenance = trGraph("Embedded artifact scope from indexed embedded filesystem/file tree");
                        fsn.evidenceClass = QStringLiteral("authoritative_structural");
                        fsn.metadata = QJsonObject{{QStringLiteral("scope"), scope}, {QStringLiteral("formatKey"), f.formatKey.left(80)}};
                        if (gb.addNode(fsn))
                            gb.addEdge(fwNodeId, fsId, QStringLiteral("contains"), trGraph("Embedded filesystem/scope observed in indexed firmware tree"), QStringLiteral("authoritative_structural"));
                    }
                }
                parentNode = fsId;
            }
            const QString relationParent = parentNode.isEmpty() ? fwNodeId : parentNode;
            gb.addEdge(relationParent, artId, QStringLiteral("contains"), trGraph("Executable artifact occurrence at %1 in %2 (scope %3)").arg(a.path.left(260), f.sha256.left(16), a.scope.left(120)), QStringLiteral("authoritative_structural"));
            // Function nodes from indexed symbol metadata.
            int added = 0;
            const QVector<CorpusSymbolRecord> symbols = symbolsByArtifact.value(a.sha256);
            for (const CorpusSymbolRecord &s : symbols) {
                if (s.artifactSha != a.sha256)
                    continue;
                if (added >= opts.maxFunctionsPerExecutable)
                    break;
                const QString fnId = QStringLiteral("function:") + a.sha256.left(16) + QLatin1Char(':') + s.direction.left(6) + QLatin1Char(':') + s.name.left(120);
                ResearchGraphNode fn;
                fn.id = fnId;
                fn.type = QStringLiteral("function");
                fn.label = s.name.left(200);
                fn.firmwareSha = f.sha256;
                fn.artifactSha = a.sha256;
                fn.provenance = trGraph("Indexed %1 symbol metadata (not a Ghidra function-body analysis)").arg(s.direction);
                fn.evidenceClass = QStringLiteral("observed_metadata");
                fn.metadata = QJsonObject{{QStringLiteral("direction"), s.direction.left(20)}, {QStringLiteral("kind"), s.kind.left(40)}, {QStringLiteral("sourcePath"), s.sourcePath.left(300)}, {QStringLiteral("symbolOnly"), true}};
                if (gb.addNode(fn)) {
                    gb.addEdge(artId, fnId, s.direction == QStringLiteral("export") ? QStringLiteral("exports") : QStringLiteral("imports"),
                               trGraph("Symbol table evidence: %1 %2 in %3").arg(s.direction, s.name.left(160), a.path.left(200)), QStringLiteral("observed_metadata"));
                    ++added;
                }
            }
        }
        // Other artifact categories.
        auto addArtifactNodes = [&](const QString &artifactType, const QString &nodeType, const QString &edgeType, int limit, bool attachToFilesystem) {
            const QVector<CorpusArtifactRecord> list = queryArtifacts(artifactType, limit);
            for (const CorpusArtifactRecord &a : list) {
                token.throwIfCancelled();
                if (a.kind.isEmpty() || executableArtifactShas.contains(a.sha256))
                    continue;
                artifactKindsBySha[a.sha256].insert(a.kind);
                const QString artId = QStringLiteral("artifact:") + a.sha256;
                if (!gb.hasNode(artId)) {
                    ResearchGraphNode an;
                    an.id = artId;
                    an.type = nodeType;
                    an.label = (a.name.isEmpty() ? a.path.section(QLatin1Char('/'), -1) : a.name).left(200);
                    an.firmwareSha = f.sha256;
                    an.artifactSha = a.sha256;
                    an.provenance = trGraph("Indexed %1 at %2; %3").arg(a.kind.left(60), a.path.left(240), a.provenance.left(180));
                    an.evidenceClass = nodeType == QStringLiteral("artifact") || nodeType == QStringLiteral("container") ? QStringLiteral("authoritative_structural") : QStringLiteral("observed_metadata");
                    an.metadata = QJsonObject{
                        {QStringLiteral("kind"), a.kind.left(80)},
                        {QStringLiteral("path"), a.path.left(500)},
                        {QStringLiteral("size"), static_cast<double>(a.size)},
                        {QStringLiteral("scope"), a.scope.left(160)},
                        {QStringLiteral("origin"), a.origin.left(40)},
                        {QStringLiteral("derived"), a.derived},
                        {QStringLiteral("firstFirmwareSha"), f.sha256},
                    };
                    if (nodeType == QStringLiteral("certificate"))
                        an.metadata.insert(QStringLiteral("subject"), a.metadata.value(QStringLiteral("subject")).toString().left(200));
                    if (nodeType == QStringLiteral("acpi_object"))
                        an.metadata.insert(QStringLiteral("signature"), a.metadata.value(QStringLiteral("signature")).toString().left(16));
                    gb.addNode(an);
                }
                QString parent = containerId;
                if (attachToFilesystem && !a.scope.startsWith(QStringLiteral("uefi")) && a.scope != QStringLiteral("acpi") && a.scope != QStringLiteral("security")) {
                    const QString scope = normalizeScopeLabel(a.scope);
                    const QString fsId = QStringLiteral("filesystem:") + f.sha256.left(16) + QLatin1Char(':') + deterministicKey(scope, 16);
                    if (gb.hasNode(fsId))
                        parent = fsId;
                }
                gb.addEdge(parent, artId, edgeType.isEmpty() ? QStringLiteral("contains") : edgeType,
                           trGraph("Artifact occurrence at %1 (scope %2) in firmware %3").arg(a.path.left(260), a.scope.left(120), f.sha256.left(16)),
                           QStringLiteral("authoritative_structural"));
                if (nodeType == QStringLiteral("certificate"))
                    if (ResearchGraphNode *n = gb.node(artId))
                        n->evidenceClass = QStringLiteral("observed_metadata");
            }
        };
        addArtifactNodes(QStringLiteral("uefi_module"), QStringLiteral("container"), QStringLiteral("contains"), opts.maxFilesPerFirmware, false);
        addArtifactNodes(QStringLiteral("certificate"), QStringLiteral("certificate"), QStringLiteral("contains"), 30, false);
        addArtifactNodes(QStringLiteral("acpi"), QStringLiteral("acpi_object"), QStringLiteral("contains"), 30, false);
        addArtifactNodes(QStringLiteral("filesystem"), QStringLiteral("artifact"), QStringLiteral("contains"), opts.maxFilesPerFirmware, true);
        // Components and lineage annotation.
        QHash<QString, ResearchGraphNode *> lineageLookup;
        const QVector<CorpusComponentRecord> components = corpusPtr ? corpusPtr->componentsForFirmware(f.sha256) : QVector<CorpusComponentRecord>{};
        int compAdded = 0;
        for (const CorpusComponentRecord &c : components) {
            token.throwIfCancelled();
            if (compAdded >= opts.maxComponentsPerFirmware)
                break;
            const QString compId = QStringLiteral("component:") + c.layer.left(16) + QLatin1Char(':') + c.componentId.left(120);
            ResearchGraphNode cn2;
            cn2.id = compId;
            cn2.type = QStringLiteral("component");
            cn2.label = c.name.isEmpty() ? c.componentId.left(200) : c.name.left(200);
            cn2.firmwareSha = f.sha256;
            cn2.componentId = c.componentId.left(120);
            cn2.provenance = trGraph("Component inventory evidence (%1 layer; source %2): %3").arg(c.layer.left(20), c.source.left(40), c.provenanceSummary.left(240));
            cn2.evidenceClass = QStringLiteral("observed_metadata");
            cn2.metadata = QJsonObject{
                {QStringLiteral("layer"), c.layer.left(20)},
                {QStringLiteral("componentId"), c.componentId.left(120)},
                {QStringLiteral("vendor"), c.vendor.left(160)},
                {QStringLiteral("componentType"), c.componentType.left(80)},
                {QStringLiteral("version"), c.version.left(80)},
                {QStringLiteral("versionConfidence"), c.versionConfidence.left(30)},
                {QStringLiteral("identificationState"), c.identificationState.left(50)},
                {QStringLiteral("confidence"), c.confidence.left(30)},
                {QStringLiteral("evidenceIds"), QJsonArray::fromStringList(c.evidenceIds.mid(0, 16))},
                {QStringLiteral("sourcePaths"), QJsonArray::fromStringList(c.sourcePaths.mid(0, 12))},
                {QStringLiteral("conflicts"), QJsonArray::fromStringList(c.conflicts.mid(0, 8))},
            };
            if (gb.addNode(cn2)) {
                gb.addEdge(compId, fwNodeId, QStringLiteral("observed_in"),
                           trGraph("Component inventory evidence observed in firmware %1 (%2; %3)").arg(f.sha256.left(16), c.identificationState.left(40), c.confidence.left(20)),
                           QStringLiteral("observed_metadata"),
                           QJsonObject{{QStringLiteral("layer"), c.layer.left(20)}, {QStringLiteral("version"), c.version.left(80)}, {QStringLiteral("identificationState"), c.identificationState.left(50)}});
                ++compAdded;
            }
        }
        if (inputs.lineage) {
            for (const LineageComponentHistory &h : inputs.lineage->components) {
                if (!h.appearances.isEmpty() && h.appearances.first().firmwareSha != f.sha256)
                    continue;
                const QString compId = QStringLiteral("component:") + h.layer.left(16) + QLatin1Char(':') + h.componentId.left(120);
                if (ResearchGraphNode *n = gb.node(compId)) {
                    n->metadata.insert(QStringLiteral("lineageState"), h.state);
                    n->metadata.insert(QStringLiteral("lineageConfidence"), h.confidence);
                    n->metadata.insert(QStringLiteral("lineageFirstSeenFirmware"), h.firstSeenFirmware);
                    n->metadata.insert(QStringLiteral("lineageLastSeenFirmware"), h.lastSeenFirmware);
                    n->metadata.insert(QStringLiteral("lineageObservedFirmwareCount"), static_cast<int>(h.appearances.size()));
                }
            }
        }
        // Packages (declared metadata + depends_on only where target package is also declared).
        const QVector<CorpusPackageRecord> packages = corpusPtr ? corpusPtr->packagesForFirmware(f.sha256) : QVector<CorpusPackageRecord>{};
        QHash<QString, QString> packageNodeByName;
        int pkgAdded = 0;
        for (const CorpusPackageRecord &p : packages) {
            if (pkgAdded >= opts.maxPackagesPerFirmware || p.name.trimmed().isEmpty())
                break;
            const QString nameKey = p.name.trimmed().toLower();
            const QString pkgId = QStringLiteral("component:") + p.manager.left(12) + QStringLiteral(":package:") + deterministicKey(p.manager + QLatin1Char(':') + nameKey, 16) + QLatin1Char(':') + nameKey.left(100);
            packageNodeByName.insert(nameKey, pkgId);
            ResearchGraphNode pn;
            pn.id = pkgId;
            pn.type = QStringLiteral("component");
            pn.label = p.name.left(200);
            pn.firmwareSha = f.sha256;
            pn.provenance = trGraph("Declared package metadata (%1) at %2").arg(p.manager.left(30), p.sourcePath.left(240));
            pn.evidenceClass = QStringLiteral("observed_metadata");
            pn.metadata = QJsonObject{
                {QStringLiteral("packageManager"), p.manager.left(30)},
                {QStringLiteral("name"), p.name.left(160)},
                {QStringLiteral("version"), p.version.left(80)},
                {QStringLiteral("architecture"), p.architecture.left(60)},
                {QStringLiteral("status"), p.status.left(80)},
                {QStringLiteral("depends"), p.depends.left(600)},
                {QStringLiteral("sourcePath"), p.sourcePath.left(400)},
                {QStringLiteral("metadataOrigin"), QStringLiteral("declared_package_metadata")},
            };
            if (gb.addNode(pn)) {
                gb.addEdge(pkgId, fwNodeId, QStringLiteral("observed_in"),
                           trGraph("Package metadata record observed in firmware %1: %2 %3").arg(f.sha256.left(16), p.name.left(120), p.version.left(60)),
                           QStringLiteral("observed_metadata"));
                ++pkgAdded;
            }
        }
        // Declared dependency edges after all package nodes for this firmware are known.
        for (const CorpusPackageRecord &p : packages) {
            if (p.depends.trimmed().isEmpty() || p.name.trimmed().isEmpty())
                continue;
            const QString srcId = packageNodeByName.value(p.name.trimmed().toLower());
            if (srcId.isEmpty())
                continue;
            for (const QString &dep : parseDependencyNames(p.depends)) {
                const QString dstId = packageNodeByName.value(dep);
                if (dstId.isEmpty() || dstId == srcId)
                    continue;
                gb.addEdge(srcId, dstId, QStringLiteral("depends_on"),
                           trGraph("Declared package dependency metadata: %1 depends on %2 (manager %3); no version resolution or vulnerability inference").arg(p.name.left(120), dep.left(120), p.manager.left(30)),
                           QStringLiteral("observed_metadata"),
                           QJsonObject{{QStringLiteral("declaration"), p.depends.left(600)}, {QStringLiteral("manager"), p.manager.left(30)}});
            }
        }
        // Analysis artifact nodes.
        const QJsonObject analyses = corpusPtr ? corpusPtr->analysesForFirmware(f.sha256) : QJsonObject{};
        int analysisAdded = 0;
        for (auto it = analyses.constBegin(); it != analyses.constEnd(); ++it) {
            if (analysisAdded >= opts.maxAnalysisArtifactsPerFirmware)
                break;
            const QString kind = it.key().left(80);
            const QJsonObject summary = it.value().toObject();
            const QString anId = QStringLiteral("analysis:") + f.sha256.left(16) + QLatin1Char(':') + kind;
            ResearchGraphNode an;
            an.id = anId;
            an.type = QStringLiteral("analysis_artifact");
            an.label = trGraph("Analysis artifact: %1").arg(kind);
            an.firmwareSha = f.sha256;
            an.provenance = trGraph("FirmwareScope parser %1 analysis summary stored in corpus").arg(f.parserVersion.left(40));
            an.evidenceClass = QStringLiteral("tool_output");
            an.metadata = QJsonObject{
                {QStringLiteral("analysisKind"), kind},
                {QStringLiteral("summary"), summary.value(QStringLiteral("summary")).toString().left(400)},
                {QStringLiteral("parserVersion"), f.parserVersion.left(40)},
                {QStringLiteral("toolVersions"), f.externalTools},
            };
            if (gb.addNode(an)) {
                gb.addEdge(fwNodeId, anId, QStringLiteral("has_analysis_artifact"),
                           trGraph("Stored bounded analysis summary (%1) for firmware %2").arg(kind, f.sha256.left(16)),
                           QStringLiteral("tool_output"));
                ++analysisAdded;
            }
        }
    }
    // Explicit genealogy relationships (user metadata only; never inferred).
    const QSet<QString> includedSet(includedFirmwareShas.cbegin(), includedFirmwareShas.cend());
    const QVector<CorpusGenealogyLink> links = corpusPtr ? corpusPtr->genealogyLinks() : QVector<CorpusGenealogyLink>{};
    for (const CorpusGenealogyLink &l : links) {
        token.throwIfCancelled();
        if (l.relation != QStringLiteral("explicit_parent"))
            continue;
        if (!includedSet.contains(l.parentSha) || !includedSet.contains(l.childSha))
            continue;
        const QString parentId = QStringLiteral("firmware:") + l.parentSha;
        const QString childId = QStringLiteral("firmware:") + l.childSha;
        QJsonObject meta{{QStringLiteral("relation"), l.relation.left(40)}, {QStringLiteral("confidence"), l.confidence.left(40)}, {QStringLiteral("explicitUserMetadata"), true}, {QStringLiteral("chronologyBasis"), QStringLiteral("explicit_parent_metadata")}};
        gb.addEdge(childId, parentId, QStringLiteral("derived_from"),
                   trGraph("Explicit user-supplied parent metadata links child to parent; firmware descent is not independently verified"), QStringLiteral("user_defined"), meta);
        gb.addEdge(parentId, childId, QStringLiteral("replaced_by"),
                   trGraph("Explicit user-supplied parent metadata indicates this firmware is a successor; not verified chronology"), QStringLiteral("user_defined"), meta);
    }
    // Heuristic exact normalized-content candidate relationships between distinct executable artifacts.
    for (auto it = artifactNormalizedHashToNode.constBegin(); it != artifactNormalizedHashToNode.constEnd(); ++it) {
        const QStringList &ids = it.value();
        if (ids.size() < 2 || ids.size() > 12)
            continue;
        for (int i = 0; i < ids.size(); ++i) {
            for (int j = i + 1; j < ids.size(); ++j) {
                gb.addEdge(ids[i], ids[j], QStringLiteral("exact_content_match"),
                           trGraph("Normalized content SHA-256 %1 identical across distinct executable artifacts (metadata evidence; not behavioral equivalence)").arg(it.key().left(64)),
                           QStringLiteral("heuristic"),
                           QJsonObject{{QStringLiteral("basis"), QStringLiteral("normalized_content_sha256")}, {QStringLiteral("normalizedContentSha256"), it.key().left(64)}});
            }
        }
    }
    // Source-to-binary metadata associations.
    if (inputs.sourceProvenance) {
        for (const SourceEvidenceMatch &m : inputs.sourceProvenance->matches) {
            token.throwIfCancelled();
            if (m.artifactSha.isEmpty() || !gb.hasNode(QStringLiteral("artifact:") + m.artifactSha))
                continue;
            const QString srcId = QStringLiteral("source_ref:") + m.referenceId.left(110);
            ResearchGraphNode sn;
            sn.id = srcId;
            sn.type = QStringLiteral("source_reference");
            sn.label = (m.referenceProject.isEmpty() ? m.componentName : m.referenceProject).left(200);
            sn.provenance = trGraph("Authorized local source reference metadata (%1)").arg(m.referenceProvenance.isEmpty() ? m.referenceId.left(80) : m.referenceProvenance.left(160));
            sn.evidenceClass = QStringLiteral("reference");
            sn.metadata = QJsonObject{
                {QStringLiteral("referenceId"), m.referenceId.left(120)},
                {QStringLiteral("componentName"), m.componentName.left(160)},
                {QStringLiteral("componentId"), m.componentId.left(120)},
                {QStringLiteral("sourceProject"), m.referenceProject.left(200)},
                {QStringLiteral("sourceVersion"), m.referenceVersion.left(80)},
                {QStringLiteral("associationClass"), m.associationKey.left(60)},
                {QStringLiteral("limitation"), m.limitation.left(500)},
            };
            gb.addNode(sn);
            gb.addEdge(srcId, QStringLiteral("artifact:") + m.artifactSha, QStringLiteral("associated_with_source_metadata"),
                       trGraph("Source association evidence class %1 from %2 local evidence links").arg(m.associationKey.left(60)).arg(m.evidence.size()),
                       evidenceClassForAssociation(m.associationKey),
                       QJsonObject{{QStringLiteral("associationClass"), m.associationKey.left(60)},
                                   {QStringLiteral("evidenceCount"), static_cast<int>(m.evidence.size())},
                                   {QStringLiteral("contradictionCount"), static_cast<int>(m.contradictions.size())},
                                   {QStringLiteral("exactBinaryMatch"), m.exactBinaryMatch}});
        }
    }
    // Isolated virtual UEFI laboratory recordings: runtime observations are separated from
    // static structural evidence and linked with explicit provenance classes.
    if (inputs.experiment) {
        const LabExperimentResult &exp = *inputs.experiment;
        token.throwIfCancelled();
        const QString expId = QStringLiteral("lab_experiment:") + labSafeName(exp.experimentId, 64);
        const QString appId = QStringLiteral("lab_application:") + exp.applicationSha256.left(24);
        ResearchGraphNode en;
        en.id = expId;
        en.type = QStringLiteral("lab_experiment");
        en.label = trGraph("Laboratory experiment %1 (%2)").arg(exp.experimentId.left(48), exp.state);
        en.firmwareSha = exp.firmwareCodeSha256;
        en.artifactSha = exp.applicationSha256;
        en.provenance = trGraph("Isolated virtual QEMU/OVMF experiment recorded by FirmwareScope; state %1, QEMU %2, %3 expected marker(s)").arg(exp.state.left(32), exp.qemuVersion.left(40)).arg(exp.expectedMarkers.size());
        en.evidenceClass = QStringLiteral("tool_output");
        en.metadata = QJsonObject{{QStringLiteral("experimentId"), exp.experimentId},
                                  {QStringLiteral("state"), exp.state},
                                  {QStringLiteral("ok"), exp.ok},
                                  {QStringLiteral("durationMs"), static_cast<double>(exp.durationMs)},
                                  {QStringLiteral("preparationMs"), static_cast<double>(exp.preparationMs)},
                                  {QStringLiteral("qemuStartupMs"), static_cast<double>(exp.qemuStartupMs)},
                                  {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(exp.timeToFirstMarkerMs)},
                                  {QStringLiteral("qemuVersion"), exp.qemuVersion},
                                  {QStringLiteral("markersFound"), QJsonArray::fromStringList(exp.markersFound.mid(0, 32))},
                                  {QStringLiteral("markersMissing"), QJsonArray::fromStringList(exp.markersMissing.mid(0, 32))},
                                  {QStringLiteral("serialTruncated"), exp.serialTruncated},
                                  {QStringLiteral("effectiveConfig"), exp.effectiveConfig},
                                  {QStringLiteral("limitations"), QJsonArray::fromStringList(exp.limitations.mid(0, 16))},
                                  {QStringLiteral("hostVsGuestDistinction"), true}};
        gb.addNode(en);
        const QString fwId = QStringLiteral("firmware:") + exp.firmwareCodeSha256;
        const QString appNodeId = gb.hasNode(QStringLiteral("artifact:") + exp.applicationSha256) ? QStringLiteral("artifact:") + exp.applicationSha256 : appId;
        ResearchGraphNode an;
        an.id = appNodeId;
        an.type = QStringLiteral("lab_application");
        an.label = exp.applicationId.isEmpty() ? trGraph("Laboratory application %1").arg(exp.applicationSha256.left(16)) : exp.applicationId.left(160);
        an.firmwareSha = exp.firmwareCodeSha256;
        an.artifactSha = exp.applicationSha256;
        an.provenance = trGraph("Owner-authored laboratory application from workspace build manifest; entry mode %1").arg(exp.entryMode.left(40));
        an.evidenceClass = QStringLiteral("observed_metadata");
        an.metadata = QJsonObject{{QStringLiteral("applicationSha256"), exp.applicationSha256}, {QStringLiteral("entryMode"), exp.entryMode}, {QStringLiteral("applicationId"), exp.applicationId.left(120)}};
        gb.addNode(an);
        gb.addEdge(appNodeId, expId, QStringLiteral("executed_in"),
                   trGraph("Application SHA-256 equals the artifact placed on isolated virtual FAT media and recorded by the experiment"),
                   QStringLiteral("observed_metadata"),
                   QJsonObject{{QStringLiteral("identity"), QStringLiteral("exact_artifact_sha256")}});
        if (gb.hasNode(fwId))
            gb.addEdge(fwId, expId, exp.firmwareCodeSha256 == exp.firmwareCodeSha256 ? QStringLiteral("executed_in") : QStringLiteral("static_firmware_runtime_correlation"),
                       trGraph("Read-only OVMF firmware artifact copied into isolated experiment and identified by SHA-256"),
                       QStringLiteral("observed_metadata"),
                       QJsonObject{{QStringLiteral("firmwareSha256"), exp.firmwareCodeSha256}});
        else {
            ResearchGraphNode fn;
            fn.id = QStringLiteral("lab_firmware:") + exp.firmwareCodeSha256.left(24);
            fn.type = QStringLiteral("lab_firmware");
            fn.label = trGraph("Trusted laboratory OVMF firmware %1").arg(exp.firmwareCodeSha256.left(16));
            fn.firmwareSha = exp.firmwareCodeSha256;
            fn.provenance = trGraph("Trusted OVMF firmware artifact attached read-only to the isolated experiment (%1)").arg(exp.effectiveConfig.value(QStringLiteral("firmwareCodeTrustClass")).toString().left(60));
            fn.evidenceClass = QStringLiteral("observed_metadata");
            fn.metadata = QJsonObject{{QStringLiteral("sha256"), exp.firmwareCodeSha256}, {QStringLiteral("trustClass"), exp.effectiveConfig.value(QStringLiteral("firmwareCodeTrustClass"))}};
            gb.addNode(fn);
            gb.addEdge(fn.id, expId, QStringLiteral("executed_in"), trGraph("Trusted read-only OVMF firmware attached to isolated virtual machine"), QStringLiteral("observed_metadata"));
        }
        QStringList labMarkers = exp.trace.markers;
        for (const QString &phase : exp.trace.phases) {
            const QString pm = QStringLiteral("FSLAB:PHASE:") + phase;
            if (!labMarkers.contains(pm))
                labMarkers.append(pm);
        }
        for (const QString &marker : labMarkers.mid(0, 64)) {
            if (!marker.startsWith(QStringLiteral("FSLAB:PHASE:")) && !marker.startsWith(QStringLiteral("FSLAB:DONE:")) && !marker.startsWith(QStringLiteral("FSLAB:EVENT:")))
                continue;
            const QString mid = QStringLiteral("lab_marker:") + labSafeName(marker, 96);
            ResearchGraphNode mn;
            mn.id = mid;
            mn.type = QStringLiteral("lab_marker");
            mn.label = marker.left(180);
            mn.firmwareSha = exp.firmwareCodeSha256;
            mn.artifactSha = exp.applicationSha256;
            mn.provenance = marker.startsWith(QStringLiteral("FSLAB:PHASE:"))
                                ? trGraph("Explicit owner-authored instrumentation marker from the instrumented lab application")
                                : trGraph("Controlled laboratory application serial marker captured from isolated virtual console");
            mn.evidenceClass = marker.startsWith(QStringLiteral("FSLAB:PHASE:")) ? QStringLiteral("tool_output") : QStringLiteral("observed_metadata");
            mn.metadata = QJsonObject{{QStringLiteral("marker"), marker.left(200)},
                                      {QStringLiteral("instrumentation"), marker.startsWith(QStringLiteral("FSLAB:PHASE:"))},
                                      {QStringLiteral("fullCodeCoverageClaimed"), false}};
            gb.addNode(mn);
            gb.addEdge(expId, mid, marker.startsWith(QStringLiteral("FSLAB:PHASE:")) ? QStringLiteral("instrumentation_event") : QStringLiteral("observed_at_runtime"),
                       trGraph("Serial event marker is direct observation of this controlled path only; it is not proof of full firmware code coverage"),
                       QStringLiteral("tool_output"));
            if (marker.startsWith(QStringLiteral("FSLAB:PHASE:")))
                gb.addEdge(mid, appNodeId, QStringLiteral("observed_at_runtime"), trGraph("Instrumentation phase belongs to the owner-authored lab application build SHA-256 %1").arg(exp.applicationSha256.left(16)), QStringLiteral("explicit_instrumentation"));
        }
        for (const LabAcpiObservation &a : exp.trace.acpiTables.mid(0, 64)) {
            const QString aid = QStringLiteral("lab_acpi:") + labSafeName(a.signature, 8) + QLatin1Char(':') + labSafeName(a.oemTableId, 24);
            ResearchGraphNode n;
            n.id = aid;
            n.type = QStringLiteral("lab_acpi_observation");
            n.label = trGraph("Runtime ACPI %1 (%2 bytes)").arg(a.signature.left(8)).arg(a.length);
            n.firmwareSha = exp.firmwareCodeSha256;
            n.provenance = trGraph("Guest application reported ACPI header through UEFI configuration table; %1").arg(a.provenance.left(240));
            n.evidenceClass = QStringLiteral("tool_output");
            n.metadata = labAcpiObservationToJson(a);
            gb.addNode(n);
            gb.addEdge(expId, aid, QStringLiteral("runtime_acpi_observation"), trGraph("Guest-reported runtime ACPI table header metadata (not a raw runtime table dump)"), QStringLiteral("tool_output"));
        }
        for (const LabSmbiosStructure &sm : exp.trace.smbios.structures.mid(0, 64)) {
            const QString sid = QStringLiteral("lab_smbios:type%1:handle%2").arg(static_cast<int>(sm.type)).arg(static_cast<int>(sm.handle));
            ResearchGraphNode n;
            n.id = sid;
            n.type = QStringLiteral("lab_smbios_observation");
            n.label = trGraph("Virtual SMBIOS %1 (type %2)").arg(sm.typeName.left(80)).arg(static_cast<int>(sm.type));
            n.firmwareSha = exp.firmwareCodeSha256;
            n.provenance = trGraph("Guest application reported SMBIOS structure strings from the virtual machine table; virtual hardware metadata only");
            n.evidenceClass = QStringLiteral("tool_output");
            n.metadata = QJsonObject{{QStringLiteral("type"), static_cast<int>(sm.type)}, {QStringLiteral("typeName"), sm.typeName}, {QStringLiteral("handle"), static_cast<int>(sm.handle)}, {QStringLiteral("length"), static_cast<int>(sm.length)}, {QStringLiteral("strings"), QJsonArray::fromStringList(sm.strings.mid(0, 24))}, {QStringLiteral("virtualHardwareOnly"), true}};
            gb.addNode(n);
            gb.addEdge(expId, sid, QStringLiteral("runtime_smbios_observation"), trGraph("Guest-reported SMBIOS virtual hardware metadata"), QStringLiteral("tool_output"));
        }
        for (const LabNvramVariableDiff &v : exp.nvramDiff.variables.mid(0, 96)) {
            if (v.change == QStringLiteral("unchanged"))
                continue;
            const QString nid = QStringLiteral("lab_nvram:") + labSafeName(v.guid, 40) + QLatin1Char(':') + labSafeName(v.name, 48);
            ResearchGraphNode n;
            n.id = nid;
            n.type = QStringLiteral("lab_nvram_change");
            n.label = trGraph("Virtual NVRAM %1: %2").arg(v.change.left(20), v.name.left(120));
            n.firmwareSha = exp.firmwareCodeSha256;
            n.provenance = trGraph("Isolated virtual variable-store copy comparison against immutable template; host EFI variables were never accessed");
            n.evidenceClass = QStringLiteral("observed_metadata");
            n.metadata = QJsonObject{{QStringLiteral("name"), v.name.left(160)}, {QStringLiteral("guid"), v.guid}, {QStringLiteral("change"), v.change}, {QStringLiteral("beforeSha256"), v.beforeSha256}, {QStringLiteral("afterSha256"), v.afterSha256}, {QStringLiteral("beforeLength"), v.beforeLength}, {QStringLiteral("afterLength"), v.afterLength}, {QStringLiteral("valueBytesOmitted"), true}};
            gb.addNode(n);
            gb.addEdge(expId, nid, QStringLiteral("runtime_nvram_change"), trGraph("Recorded change in isolated virtual variable-store metadata copy"), QStringLiteral("observed_metadata"), QJsonObject{{QStringLiteral("change"), v.change}});
        }
        int memAdded = 0;
        for (const LabMemoryDescriptor &md : exp.trace.memoryMap) {
            if (memAdded >= 32)
                break;
            if (md.type != 0 && md.type != 1 && md.type != 2 && md.type != 9 && md.type != 10 && md.type != 11 && !md.malformed)
                continue;
            const QString mid = QStringLiteral("lab_memory:0x%1:%2").arg(QString::number(md.physicalStart, 16), QString::number(md.pages));
            ResearchGraphNode n;
            n.id = mid;
            n.type = QStringLiteral("lab_memory_region");
            n.label = trGraph("Virtual memory %1 at 0x%2 (%3 pages)").arg(md.typeName.left(40), QString::number(md.physicalStart, 16)).arg(md.pages);
            n.firmwareSha = exp.firmwareCodeSha256;
            n.provenance = trGraph("Guest-reported UEFI memory-map descriptor from the virtual machine; virtual guest physical addresses do not correspond to host physical memory");
            n.evidenceClass = QStringLiteral("tool_output");
            n.metadata = labMemoryDescriptorToJson(md);
            gb.addNode(n);
            gb.addEdge(expId, mid, QStringLiteral("runtime_memory_observation"), trGraph("Guest-reported UEFI virtual memory-map region"), QStringLiteral("tool_output"));
            memAdded++;
        }
        for (const LabQmpEvent &qe : exp.qmpEvents.mid(0, 32)) {
            if (qe.malformed)
                continue;
            const QString qid = QStringLiteral("lab_qmp:") + labSafeName(qe.event, 48) + QLatin1Char(':') + QString::number(qe.elapsedMs);
            ResearchGraphNode n;
            n.id = qid;
            n.type = QStringLiteral("lab_qmp_event");
            n.label = trGraph("QMP %1 @ %2 ms").arg(qe.event.left(80)).arg(qe.elapsedMs);
            n.firmwareSha = exp.firmwareCodeSha256;
            n.provenance = trGraph("QEMU QMP machine/lifecycle event reported by the tool, distinct from firmware-internal instrumentation");
            n.evidenceClass = QStringLiteral("tool_output");
            n.metadata = QJsonObject{{QStringLiteral("event"), qe.event}, {QStringLiteral("timestampUtc"), qe.timestampUtc}, {QStringLiteral("elapsedMs"), static_cast<double>(qe.elapsedMs)}, {QStringLiteral("data"), qe.data}};
            gb.addNode(n);
            gb.addEdge(expId, qid, QStringLiteral("qmp_lifecycle_event"), trGraph("QMP tool-reported event; distinct from firmware instrumentation"), QStringLiteral("tool_output"), QJsonObject{{QStringLiteral("event"), qe.event}});
        }
    }

    // Investigation findings and their evidence links.
    if (inputs.findings) {
        QHash<QString, DossierEvidenceRef> evidenceById;
        if (inputs.evidence) {
            for (const DossierEvidenceRef &e : *inputs.evidence)
                evidenceById.insert(e.id, e);
        }
        for (const DossierFinding &f : inputs.findings->mid(0, 200)) {
            token.throwIfCancelled();
            const QString findingId = QStringLiteral("finding:") + f.id.left(110);
            ResearchGraphNode fn;
            fn.id = findingId;
            fn.type = QStringLiteral("finding");
            fn.label = (f.title.isEmpty() ? f.id : f.title).left(200);
            fn.provenance = trGraph("User/research finding with explicit classification '%1' (claim, not authoritative evidence)").arg(f.classification.left(40));
            fn.evidenceClass = QStringLiteral("user_defined");
            fn.metadata = QJsonObject{
                {QStringLiteral("findingId"), f.id.left(120)},
                {QStringLiteral("classification"), f.classification.left(40)},
                {QStringLiteral("statement"), f.statement.left(600)},
                {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(f.evidenceRefs.mid(0, 32))},
                {QStringLiteral("contradictionCount"), static_cast<int>(f.contradictions.size())},
                {QStringLiteral("limitations"), QJsonArray::fromStringList(f.limitations.mid(0, 12))},
            };
            if (!gb.addNode(fn))
                break;
            for (const QString &ref : f.evidenceRefs.mid(0, 32)) {
                const DossierEvidenceRef e = evidenceById.value(ref);
                QString targetId;
                if (!e.artifactSha.isEmpty())
                    targetId = QStringLiteral("artifact:") + e.artifactSha;
                else if (!e.firmwareSha.isEmpty())
                    targetId = QStringLiteral("firmware:") + e.firmwareSha;
                if (!targetId.isEmpty() && gb.hasNode(targetId))
                    gb.addEdge(findingId, targetId, QStringLiteral("supported_by_evidence"),
                               trGraph("Finding '%1' cites evidence '%2' (%3); support is a user claim pending independent validation").arg(f.id.left(80), ref.left(80), e.kind.left(40)),
                               QStringLiteral("user_defined"),
                               QJsonObject{{QStringLiteral("evidenceRef"), ref.left(120)}, {QStringLiteral("findingClassification"), f.classification.left(40)}});
            }
            if (!f.contradictions.isEmpty())
                if (ResearchGraphNode *n = gb.node(findingId))
                    n->metadata.insert(QStringLiteral("contradictoryEvidence"), QJsonArray::fromStringList(f.contradictions.mid(0, 16)));
        }
    }
    // 0.9.0: imported observations, investigation cases, hypotheses/findings and experiment campaigns.
    if (corpusPtr) {
        const QVector<CorpusObservationRecord> observations = corpusPtr->observations({}, {}, {}, 512, 0);
        for (const CorpusObservationRecord &obs : observations) {
            token.throwIfCancelled();
            ResearchGraphNode on;
            on.id = QStringLiteral("observation:") + obs.sha256;
            on.type = obs.documentType == QStringLiteral("platform_inventory") ? QStringLiteral("hardware_platform_observation")
                                                                               : (obs.documentType == QStringLiteral("virtual_laboratory_observation") ? QStringLiteral("virtual_laboratory_observation")
                                                                                                                                                       : (obs.documentType == QStringLiteral("telemetry_window") ? QStringLiteral("telemetry_window_observation")
                                                                                                                                                                                                                 : (obs.documentType == QStringLiteral("incident_summary") ? QStringLiteral("incident_summary")
                                                                                                                                                                                                                                                                           : (obs.documentType == QStringLiteral("benchmark_metadata") ? QStringLiteral("benchmark_summary")
                                                                                                                                                                                                                                                                                                                                       : (obs.documentType == QStringLiteral("acpi_observations") || obs.documentType == QStringLiteral("smbios_observations")
                                                                                                                                                                                                                                                                                                                                              ? QStringLiteral("platform_observation")
                                                                                                                                                                                                                                                                                                                                              : QStringLiteral("external_metadata_observation"))))));
            on.label = (obs.productName.isEmpty() ? obs.documentId : obs.productName).left(200);
            on.firmwareSha = obs.firmwareSha;
            on.provenance = trGraph("Imported metadata-only observation document %1 (%2), source kind recorded by provenance, synthetic=%3").arg(obs.documentId.left(80), obs.documentType.left(48)).arg(obs.synthetic ? QStringLiteral("true") : QStringLiteral("false"));
            on.evidenceClass = QStringLiteral("observed_metadata");
            on.metadata = QJsonObject{
                {QStringLiteral("documentSha256"), obs.sha256},
                {QStringLiteral("documentId"), obs.documentId.left(128)},
                {QStringLiteral("documentType"), obs.documentType.left(64)},
                {QStringLiteral("observationDomain"), obs.observationDomain.left(96)},
                {QStringLiteral("synthetic"), obs.synthetic},
                {QStringLiteral("sourceId"), obs.sourceId.left(160)},
                {QStringLiteral("manufacturer"), obs.manufacturer.left(256)},
                {QStringLiteral("productName"), obs.productName.left(256)},
                {QStringLiteral("boardProduct"), obs.boardProduct.left(256)},
                {QStringLiteral("observedAt"), obs.observedAt.left(64)},
                {QStringLiteral("firmwareSha256"), obs.firmwareSha.left(64)},
            };
            if (!gb.addNode(on))
                break;
            const QString fwId = QStringLiteral("firmware:") + obs.firmwareSha;
            if (!obs.firmwareSha.isEmpty() && gb.hasNode(fwId))
                gb.addEdge(on.id, fwId, QStringLiteral("references_firmware_metadata"),
                           trGraph("Imported observation metadata records this firmware SHA-256; association is recorded metadata, not verified physical identity or execution"), QStringLiteral("observed_metadata"),
                           QJsonObject{{QStringLiteral("firmwareSha256"), obs.firmwareSha.left(64)}});
            const QString expNodeId = QStringLiteral("lab_experiment:") + labSafeName(obs.sourceId, 64);
            if (obs.documentType == QStringLiteral("virtual_laboratory_observation") && gb.hasNode(expNodeId))
                gb.addEdge(on.id, expNodeId, QStringLiteral("records_virtual_experiment"),
                           trGraph("Virtual observation document originates from a recorded isolated virtual experiment; guest metadata remains domain-labelled"), QStringLiteral("observed_metadata"));
        }
        const QVector<InvestigationCaseRecord> cases = corpusPtr->investigationCases({}, {}, 256, 0);
        for (const InvestigationCaseRecord &c : cases) {
            token.throwIfCancelled();
            ResearchGraphNode cn;
            cn.id = QStringLiteral("case:") + c.id;
            cn.type = QStringLiteral("investigation_case");
            cn.label = c.title.left(200);
            cn.provenance = trGraph("Analyst-authored investigation case metadata (status '%1'); not a parser fact").arg(c.status.left(32));
            cn.evidenceClass = QStringLiteral("user_defined");
            cn.metadata = QJsonObject{{QStringLiteral("caseId"), c.id.left(128)}, {QStringLiteral("status"), c.status.left(32)}, {QStringLiteral("description"), c.description.left(600)}, {QStringLiteral("createdAt"), c.createdAt.left(64)}, {QStringLiteral("modifiedAt"), c.modifiedAt.left(64)}};
            if (!gb.addNode(cn))
                break;
            for (const QJsonValue &fv : c.metadata.value(QStringLiteral("firmwareSha256List")).toArray()) {
                const QString fws = fv.toString();
                const QString fwId = QStringLiteral("firmware:") + fws;
                if (gb.hasNode(fwId))
                    gb.addEdge(cn.id, fwId, QStringLiteral("case_references_firmware"),
                               trGraph("Case metadata explicitly associates this firmware digest; association is user-recorded"), QStringLiteral("user_defined"));
            }
            const QVector<CaseEvidenceRecord> evidence = corpusPtr->caseEvidence(c.id);
            for (const CaseEvidenceRecord &e : evidence.mid(0, 128)) {
                const QString eid = QStringLiteral("case_evidence:") + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(e.id, 64);
                ResearchGraphNode en;
                en.id = eid;
                en.type = QStringLiteral("evidence_reference");
                en.label = e.title.left(200);
                en.artifactSha = e.sha256;
                en.provenance = trGraph("Case evidence reference (%1, domain %2); availability '%3', resolved in corpus=%4; analyst/imported reference, not proof of factual correctness")
                                    .arg(e.kind.left(48), e.domain.left(64), e.availability.left(32))
                                    .arg(e.resolvedInCorpus ? QStringLiteral("true") : QStringLiteral("false"));
                en.evidenceClass = QStringLiteral("observed_metadata");
                en.metadata = QJsonObject{{QStringLiteral("evidenceId"), e.id.left(128)}, {QStringLiteral("kind"), e.kind.left(64)}, {QStringLiteral("observationDomain"), e.domain.left(96)}, {QStringLiteral("sha256"), e.sha256.left(64)}, {QStringLiteral("sourceRef"), e.sourceRef.left(256)}, {QStringLiteral("availability"), e.availability.left(32)}, {QStringLiteral("resolvedInCorpus"), e.resolvedInCorpus}, {QStringLiteral("resolutionDetail"), e.resolutionDetail.left(400)}};
                if (!gb.addNode(en))
                    break;
                gb.addEdge(cn.id, eid, QStringLiteral("contains_evidence_reference"),
                           trGraph("Evidence reference is associated with this investigation case"), QStringLiteral("user_defined"));
                QString targetId;
                if (!e.sha256.isEmpty()) {
                    if (gb.hasNode(QStringLiteral("observation:") + e.sha256))
                        targetId = QStringLiteral("observation:") + e.sha256;
                    else if (gb.hasNode(QStringLiteral("firmware:") + e.sha256))
                        targetId = QStringLiteral("firmware:") + e.sha256;
                }
                if (!targetId.isEmpty())
                    gb.addEdge(eid, targetId, QStringLiteral("references_recorded_artifact"),
                               trGraph("Evidence reference digest matches an indexed firmware/observation record in this corpus; availability/integrity are reported separately"), QStringLiteral("observed_metadata"));
            }
            const QVector<CaseHypothesisRecord> hypotheses = corpusPtr->caseHypotheses(c.id);
            QSet<QString> hypothesisIds;
            for (const CaseHypothesisRecord &h : hypotheses.mid(0, 128)) {
                const QString hid = QStringLiteral("hypothesis:") + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(h.id, 64);
                hypothesisIds.insert(h.id);
                ResearchGraphNode hn;
                hn.id = hid;
                hn.type = QStringLiteral("hypothesis");
                hn.label = h.title.left(200);
                hn.provenance = trGraph("Analyst-authored hypothesis (%1); distinct from established observation").arg(h.status.left(32));
                hn.evidenceClass = QStringLiteral("user_defined");
                hn.metadata = QJsonObject{{QStringLiteral("hypothesisId"), h.id.left(128)}, {QStringLiteral("status"), h.status.left(32)}, {QStringLiteral("statement"), h.statement.left(800)}};
                if (!gb.addNode(hn))
                    break;
                gb.addEdge(cn.id, hid, QStringLiteral("contains_hypothesis"),
                           trGraph("Hypothesis belongs to this investigation case"), QStringLiteral("user_defined"));
            }
            const QVector<CaseFindingRecord> findings = corpusPtr->caseFindings(c.id);
            for (const CaseFindingRecord &f : findings.mid(0, 128)) {
                const QString fid = QStringLiteral("finding:") + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(f.id, 64);
                ResearchGraphNode fn;
                fn.id = fid;
                fn.type = QStringLiteral("finding");
                fn.label = f.title.left(200);
                fn.provenance = trGraph("Case finding classification '%1' (analyst-authored or derived interpretation, not parser fact unless labelled)").arg(f.classification.left(64));
                fn.evidenceClass = QStringLiteral("user_defined");
                fn.metadata = QJsonObject{{QStringLiteral("findingId"), f.id.left(128)}, {QStringLiteral("classification"), f.classification.left(64)}, {QStringLiteral("statement"), f.statement.left(800)}, {QStringLiteral("hypothesisId"), f.hypothesisId.left(128)}};
                if (!gb.addNode(fn))
                    break;
                gb.addEdge(cn.id, fid, QStringLiteral("contains_finding"),
                           trGraph("Finding belongs to this investigation case"), QStringLiteral("user_defined"));
                if (!f.hypothesisId.isEmpty() && hypothesisIds.contains(f.hypothesisId)) {
                    const QString hid = QStringLiteral("hypothesis:") + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(f.hypothesisId, 64);
                    if (gb.hasNode(hid))
                        gb.addEdge(fid, hid, QStringLiteral("evaluates_hypothesis"),
                                   trGraph("Finding is recorded as evaluating this hypothesis"), QStringLiteral("user_defined"));
                }
            }
            const QVector<CaseEvidenceLinkRecord> links = corpusPtr->caseEvidenceLinks(c.id);
            for (const CaseEvidenceLinkRecord &l : links.mid(0, 512)) {
                const QString eid = QStringLiteral("case_evidence:") + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(l.evidenceId, 64);
                const QString sid = (l.subjectKind == QStringLiteral("hypothesis") ? QStringLiteral("hypothesis:") : QStringLiteral("finding:")) + labSafeName(c.id, 40) + QLatin1Char(':') + labSafeName(l.subjectId, 64);
                const QString et = l.relation == QStringLiteral("supporting") ? QStringLiteral("supported_by_evidence")
                                                                              : (l.relation == QStringLiteral("contradicting") ? QStringLiteral("contradicted_by_evidence") : QStringLiteral("contextual_evidence_link"));
                gb.addEdge(sid, eid, et,
                           trGraph("Analyst-linked evidence (%1 relation); link is user-authored interpretation, not proof of causation or factual correctness").arg(l.relation.left(24)),
                           QStringLiteral("user_defined"), QJsonObject{{QStringLiteral("relation"), l.relation.left(24)}, {QStringLiteral("note"), l.note.left(400)}});
            }
        }
        const QVector<CorpusCampaignRecord> campaigns = corpusPtr->campaigns({}, {}, 128, 0);
        for (const CorpusCampaignRecord &camp : campaigns) {
            token.throwIfCancelled();
            ResearchGraphNode cn;
            cn.id = QStringLiteral("campaign:") + labSafeName(camp.id, 96);
            cn.type = QStringLiteral("experiment_campaign");
            cn.label = camp.name.left(200);
            cn.provenance = trGraph("Recorded experiment campaign (%1) with manifest digest %2; bounded virtual observations only").arg(camp.state.left(32), camp.manifestSha256.left(16));
            cn.evidenceClass = QStringLiteral("tool_output");
            cn.metadata = QJsonObject{{QStringLiteral("campaignId"), camp.id.left(128)}, {QStringLiteral("state"), camp.state.left(32)}, {QStringLiteral("schema"), camp.schema.left(128)}, {QStringLiteral("manifestSha256"), camp.manifestSha256.left(64)}, {QStringLiteral("updatedAt"), camp.updatedAt.left(64)}};
            if (!gb.addNode(cn))
                break;
            const QJsonArray items = camp.result.value(QStringLiteral("items")).toArray();
            int itemCount = 0;
            for (const QJsonValue &iv : items) {
                if (++itemCount > 64)
                    break;
                const QJsonObject it = iv.toObject();
                const QString expId = it.value(QStringLiteral("experimentId")).toString();
                const QString labId = QStringLiteral("lab_experiment:") + labSafeName(expId, 64);
                if (!expId.isEmpty()) {
                    QString expNodeId = labId;
                    if (!gb.hasNode(labId)) {
                        expNodeId = QStringLiteral("virtual_experiment:") + labSafeName(expId, 64);
                        ResearchGraphNode ven;
                        ven.id = expNodeId;
                        ven.type = QStringLiteral("virtual_experiment");
                        ven.label = trGraph("Campaign experiment %1").arg(expId.left(100));
                        ven.provenance = trGraph("Recorded campaign item for isolated virtual experiment; cached=%1 executionMode=%2").arg(it.value(QStringLiteral("cached")).toBool() ? QStringLiteral("true") : QStringLiteral("false"), it.value(QStringLiteral("executionMode")).toString().left(24));
                        ven.evidenceClass = QStringLiteral("tool_output");
                        ven.metadata = QJsonObject{{QStringLiteral("experimentId"), expId.left(160)}, {QStringLiteral("state"), it.value(QStringLiteral("state")).toString().left(32)}, {QStringLiteral("cached"), it.value(QStringLiteral("cached")).toBool(false)}, {QStringLiteral("executionMode"), it.value(QStringLiteral("executionMode")).toString().left(24)}, {QStringLiteral("firmwareCodeSha256"), it.value(QStringLiteral("firmwareCodeSha256")).toString().left(64)}};
                        if (gb.hasNode(expNodeId) || gb.addNode(ven)) {
                            gb.addEdge(cn.id, expNodeId, QStringLiteral("contains_experiment"),
                                       trGraph("Campaign item references this recorded isolated experiment (cached=%1, executionMode=%2)").arg(it.value(QStringLiteral("cached")).toBool() ? QStringLiteral("true") : QStringLiteral("false"), it.value(QStringLiteral("executionMode")).toString().left(24)),
                                       QStringLiteral("tool_output"));
                        }
                    } else {
                        gb.addEdge(cn.id, labId, QStringLiteral("contains_experiment"),
                                   trGraph("Campaign item references this recorded isolated experiment (cached=%1, executionMode=%2)").arg(it.value(QStringLiteral("cached")).toBool() ? QStringLiteral("true") : QStringLiteral("false"), it.value(QStringLiteral("executionMode")).toString().left(24)),
                                   QStringLiteral("tool_output"));
                    }
                }
                const QString fwSha = it.value(QStringLiteral("firmwareCodeSha256")).toString();
                const QString fwId = QStringLiteral("firmware:") + fwSha;
                if (!fwSha.isEmpty() && gb.hasNode(fwId))
                    gb.addEdge(cn.id, fwId, QStringLiteral("campaign_firmware_metadata"),
                               trGraph("Campaign manifest records this firmware artifact digest; virtual experiment use is isolated guest observation, not physical deployment"), QStringLiteral("observed_metadata"));
            }
        }
    }
    ResearchGraphResult result = gb.finish(limitation, failResult.warnings);
    result.totalKnownFirmwares = totalFirmwares;
    if (!opts.focusNodeId.trimmed().isEmpty()) {
        ResearchGraphQuery q;
        q.startNodeId = opts.focusNodeId.trimmed();
        q.depth = opts.focusDepth;
        q.maxNodes = std::min(opts.maxNodes, std::max(8, opts.maxNeighborhoodNodes));
        q.maxEdges = std::min(opts.maxEdges, std::max(8, opts.maxNeighborhoodEdges));
        q.includeHeuristic = true;
        q.includeUserDefined = true;
        ResearchGraphResult neighborhood = queryResearchKnowledgeGraph(result, q, token);
        if (neighborhood.ok) {
            neighborhood.totalKnownFirmwares = totalFirmwares;
            neighborhood.focusNodeId = opts.focusNodeId.trimmed();
            neighborhood.warnings = result.warnings + neighborhood.warnings;
            neighborhood.summary = trGraph("Focused neighborhood around '%1': %2").arg(opts.focusNodeId.left(120), neighborhood.summary);
            return neighborhood;
        }
    }
    return result;
}

ResearchGraphResult queryResearchKnowledgeGraph(const ResearchGraphResult &graph, const ResearchGraphQuery &query,
                                                const CancellationToken &token)
{
    ResearchGraphResult out;
    if (!graph.ok) {
        out.error = graph.error.isEmpty() ? trGraph("Source knowledge graph is not available.") : graph.error;
        return out;
    }
    const int maxNodes = std::clamp(query.maxNodes, 1, 5000);
    const int maxEdges = std::clamp(query.maxEdges, 1, 12000);
    QHash<QString, int> indexById;
    for (int i = 0; i < graph.nodes.size(); ++i)
        indexById.insert(graph.nodes[i].id, i);
    auto edgeAllowed = [&](const ResearchGraphEdge &e, bool forTraversal) {
        if (query.onlyAuthoritative && !e.authoritative)
            return false;
        if (!query.includeHeuristic && e.heuristic)
            return false;
        if (!query.includeUserDefined && e.userDefined)
            return false;
        if (forTraversal && !query.edgeType.isEmpty() && e.type != query.edgeType)
            return false;
        return true;
    };
    QVector<int> selected;
    QSet<int> selectedSet;
    bool truncated = false;
    QStringList warnings = graph.warnings;
    if (!query.startNodeId.trimmed().isEmpty()) {
        const int start = indexById.value(query.startNodeId.trimmed(), -1);
        if (start < 0) {
            out.ok = true;
            out.summary = trGraph("Start node '%1' was not found in the bounded knowledge graph.").arg(query.startNodeId.left(120));
            out.limitation = graph.limitation;
            out.warnings = warnings;
            return out;
        }
        QHash<QString, QVector<int>> adjacency;
        for (int ei = 0; ei < graph.edges.size(); ++ei) {
            const ResearchGraphEdge &e = graph.edges[ei];
            if (!edgeAllowed(e, true))
                continue;
            adjacency[e.source].append(ei);
            adjacency[e.target].append(ei);
        }
        const int depth = std::clamp(query.depth, 0, 6);
        QQueue<QPair<int, int>> queue;
        queue.enqueue({start, 0});
        selected.append(start);
        selectedSet.insert(start);
        while (!queue.isEmpty()) {
            token.throwIfCancelled();
            const QPair<int, int> cur = queue.dequeue();
            if (cur.second >= depth)
                continue;
            const QString nodeId = graph.nodes[cur.first].id;
            for (int ei : adjacency.value(nodeId)) {
                const ResearchGraphEdge &e = graph.edges[ei];
                const QString otherId = e.source == nodeId ? e.target : e.source;
                const int other = indexById.value(otherId, -1);
                if (other < 0 || selectedSet.contains(other))
                    continue;
                if (selected.size() >= maxNodes) {
                    truncated = true;
                    continue;
                }
                selectedSet.insert(other);
                selected.append(other);
                queue.enqueue({other, cur.second + 1});
            }
        }
    } else {
        const QString type = query.nodeType.trimmed();
        const QString text = query.text.trimmed();
        for (int i = 0; i < graph.nodes.size(); ++i) {
            token.throwIfCancelled();
            const ResearchGraphNode &n = graph.nodes[i];
            if (!type.isEmpty() && n.type != type)
                continue;
            if (!text.isEmpty()) {
                const bool hit = n.id.contains(text, Qt::CaseInsensitive) || n.label.contains(text, Qt::CaseInsensitive) ||
                                 n.type.contains(text, Qt::CaseInsensitive) || n.componentId.contains(text, Qt::CaseInsensitive) ||
                                 n.firmwareSha.contains(text, Qt::CaseInsensitive) || n.artifactSha.contains(text, Qt::CaseInsensitive) ||
                                 n.provenance.contains(text, Qt::CaseInsensitive);
                if (!hit)
                    continue;
            }
            if (selected.size() >= maxNodes) {
                truncated = true;
                break;
            }
            selectedSet.insert(i);
            selected.append(i);
        }
    }
    QSet<int> finalSet = selectedSet;
    // Include edges where both endpoints are selected and filters allow non-traversal edges as well.
    for (const ResearchGraphEdge &e : graph.edges) {
        token.throwIfCancelled();
        if (!edgeAllowed(e, false))
            continue;
        const int si = indexById.value(e.source, -1);
        const int ti = indexById.value(e.target, -1);
        if (si < 0 || ti < 0 || !finalSet.contains(si) || !finalSet.contains(ti))
            continue;
        if (out.edges.size() >= maxEdges) {
            truncated = true;
            break;
        }
        out.edges.append(e);
    }
    for (int idx : selected)
        out.nodes.append(graph.nodes[idx]);
    out.ok = true;
    out.truncated = truncated || graph.truncated;
    out.nodeCount = static_cast<int>(out.nodes.size());
    out.edgeCount = static_cast<int>(out.edges.size());
    out.limitation = graph.limitation;
    out.warnings = warnings;
    for (const ResearchGraphEdge &e : out.edges) {
        if (e.authoritative)
            ++out.authoritativeEdges;
        else if (e.userDefined)
            ++out.userDefinedEdges;
        else if (e.heuristic)
            ++out.heuristicEdges;
        else if (e.evidenceClass == QStringLiteral("tool_output"))
            ++out.toolOutputEdges;
        else
            ++out.observedMetadataEdges;
    }
    out.summary = trGraph("Selected %1 node(s) and %2 typed edge(s)%3 from the bounded research knowledge graph.")
                      .arg(out.nodeCount)
                      .arg(out.edgeCount)
                      .arg(out.truncated ? trGraph(" (bounded/truncated)") : QString());
    return out;
}

QJsonObject researchKnowledgeGraphToJson(const ResearchGraphResult &g)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.research-graph.v1"));
    o.insert(QStringLiteral("ok"), g.ok);
    o.insert(QStringLiteral("error"), g.error);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("summary"), g.summary);
    o.insert(QStringLiteral("focusNodeId"), g.focusNodeId);
    o.insert(QStringLiteral("totalKnownFirmwares"), g.totalKnownFirmwares);
    o.insert(QStringLiteral("nodeCount"), g.nodeCount);
    o.insert(QStringLiteral("edgeCount"), g.edgeCount);
    o.insert(QStringLiteral("authoritativeEdges"), g.authoritativeEdges);
    o.insert(QStringLiteral("heuristicEdges"), g.heuristicEdges);
    o.insert(QStringLiteral("userDefinedEdges"), g.userDefinedEdges);
    o.insert(QStringLiteral("observedMetadataEdges"), g.observedMetadataEdges);
    o.insert(QStringLiteral("toolOutputEdges"), g.toolOutputEdges);
    o.insert(QStringLiteral("truncated"), g.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(g.warnings));
    o.insert(QStringLiteral("limitation"), g.limitation);
    QJsonArray nodes;
    for (const ResearchGraphNode &n : g.nodes) {
        nodes.append(QJsonObject{
            {QStringLiteral("id"), n.id},
            {QStringLiteral("type"), n.type},
            {QStringLiteral("label"), n.label},
            {QStringLiteral("firmwareSha"), n.firmwareSha},
            {QStringLiteral("artifactSha"), n.artifactSha},
            {QStringLiteral("componentId"), n.componentId},
            {QStringLiteral("provenance"), n.provenance},
            {QStringLiteral("evidenceClass"), n.evidenceClass},
            {QStringLiteral("metadata"), n.metadata},
        });
    }
    o.insert(QStringLiteral("nodes"), nodes);
    QJsonArray edges;
    for (const ResearchGraphEdge &e : g.edges) {
        edges.append(QJsonObject{
            {QStringLiteral("id"), e.id},
            {QStringLiteral("source"), e.source},
            {QStringLiteral("target"), e.target},
            {QStringLiteral("type"), e.type},
            {QStringLiteral("provenance"), e.provenance},
            {QStringLiteral("evidenceClass"), e.evidenceClass},
            {QStringLiteral("authoritative"), e.authoritative},
            {QStringLiteral("userDefined"), e.userDefined},
            {QStringLiteral("heuristic"), e.heuristic},
            {QStringLiteral("metadata"), e.metadata},
        });
    }
    o.insert(QStringLiteral("edges"), edges);
    return o;
}

} // namespace fs
