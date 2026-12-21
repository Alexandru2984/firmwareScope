#include "intelligence/IntelligenceGraph.h"

#include "intelligence/FirmwareForensics.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trGraph(const char *text)
{
    return QCoreApplication::translate("FirmwareForensics", text);
}

QStringList jsonStringList(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 2048)
            break;
        if (item.isString())
            out.append(item.toString());
    }
    return out;
}

QJsonArray stringListJson(const QStringList &list)
{
    QJsonArray arr;
    for (const QString &s : list)
        arr.append(s);
    return arr;
}

int graphLayer(const QString &kind)
{
    if (kind == QStringLiteral("firmware"))
        return 0;
    if (kind == QStringLiteral("firmware-volume") || kind == QStringLiteral("vendor-structure"))
        return 1;
    if (kind == QStringLiteral("uefi-module"))
        return 2;
    if (kind == QStringLiteral("section") || kind == QStringLiteral("executable") || kind == QStringLiteral("file"))
        return 3;
    if (kind == QStringLiteral("dependency-guid") || kind == QStringLiteral("component") || kind == QStringLiteral("certificate"))
        return 4;
    if (kind == QStringLiteral("finding"))
        return 5;
    if (kind == QStringLiteral("evidence"))
        return 6;
    if (kind == QStringLiteral("annotation"))
        return 7;
    return 8;
}

} // namespace

QJsonObject IntelligenceGraphNode::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("kind"), kind},
                       {QStringLiteral("label"), label},
                       {QStringLiteral("subtitle"), subtitle},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("confirmed"), confirmed},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("refType"), refType},
                       {QStringLiteral("refId"), refId},
                       {QStringLiteral("path"), path},
                       {QStringLiteral("artifactIndex"), artifactIndex},
                       {QStringLiteral("offset"), QStringLiteral("0x%1").arg(offset, 0, 16)},
                       {QStringLiteral("offsetValue"), static_cast<double>(offset)},
                       {QStringLiteral("x"), x},
                       {QStringLiteral("y"), y},
                       {QStringLiteral("w"), w},
                       {QStringLiteral("h"), h},
                       {QStringLiteral("metadata"), metadata}};
}

IntelligenceGraphNode IntelligenceGraphNode::fromJson(const QJsonObject &o)
{
    IntelligenceGraphNode n;
    n.id = o.value(QStringLiteral("id")).toString();
    n.kind = o.value(QStringLiteral("kind")).toString();
    n.label = o.value(QStringLiteral("label")).toString();
    n.subtitle = o.value(QStringLiteral("subtitle")).toString();
    n.confidence = o.value(QStringLiteral("confidence")).toString();
    n.confirmed = o.value(QStringLiteral("confirmed")).toBool(true);
    n.provenance = o.value(QStringLiteral("provenance")).toString();
    n.refType = o.value(QStringLiteral("refType")).toString();
    n.refId = o.value(QStringLiteral("refId")).toString();
    n.path = o.value(QStringLiteral("path")).toString();
    n.artifactIndex = o.value(QStringLiteral("artifactIndex")).toInt(-1);
    n.offset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("offsetValue")).toDouble()));
    n.x = o.value(QStringLiteral("x")).toDouble();
    n.y = o.value(QStringLiteral("y")).toDouble();
    n.w = o.value(QStringLiteral("w")).toDouble();
    n.h = o.value(QStringLiteral("h")).toDouble();
    n.metadata = o.value(QStringLiteral("metadata")).toObject();
    return n;
}

QJsonObject IntelligenceGraphEdge::toJson() const
{
    return QJsonObject{{QStringLiteral("from"), from},
                       {QStringLiteral("to"), to},
                       {QStringLiteral("kind"), kind},
                       {QStringLiteral("label"), label},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("confirmed"), confirmed},
                       {QStringLiteral("provenance"), provenance}};
}

IntelligenceGraphEdge IntelligenceGraphEdge::fromJson(const QJsonObject &o)
{
    IntelligenceGraphEdge e;
    e.from = o.value(QStringLiteral("from")).toString();
    e.to = o.value(QStringLiteral("to")).toString();
    e.kind = o.value(QStringLiteral("kind")).toString();
    e.label = o.value(QStringLiteral("label")).toString();
    e.confidence = o.value(QStringLiteral("confidence")).toString();
    e.confirmed = o.value(QStringLiteral("confirmed")).toBool(true);
    e.provenance = o.value(QStringLiteral("provenance")).toString();
    return e;
}

QJsonObject IntelligenceGraph::toJson() const
{
    QJsonArray nodeArr, edgeArr;
    for (const IntelligenceGraphNode &n : nodes)
        nodeArr.append(n.toJson());
    for (const IntelligenceGraphEdge &e : edges)
        edgeArr.append(e.toJson());
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("sourceSnapshotDigest"), sourceSnapshotDigest},
                       {QStringLiteral("sourceImageSha256"), sourceImageSha256},
                       {QStringLiteral("nodes"), nodeArr},
                       {QStringLiteral("edges"), edgeArr},
                       {QStringLiteral("nodeCount"), static_cast<int>(nodes.size())},
                       {QStringLiteral("edgeCount"), static_cast<int>(edges.size())},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("warnings"), stringListJson(warnings)},
                       {QStringLiteral("limitations"), stringListJson(limitations)},
                       {QStringLiteral("layout"), QStringLiteral("layered")}};
}

IntelligenceGraph IntelligenceGraph::fromJson(const QJsonObject &o)
{
    IntelligenceGraph g;
    g.schema = o.value(QStringLiteral("schema")).toString().isEmpty() ? g.schema : o.value(QStringLiteral("schema")).toString();
    g.sourceSnapshotDigest = o.value(QStringLiteral("sourceSnapshotDigest")).toString();
    g.sourceImageSha256 = o.value(QStringLiteral("sourceImageSha256")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("nodes")).toArray())
        g.nodes.append(IntelligenceGraphNode::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("edges")).toArray())
        g.edges.append(IntelligenceGraphEdge::fromJson(v.toObject()));
    g.truncated = o.value(QStringLiteral("truncated")).toBool();
    g.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    g.limitations = jsonStringList(o.value(QStringLiteral("limitations")));
    return g;
}

QString IntelligenceGraph::analyticalDigest() const
{
    return intelligenceJsonDigest(toJson());
}

IntelligenceGraph buildIntelligenceGraph(const FirmwareAnalysisSnapshot &snapshot,
                                         const QVector<ForensicAnnotation> &annotations,
                                         const IntelligenceGraphOptions &options, const CancellationToken &token)
{
    IntelligenceGraph out;
    out.sourceSnapshotDigest = snapshot.analyticalDigest();
    out.sourceImageSha256 = snapshot.sha256;
    out.limitations << trGraph("Graph nodes and edges represent bounded static metadata relationships only; containment/reference edges are structural declarations and do not prove runtime loading, dispatch, execution or trust.");
    out.limitations << trGraph("Edges marked confirmed=false represent analyst annotations or lower-confidence interpretations; inferred/uncertain relationships are never presented as facts.");
    out.limitations << trGraph("Graph generation is bounded by explicit node/edge caps; omitted nodes/edges are reported via truncated/warnings rather than partially hidden.");
    out.limitations << trGraph("Certificate, component, UEFI module and finding nodes preserve only evidence collected in the deterministic analysis snapshot; no additional claim is inferred from graph connectivity.");
    const int maxNodes = std::clamp(options.maxNodes <= 0 ? 420 : options.maxNodes, 8, 4000);
    const int maxEdges = std::clamp(options.maxEdges <= 0 ? 1400 : options.maxEdges, 8, 8000);
    auto addWarning = [&](const QString &w) {
        if (out.warnings.size() < 64 && !out.warnings.contains(w))
            out.warnings.append(w.left(500));
    };
    auto markCap = [&](const QString &what) {
        out.truncated = true;
        addWarning(trGraph("Graph %1 cap reached or configured bound applied; additional nodes/edges were omitted.").arg(what));
    };
    QHash<QString, int> nodeIndex;
    QSet<QString> edgeSeen;
    auto addNode = [&](IntelligenceGraphNode node) -> bool {
        if (node.id.trimmed().isEmpty())
            return false;
        if (nodeIndex.contains(node.id))
            return true;
        if (out.nodes.size() >= maxNodes) {
            out.truncated = true;
            addWarning(trGraph("Graph node limit (%1) reached; additional nodes and their edges were omitted.").arg(maxNodes));
            return false;
        }
        node.label = node.label.left(240);
        node.subtitle = node.subtitle.left(320);
        node.provenance = node.provenance.left(400);
        nodeIndex.insert(node.id, static_cast<int>(out.nodes.size()));
        out.nodes.append(std::move(node));
        return true;
    };
    auto addEdge = [&](const QString &from, const QString &to, const QString &kind, const QString &label,
                       const QString &confidence, bool confirmed, const QString &provenance) {
        if (!nodeIndex.contains(from) || !nodeIndex.contains(to))
            return;
        const QString key = from + QLatin1Char('|') + to + QLatin1Char('|') + kind + QLatin1Char('|') + label;
        if (edgeSeen.contains(key))
            return;
        if (out.edges.size() >= maxEdges) {
            out.truncated = true;
            addWarning(trGraph("Graph edge limit (%1) reached; additional relationships were omitted.").arg(maxEdges));
            return;
        }
        edgeSeen.insert(key);
        IntelligenceGraphEdge e;
        e.from = from;
        e.to = to;
        e.kind = kind;
        e.label = label.left(180);
        e.confidence = confidence;
        e.confirmed = confirmed;
        e.provenance = provenance.left(360);
        out.edges.append(std::move(e));
    };
    try {
        token.throwIfCancelled();
        const QString firmwareId = QStringLiteral("firmware:root");
        IntelligenceGraphNode fw;
        fw.id = firmwareId;
        fw.kind = QStringLiteral("firmware");
        fw.label = snapshot.imageName.isEmpty() ? trGraph("Firmware image") : snapshot.imageName;
        fw.subtitle = trGraph("%1 · %2 · %3 bytes · SHA-256 %4").arg(snapshot.formatKey.isEmpty() ? trGraph("unknown format") : snapshot.formatKey, snapshot.primaryArchitecture.isEmpty() ? trGraph("architecture not determined") : snapshot.primaryArchitecture).arg(snapshot.imageSize).arg(snapshot.sha256.left(24));
        fw.confidence = QStringLiteral("confirmed");
        fw.confirmed = true;
        fw.provenance = trGraph("Immutable analysis snapshot %1").arg(snapshot.analyticalDigest().left(32));
        fw.refType = QStringLiteral("firmware");
        fw.refId = snapshot.sha256;
        fw.metadata = QJsonObject{{QStringLiteral("sha256"), snapshot.sha256}, {QStringLiteral("size"), static_cast<double>(snapshot.imageSize)}, {QStringLiteral("formatKey"), snapshot.formatKey}, {QStringLiteral("supportStatus"), snapshot.supportStatus}, {QStringLiteral("snapshotDigest"), snapshot.analyticalDigest()}};
        addNode(fw);

        const UefiIntelligence uefi = snapshot.uefi.isEmpty() ? UefiIntelligence{} : UefiIntelligence::fromJson(snapshot.uefi);
        QHash<QString, QString> moduleNodeByArtifactPath;
        QHash<QString, QString> volumeNodeByUefiId;
        if (!snapshot.uefi.isEmpty() && uefi.isUefi) {
            for (const UefiVolumeRecord &v : uefi.volumes) {
                token.throwIfCancelled();
                const QString vid = QStringLiteral("volume:") + v.id;
                IntelligenceGraphNode n;
                n.id = vid;
                n.kind = QStringLiteral("firmware-volume");
                n.label = v.name;
                n.subtitle = trGraph("GUID %1 · offset %2 · size %3 · files %4").arg(v.guid.isEmpty() ? trGraph("unknown") : v.guid.left(64), QStringLiteral("0x%1").arg(v.physicalOffset, 0, 16)).arg(v.size).arg(v.fileCount);
                n.confidence = QStringLiteral("confirmed");
                n.confirmed = true;
                n.provenance = v.provenance;
                n.refType = QStringLiteral("uefi_volume");
                n.refId = v.id;
                n.offset = v.physicalOffset;
                n.metadata = QJsonObject{{QStringLiteral("attributes"), stringListJson(v.attributes)}, {QStringLiteral("warnings"), stringListJson(v.warnings)}, {QStringLiteral("derived"), v.derived}, {QStringLiteral("supported"), v.supported}, {QStringLiteral("layoutIndex"), v.layoutIndex}};
                if (addNode(n)) {
                    volumeNodeByUefiId.insert(v.id, vid);
                    addEdge(firmwareId, vid, QStringLiteral("contains_volume"), trGraph("contains firmware volume"), QStringLiteral("confirmed"), true,
                            trGraph("Parsed UEFI firmware volume structure; static containment only"));
                }
            }
            for (const UefiModuleRecord &m : uefi.modules) {
                token.throwIfCancelled();
                const QString mid = QStringLiteral("module:") + m.id;
                IntelligenceGraphNode n;
                n.id = mid;
                n.kind = QStringLiteral("uefi-module");
                n.label = m.name;
                n.subtitle = trGraph("%1 · %2 · role %3 · GUID %4 · offset %5 · size %6").arg(m.fileTypeKey, m.architectures.join(QStringLiteral("/")).isEmpty() ? trGraph("arch unknown") : m.architectures.join(QStringLiteral("/")), m.role, m.guid.isEmpty() ? trGraph("unknown") : m.guid.left(64), QStringLiteral("0x%1").arg(m.physicalOffset, 0, 16)).arg(m.size);
                n.confidence = m.confidence;
                n.confirmed = true;
                n.provenance = m.provenance;
                n.refType = QStringLiteral("uefi_module");
                n.refId = m.id;
                n.path = m.artifactPath;
                n.offset = m.physicalOffset;
                n.metadata = QJsonObject{{QStringLiteral("guid"), m.guid}, {QStringLiteral("role"), m.role}, {QStringLiteral("fileTypeKey"), m.fileTypeKey}, {QStringLiteral("architectures"), stringListJson(m.architectures)}, {QStringLiteral("formats"), stringListJson(m.executableFormats)}, {QStringLiteral("sha256"), m.sha256}, {QStringLiteral("depexPresent"), m.depexPresent}, {QStringLiteral("depexValid"), m.depexValid}, {QStringLiteral("depexSummary"), m.depexSummary.left(360)}, {QStringLiteral("securityState"), m.securityState}, {QStringLiteral("bootChainRelevant"), m.bootChainRelevant}, {QStringLiteral("duplicateGuid"), m.duplicateGuid}, {QStringLiteral("componentIds"), stringListJson(m.componentIds)}, {QStringLiteral("warnings"), stringListJson(m.warnings)}};
                if (!addNode(n))
                    continue;
                moduleNodeByArtifactPath.insert(m.artifactPath, mid);
                if (!m.parentVolumeId.isEmpty() && volumeNodeByUefiId.contains(m.parentVolumeId))
                    addEdge(volumeNodeByUefiId.value(m.parentVolumeId), mid, QStringLiteral("contains_module"), trGraph("contains FFS module"), QStringLiteral("confirmed"), true,
                            trGraph("Parsed FFS file inside firmware volume; static containment only"));
                else
                    addEdge(firmwareId, mid, QStringLiteral("contains_module"), trGraph("contains FFS module"), QStringLiteral("confirmed"), true,
                            trGraph("Parsed FFS module; parent volume not resolved"));
                const QVector<UefiModuleSectionRecord> &sections = m.sections;
                int addedSections = 0;
                auto trySection = [&](const UefiModuleSectionRecord &sec) {
                    if (addedSections >= std::max(0, options.maxSectionsPerModule)) {
                        if (!sec.id.isEmpty())
                            markCap(QStringLiteral("section-per-module"));
                        return;
                    }
                    const QString sid = QStringLiteral("section:") + sec.id;
                    IntelligenceGraphNode sn;
                    sn.id = sid;
                    sn.kind = QStringLiteral("section");
                    sn.label = !sec.uiName.isEmpty() ? sec.uiName : (!sec.depexSummary.isEmpty() ? trGraph("Depex: %1").arg(sec.depexSummary.left(80)) : (sec.name.isEmpty() ? sec.sectionTypeLabel : sec.name));
                    sn.subtitle = trGraph("%1 · offset %2 · size %3%4").arg(sec.sectionTypeLabel, QStringLiteral("0x%1").arg(sec.physicalOffset, 0, 16)).arg(sec.size).arg(sec.compression.isEmpty() ? QString() : trGraph(" · compression %1").arg(sec.compression));
                    sn.confidence = QStringLiteral("confirmed");
                    sn.confirmed = true;
                    sn.provenance = sec.provenance;
                    sn.refType = QStringLiteral("uefi_section");
                    sn.refId = sec.id;
                    sn.path = m.artifactPath;
                    sn.offset = sec.physicalOffset;
                    sn.metadata = QJsonObject{{QStringLiteral("sectionTypeKey"), sec.sectionTypeKey}, {QStringLiteral("sha256"), sec.sha256}, {QStringLiteral("derived"), sec.derived}, {QStringLiteral("compression"), sec.compression}, {QStringLiteral("depexValid"), sec.depexValid}, {QStringLiteral("depexSummary"), sec.depexSummary.left(300)}, {QStringLiteral("uiName"), sec.uiName}, {QStringLiteral("versionText"), sec.versionText}, {QStringLiteral("warnings"), stringListJson(sec.warnings)}};
                    if (addNode(sn)) {
                        addEdge(mid, sid, QStringLiteral("contains_section"), trGraph("contains section"), QStringLiteral("confirmed"), true,
                                trGraph("Parsed UEFI section within module; static containment only"));
                        ++addedSections;
                    }
                };
                // Prefer executable/dependency/compression/UI sections for bounded visualization.
                for (const UefiModuleSectionRecord &sec : sections) {
                    if (sec.sectionTypeKey == QStringLiteral("pe32") || sec.sectionTypeKey == QStringLiteral("te") || !sec.compression.isEmpty() ||
                        sec.depexValid || sec.sectionTypeKey == QStringLiteral("dxe-depex") || sec.sectionTypeKey == QStringLiteral("pei-depex") ||
                        sec.sectionTypeKey == QStringLiteral("mm-depex") || sec.sectionTypeKey == QStringLiteral("user-interface"))
                        trySection(sec);
                }
                for (const UefiModuleSectionRecord &sec : sections)
                    trySection(sec);
            }
            for (const UefiDependencyEdge &d : uefi.dependencies) {
                token.throwIfCancelled();
                const QString fromId = QStringLiteral("module:") + d.fromModuleId;
                if (!nodeIndex.contains(fromId))
                    continue;
                QString toId;
                if (!d.toModuleId.isEmpty())
                    toId = QStringLiteral("module:") + d.toModuleId;
                if (!toId.isEmpty() && nodeIndex.contains(toId)) {
                    QString kind = QStringLiteral("depends_on");
                    if (d.kind == QStringLiteral("before_constraint"))
                        kind = QStringLiteral("before_constraint");
                    else if (d.kind == QStringLiteral("after_constraint"))
                        kind = QStringLiteral("after_constraint");
                    addEdge(fromId, toId, kind, d.kind, d.confidence, true,
                            trGraph("Declared Depex dependency metadata parsed statically; runtime dispatch is not verified."));
                } else if (!d.targetGuid.isEmpty()) {
                    const QString gid = QStringLiteral("guid:") + d.targetGuid;
                    IntelligenceGraphNode gn;
                    gn.id = gid;
                    gn.kind = QStringLiteral("dependency-guid");
                    gn.label = trGraph("GUID %1").arg(d.targetGuid.left(64));
                    gn.subtitle = trGraph("Unresolved dependency reference GUID (declared by %1)").arg(d.fromModuleId.left(80));
                    gn.confidence = QStringLiteral("confirmed");
                    gn.confirmed = true;
                    gn.provenance = d.provenance;
                    gn.refType = QStringLiteral("dependency_guid");
                    gn.refId = d.targetGuid;
                    gn.metadata = QJsonObject{{QStringLiteral("guid"), d.targetGuid}, {QStringLiteral("runtimeDispatchVerified"), false}};
                    if (addNode(gn))
                        addEdge(fromId, gid, d.kind, trGraph("declared dependency reference"), d.confidence, true,
                                trGraph("Depex reference to GUID with no parsed module match; static reference only"));
                }
            }
            for (const UefiVendorStructureRecord &vs : uefi.vendorStructures) {
                if (out.nodes.size() >= maxNodes || out.edges.size() >= maxEdges) {
                    markCap(QStringLiteral("node/edge"));
                    break;
                }
                if (out.nodes.size() > maxNodes - 4 || out.edges.size() > maxEdges - 4) {
                    markCap(QStringLiteral("node/edge"));
                    break;
                }
                const QString sid = QStringLiteral("structure:") + vs.key;
                if (nodeIndex.contains(sid))
                    continue;
                IntelligenceGraphNode n;
                n.id = sid;
                n.kind = QStringLiteral("vendor-structure");
                n.label = vs.name;
                n.subtitle = trGraph("%1 · %2 · confidence %3 · offset %4 · size %5").arg(vs.kind, vs.supported ? trGraph("supported metadata") : trGraph("unsupported/partial"), vs.confidence, QStringLiteral("0x%1").arg(vs.physicalOffset, 0, 16)).arg(vs.size);
                n.confidence = vs.confidence;
                n.confirmed = vs.supported;
                n.provenance = vs.evidence;
                n.refType = QStringLiteral("vendor_structure");
                n.refId = vs.key;
                n.offset = vs.physicalOffset;
                n.metadata = QJsonObject{{QStringLiteral("fields"), vs.fields}, {QStringLiteral("warnings"), stringListJson(vs.warnings)}};
                if (addNode(n))
                    addEdge(firmwareId, sid, QStringLiteral("contains_vendor_structure"), trGraph("contains validated vendor structure"), vs.confidence, vs.supported,
                            trGraph("Bounded vendor structure scanner observation; vendor-specific limitations apply"));
            }
        }

        // Embedded/filesystem/artifact paths referenced by findings/annotations (bounded).
        struct PathNode {
            QString id;
            QString path;
        };
        QHash<QString, QString> fileNodeByPath;
        auto ensurePathNode = [&](const QString &rawPath, const QString &categoryHint, const QString &sha, int artifactIndex) -> QString {
            const QString path = normalizeFirmwarePath(rawPath);
            if (path.isEmpty() || path == QStringLiteral("/"))
                return firmwareId;
            for (const UefiModuleRecord &m : uefi.modules) {
                if (moduleNodeByArtifactPath.contains(m.artifactPath) &&
                    (path == m.artifactPath || path.startsWith(m.artifactPath + QLatin1Char('/'))))
                    return moduleNodeByArtifactPath.value(m.artifactPath);
            }
            if (fileNodeByPath.contains(path))
                return fileNodeByPath.value(path);
            const QString id = QStringLiteral("file:") + path;
            IntelligenceGraphNode n;
            n.id = id;
            n.kind = QStringLiteral("file");
            n.label = path;
            n.subtitle = trGraph("%1%2").arg(categoryHint.isEmpty() ? trGraph("filesystem/artifact path") : categoryHint).arg(sha.isEmpty() ? QString() : QStringLiteral(" · SHA-256 ") + sha.left(24));
            n.confidence = QStringLiteral("confirmed");
            n.confirmed = true;
            n.provenance = trGraph("Parsed firmware filesystem/artifact path evidence");
            n.refType = QStringLiteral("artifact_path");
            n.refId = path;
            n.path = path;
            n.artifactIndex = artifactIndex;
            n.metadata = QJsonObject{{QStringLiteral("path"), path}, {QStringLiteral("sha256"), sha}, {QStringLiteral("artifactIndex"), artifactIndex}};
            if (!addNode(n))
                return firmwareId;
            fileNodeByPath.insert(path, id);
            addEdge(firmwareId, id, QStringLiteral("contains_path"), trGraph("contains path evidence"), QStringLiteral("confirmed"), true,
                    trGraph("Structured filesystem/artifact evidence path"));
            return id;
        };

        // Executable binary records.
        QHash<QString, QString> binaryByPath;
        for (const FirmwareBinaryRecord &b : snapshot.binaries) {
            token.throwIfCancelled();
            if (out.nodes.size() >= maxNodes - 2) {
                markCap(QStringLiteral("executable node"));
                break;
            }
            const QString bid = QStringLiteral("binary:") + b.path + QLatin1Char('|') + QString::number(b.nodeIndex);
            if (nodeIndex.contains(bid))
                continue;
            IntelligenceGraphNode n;
            n.id = bid;
            n.kind = QStringLiteral("executable");
            n.label = b.path;
            n.subtitle = trGraph("%1 · %2 · %3-bit %4 · magic %5 · hardening indicators %6").arg(b.format.isEmpty() ? trGraph("executable") : b.format, b.architecture.isEmpty() ? trGraph("arch unknown") : b.architecture).arg(b.bits).arg(b.endianness, b.magicHex.left(8)).arg(b.hardening.size());
            n.confidence = b.truncated ? QStringLiteral("probable") : QStringLiteral("confirmed");
            n.confirmed = true;
            n.provenance = b.provenance;
            n.refType = QStringLiteral("executable");
            n.refId = b.path;
            n.path = b.path;
            n.artifactIndex = b.nodeIndex;
            n.offset = b.hasEntryPointOffset ? b.entryPointOffset : 0;
            n.metadata = QJsonObject{{QStringLiteral("sha256"), b.sha256}, {QStringLiteral("formatKey"), b.formatKey}, {QStringLiteral("architecture"), b.architecture}, {QStringLiteral("magicHex"), b.magicHex}, {QStringLiteral("hasCertificateTable"), b.hasCertificateTable}, {QStringLiteral("warnings"), stringListJson(b.warnings)}};
            if (!addNode(n))
                continue;
            binaryByPath.insert(b.path, bid);
            bool linkedToModule = false;
            for (const UefiModuleRecord &m : uefi.modules) {
                if (moduleNodeByArtifactPath.contains(m.artifactPath) && (b.path == m.artifactPath || b.path.startsWith(m.artifactPath + QLatin1Char('/')))) {
                    addEdge(moduleNodeByArtifactPath.value(m.artifactPath), bid, QStringLiteral("contains_executable"), trGraph("parsed executable section"), QStringLiteral("confirmed"), true,
                            trGraph("Structured PE/TE/ELF section metadata parsed from module payload"));
                    linkedToModule = true;
                    break;
                }
            }
            if (!linkedToModule)
                addEdge(firmwareId, bid, QStringLiteral("contains_executable"), trGraph("parsed executable artifact"), QStringLiteral("confirmed"), true,
                        trGraph("Structured executable metadata parsed from firmware/file payload"));
        }

        // Components.
        int compCount = 0;
        for (const FirmwareComponentRecord &c : snapshot.components) {
            token.throwIfCancelled();
            if (compCount >= std::max(0, options.maxComponents) || out.nodes.size() >= maxNodes - 2) {
                markCap(QStringLiteral("component node"));
                break;
            }
            const QString cid = QStringLiteral("component:") + c.id;
            IntelligenceGraphNode n;
            n.id = cid;
            n.kind = QStringLiteral("component");
            n.label = c.name.isEmpty() ? c.id : trGraph("%1 %2").arg(c.name, c.version).trimmed();
            n.subtitle = trGraph("%1 · %2 · identification %3 · confidence %4 · version confidence %5")
                             .arg(c.componentType.isEmpty() ? trGraph("component") : c.componentType, c.vendor.isEmpty() ? trGraph("vendor unknown") : c.vendor,
                                  c.identificationState, c.confidence, c.versionConfidence.isEmpty() ? trGraph("unknown") : c.versionConfidence);
            n.confidence = c.confidence.isEmpty() ? QStringLiteral("probable") : c.confidence;
            n.confirmed = c.identificationState == QStringLiteral("confirmed_present") || c.identificationState == QStringLiteral("probable_identification");
            n.provenance = c.provenanceSummary;
            n.refType = QStringLiteral("component");
            n.refId = c.id;
            n.metadata = QJsonObject{{QStringLiteral("componentId"), c.id}, {QStringLiteral("version"), c.version}, {QStringLiteral("identificationState"), c.identificationState}, {QStringLiteral("versionConfidence"), c.versionConfidence}, {QStringLiteral("advisoryIds"), stringListJson(c.advisoryIds)}, {QStringLiteral("conflicts"), stringListJson(c.conflicts)}, {QStringLiteral("sourcePaths"), stringListJson(c.sourcePaths)}};
            if (!addNode(n))
                continue;
            ++compCount;
            addEdge(firmwareId, cid, QStringLiteral("has_component_evidence"), trGraph("identified/referenced component evidence"), n.confidence, n.confirmed,
                    trGraph("Evidence-based component inventory entry; version/identification uncertainties preserved"));
            for (const QString &sp : c.sourcePaths) {
                const QString p = normalizeFirmwarePath(sp);
                for (const UefiModuleRecord &m : uefi.modules) {
                    if (moduleNodeByArtifactPath.contains(m.artifactPath) && (p == m.artifactPath || p.startsWith(m.artifactPath + QLatin1Char('/')))) {
                        addEdge(moduleNodeByArtifactPath.value(m.artifactPath), cid, QStringLiteral("identified_in"), trGraph("component evidence in module"), n.confidence, n.confirmed,
                                trGraph("Component evidence path matches parsed module artifact path"));
                        break;
                    }
                }
            }
        }

        // Certificates (metadata observations only).
        int certCount = 0;
        for (const FirmwareCertificateRecord &c : snapshot.certificates) {
            token.throwIfCancelled();
            if (certCount >= std::max(0, options.maxCertificates) || out.nodes.size() >= maxNodes - 2) {
                markCap(QStringLiteral("certificate node"));
                break;
            }
            const QString certId = QStringLiteral("certificate:") + normalizeFirmwarePath(c.path) + QLatin1Char('|') + c.sha256.left(12);
            if (nodeIndex.contains(certId))
                continue;
            IntelligenceGraphNode n;
            n.id = certId;
            n.kind = QStringLiteral("certificate");
            n.label = c.subject.isEmpty() ? normalizeFirmwarePath(c.path) : trGraph("Certificate: %1").arg(c.subject.left(160));
            n.subtitle = trGraph("issuer %1 · notAfter %2 · sig %3 · SHA-256 %4").arg(c.issuer.isEmpty() ? trGraph("unknown") : c.issuer.left(120), c.notAfter.isEmpty() ? trGraph("unknown") : c.notAfter.left(40), c.signatureAlgorithm.isEmpty() ? trGraph("unknown") : c.signatureAlgorithm.left(60), c.sha256.left(24));
            n.confidence = c.parsed ? QStringLiteral("parsed_metadata") : QStringLiteral("probable");
            n.confirmed = true;
            n.provenance = c.provenance;
            n.refType = QStringLiteral("certificate");
            n.refId = c.sha256;
            n.path = normalizeFirmwarePath(c.path);
            n.metadata = QJsonObject{{QStringLiteral("subject"), c.subject.left(240)}, {QStringLiteral("issuer"), c.issuer.left(240)}, {QStringLiteral("notBefore"), c.notBefore}, {QStringLiteral("notAfter"), c.notAfter}, {QStringLiteral("signatureAlgorithm"), c.signatureAlgorithm}, {QStringLiteral("sha256"), c.sha256}, {QStringLiteral("trustVerified"), false}, {QStringLiteral("signatureVerified"), false}};
            if (addNode(n)) {
                ++certCount;
                addEdge(firmwareId, certId, QStringLiteral("contains_certificate_metadata"), trGraph("certificate metadata observation"), QStringLiteral("parsed_metadata"), true,
                        trGraph("Parsed X.509 metadata; certificate presence does not establish signatures, trust or authenticity"));
            }
        }

        // Findings and evidence references.
        int findingCount = 0;
        for (const FirmwareFinding &f : snapshot.findings) {
            token.throwIfCancelled();
            if (findingCount >= std::max(0, options.maxFindings) || out.nodes.size() >= maxNodes - 2) {
                markCap(QStringLiteral("finding node"));
                break;
            }
            const QString fid = QStringLiteral("finding:") + f.id;
            IntelligenceGraphNode n;
            n.id = fid;
            n.kind = QStringLiteral("finding");
            n.label = f.title;
            n.subtitle = trGraph("%1 · %2 · %3 · %4").arg(f.severity, f.confidence, f.ruleId, f.affectedPath.isEmpty() ? trGraph("no path") : f.affectedPath.left(160));
            n.confidence = f.confidence;
            n.confirmed = true;
            n.provenance = trGraph("Static security finding %1 (%2)").arg(f.id, f.ruleId);
            n.refType = QStringLiteral("finding");
            n.refId = f.id;
            n.path = normalizeFirmwarePath(f.affectedPath);
            n.metadata = QJsonObject{{QStringLiteral("findingId"), f.id}, {QStringLiteral("ruleId"), f.ruleId}, {QStringLiteral("category"), f.category}, {QStringLiteral("severity"), f.severity}, {QStringLiteral("confidence"), f.confidence}, {QStringLiteral("limitations"), stringListJson(f.limitations)}};
            if (!addNode(n))
                continue;
            ++findingCount;
            addEdge(firmwareId, fid, QStringLiteral("reported_finding"), trGraph("reported static finding"), f.confidence, true,
                    trGraph("Static finding evidence; not proof of exploitability, compromise or security regression"));
            QString targetPathId = firmwareId;
            if (!f.affectedPath.isEmpty()) {
                const QString p = normalizeFirmwarePath(f.affectedPath);
                bool matchedModule = false;
                for (const UefiModuleRecord &m : uefi.modules) {
                    if (moduleNodeByArtifactPath.contains(m.artifactPath) && (p == m.artifactPath || p.startsWith(m.artifactPath + QLatin1Char('/')))) {
                        matchedModule = true;
                        targetPathId = moduleNodeByArtifactPath.value(m.artifactPath);
                        addEdge(targetPathId, fid, QStringLiteral("has_finding"), trGraph("affected by static finding"), f.confidence, true,
                                trGraph("Finding affectedPath matches parsed module artifact path"));
                        break;
                    }
                }
                if (!matchedModule) {
                    // Look for matching inventory/artifact metadata without creating unbounded nodes.
                    QString sha;
                    int artifactIdx = -1;
                    for (const FirmwareInventoryEntry &inv : snapshot.inventory) {
                        if (inv.path == p) {
                            sha = inv.sha256;
                            break;
                        }
                    }
                    if (artifactIdx < 0) {
                        for (const FirmwareArtifactNode &a : snapshot.artifacts) {
                            if (!a.path.isEmpty() && normalizeFirmwarePath(a.path) == p) {
                                artifactIdx = a.index;
                                artifactIdx = a.index;
                                break;
                            }
                        }
                    }
                    targetPathId = ensurePathNode(p, QString(), sha, artifactIdx);
                    if (targetPathId != firmwareId)
                        addEdge(targetPathId, fid, QStringLiteral("has_finding"), trGraph("affected by static finding"), f.confidence, true,
                                trGraph("Finding affectedPath matches parsed file/artifact evidence"));
                }
            }
            const int evLimit = std::clamp(options.maxEvidencePerFinding, 0, 8);
            for (int i = 0; i < f.evidence.size() && i < evLimit; ++i) {
                const FirmwareEvidenceRef &ev = f.evidence.at(i);
                if (out.nodes.size() >= maxNodes - 1 || out.edges.size() >= maxEdges - 1) {
                    markCap(QStringLiteral("evidence node/edge"));
                    break;
                }
                const QString eid = QStringLiteral("evidence:") + f.id + QLatin1Char(':') + QString::number(i);
                IntelligenceGraphNode en;
                en.id = eid;
                en.kind = QStringLiteral("evidence");
                en.label = ev.label.isEmpty() ? ev.kind : ev.label;
                en.subtitle = trGraph("%1 · path %2 · offset 0x%3 · length %4 · confidence %5").arg(ev.kind.isEmpty() ? trGraph("evidence reference") : ev.kind, ev.path.isEmpty() ? trGraph("(none)") : ev.path.left(180)).arg(ev.offset, 0, 16).arg(ev.length).arg(ev.confidence.isEmpty() ? trGraph("observed") : ev.confidence);
                en.confidence = ev.confidence.isEmpty() ? QStringLiteral("confirmed") : ev.confidence;
                en.confirmed = true;
                en.provenance = ev.provenance;
                en.refType = QStringLiteral("evidence");
                en.refId = f.id + QLatin1Char(':') + QString::number(i);
                en.path = normalizeFirmwarePath(ev.path);
                en.artifactIndex = ev.nodeIndex;
                en.offset = ev.offset;
                en.metadata = QJsonObject{{QStringLiteral("kind"), ev.kind}, {QStringLiteral("path"), ev.path}, {QStringLiteral("nodeIndex"), ev.nodeIndex}, {QStringLiteral("offsetValue"), static_cast<double>(ev.offset)}, {QStringLiteral("length"), static_cast<double>(ev.length)}, {QStringLiteral("sha256"), ev.sha256}, {QStringLiteral("detail"), ev.detail.left(300)}};
                if (!addNode(en))
                    continue;
                addEdge(fid, eid, QStringLiteral("supported_by_evidence"), trGraph("supported by evidence reference"), en.confidence, true,
                        trGraph("Structured finding evidence reference"));
                if (!ev.path.isEmpty()) {
                    const QString ep = normalizeFirmwarePath(ev.path);
                    bool linked = false;
                    for (const UefiModuleRecord &m : uefi.modules) {
                        if (moduleNodeByArtifactPath.contains(m.artifactPath) && (ep == m.artifactPath || ep.startsWith(m.artifactPath + QLatin1Char('/')))) {
                            addEdge(eid, moduleNodeByArtifactPath.value(m.artifactPath), QStringLiteral("located_in"), trGraph("evidence located in module"), QStringLiteral("confirmed"), true,
                                    trGraph("Evidence path matches parsed module artifact path"));
                            linked = true;
                            break;
                        }
                    }
                    if (!linked && fileNodeByPath.contains(ep))
                        addEdge(eid, fileNodeByPath.value(ep), QStringLiteral("located_in"), trGraph("evidence located in parsed path"), QStringLiteral("confirmed"), true,
                                trGraph("Evidence path matches parsed artifact/file path"));
                    else if (!linked && ep != QStringLiteral("/"))
                        addEdge(eid, targetPathId != firmwareId ? targetPathId : firmwareId, QStringLiteral("derived_from_path_evidence"), trGraph("derived from firmware evidence"), QStringLiteral("probable"), false,
                                trGraph("Evidence path context (exact parsed path node may be omitted under bounds)"));
                } else {
                    addEdge(eid, firmwareId, QStringLiteral("derived_from_firmware"), trGraph("evidence from firmware image"), QStringLiteral("confirmed"), true,
                            trGraph("Evidence reference applies to the firmware image"));
                }
            }
        }

        // Mutable analyst annotations (always marked confirmed=false / analyst interpretation).
        int annCount = 0;
        for (const ForensicAnnotation &a : annotations) {
            token.throwIfCancelled();
            if (annCount >= std::max(0, options.maxAnnotations) || out.nodes.size() >= maxNodes - 1) {
                markCap(QStringLiteral("annotation node"));
                break;
            }
            const QString aidNode = QStringLiteral("annotation:") + a.id;
            if (nodeIndex.contains(aidNode))
                continue;
            IntelligenceGraphNode n;
            n.id = aidNode;
            n.kind = QStringLiteral("annotation");
            n.label = trGraph("%1: %2").arg(a.classification, a.text.left(180));
            n.subtitle = trGraph("Analyst %1 · target %2 %3 · tags %4").arg(a.author.isEmpty() ? trGraph("unspecified") : a.author.left(80), a.targetType, a.targetId.left(120), a.tags.join(QStringLiteral(",")));
            n.confidence = a.classification == QStringLiteral("conclusion") ? QStringLiteral("analyst_conclusion") : QStringLiteral("analyst_interpretation");
            n.confirmed = false;
            n.provenance = trGraph("Mutable analyst annotation %1 (%2)").arg(a.id, a.classification);
            n.refType = QStringLiteral("annotation");
            n.refId = a.id;
            n.path = normalizeFirmwarePath(a.targetPath);
            n.metadata = QJsonObject{{QStringLiteral("annotationId"), a.id}, {QStringLiteral("targetType"), a.targetType}, {QStringLiteral("targetId"), a.targetId}, {QStringLiteral("classification"), a.classification}, {QStringLiteral("tags"), stringListJson(a.tags)}, {QStringLiteral("eventTimestamp"), a.eventTimestamp}, {QStringLiteral("createdAt"), a.createdAt}, {QStringLiteral("updatedAt"), a.updatedAt}};
            if (!addNode(n))
                continue;
            ++annCount;
            QString targetNode;
            const QStringList candidates = {
                a.targetId,
                QStringLiteral("module:") + a.targetId,
                QStringLiteral("section:") + a.targetId,
                QStringLiteral("component:") + a.targetId,
                QStringLiteral("finding:") + a.targetId,
                QStringLiteral("evidence:") + a.targetId,
                QStringLiteral("binary:") + a.targetId};
            for (const QString &cand : candidates) {
                if (cand.trimmed().isEmpty())
                    continue;
                if (nodeIndex.contains(cand)) {
                    targetNode = cand;
                    break;
                }
            }
            if (targetNode.isEmpty() && a.targetType == QStringLiteral("firmware"))
                targetNode = firmwareId;
            if (targetNode.isEmpty() && !a.targetPath.trimmed().isEmpty()) {
                const QString tp = normalizeFirmwarePath(a.targetPath);
                for (const UefiModuleRecord &m : uefi.modules) {
                    if (moduleNodeByArtifactPath.contains(m.artifactPath) && (tp == m.artifactPath || tp.startsWith(m.artifactPath + QLatin1Char('/')))) {
                        targetNode = moduleNodeByArtifactPath.value(m.artifactPath);
                        break;
                    }
                }
                if (targetNode.isEmpty() && fileNodeByPath.contains(tp))
                    targetNode = fileNodeByPath.value(tp);
            }
            if (!targetNode.isEmpty())
                addEdge(aidNode, targetNode, QStringLiteral("annotates"), trGraph("analyst annotation on target"), n.confidence, false,
                        trGraph("Mutable analyst annotation; interpretation not immutable scan evidence"));
            else
                addEdge(firmwareId, aidNode, QStringLiteral("has_annotation"), trGraph("analyst annotation (target unresolved)"), n.confidence, false,
                        trGraph("Mutable analyst annotation; target node may be omitted or unresolved under bounds"));
        }

        // Deterministic layered layout coordinates consumed by QML graph view.
        QHash<int, int> layerRow;
        for (IntelligenceGraphNode &n : out.nodes) {
            const int layer = graphLayer(n.kind);
            const int row = layerRow.value(layer, 0);
            layerRow[layer] = row + 1;
            n.x = 24.0 + layer * 292.0;
            n.y = 24.0 + row * 84.0;
            n.w = 252.0;
            n.h = 64.0;
        }
        if (out.nodes.size() >= maxNodes)
            out.truncated = true;
        if (out.edges.size() >= maxEdges)
            out.truncated = true;
        return out;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &) {
        out.truncated = true;
        addWarning(trGraph("Graph generation failed within bounds; partial bounded graph returned."));
        return out;
    }
}

IntelligenceGraph filterIntelligenceGraph(const IntelligenceGraph &graph, const QString &search, const QString &kind,
                                          bool showInferred, int maxNodes)
{
    IntelligenceGraph out;
    out.schema = graph.schema;
    out.sourceSnapshotDigest = graph.sourceSnapshotDigest;
    out.sourceImageSha256 = graph.sourceImageSha256;
    out.limitations = graph.limitations;
    const QString q = search.trimmed().toLower();
    const QString k = kind.trimmed().toLower();
    const int cap = std::clamp(maxNodes <= 0 ? 420 : maxNodes, 1, 5000);
    QSet<QString> kept;
    for (const IntelligenceGraphNode &n : graph.nodes) {
        if (!showInferred && !n.confirmed)
            continue;
        if (!k.isEmpty() && k != QStringLiteral("all") && n.kind.toLower() != k)
            continue;
        if (!q.isEmpty()) {
            const QString hay = (n.id + QLatin1Char(' ') + n.kind + QLatin1Char(' ') + n.label + QLatin1Char(' ') +
                                 n.subtitle + QLatin1Char(' ') + n.confidence + QLatin1Char(' ') + n.provenance + QLatin1Char(' ') +
                                 n.refType + QLatin1Char(' ') + n.refId + QLatin1Char(' ') + n.path)
                                    .toLower();
            if (!hay.contains(q))
                continue;
        }
        if (out.nodes.size() >= cap) {
            out.truncated = true;
            continue;
        }
        kept.insert(n.id);
        out.nodes.append(n);
    }
    for (const IntelligenceGraphEdge &e : graph.edges) {
        if (!kept.contains(e.from) || !kept.contains(e.to))
            continue;
        if (!showInferred && !e.confirmed)
            continue;
        out.edges.append(e);
    }
    if (out.nodes.size() >= cap)
        out.truncated = true;
    out.warnings = graph.warnings;
    return out;
}

QString renderIntelligenceGraphDot(const IntelligenceGraph &graph)
{
    auto esc = [](const QString &s) {
        QString out = s;
        out.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
        out.replace(QLatin1Char('"'), QStringLiteral("\\\""));
        out.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
        out.replace(QLatin1Char('\r'), QStringLiteral(" "));
        return out.left(300);
    };
    QString dot = QStringLiteral("digraph FirmwareScopeIntelligence {\n  rankdir=LR;\n  graph [label=\"%1\", labelloc=t];\n  node [shape=box, style=rounded, fontname=\"Helvetica\"];\n")
                      .arg(esc(QStringLiteral("FirmwareScope %1 · snapshot %2").arg(QString::fromLatin1(kIntelligenceReportVersion), graph.sourceSnapshotDigest.left(16))));
    for (const IntelligenceGraphNode &n : graph.nodes) {
        dot += QStringLiteral("  \"%1\" [label=\"%2\\n%3\", tooltip=\"%4\"];\n")
                   .arg(esc(n.id), esc(n.label), esc(QStringLiteral("%1 · %2").arg(n.kind, n.confidence)),
                        esc(QStringLiteral("confirmed=%1; %2").arg(n.confirmed ? QStringLiteral("true") : QStringLiteral("false"), n.provenance)));
    }
    for (const IntelligenceGraphEdge &e : graph.edges) {
        dot += QStringLiteral("  \"%1\" -> \"%2\" [label=\"%3\", style=%4];\n")
                   .arg(esc(e.from), esc(e.to), esc(e.label.isEmpty() ? e.kind : e.label), e.confirmed ? QStringLiteral("solid") : QStringLiteral("dashed"));
    }
    dot += QStringLiteral("}\n");
    return dot;
}

} // namespace fs
