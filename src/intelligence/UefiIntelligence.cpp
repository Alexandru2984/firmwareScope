#include "intelligence/UefiIntelligence.h"

#include "executables/Executable.h"
#include "firmware/Depex.h"
#include "firmware/DependencyAnalysis.h"
#include "firmware/StructureScanner.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>

#include <algorithm>
#include <vector>

namespace fs {
namespace {

QString trUefi(const char *text)
{
    return QCoreApplication::translate("UefiIntelligence", text);
}

QStringList jsonStringList(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &v : value.toArray()) {
        if (out.size() >= 4096)
            break;
        if (v.isString())
            out.append(v.toString());
    }
    return out;
}

QJsonArray stringListJson(const QStringList &list)
{
    QJsonArray out;
    for (const QString &s : list)
        out.append(s);
    return out;
}

QString pathHashId(const QString &path)
{
    return QString::fromLatin1(QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha1).toHex()).left(16);
}

void addWarningLimited(QStringList &list, const QString &warning, int maxItems = 96)
{
    if (list.size() < maxItems && !warning.trimmed().isEmpty() && !list.contains(warning))
        list.append(warning.left(500));
}

QString boundedText(const QByteArray &bytes, int maxChars = 160)
{
    QByteArray trimmed = bytes;
    const qsizetype nul = trimmed.indexOf('\0');
    if (nul >= 0)
        trimmed.truncate(nul);
    QString text = QString::fromUtf8(trimmed.left(512)).trimmed();
    QString out;
    bool lastSpace = false;
    for (const QChar c : text) {
        if (out.size() >= maxChars)
            break;
        if (c.unicode() < 0x20 || c.unicode() == 0x7f) {
            if (!lastSpace && c != QLatin1Char('\n') && c != QLatin1Char('\r')) {
                out.append(QLatin1Char(' '));
                lastSpace = true;
            }
            continue;
        }
        lastSpace = c.isSpace();
        out.append(c);
    }
    return out.trimmed();
}

QString moduleRoleFor(const FirmwareNode *node)
{
    if (!node)
        return QStringLiteral("other");
    if (!node->moduleRole.trimmed().isEmpty())
        return node->moduleRole.trimmed().toLower();
    const QString role = firmwareFileModuleRole(static_cast<uint8_t>(node->fileType)).toLower();
    return role.isEmpty() ? QStringLiteral("other") : role;
}

QString moduleRoleEvidenceFor(const FirmwareNode *node)
{
    if (!node)
        return QString();
    if (!node->moduleRoleEvidence.trimmed().isEmpty())
        return node->moduleRoleEvidence.trimmed();
    return firmwareFileModuleRoleEvidence(static_cast<uint8_t>(node->fileType));
}

QString deriveModuleName(const FirmwareNode *fileNode)
{
    if (!fileNode)
        return QString();
    if (!fileNode->name.trimmed().isEmpty())
        return fileNode->name.trimmed().left(200);
    if (fileNode->guid)
        return QString::fromStdString(fileNode->guid->toString());
    return nodeTypeLabel(fileNode->type);
}

bool isSectionNode(const FirmwareNode *node)
{
    return node && (node->type == NodeType::Section || node->type == NodeType::CompressedSection ||
                    node->type == NodeType::GuidDefinedSection);
}

QString sectionKey(const FirmwareNode *node)
{
    if (!node)
        return {};
    if (node->type == NodeType::Section)
        return sectionTypeKey(static_cast<uint8_t>(node->sectionType));
    if (node->type == NodeType::CompressedSection)
        return QStringLiteral("compression");
    if (node->type == NodeType::GuidDefinedSection)
        return QStringLiteral("guid-defined");
    return nodeTypeKey(node->type);
}

QString sectionLabel(const FirmwareNode *node)
{
    if (!node)
        return {};
    if (node->type == NodeType::Section)
        return sectionTypeLabel(static_cast<uint8_t>(node->sectionType));
    return nodeTypeLabel(node->type);
}

QString compressionLabel(const FirmwareNode *node)
{
    if (!node)
        return {};
    const QString hay = (node->detail + QLatin1Char(' ') + node->provenance).toLower();
    if (hay.contains(QStringLiteral("lzma")))
        return QStringLiteral("lzma");
    if (hay.contains(QStringLiteral("tiano")))
        return QStringLiteral("tiano");
    if (hay.contains(QStringLiteral("zlib")))
        return QStringLiteral("zlib");
    if (hay.contains(QStringLiteral("amd")))
        return QStringLiteral("amd-zlib");
    if (node->type == NodeType::CompressedSection)
        return QStringLiteral("standard-compression");
    if (node->type == NodeType::GuidDefinedSection)
        return QStringLiteral("guid-defined");
    return {};
}

QByteArray readNodePayloadBounded(const FirmwareNode *node, uint64_t maxBytes, const CancellationToken &token)
{
    if (!node || !node->source)
        return {};
    const uint64_t payloadSize = node->payloadSize();
    const uint64_t payloadOffset = node->payloadOffset();
    if (payloadSize == 0 || payloadSize > maxBytes)
        return {};
    if (!node->source->inRange(payloadOffset, payloadSize))
        return {};
    token.throwIfCancelled();
    return toQByteArray(node->source->read(payloadOffset, payloadSize));
}

} // namespace

QString uefiTreeNodeSegment(const FirmwareNode *node)
{
    if (!node)
        return QStringLiteral("root");
    QString label = node->name.trimmed();
    if (label.isEmpty() && node->guid)
        label = QString::fromStdString(node->guid->toString());
    if (label.isEmpty())
        label = nodeTypeLabel(node->type);
    return label.left(120);
}

QString uefiTreeNodePath(const FirmwareNode *node, const QString &parentPath)
{
    if (!node)
        return QStringLiteral("/uefi");
    const QString seg = normalizeFirmwarePath(uefiTreeNodeSegment(node)).mid(1);
    const QString cleanSeg = seg.isEmpty() ? QStringLiteral("node") : seg;
    if (node->type == NodeType::Image)
        return QStringLiteral("/uefi");
    if (parentPath.isEmpty() || parentPath == QStringLiteral("/uefi"))
        return normalizeFirmwarePath(QStringLiteral("/uefi/") + cleanSeg);
    return normalizeFirmwarePath(parentPath + QLatin1Char('/') + cleanSeg);
}

QJsonObject UefiModuleSectionRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("sectionTypeKey"), sectionTypeKey},
                       {QStringLiteral("sectionTypeLabel"), sectionTypeLabel},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("description"), description},
                       {QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(physicalOffset, 0, 16)},
                       {QStringLiteral("physicalOffsetValue"), static_cast<double>(physicalOffset)},
                       {QStringLiteral("payloadOffset"), QStringLiteral("0x%1").arg(payloadOffset, 0, 16)},
                       {QStringLiteral("payloadOffsetValue"), static_cast<double>(payloadOffset)},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("headerSize"), static_cast<double>(headerSize)},
                       {QStringLiteral("derived"), derived},
                       {QStringLiteral("supported"), supported},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("hasPayload"), hasPayload},
                       {QStringLiteral("compression"), compression},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("sha256"), sha256},
                       {QStringLiteral("hashTruncated"), hashTruncated},
                       {QStringLiteral("uiName"), uiName},
                       {QStringLiteral("versionText"), versionText},
                       {QStringLiteral("depexSummary"), depexSummary},
                       {QStringLiteral("depexValid"), depexValid},
                       {QStringLiteral("depexComplete"), depexComplete},
                       {QStringLiteral("depexTruncated"), depexTruncated},
                       {QStringLiteral("dependencyGuids"), stringListJson(dependencyGuids)},
                       {QStringLiteral("childCount"), childCount},
                       {QStringLiteral("warnings"), stringListJson(warnings)}};
}

UefiModuleSectionRecord UefiModuleSectionRecord::fromJson(const QJsonObject &o)
{
    UefiModuleSectionRecord s;
    s.id = o.value(QStringLiteral("id")).toString();
    s.sectionTypeKey = o.value(QStringLiteral("sectionTypeKey")).toString();
    s.sectionTypeLabel = o.value(QStringLiteral("sectionTypeLabel")).toString();
    s.name = o.value(QStringLiteral("name")).toString();
    s.description = o.value(QStringLiteral("description")).toString();
    s.physicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("physicalOffsetValue")).toDouble()));
    s.payloadOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("payloadOffsetValue")).toDouble()));
    s.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    s.headerSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("headerSize")).toDouble()));
    s.derived = o.value(QStringLiteral("derived")).toBool();
    s.supported = o.value(QStringLiteral("supported")).toBool(true);
    s.truncated = o.value(QStringLiteral("truncated")).toBool();
    s.hasPayload = o.value(QStringLiteral("hasPayload")).toBool();
    s.compression = o.value(QStringLiteral("compression")).toString();
    s.provenance = o.value(QStringLiteral("provenance")).toString();
    s.sha256 = o.value(QStringLiteral("sha256")).toString();
    s.hashTruncated = o.value(QStringLiteral("hashTruncated")).toBool();
    s.uiName = o.value(QStringLiteral("uiName")).toString();
    s.versionText = o.value(QStringLiteral("versionText")).toString();
    s.depexSummary = o.value(QStringLiteral("depexSummary")).toString();
    s.depexValid = o.value(QStringLiteral("depexValid")).toBool();
    s.depexComplete = o.value(QStringLiteral("depexComplete")).toBool();
    s.depexTruncated = o.value(QStringLiteral("depexTruncated")).toBool();
    s.dependencyGuids = jsonStringList(o.value(QStringLiteral("dependencyGuids")));
    s.childCount = o.value(QStringLiteral("childCount")).toInt();
    s.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    return s;
}

QJsonObject UefiModuleRecord::toJson() const
{
    QJsonArray secs;
    for (const UefiModuleSectionRecord &s : sections)
        secs.append(s.toJson());
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("guid"), guid},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("fileType"), fileType},
                       {QStringLiteral("fileTypeKey"), fileTypeKey},
                       {QStringLiteral("role"), role},
                       {QStringLiteral("roleEvidence"), roleEvidence},
                       {QStringLiteral("artifactPath"), artifactPath},
                       {QStringLiteral("parentVolumeId"), parentVolumeId},
                       {QStringLiteral("parentVolumeName"), parentVolumeName},
                       {QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(physicalOffset, 0, 16)},
                       {QStringLiteral("physicalOffsetValue"), static_cast<double>(physicalOffset)},
                       {QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(logicalOffset, 0, 16)},
                       {QStringLiteral("logicalOffsetValue"), static_cast<double>(logicalOffset)},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("headerSize"), static_cast<double>(headerSize)},
                       {QStringLiteral("derived"), derived},
                       {QStringLiteral("supported"), supported},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("sha256"), sha256},
                       {QStringLiteral("hashTruncated"), hashTruncated},
                       {QStringLiteral("architectures"), stringListJson(architectures)},
                       {QStringLiteral("executableFormats"), stringListJson(executableFormats)},
                       {QStringLiteral("sectionTypes"), stringListJson(sectionTypes)},
                       {QStringLiteral("sectionCount"), sectionCount},
                       {QStringLiteral("compressedSectionCount"), compressedSectionCount},
                       {QStringLiteral("unsupportedSectionCount"), unsupportedSectionCount},
                       {QStringLiteral("sections"), secs},
                       {QStringLiteral("dependencyGuids"), stringListJson(dependencyGuids)},
                       {QStringLiteral("resolvedDependencyModuleIds"), stringListJson(resolvedDependencyModuleIds)},
                       {QStringLiteral("unresolvedDependencyGuids"), stringListJson(unresolvedDependencyGuids)},
                       {QStringLiteral("beforeGuids"), stringListJson(beforeGuids)},
                       {QStringLiteral("afterGuids"), stringListJson(afterGuids)},
                       {QStringLiteral("depexSummary"), depexSummary},
                       {QStringLiteral("depexPresent"), depexPresent},
                       {QStringLiteral("depexValid"), depexValid},
                       {QStringLiteral("depexComplete"), depexComplete},
                       {QStringLiteral("depexTruncated"), depexTruncated},
                       {QStringLiteral("compressionChain"), stringListJson(compressionChain)},
                       {QStringLiteral("componentIds"), stringListJson(componentIds)},
                       {QStringLiteral("securityState"), securityState},
                       {QStringLiteral("hasCertificateTableMetadata"), hasCertificateTableMetadata},
                       {QStringLiteral("bootChainRelevant"), bootChainRelevant},
                       {QStringLiteral("duplicateGuid"), duplicateGuid},
                       {QStringLiteral("warnings"), stringListJson(warnings)},
                       {QStringLiteral("confidence"), confidence}};
}

UefiModuleRecord UefiModuleRecord::fromJson(const QJsonObject &o)
{
    UefiModuleRecord m;
    m.id = o.value(QStringLiteral("id")).toString();
    m.guid = o.value(QStringLiteral("guid")).toString();
    m.name = o.value(QStringLiteral("name")).toString();
    m.fileType = o.value(QStringLiteral("fileType")).toString();
    m.fileTypeKey = o.value(QStringLiteral("fileTypeKey")).toString();
    m.role = o.value(QStringLiteral("role")).toString();
    m.roleEvidence = o.value(QStringLiteral("roleEvidence")).toString();
    m.artifactPath = o.value(QStringLiteral("artifactPath")).toString();
    m.parentVolumeId = o.value(QStringLiteral("parentVolumeId")).toString();
    m.parentVolumeName = o.value(QStringLiteral("parentVolumeName")).toString();
    m.physicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("physicalOffsetValue")).toDouble()));
    m.logicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("logicalOffsetValue")).toDouble()));
    m.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    m.headerSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("headerSize")).toDouble()));
    m.derived = o.value(QStringLiteral("derived")).toBool();
    m.supported = o.value(QStringLiteral("supported")).toBool(true);
    m.truncated = o.value(QStringLiteral("truncated")).toBool();
    m.provenance = o.value(QStringLiteral("provenance")).toString();
    m.sha256 = o.value(QStringLiteral("sha256")).toString();
    m.hashTruncated = o.value(QStringLiteral("hashTruncated")).toBool();
    m.architectures = jsonStringList(o.value(QStringLiteral("architectures")));
    m.executableFormats = jsonStringList(o.value(QStringLiteral("executableFormats")));
    m.sectionTypes = jsonStringList(o.value(QStringLiteral("sectionTypes")));
    m.sectionCount = o.value(QStringLiteral("sectionCount")).toInt();
    m.compressedSectionCount = o.value(QStringLiteral("compressedSectionCount")).toInt();
    m.unsupportedSectionCount = o.value(QStringLiteral("unsupportedSectionCount")).toInt();
    for (const QJsonValue &v : o.value(QStringLiteral("sections")).toArray())
        m.sections.append(UefiModuleSectionRecord::fromJson(v.toObject()));
    m.dependencyGuids = jsonStringList(o.value(QStringLiteral("dependencyGuids")));
    m.resolvedDependencyModuleIds = jsonStringList(o.value(QStringLiteral("resolvedDependencyModuleIds")));
    m.unresolvedDependencyGuids = jsonStringList(o.value(QStringLiteral("unresolvedDependencyGuids")));
    m.beforeGuids = jsonStringList(o.value(QStringLiteral("beforeGuids")));
    m.afterGuids = jsonStringList(o.value(QStringLiteral("afterGuids")));
    m.depexSummary = o.value(QStringLiteral("depexSummary")).toString();
    m.depexPresent = o.value(QStringLiteral("depexPresent")).toBool();
    m.depexValid = o.value(QStringLiteral("depexValid")).toBool();
    m.depexComplete = o.value(QStringLiteral("depexComplete")).toBool();
    m.depexTruncated = o.value(QStringLiteral("depexTruncated")).toBool();
    m.compressionChain = jsonStringList(o.value(QStringLiteral("compressionChain")));
    m.componentIds = jsonStringList(o.value(QStringLiteral("componentIds")));
    m.securityState = o.value(QStringLiteral("securityState")).toString();
    m.hasCertificateTableMetadata = o.value(QStringLiteral("hasCertificateTableMetadata")).toBool();
    m.bootChainRelevant = o.value(QStringLiteral("bootChainRelevant")).toBool();
    m.duplicateGuid = o.value(QStringLiteral("duplicateGuid")).toBool();
    m.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    m.confidence = o.value(QStringLiteral("confidence")).toString();
    return m;
}

QJsonObject UefiVolumeRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("guid"), guid},
                       {QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(physicalOffset, 0, 16)},
                       {QStringLiteral("physicalOffsetValue"), static_cast<double>(physicalOffset)},
                       {QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(logicalOffset, 0, 16)},
                       {QStringLiteral("logicalOffsetValue"), static_cast<double>(logicalOffset)},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("headerLength"), static_cast<double>(headerLength)},
                       {QStringLiteral("layoutIndex"), layoutIndex},
                       {QStringLiteral("derived"), derived},
                       {QStringLiteral("supported"), supported},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("attributes"), stringListJson(attributes)},
                       {QStringLiteral("moduleIds"), stringListJson(moduleIds)},
                       {QStringLiteral("fileCount"), fileCount},
                       {QStringLiteral("warnings"), stringListJson(warnings)}};
}

UefiVolumeRecord UefiVolumeRecord::fromJson(const QJsonObject &o)
{
    UefiVolumeRecord v;
    v.id = o.value(QStringLiteral("id")).toString();
    v.name = o.value(QStringLiteral("name")).toString();
    v.guid = o.value(QStringLiteral("guid")).toString();
    v.physicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("physicalOffsetValue")).toDouble()));
    v.logicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("logicalOffsetValue")).toDouble()));
    v.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    v.headerLength = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("headerLength")).toDouble()));
    v.layoutIndex = o.value(QStringLiteral("layoutIndex")).toInt();
    v.derived = o.value(QStringLiteral("derived")).toBool();
    v.supported = o.value(QStringLiteral("supported")).toBool(true);
    v.truncated = o.value(QStringLiteral("truncated")).toBool();
    v.provenance = o.value(QStringLiteral("provenance")).toString();
    v.attributes = jsonStringList(o.value(QStringLiteral("attributes")));
    v.moduleIds = jsonStringList(o.value(QStringLiteral("moduleIds")));
    v.fileCount = o.value(QStringLiteral("fileCount")).toInt();
    v.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    return v;
}

QJsonObject UefiDependencyEdge::toJson() const
{
    return QJsonObject{{QStringLiteral("fromModuleId"), fromModuleId},
                       {QStringLiteral("toModuleId"), toModuleId},
                       {QStringLiteral("targetGuid"), targetGuid},
                       {QStringLiteral("kind"), kind},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("runtimeDispatchVerified"), runtimeDispatchVerified}};
}

UefiDependencyEdge UefiDependencyEdge::fromJson(const QJsonObject &o)
{
    UefiDependencyEdge e;
    e.fromModuleId = o.value(QStringLiteral("fromModuleId")).toString();
    e.toModuleId = o.value(QStringLiteral("toModuleId")).toString();
    e.targetGuid = o.value(QStringLiteral("targetGuid")).toString();
    e.kind = o.value(QStringLiteral("kind")).toString();
    e.confidence = o.value(QStringLiteral("confidence")).toString();
    e.provenance = o.value(QStringLiteral("provenance")).toString();
    e.runtimeDispatchVerified = o.value(QStringLiteral("runtimeDispatchVerified")).toBool();
    return e;
}

QJsonObject UefiBootStageRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("key"), key}, {QStringLiteral("label"), label}, {QStringLiteral("evidence"), evidence}, {QStringLiteral("limitation"), limitation}, {QStringLiteral("moduleIds"), stringListJson(moduleIds)}, {QStringLiteral("moduleNames"), stringListJson(moduleNames)}};
}

UefiBootStageRecord UefiBootStageRecord::fromJson(const QJsonObject &o)
{
    UefiBootStageRecord s;
    s.key = o.value(QStringLiteral("key")).toString();
    s.label = o.value(QStringLiteral("label")).toString();
    s.evidence = o.value(QStringLiteral("evidence")).toString();
    s.limitation = o.value(QStringLiteral("limitation")).toString();
    s.moduleIds = jsonStringList(o.value(QStringLiteral("moduleIds")));
    s.moduleNames = jsonStringList(o.value(QStringLiteral("moduleNames")));
    return s;
}

QJsonObject UefiVendorStructureRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("key"), key},
                       {QStringLiteral("kind"), kind},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("parentKey"), parentKey},
                       {QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(physicalOffset, 0, 16)},
                       {QStringLiteral("physicalOffsetValue"), static_cast<double>(physicalOffset)},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("headerSize"), static_cast<double>(headerSize)},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("evidence"), evidence},
                       {QStringLiteral("supported"), supported},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("fields"), fields},
                       {QStringLiteral("warnings"), stringListJson(warnings)}};
}

UefiVendorStructureRecord UefiVendorStructureRecord::fromJson(const QJsonObject &o)
{
    UefiVendorStructureRecord s;
    s.key = o.value(QStringLiteral("key")).toString();
    s.kind = o.value(QStringLiteral("kind")).toString();
    s.name = o.value(QStringLiteral("name")).toString();
    s.parentKey = o.value(QStringLiteral("parentKey")).toString();
    s.physicalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("physicalOffsetValue")).toDouble()));
    s.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    s.headerSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("headerSize")).toDouble()));
    s.confidence = o.value(QStringLiteral("confidence")).toString();
    s.evidence = o.value(QStringLiteral("evidence")).toString();
    s.supported = o.value(QStringLiteral("supported")).toBool(true);
    s.truncated = o.value(QStringLiteral("truncated")).toBool();
    s.fields = o.value(QStringLiteral("fields")).toObject();
    s.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    return s;
}

QJsonObject UefiIntelligence::toJson() const
{
    QJsonArray vols, mods, deps, stages, vendors;
    for (const UefiVolumeRecord &v : volumes)
        vols.append(v.toJson());
    for (const UefiModuleRecord &m : modules)
        mods.append(m.toJson());
    for (const UefiDependencyEdge &e : dependencies)
        deps.append(e.toJson());
    for (const UefiBootStageRecord &s : bootStages)
        stages.append(s.toJson());
    for (const UefiVendorStructureRecord &v : vendorStructures)
        vendors.append(v.toJson());
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("isUefi"), isUefi},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("error"), error},
                       {QStringLiteral("summary"), summary},
                       {QStringLiteral("parserVersion"), parserVersion},
                       {QStringLiteral("imageSha256"), imageSha256},
                       {QStringLiteral("imageSize"), static_cast<double>(imageSize)},
                       {QStringLiteral("volumeCount"), volumeCount},
                       {QStringLiteral("moduleCount"), moduleCount},
                       {QStringLiteral("sectionCount"), sectionCount},
                       {QStringLiteral("peModuleCount"), peModuleCount},
                       {QStringLiteral("teModuleCount"), teModuleCount},
                       {QStringLiteral("compressedSectionCount"), compressedSectionCount},
                       {QStringLiteral("unsupportedSectionCount"), unsupportedSectionCount},
                       {QStringLiteral("depexModuleCount"), depexModuleCount},
                       {QStringLiteral("resolvedDependencyEdgeCount"), resolvedDependencyEdgeCount},
                       {QStringLiteral("unresolvedDependencyEdgeCount"), unresolvedDependencyEdgeCount},
                       {QStringLiteral("volumes"), vols},
                       {QStringLiteral("modules"), mods},
                       {QStringLiteral("dependencies"), deps},
                       {QStringLiteral("bootStages"), stages},
                       {QStringLiteral("vendorStructures"), vendors},
                       {QStringLiteral("warnings"), stringListJson(warnings)},
                       {QStringLiteral("limitations"), stringListJson(limitations)}};
}

UefiIntelligence UefiIntelligence::fromJson(const QJsonObject &o)
{
    UefiIntelligence u;
    u.schema = o.value(QStringLiteral("schema")).toString().isEmpty() ? u.schema : o.value(QStringLiteral("schema")).toString();
    u.ok = o.value(QStringLiteral("ok")).toBool();
    u.isUefi = o.value(QStringLiteral("isUefi")).toBool();
    u.truncated = o.value(QStringLiteral("truncated")).toBool();
    u.error = o.value(QStringLiteral("error")).toString();
    u.summary = o.value(QStringLiteral("summary")).toString();
    u.parserVersion = o.value(QStringLiteral("parserVersion")).toString();
    u.imageSha256 = o.value(QStringLiteral("imageSha256")).toString();
    u.imageSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("imageSize")).toDouble()));
    u.volumeCount = o.value(QStringLiteral("volumeCount")).toInt();
    u.moduleCount = o.value(QStringLiteral("moduleCount")).toInt();
    u.sectionCount = o.value(QStringLiteral("sectionCount")).toInt();
    u.peModuleCount = o.value(QStringLiteral("peModuleCount")).toInt();
    u.teModuleCount = o.value(QStringLiteral("teModuleCount")).toInt();
    u.compressedSectionCount = o.value(QStringLiteral("compressedSectionCount")).toInt();
    u.unsupportedSectionCount = o.value(QStringLiteral("unsupportedSectionCount")).toInt();
    u.depexModuleCount = o.value(QStringLiteral("depexModuleCount")).toInt();
    u.resolvedDependencyEdgeCount = o.value(QStringLiteral("resolvedDependencyEdgeCount")).toInt();
    u.unresolvedDependencyEdgeCount = o.value(QStringLiteral("unresolvedDependencyEdgeCount")).toInt();
    for (const QJsonValue &v : o.value(QStringLiteral("volumes")).toArray())
        u.volumes.append(UefiVolumeRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("modules")).toArray())
        u.modules.append(UefiModuleRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("dependencies")).toArray())
        u.dependencies.append(UefiDependencyEdge::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("bootStages")).toArray())
        u.bootStages.append(UefiBootStageRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("vendorStructures")).toArray())
        u.vendorStructures.append(UefiVendorStructureRecord::fromJson(v.toObject()));
    u.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    u.limitations = jsonStringList(o.value(QStringLiteral("limitations")));
    return u;
}

const UefiModuleRecord *UefiIntelligence::moduleById(const QString &id) const
{
    for (const UefiModuleRecord &m : modules)
        if (m.id == id)
            return &m;
    return nullptr;
}

const UefiModuleRecord *UefiIntelligence::moduleByPath(const QString &path) const
{
    const QString normalized = normalizeFirmwarePath(path);
    for (const UefiModuleRecord &m : modules)
        if (m.artifactPath == normalized)
            return &m;
    return nullptr;
}

UefiIntelligence analyzeUefiIntelligence(const FirmwareImage &image, const QVector<FirmwareBinaryRecord> &binaries,
                                         const QVector<ComponentFinding> &components, const UefiIntelligenceOptions &options,
                                         const CancellationToken &token, const ProgressFn &progress)
{
    UefiIntelligence out;
    out.ok = true;
    out.imageSize = image.imageSize;
    out.parserVersion = image.parserVersion;
    out.limitations << trUefi("Static declaration-level UEFI structure evidence only; modules are never executed, loaded, validated against a runtime or modified.");
    out.limitations << trUefi("Depex expressions are parsed as static references/constraints and never evaluated; boot-stage buckets and dependency edges do not prove runtime dispatch, loading order, reachability or security.");
    out.limitations << trUefi("Compression decoding follows the bounded UEFI parser; unsupported/unknown GUID-defined sections remain opaque metadata with parser warnings.");
    out.limitations << trUefi("Module names come from parsed UI/name metadata, known structural identifiers or GUIDs; unknown GUIDs remain unknown and no vendor identity is invented.");
    out.limitations << trUefi("Certificate-table presence, embedded certificates or lack of observed signature metadata do not prove signing, signature validity, trust-chain status, Secure Boot state or absence of compromise.");
    out.limitations << trUefi("Intel/AMD vendor structures are limited to validated flash-descriptor/microcode/PSP-directory metadata from the existing bounded scanner; universal vendor support is not claimed.");
    if (!image.root) {
        out.isUefi = false;
        out.summary = trUefi("No parsed firmware tree is available for UEFI intelligence.");
        out.ok = false;
        out.error = out.summary;
        return out;
    }
    try {
        token.throwIfCancelled();
        struct WalkItem {
            const FirmwareNode *node = nullptr;
            QString parentPath;
            QString volumeId;
            QString volumeName;
            int moduleIndex = -1;
        };
        int moduleHashUsed = 0;
        int sectionHashUsed = 0;
        int volumeCounter = 0;
        QHash<QString, int> moduleByGuid;
        QHash<const FirmwareNode *, int> moduleByNode;
        QStringList duplicateGuids;
        std::vector<WalkItem> stack;
        stack.push_back({image.root.get(), QString(), QString(), QString(), -1});
        int visited = 0;
        const int maxVisited = 60000;
        while (!stack.empty()) {
            token.throwIfCancelled();
            if (++visited > maxVisited) {
                out.truncated = true;
                addWarningLimited(out.warnings, trUefi("UEFI intelligence traversal reached its bounded node/visit limit (%1).").arg(maxVisited));
                break;
            }
            const WalkItem item = stack.back();
            stack.pop_back();
            const FirmwareNode *node = item.node;
            if (!node)
                continue;
            const QString nodePath = uefiTreeNodePath(node, item.parentPath);
            QString childParentPath = nodePath;
            QString childVolumeId = item.volumeId;
            QString childVolumeName = item.volumeName;
            int childModuleIndex = item.moduleIndex;
            if (node->type == NodeType::FirmwareVolume) {
                UefiVolumeRecord vol;
                vol.layoutIndex = volumeCounter++;
                vol.guid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                vol.id = QStringLiteral("uefi-volume:%1:%2").arg(vol.layoutIndex).arg(vol.guid.isEmpty() ? pathHashId(nodePath) : vol.guid);
                vol.name = node->name.trimmed().isEmpty()
                               ? (vol.guid.isEmpty() ? trUefi("Firmware Volume %1").arg(vol.layoutIndex + 1) : vol.guid)
                               : node->name.trimmed().left(200);
                vol.physicalOffset = node->physicalOffset;
                vol.logicalOffset = node->logicalOffset;
                vol.size = node->size;
                vol.headerLength = node->headerSize;
                vol.derived = node->derived;
                vol.supported = node->supported;
                vol.provenance = node->provenance.left(400);
                vol.attributes << node->attributesText;
                if (!node->detail.trimmed().isEmpty())
                    vol.attributes << node->detail.left(200);
                vol.warnings = node->warnings.mid(0, 32);
                out.volumes.append(vol);
                childVolumeId = vol.id;
                childVolumeName = vol.name;
                childModuleIndex = -1;
            } else if (node->type == NodeType::File) {
                UefiModuleRecord mod;
                mod.guid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                mod.artifactPath = nodePath;
                mod.name = deriveModuleName(node);
                mod.fileTypeKey = fileTypeKey(static_cast<uint8_t>(node->fileType));
                mod.fileType = fileTypeLabel(static_cast<uint8_t>(node->fileType));
                mod.role = moduleRoleFor(node);
                mod.roleEvidence = moduleRoleEvidenceFor(node);
                mod.bootChainRelevant = mod.role == QStringLiteral("sec") || mod.role == QStringLiteral("pei") ||
                                        mod.role == QStringLiteral("dxe") || mod.role == QStringLiteral("smm") ||
                                        mod.role == QStringLiteral("mm") || mod.role == QStringLiteral("combined");
                mod.parentVolumeId = item.volumeId;
                mod.parentVolumeName = item.volumeName;
                mod.physicalOffset = node->physicalOffset;
                mod.logicalOffset = node->logicalOffset;
                mod.size = node->size;
                mod.headerSize = node->headerSize;
                mod.derived = node->derived;
                mod.supported = node->supported;
                mod.truncated = false;
                mod.provenance = node->provenance.left(400);
                mod.warnings = node->warnings.mid(0, 24);
                const QString baseId = QStringLiteral("uefi-module:") + (mod.guid.isEmpty() ? pathHashId(nodePath) : mod.guid);
                int occurrence = 0;
                if (!mod.guid.isEmpty()) {
                    if (moduleByGuid.contains(mod.guid)) {
                        occurrence = ++moduleByGuid[mod.guid];
                        mod.duplicateGuid = true;
                        if (!duplicateGuids.contains(mod.guid))
                            duplicateGuids.append(mod.guid);
                        addWarningLimited(out.warnings, trUefi("Multiple FFS files share GUID %1; identifiers are disambiguated by occurrence/path.").arg(mod.guid.left(64)));
                    } else {
                        moduleByGuid.insert(mod.guid, 0);
                    }
                }
                mod.id = occurrence > 0 ? baseId + QStringLiteral("#%1").arg(occurrence + 1) : baseId;
                const uint64_t payloadSize = node->payloadSize();
                const uint64_t payloadOffset = node->payloadOffset();
                if (node->source && payloadSize > 0 && node->source->inRange(payloadOffset, payloadSize)) {
                    if (payloadSize <= options.maxModuleHashBytes &&
                        static_cast<uint64_t>(moduleHashUsed) + payloadSize <= options.maxTotalHashBytes) {
                        mod.sha256 = sha256HexRange(*node->source, payloadOffset, payloadSize, token, {}, false);
                        moduleHashUsed += static_cast<int>(std::min<uint64_t>(payloadSize, static_cast<uint64_t>(INT_MAX)));
                    } else {
                        mod.hashTruncated = true;
                    }
                } else if (payloadSize > 0) {
                    mod.hashTruncated = true;
                }
                moduleByNode.insert(node, static_cast<int>(out.modules.size()));
                if (!item.volumeId.isEmpty()) {
                    for (UefiVolumeRecord &vol : out.volumes) {
                        if (vol.id == item.volumeId) {
                            vol.moduleIds.append(mod.id);
                            vol.fileCount += 1;
                            break;
                        }
                    }
                }
                out.modules.append(std::move(mod));
                childModuleIndex = static_cast<int>(out.modules.size()) - 1;
            } else if (isSectionNode(node) && item.moduleIndex >= 0 && item.moduleIndex < out.modules.size()) {
                UefiModuleRecord &mod = out.modules[item.moduleIndex];
                UefiModuleSectionRecord sec;
                sec.id = QStringLiteral("uefi-section:%1:%2").arg(mod.id, pathHashId(nodePath).left(10));
                sec.sectionTypeKey = sectionKey(node);
                sec.sectionTypeLabel = sectionLabel(node);
                sec.name = node->name.trimmed().left(160);
                sec.description = node->detail.trimmed().left(240);
                sec.physicalOffset = node->physicalOffset;
                sec.payloadOffset = node->payloadOffset();
                sec.size = node->size;
                sec.headerSize = node->headerSize;
                sec.derived = node->derived;
                sec.supported = node->supported;
                sec.truncated = false;
                sec.hasPayload = node->source && node->payloadSize() > 0;
                sec.compression = compressionLabel(node);
                sec.provenance = node->provenance.left(320);
                sec.childCount = static_cast<int>(node->children.size());
                sec.warnings = node->warnings.mid(0, 12);
                const uint64_t payloadSize = node->payloadSize();
                if (node->type == NodeType::Section && node->sectionType == 0x15u) {
                    const QByteArray ui = readNodePayloadBounded(node, 4096, token);
                    sec.uiName = boundedText(ui, 160);
                    if (!sec.uiName.isEmpty())
                        mod.name = sec.uiName;
                } else if (node->type == NodeType::Section && node->sectionType == 0x14u) {
                    const QByteArray ver = readNodePayloadBounded(node, 4096, token);
                    sec.versionText = boundedText(ver, 120);
                } else if (node->type == NodeType::Section &&
                           (node->sectionType == 0x13u || node->sectionType == 0x1Bu || node->sectionType == 0x1Cu)) {
                    const QByteArray depexBytes = readNodePayloadBounded(node, 65536, token);
                    if (!depexBytes.isEmpty()) {
                        const DepexParseResult dp = parseDepex(depexBytes);
                        sec.depexValid = dp.ok;
                        sec.depexComplete = dp.complete;
                        sec.depexTruncated = dp.truncated;
                        for (const Guid &g : dp.referencedGuids)
                            sec.dependencyGuids.append(QString::fromStdString(g.toString()));
                        QStringList exprs;
                        for (const DepexExpression &e : dp.expressions) {
                            QStringList parts;
                            for (const DepexExprNode &n : e.nodes)
                                parts << QString::number(static_cast<int>(n.kind));
                            exprs << QStringLiteral("guids=%1 tokens=%2").arg(e.referencedGuids.size()).arg(parts.size());
                            if (exprs.size() >= 4)
                                break;
                        }
                        sec.depexSummary = dp.ok ? trUefi("Parsed %1 expression(s), complete=%2, referenced GUIDs=%3")
                                                       .arg(dp.expressions.size())
                                                       .arg(dp.complete ? trUefi("yes") : trUefi("no"))
                                                       .arg(dp.referencedGuids.size())
                                                 : trUefi("Depex parse failed: %1").arg(dp.warnings.join(QStringLiteral("; ")).left(160));
                        if (!dp.warnings.isEmpty())
                            addWarningLimited(mod.warnings, trUefi("Depex parse warning in module %1: %2").arg(mod.name.left(80), dp.warnings.join(QStringLiteral("; ")).left(200)));
                        mod.depexPresent = true;
                        mod.depexValid = mod.depexValid || dp.ok;
                        mod.depexComplete = mod.depexComplete || dp.complete;
                        mod.depexTruncated = mod.depexTruncated || dp.truncated;
                        mod.depexSummary = sec.depexSummary;
                    }
                }
                if (sec.hasPayload && payloadSize <= options.maxSectionHashBytes &&
                    static_cast<uint64_t>(sectionHashUsed) + payloadSize <= options.maxTotalSectionHashBytes) {
                    sec.sha256 = sha256HexRange(*node->source, sec.payloadOffset, payloadSize, token, {}, false);
                    sectionHashUsed += static_cast<int>(std::min<uint64_t>(payloadSize, static_cast<uint64_t>(INT_MAX)));
                } else if (sec.hasPayload) {
                    sec.hashTruncated = true;
                }
                if (!sec.compression.isEmpty()) {
                    mod.compressedSectionCount += 1;
                    out.compressedSectionCount += 1;
                    if (!mod.compressionChain.contains(sec.compression))
                        mod.compressionChain.append(sec.compression);
                }
                if (!sec.supported) {
                    mod.unsupportedSectionCount += 1;
                    out.unsupportedSectionCount += 1;
                }
                if (!sec.sectionTypeKey.isEmpty() && !mod.sectionTypes.contains(sec.sectionTypeKey))
                    mod.sectionTypes.append(sec.sectionTypeKey);
                mod.sectionCount += 1;
                mod.sections.append(std::move(sec));
                out.sectionCount += 1;
                childModuleIndex = item.moduleIndex;
            } else if (node->type == NodeType::Capsule || node->type == NodeType::FmpImage) {
                childModuleIndex = -1;
            } else if (node->type == NodeType::Image) {
                childModuleIndex = -1;
            }
            const QString childPath = childParentPath;
            for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                stack.push_back({it->get(), childPath, childVolumeId, childVolumeName, childModuleIndex});
        }
        if (progress)
            progress(40, 100);

        // Link binary records (architectures/formats/certificate table metadata) and components.
        for (UefiModuleRecord &mod : out.modules) {
            QSet<QString> archSet;
            for (const FirmwareBinaryRecord &b : binaries) {
                if (b.path == mod.artifactPath || b.path.startsWith(mod.artifactPath + QLatin1Char('/'))) {
                    if (!b.architecture.trimmed().isEmpty()) {
                        archSet.insert(b.architecture.trimmed());
                        mod.architectures.append(b.architecture.trimmed());
                    }
                    if (!b.formatKey.trimmed().isEmpty())
                        mod.executableFormats.append(b.formatKey.trimmed());
                    if (b.hasCertificateTable) {
                        mod.hasCertificateTableMetadata = true;
                        mod.securityState = QStringLiteral("certificate_table_present_metadata_only");
                    }
                }
            }
            mod.architectures.removeDuplicates();
            mod.executableFormats.removeDuplicates();
            for (const ComponentFinding &c : components) {
                for (const QString &sp : c.sourcePaths) {
                    const QString np = normalizeFirmwarePath(sp);
                    if (np == mod.artifactPath || np.startsWith(mod.artifactPath + QLatin1Char('/'))) {
                        if (!mod.componentIds.contains(c.id))
                            mod.componentIds.append(c.id);
                        break;
                    }
                }
            }
            if (mod.executableFormats.contains(QStringLiteral("pe32")) || mod.executableFormats.contains(QStringLiteral("pe32plus")) ||
                mod.sectionTypes.contains(QStringLiteral("pe32")))
                out.peModuleCount += 1;
            if (mod.executableFormats.contains(QStringLiteral("te")) || mod.sectionTypes.contains(QStringLiteral("te")))
                out.teModuleCount += 1;
        }

        // Dependency metadata and boot-stage projection from the existing bounded parser.
        FirmwareDependencyResult dep;
        if (options.includeDependencies) {
            dep = analyzeFirmwareDependencies(image, token, progress);
            if (!dep.ok)
                addWarningLimited(out.warnings, trUefi("UEFI dependency metadata analysis did not complete: %1").arg(dep.error.left(200)));
            for (const QString &w : dep.warnings)
                addWarningLimited(out.warnings, w);
            for (const QString &lim : QStringList{dep.limitation}) {
                if (!lim.trimmed().isEmpty() && !out.limitations.contains(lim))
                    out.limitations.append(lim);
            }
            if (dep.truncated)
                out.truncated = true;
            QSet<QString> matchedDependencyGuids;
            for (const DependencyModule &dm : dep.modules) {
                token.throwIfCancelled();
                UefiModuleRecord *target = nullptr;
                if (!dm.guid.isEmpty()) {
                    for (UefiModuleRecord &m : out.modules) {
                        if (m.guid == dm.guid && !m.duplicateGuid) {
                            target = &m;
                            break;
                        }
                    }
                    if (!target) {
                        for (UefiModuleRecord &m : out.modules) {
                            if (m.guid == dm.guid) {
                                target = &m;
                                break;
                            }
                        }
                    }
                }
                if (!target) {
                    for (UefiModuleRecord &m : out.modules) {
                        if (m.physicalOffset == dm.physicalOffset && m.logicalOffset == dm.logicalOffset) {
                            target = &m;
                            break;
                        }
                    }
                }
                if (!target)
                    continue;
                matchedDependencyGuids.insert(target->id);
                target->depexPresent = target->depexPresent || dm.hasDepex;
                target->depexValid = target->depexValid || dm.depexValid;
                target->depexComplete = target->depexComplete || dm.depexComplete;
                target->depexTruncated = target->depexTruncated || dm.depexTruncated;
                if (!dm.depexExpressions.isEmpty() && target->depexSummary.isEmpty())
                    target->depexSummary = dm.depexExpressions.join(QStringLiteral(" | ")).left(512);
                for (const QString &g : dm.referencedGuids) {
                    if (!target->dependencyGuids.contains(g))
                        target->dependencyGuids.append(g);
                }
                for (const QString &g : dm.beforeGuids)
                    if (!target->beforeGuids.contains(g))
                        target->beforeGuids.append(g);
                for (const QString &g : dm.afterGuids)
                    if (!target->afterGuids.contains(g))
                        target->afterGuids.append(g);
                for (const QString &g : dm.unresolvedReferenceGuids)
                    if (!target->unresolvedDependencyGuids.contains(g))
                        target->unresolvedDependencyGuids.append(g);
                auto resolveModuleByGuid = [&](const QString &guid) -> QString {
                    for (const UefiModuleRecord &m : out.modules) {
                        if (m.guid == guid) {
                            if (m.duplicateGuid) {
                                // Ambiguous duplicate GUID: still link to the first structured module
                                // with explicit confidence marking in the edge.
                            }
                            return m.id;
                        }
                    }
                    return {};
                };
                auto addDepEdge = [&](const QString &toId, const QString &targetGuid, const QString &kind, const QString &confidence) {
                    const QString key = target->id + QLatin1Char('|') + toId + QLatin1Char('|') + targetGuid + QLatin1Char('|') + kind;
                    for (const UefiDependencyEdge &existing : out.dependencies) {
                        if (existing.fromModuleId + QLatin1Char('|') + existing.toModuleId + QLatin1Char('|') + existing.targetGuid + QLatin1Char('|') + existing.kind == key)
                            return;
                    }
                    if (out.dependencies.size() >= 4096) {
                        out.truncated = true;
                        addWarningLimited(out.warnings, trUefi("UEFI dependency edge limit reached; additional declared edges were omitted."));
                        return;
                    }
                    UefiDependencyEdge e;
                    e.fromModuleId = target->id;
                    e.toModuleId = toId;
                    e.targetGuid = targetGuid;
                    e.kind = kind;
                    e.confidence = confidence;
                    e.provenance = trUefi("Static Depex dependency metadata parsed from FFS module %1 (%2); never evaluated or executed.").arg(target->name.left(120), target->guid.left(64));
                    e.runtimeDispatchVerified = false;
                    out.dependencies.append(e);
                    if (kind == QStringLiteral("resolved_dependency")) {
                        out.resolvedDependencyEdgeCount += 1;
                        if (!target->resolvedDependencyModuleIds.contains(toId))
                            target->resolvedDependencyModuleIds.append(toId);
                    } else if (kind == QStringLiteral("unresolved_guid_reference")) {
                        out.unresolvedDependencyEdgeCount += 1;
                    }
                };
                for (const QString &g : dm.resolvedDependencyGuids) {
                    const QString toId = resolveModuleByGuid(g);
                    addDepEdge(toId, g, toId.isEmpty() ? QStringLiteral("unresolved_guid_reference") : QStringLiteral("resolved_dependency"),
                               toId.isEmpty() ? QStringLiteral("declared_unresolved") : QStringLiteral("confirmed_declaration"));
                }
                for (const QString &g : dm.unresolvedReferenceGuids) {
                    if (!dm.resolvedDependencyGuids.contains(g))
                        addDepEdge(QString(), g, QStringLiteral("unresolved_guid_reference"), QStringLiteral("declared_unresolved"));
                }
                for (const QString &g : dm.beforeGuids)
                    addDepEdge(resolveModuleByGuid(g), g, QStringLiteral("before_constraint"), QStringLiteral("confirmed_declaration"));
                for (const QString &g : dm.afterGuids)
                    addDepEdge(resolveModuleByGuid(g), g, QStringLiteral("after_constraint"), QStringLiteral("confirmed_declaration"));
            }
            for (const DependencyCycle &cycle : dep.cycles) {
                addWarningLimited(out.warnings, trUefi("Static dependency cycle observed among %1 module(s): %2. This is declaration metadata, not proof of runtime deadlock or malice.")
                                                    .arg(cycle.moduleNames.size())
                                                    .arg(cycle.moduleNames.join(QStringLiteral(", ")).left(240)));
            }
            if (options.includeBootStages) {
                for (const BootStageProjection &stage : dep.stages) {
                    UefiBootStageRecord rec;
                    rec.key = stage.key;
                    rec.label = stage.label;
                    rec.evidence = stage.evidence;
                    rec.limitation = stage.limitation;
                    for (const QString &guid : stage.moduleGuids) {
                        QString id;
                        for (const UefiModuleRecord &m : out.modules) {
                            if (m.guid == guid) {
                                id = m.id;
                                rec.moduleNames.append(m.name);
                                break;
                            }
                        }
                        if (!id.isEmpty())
                            rec.moduleIds.append(id);
                    }
                    out.bootStages.append(std::move(rec));
                }
            }
        }
        if (out.bootStages.isEmpty() && options.includeBootStages) {
            const QStringList keys = {QStringLiteral("sec"), QStringLiteral("pei"), QStringLiteral("dxe"), QStringLiteral("smm"), QStringLiteral("mm"), QStringLiteral("combined"), QStringLiteral("other")};
            const QStringList labels = {trUefi("SEC / Security Core"), trUefi("PEI (Pre-EFI Initialization)"), trUefi("DXE (Driver Execution Environment)"),
                                        trUefi("SMM (System Management Mode)"), trUefi("MM (Management Mode)"), trUefi("Combined PEIM/Driver"), trUefi("Other file types")};
            for (int i = 0; i < keys.size(); ++i) {
                UefiBootStageRecord stage;
                stage.key = keys.at(i);
                stage.label = labels.at(i);
                stage.evidence = trUefi("FFS file type declaration order preserved from parsed tree; no runtime dispatch/loading claim.");
                stage.limitation = trUefi("Boot-stage bucket is derived from static FFS file type only; it is not proof of boot order, loading or execution.");
                for (const UefiModuleRecord &m : out.modules) {
                    if (m.role == stage.key || (stage.key == QStringLiteral("other") && !keys.contains(m.role))) {
                        stage.moduleIds.append(m.id);
                        stage.moduleNames.append(m.name);
                    }
                }
                if (!stage.moduleIds.isEmpty())
                    out.bootStages.append(std::move(stage));
            }
        }
        for (const UefiModuleRecord &m : out.modules)
            if (m.depexPresent)
                out.depexModuleCount += 1;

        // Validated Intel/AMD vendor structures (bounded, separate from generic UEFI tree).
        if (options.includeVendorStructures && image.source) {
            const StructureScanResult scan = scanFirmwareStructures(*image.source, StructureScanOptions{}, token, progress);
            for (const QString &w : scan.warnings)
                addWarningLimited(out.warnings, w);
            if (scan.truncatedScan) {
                out.truncated = true;
                addWarningLimited(out.warnings, trUefi("Vendor structure scan reached its bounded scan range."));
            }
            for (const FirmwareStructure &s : scan.structures) {
                if (out.vendorStructures.size() >= 512) {
                    out.truncated = true;
                    addWarningLimited(out.warnings, trUefi("Vendor structure record limit reached; additional vendor structures were omitted."));
                    break;
                }
                UefiVendorStructureRecord r;
                r.key = s.key.left(160);
                r.kind = s.kind.left(120);
                r.name = s.name.left(200);
                r.parentKey = s.parentKey.left(160);
                r.physicalOffset = s.physicalOffset;
                r.size = s.size;
                r.headerSize = s.headerSize;
                r.confidence = s.confidence;
                r.evidence = s.evidence.left(400);
                r.supported = s.supported;
                r.truncated = s.truncated;
                r.warnings = s.warnings.mid(0, 16);
                for (const StructureField &f : s.fields) {
                    if (r.fields.size() >= 64)
                        break;
                    r.fields.insert(f.name.left(80), f.value.left(400));
                }
                out.vendorStructures.append(std::move(r));
            }
        }

        out.volumeCount = static_cast<int>(out.volumes.size());
        out.moduleCount = static_cast<int>(out.modules.size());
        out.isUefi = !out.volumes.isEmpty() || !out.modules.isEmpty();
        for (const QString &w : out.warnings) {
            if (w.contains(QStringLiteral("limit"), Qt::CaseInsensitive)) {
                out.truncated = true;
                break;
            }
        }
        out.summary = out.isUefi
                          ? trUefi("UEFI intelligence: %1 firmware volume(s), %2 FFS module(s), %3 section record(s), %4 PE32 / %5 TE module(s), %6 Depex module(s), %7 resolved / %8 unresolved dependency edge(s), %9 vendor structure(s).")
                                .arg(out.volumeCount)
                                .arg(out.moduleCount)
                                .arg(out.sectionCount)
                                .arg(out.peModuleCount)
                                .arg(out.teModuleCount)
                                .arg(out.depexModuleCount)
                                .arg(out.resolvedDependencyEdgeCount)
                                .arg(out.unresolvedDependencyEdgeCount)
                                .arg(out.vendorStructures.size())
                          : trUefi("No UEFI firmware volumes or FFS modules were present in this image.");
        if (progress)
            progress(100, 100);
        return out;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trUefi("UEFI intelligence failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(240));
        addWarningLimited(out.warnings, out.error);
        return out;
    }
}

QVector<QString> uefiExecutableModuleIds(const UefiIntelligence &intelligence)
{
    QVector<QString> ids;
    for (const UefiModuleRecord &m : intelligence.modules) {
        if (m.supported && (!m.executableFormats.isEmpty() || m.sectionTypes.contains(QStringLiteral("pe32")) ||
                            m.sectionTypes.contains(QStringLiteral("te"))))
            ids.append(m.id);
    }
    return ids;
}

UefiPayloadSelection readUefiModulePayload(const FirmwareImage &image, const QString &moduleSelector, uint64_t maxPayloadBytes,
                                           const CancellationToken &token)
{
    UefiPayloadSelection out;
    out.error = trUefi("UEFI executable module payload was not found.");
    if (!image.root || moduleSelector.trimmed().isEmpty())
        return out;
    const QString selector = moduleSelector.trimmed();
    try {
        struct WalkItem {
            const FirmwareNode *node = nullptr;
            QString parentPath;
            const FirmwareNode *fileNode = nullptr;
            QString modulePath;
            QString moduleGuid;
            QString moduleId;
        };
        std::vector<WalkItem> stack;
        stack.push_back({image.root.get(), QString(), nullptr, QString(), QString(), QString()});
        QHash<QString, int> occurrences;
        int visited = 0;
        while (!stack.empty() && visited++ < 60000) {
            token.throwIfCancelled();
            WalkItem item = stack.back();
            stack.pop_back();
            const FirmwareNode *node = item.node;
            if (!node)
                continue;
            const QString nodePath = uefiTreeNodePath(node, item.parentPath);
            WalkItem next = item;
            next.parentPath = nodePath;
            if (node->type == NodeType::File) {
                next.fileNode = node;
                next.modulePath = nodePath;
                next.moduleGuid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                const QString baseId = QStringLiteral("uefi-module:") + (next.moduleGuid.isEmpty() ? pathHashId(nodePath) : next.moduleGuid);
                int occ = 0;
                if (!next.moduleGuid.isEmpty()) {
                    if (occurrences.contains(next.moduleGuid))
                        occ = ++occurrences[next.moduleGuid];
                    else
                        occurrences.insert(next.moduleGuid, 0);
                }
                next.moduleId = occ > 0 ? baseId + QStringLiteral("#%1").arg(occ + 1) : baseId;
            } else if (node->type == NodeType::FirmwareVolume) {
                next.fileNode = nullptr;
                next.modulePath.clear();
                next.moduleGuid.clear();
                next.moduleId.clear();
            }
            const bool isCandidateSection = next.fileNode && node->type == NodeType::Section &&
                                            (node->sectionType == 0x10u || node->sectionType == 0x12u) && node->source;
            if (isCandidateSection) {
                const bool selected = selector == next.moduleId || selector == next.modulePath ||
                                      selector == next.moduleGuid || selector == (next.moduleGuid.isEmpty() ? QString() : QStringLiteral("uefi-module:") + next.moduleGuid);
                if (selected) {
                    const uint64_t payloadSize = node->payloadSize();
                    if (payloadSize == 0 || payloadSize > maxPayloadBytes) {
                        out.error = trUefi("Selected module executable payload size %1 exceeds the bounded reverse-engineering payload limit %2 bytes.").arg(payloadSize).arg(maxPayloadBytes);
                        return out;
                    }
                    if (!node->source->inRange(node->payloadOffset(), payloadSize)) {
                        out.error = trUefi("Selected module payload range is outside the parsed source bounds.");
                        return out;
                    }
                    const Bytes bytes = node->source->read(node->payloadOffset(), payloadSize);
                    out.payload = QByteArray(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
                    out.sha256 = sha256Hex(bytes).left(64);
                    out.moduleId = next.moduleId;
                    out.modulePath = next.modulePath;
                    out.guid = next.moduleGuid;
                    out.physicalOffset = node->physicalOffset;
                    out.logicalOffset = node->logicalOffset;
                    out.derived = node->derived;
                    out.provenance = node->provenance.left(400);
                    const ExecutableInfo info = inspectExecutable(bytes, token);
                    if (!info.valid) {
                        out.error = trUefi("Selected module executable payload could not be parsed as PE/TE/ELF: %1").arg(info.parseStatus.left(60));
                        return out;
                    }
                    out.format = info.format;
                    out.architecture = info.arch;
                    out.ok = true;
                    out.error.clear();
                    return out;
                }
            }
            for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                stack.push_back({it->get(), next.parentPath, next.fileNode, next.modulePath, next.moduleGuid, next.moduleId});
        }
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trUefi("UEFI payload selection failed: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

} // namespace fs
