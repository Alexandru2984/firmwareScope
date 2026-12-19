#include "knowledge/Knowledge.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Knowledge", text);
}

QString hexOffset(uint64_t value)
{
    return formatOffset(value);
}

QString cleanPreview(const QString &text, int maxChars)
{
    QString out;
    out.reserve(static_cast<qsizetype>(std::min<qsizetype>(text.size(), maxChars)));
    for (const QChar c : text) {
        if (out.size() >= maxChars)
            break;
        if (c.unicode() < 0x20 || c.unicode() == 0x7F)
            out.append(QLatin1Char(' '));
        else
            out.append(c);
    }
    return out;
}

QString jsonCompact(const QJsonObject &object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QString bundleKind(NodeType type)
{
    switch (type) {
    case NodeType::FirmwareVolume: return QStringLiteral("volume");
    case NodeType::Capsule:
    case NodeType::FmpImage: return QStringLiteral("capsule");
    case NodeType::File: return QStringLiteral("module");
    case NodeType::Section:
    case NodeType::CompressedSection:
    case NodeType::GuidDefinedSection: return QStringLiteral("section");
    case NodeType::Image: return QStringLiteral("artifact");
    default: return QStringLiteral("structure");
    }
}

QString displayName(const FirmwareNode *node)
{
    if (!node->name.isEmpty())
        return node->name;
    if (node->guid)
        return nodeTypeLabel(node->type) + QStringLiteral(" ") + QString::fromStdString(node->guid->toString());
    return nodeTypeLabel(node->type);
}

bool appendEntity(KnowledgeBuildResult &result, int maxEntities, ProjectKnowledgeEntity entity)
{
    if (result.entities.size() >= maxEntities) {
        result.truncated = true;
        return false;
    }
    if (entity.createdAt.isEmpty())
        entity.createdAt = QStringLiteral("");
    result.entities.push_back(std::move(entity));
    return true;
}

void addTreeNodes(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (!input.image || !input.image->root)
        return;
    struct Pending {
        const FirmwareNode *node;
        QString parentKey;
        int depth;
    };
    std::vector<Pending> stack;
    stack.push_back({input.image->root.get(), QString(), 0});
    while (!stack.empty()) {
        const Pending cur = stack.back();
        stack.pop_back();
        if (cur.depth > 64)
            continue;
        const FirmwareNode *n = cur.node;
        const QString stable = firmwareNodeStableKey(n, cur.parentKey);
        const QString kind = bundleKind(n->type);
        if (n != input.image->root.get()) {
            if (result.nodeEntities >= maxEntities / 2 + maxEntities / 4) {
                result.truncated = true;
                continue;
            }
            QJsonObject payload;
            payload.insert(QStringLiteral("nodeStableKey"), stable);
            payload.insert(QStringLiteral("nodeType"), nodeTypeKey(n->type));
            payload.insert(QStringLiteral("physicalOffset"), QString::number(n->physicalOffset));
            payload.insert(QStringLiteral("logicalOffset"), QString::number(n->logicalOffset));
            payload.insert(QStringLiteral("size"), QString::number(n->size));
            payload.insert(QStringLiteral("derived"), n->derived);
            payload.insert(QStringLiteral("provenance"), n->provenance);
            payload.insert(QStringLiteral("integrity"), n->integrity);
            if (n->guid)
                payload.insert(QStringLiteral("guid"), QString::fromStdString(n->guid->toString()));
            if (!n->moduleRole.isEmpty()) {
                payload.insert(QStringLiteral("moduleRole"), n->moduleRole);
                payload.insert(QStringLiteral("moduleRoleEvidence"), n->moduleRoleEvidence);
            }
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("node:") + stable);
            QString search = QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
                                 .arg(nodeTypeLabel(n->type), displayName(n),
                                      n->guid ? QString::fromStdString(n->guid->toString()) : QString(),
                                      n->moduleRole, hexOffset(n->physicalOffset), n->detail, n->attributesText);
            if (n->type == NodeType::Section || n->type == NodeType::CompressedSection || n->type == NodeType::GuidDefinedSection)
                search += QLatin1Char(' ') + n->provenance;
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = kind;
            e.stableKey = stable;
            e.name = cleanPreview(displayName(n), 512);
            e.searchText = search.left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.nodeEntities;
        }
        for (auto it = n->children.rbegin(); it != n->children.rend(); ++it)
            stack.push_back({it->get(), stable, cur.depth + 1});
    }
}

void addStrings(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (!input.strings)
        return;
    int count = 0;
    for (const ExtractedString &s : input.strings->strings) {
        if (count >= 2000 || result.stringEntities >= 2000)
            break;
        QJsonObject payload;
        payload.insert(QStringLiteral("offset"), QString::number(s.offset));
        payload.insert(QStringLiteral("length"), static_cast<int>(s.byteLength));
        payload.insert(QStringLiteral("encoding"), s.encoding);
        payload.insert(QStringLiteral("textPreview"), cleanPreview(s.text, 512));
        payload.insert(QStringLiteral("navTarget"), QStringLiteral("offset:%1:%2").arg(s.offset).arg(s.byteLength));
        ProjectKnowledgeEntity e;
        e.imageSha = input.imageSha.toLower();
        e.kind = QStringLiteral("string");
        e.stableKey = QStringLiteral("%1:%2").arg(s.offset).arg(s.encoding);
        e.name = cleanPreview(s.text, 240);
        if (e.name.isEmpty())
            e.name = tr("String at %1").arg(hexOffset(s.offset));
        e.searchText = (QStringLiteral("%1 %2 %3 %4").arg(hexOffset(s.offset), s.encoding).arg(s.byteLength).arg(s.text)).left(4096);
        e.payloadJson = jsonCompact(payload);
        if (appendEntity(result, maxEntities, std::move(e)))
            ++result.stringEntities;
        ++count;
    }
    if (input.strings->strings.size() > static_cast<size_t>(count))
        result.truncated = true;
}

void addFindings(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (!input.findings)
        return;
    int count = 0;
    for (const Finding &f : *input.findings) {
        if (count >= 500 || result.findingEntities >= 500)
            break;
        QJsonObject payload;
        payload.insert(QStringLiteral("findingId"), f.id);
        payload.insert(QStringLiteral("severity"), f.severity);
        payload.insert(QStringLiteral("confidence"), f.confidence);
        payload.insert(QStringLiteral("category"), f.category);
        payload.insert(QStringLiteral("offset"), QString::number(f.offset));
        payload.insert(QStringLiteral("length"), QString::number(f.length));
        payload.insert(QStringLiteral("nodeId"), f.nodeId);
        payload.insert(QStringLiteral("source"), f.source);
        payload.insert(QStringLiteral("specRef"), f.specRef);
        payload.insert(QStringLiteral("navTarget"), QStringLiteral("finding:") + f.id);
        ProjectKnowledgeEntity e;
        e.imageSha = input.imageSha.toLower();
        e.kind = QStringLiteral("finding");
        e.stableKey = f.id;
        e.name = cleanPreview(f.title, 512);
        e.searchText = (f.id + QLatin1Char(' ') + f.title + QLatin1Char(' ') + f.category + QLatin1Char(' ') + f.severity +
                        QLatin1Char(' ') + f.confidence + QLatin1Char(' ') + f.description + QLatin1Char(' ') + f.evidence + QLatin1Char(' ') +
                        f.source + QLatin1Char(' ') + hexOffset(f.offset))
                           .left(8192);
        e.payloadJson = jsonCompact(payload);
        if (appendEntity(result, maxEntities, std::move(e)))
            ++result.findingEntities;
        ++count;
    }
    if (input.findings->size() > static_cast<size_t>(count))
        result.truncated = true;
}

void addExecutables(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (!input.executables)
        return;
    int count = 0;
    for (const ExecutableInfo &exe : *input.executables) {
        if (count >= 128)
            break;
        QJsonObject payload;
        payload.insert(QStringLiteral("format"), exe.format);
        payload.insert(QStringLiteral("formatKey"), exe.formatKey);
        payload.insert(QStringLiteral("arch"), exe.arch);
        payload.insert(QStringLiteral("archKey"), exe.archKey);
        payload.insert(QStringLiteral("entryPoint"), hexOffset(exe.entryPoint));
        payload.insert(QStringLiteral("imageBase"), hexOffset(exe.imageBase));
        payload.insert(QStringLiteral("parseStatus"), exe.parseStatus);
        payload.insert(QStringLiteral("size"), QString::number(exe.size));
        payload.insert(QStringLiteral("sectionCount"), static_cast<int>(exe.sections.size()));
        payload.insert(QStringLiteral("importCount"), static_cast<int>(exe.imports.size()));
        payload.insert(QStringLiteral("exportCount"), static_cast<int>(exe.exports.size()));
        if (exe.entryPointOffset != kInvalidOffset)
            payload.insert(QStringLiteral("entryPointFileOffset"), hexOffset(exe.entryPointOffset));
        payload.insert(QStringLiteral("navTarget"), QStringLiteral("executable:%1").arg(count));
        ProjectKnowledgeEntity e;
        e.imageSha = input.imageSha.toLower();
        e.kind = QStringLiteral("architecture");
        e.stableKey = QStringLiteral("%1:%2:%3:%4").arg(exe.formatKey, exe.archKey, hexOffset(exe.entryPoint), exe.parseStatus);
        e.name = QStringLiteral("%1 %2").arg(exe.format, exe.arch).trimmed();
        e.searchText = QStringLiteral("%1 %2 %3 %4 %5").arg(exe.format, exe.arch, exe.formatKey, exe.parseStatus, hexOffset(exe.entryPoint)).left(4096);
        e.payloadJson = jsonCompact(payload);
        if (appendEntity(result, maxEntities, std::move(e)))
            ++result.analysisEntities;
        ++count;
    }
}

void addAcpiAndAml(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (input.acpi) {
        int count = 0;
        for (const AcpiTable &t : input.acpi->tables) {
            if (count >= 128)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("signature"), t.signature);
            payload.insert(QStringLiteral("oemTableId"), t.oemTableId);
            payload.insert(QStringLiteral("revision"), static_cast<int>(t.revision));
            payload.insert(QStringLiteral("length"), static_cast<double>(t.declaredLength));
            payload.insert(QStringLiteral("checksumValid"), t.checksumValid);
            payload.insert(QStringLiteral("derived"), t.derived);
            payload.insert(QStringLiteral("provenance"), t.provenance);
            payload.insert(QStringLiteral("offset"), hexOffset(t.offset));
            payload.insert(QStringLiteral("physicalOffset"), hexOffset(t.physicalOffset));
            payload.insert(QStringLiteral("logicalOffset"), hexOffset(t.logicalOffset));
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("acpi:%1").arg(count));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("acpi_table");
            e.stableKey = QStringLiteral("acpi-table:%1:%2").arg(count).arg(t.signature);
            e.name = (t.signature + QStringLiteral(" ") + t.oemTableId).trimmed();
            QString search = QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
                                 .arg(t.signature, t.oemId, t.oemTableId, t.creatorId, t.summary, t.provenance, t.amlCandidates.join(QLatin1Char(' ')));
            for (const AcpiField &f : t.fields)
                search += QLatin1Char(' ') + f.name + QLatin1Char('=') + f.value;
            e.searchText = search.left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++count;
        }
        if (input.acpi->tables.size() > static_cast<size_t>(count))
            result.truncated = true;
    }
    if (input.aml) {
        int count = 0;
        for (const AmlObject &o : input.aml->objects) {
            if (count >= 1200)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("kind"), o.kind);
            payload.insert(QStringLiteral("name"), o.name);
            payload.insert(QStringLiteral("tableSignature"), o.tableSignature);
            payload.insert(QStringLiteral("tableIndex"), o.tableIndex);
            payload.insert(QStringLiteral("amlOffset"), QString::number(o.amlOffset));
            payload.insert(QStringLiteral("confidence"), o.confidence);
            payload.insert(QStringLiteral("external"), o.external);
            payload.insert(QStringLiteral("fromExternalTool"), o.fromExternalTool);
            payload.insert(QStringLiteral("powerRelated"), o.powerRelated);
            payload.insert(QStringLiteral("securityRelated"), o.securityRelated);
            payload.insert(QStringLiteral("detail"), o.detail.left(512));
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("acpi:%1").arg(o.tableIndex));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("acpi_object");
            e.stableKey = QStringLiteral("acpi-object:%1:%2:%3").arg(o.tableIndex).arg(o.kind, o.name).left(200);
            e.name = (o.kind + QStringLiteral(" ") + (o.name.isEmpty() ? o.simpleName : o.name)).trimmed().left(512);
            e.searchText = (o.kind + QLatin1Char(' ') + o.name + QLatin1Char(' ') + o.simpleName + QLatin1Char(' ') + o.tableSignature + QLatin1Char(' ') +
                            o.detail + QLatin1Char(' ') + o.sourceLine + QLatin1Char(' ') + o.references.join(QLatin1Char(' ')))
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++count;
        }
        if (input.aml->objects.size() > count)
            result.truncated = true;
    }
}

void addComponentsAndEmbedded(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (input.components) {
        int count = 0;
        for (const ComponentFinding &c : input.components->components) {
            if (count >= 256)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("id"), c.id);
            payload.insert(QStringLiteral("vendor"), c.vendor);
            payload.insert(QStringLiteral("componentType"), c.componentType);
            payload.insert(QStringLiteral("version"), c.version);
            payload.insert(QStringLiteral("versionConfidence"), c.versionConfidence);
            payload.insert(QStringLiteral("identificationState"), c.identificationState);
            payload.insert(QStringLiteral("confidence"), c.confidence);
            payload.insert(QStringLiteral("conflictDetected"), c.conflictDetected);
            payload.insert(QStringLiteral("sourcePaths"), QJsonArray::fromStringList(c.sourcePaths));
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("component:%1").arg(c.id));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("component");
            e.stableKey = QStringLiteral("component:%1").arg(c.id).left(200);
            e.name = (c.name + (c.version.isEmpty() ? QString() : QStringLiteral(" ") + c.version)).trimmed();
            e.searchText = (c.id + QLatin1Char(' ') + c.name + QLatin1Char(' ') + c.vendor + QLatin1Char(' ') + c.componentType + QLatin1Char(' ') +
                            c.version + QLatin1Char(' ') + c.identificationState + QLatin1Char(' ') + c.confidence + QLatin1Char(' ') +
                            c.evidence.join(QLatin1Char(' ')) + QLatin1Char(' ') + c.sourcePaths.join(QLatin1Char(' ')) + QLatin1Char(' ') +
                            c.conflicts.join(QLatin1Char(' ')) + QLatin1Char(' ') + c.provenanceSummary)
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++count;
        }
        if (input.components->components.size() > count)
            result.truncated = true;
    }
    if (input.embedded) {
        int count = 0;
        for (const EmbeddedNode &n : input.embedded->nodes) {
            if (count >= 1500)
                break;
            if (n.path.isEmpty() && n.name.isEmpty())
                continue;
            QJsonObject payload;
            payload.insert(QStringLiteral("nodeIndex"), n.index);
            payload.insert(QStringLiteral("path"), n.path);
            payload.insert(QStringLiteral("formatId"), n.formatId);
            payload.insert(QStringLiteral("fileType"), n.fileType);
            payload.insert(QStringLiteral("size"), static_cast<double>(n.size));
            payload.insert(QStringLiteral("derived"), n.derived);
            payload.insert(QStringLiteral("provenance"), n.provenance);
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("embedded:%1").arg(n.index));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("embedded_path");
            e.stableKey = QStringLiteral("embedded:%1:%2").arg(n.index).arg(n.path.left(120));
            e.name = n.path.isEmpty() ? n.name : n.path;
            e.searchText = (n.path + QLatin1Char(' ') + n.name + QLatin1Char(' ') + n.formatId + QLatin1Char(' ') + n.fileType + QLatin1Char(' ') +
                            n.description + QLatin1Char(' ') + n.provenance + QLatin1Char(' ') + n.sha256)
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++count;
        }
        if (input.embedded->nodes.size() > count)
            result.truncated = true;
    }
    if (input.embeddedAnalysis) {
        int count = 0;
        for (const EmbeddedPackageRecord &pkg : input.embeddedAnalysis->packages) {
            if (count >= 400)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("nodeIndex"), pkg.nodeIndex);
            payload.insert(QStringLiteral("path"), pkg.sourcePath);
            payload.insert(QStringLiteral("manager"), pkg.manager);
            payload.insert(QStringLiteral("name"), pkg.name);
            payload.insert(QStringLiteral("version"), pkg.version);
            payload.insert(QStringLiteral("architecture"), pkg.architecture);
            payload.insert(QStringLiteral("status"), pkg.status);
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("embedded:%1").arg(pkg.nodeIndex));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("embedded_package");
            e.stableKey = QStringLiteral("embedded-package:%1:%2:%3").arg(pkg.manager, pkg.name, pkg.version).left(200);
            e.name = (pkg.name + (pkg.version.isEmpty() ? QString() : QStringLiteral(" ") + pkg.version)).trimmed();
            e.searchText = (pkg.name + QLatin1Char(' ') + pkg.version + QLatin1Char(' ') + pkg.manager + QLatin1Char(' ') + pkg.sourcePath + QLatin1Char(' ') +
                            pkg.depends + QLatin1Char(' ') + pkg.evidence.join(QLatin1Char(' ')))
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++count;
        }
        int execCount = 0;
        for (const EmbeddedExecutable &exe : input.embeddedAnalysis->executables) {
            if (execCount >= 300)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("nodeIndex"), exe.nodeIndex);
            payload.insert(QStringLiteral("path"), exe.path);
            payload.insert(QStringLiteral("format"), exe.format);
            payload.insert(QStringLiteral("arch"), exe.arch);
            payload.insert(QStringLiteral("soname"), exe.soname);
            payload.insert(QStringLiteral("sha256"), exe.sha256);
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("embedded:%1").arg(exe.nodeIndex));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("embedded_executable");
            e.stableKey = QStringLiteral("embedded-executable:%1").arg(exe.nodeIndex);
            e.name = exe.path.isEmpty() ? exe.soname : exe.path;
            e.searchText = (exe.path + QLatin1Char(' ') + exe.format + QLatin1Char(' ') + exe.arch + QLatin1Char(' ') + exe.soname + QLatin1Char(' ') +
                            exe.sha256 + QLatin1Char(' ') + exe.needed.join(QLatin1Char(' ')) + QLatin1Char(' ') +
                            exe.importedSymbols.join(QLatin1Char(' ')) + QLatin1Char(' ') + exe.exportedSymbols.join(QLatin1Char(' ')))
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
            ++execCount;
        }
        if (input.embeddedAnalysis->packages.size() > count || input.embeddedAnalysis->executables.size() > execCount)
            result.truncated = true;
    }
}

void addGhidraAnalyses(const KnowledgeBuildInput &input, KnowledgeBuildResult &result, int maxEntities)
{
    if (!input.ghidraAnalyses)
        return;
    int analysisIndex = 0;
    for (const GhidraAnalysisResult &analysis : *input.ghidraAnalyses) {
        if (analysisIndex++ > 16 || !analysis.ok)
            continue;
        const QString analysisKey = analysis.payloadSha256.left(16) + QStringLiteral(":") + analysis.ghidraVersion.left(24);
        int functionCount = 0;
        for (const GhidraFunction &fn : analysis.functions) {
            if (functionCount++ >= 1500)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("analysisKey"), analysisKey);
            payload.insert(QStringLiteral("payloadSha256"), analysis.payloadSha256);
            payload.insert(QStringLiteral("provenance"), analysis.provenance);
            payload.insert(QStringLiteral("backend"), analysis.backend);
            payload.insert(QStringLiteral("ghidraVersion"), analysis.ghidraVersion);
            payload.insert(QStringLiteral("sourceHashVerified"), analysis.sourceHashVerified);
            payload.insert(QStringLiteral("name"), fn.name);
            payload.insert(QStringLiteral("entry"), hexOffset(fn.entry));
            if (fn.rva)
                payload.insert(QStringLiteral("rva"), hexOffset(*fn.rva));
            if (fn.fileOffset)
                payload.insert(QStringLiteral("fileOffset"), hexOffset(*fn.fileOffset));
            payload.insert(QStringLiteral("signature"), fn.signature);
            payload.insert(QStringLiteral("bodySize"), QString::number(fn.bodySize));
            payload.insert(QStringLiteral("decompilationAvailable"), fn.decompilationAvailable);
            payload.insert(QStringLiteral("decompiledPreview"), fn.decompiled.left(4096));
            payload.insert(QStringLiteral("instructionCount"), fn.instructions.size());
            payload.insert(QStringLiteral("basicBlockCount"), fn.basicBlocks.size());
            QStringList callers, callees;
            for (const GhidraReference &r : fn.callers)
                callers << r.name;
            for (const GhidraReference &r : fn.callees)
                callees << r.name;
            payload.insert(QStringLiteral("callers"), callers.join(QStringLiteral(", ")));
            payload.insert(QStringLiteral("callees"), callees.join(QStringLiteral(", ")));
            payload.insert(QStringLiteral("interpretationNote"), tr("Ghidra function names, boundaries and decompiled text are tool-generated interpretations, not deterministic parser facts."));
            if (fn.fileOffset)
                payload.insert(QStringLiteral("fileOffset"), hexOffset(*fn.fileOffset));
            payload.insert(QStringLiteral("navTarget"), QStringLiteral("ghidra:function:") + fn.name.left(240));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("function");
            e.stableKey = analysisKey + QStringLiteral(":%1:%2").arg(fn.entry).arg(fn.name.left(128));
            e.name = cleanPreview(fn.name, 512);
            e.searchText = (fn.name + QLatin1Char(' ') + fn.signature + QLatin1Char(' ') + hexOffset(fn.entry) + QLatin1Char(' ') +
                            (fn.fileOffset ? hexOffset(*fn.fileOffset) : QString()) + QLatin1Char(' ') + callers.join(QLatin1Char(' ')) + QLatin1Char(' ') +
                            callees.join(QLatin1Char(' ')) + QLatin1Char(' ') + fn.decompiled.left(4096))
                               .left(8192);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
        }
        int symbolCount = 0;
        for (const GhidraSymbol &sym : analysis.symbols) {
            if (symbolCount++ >= 3000)
                break;
            QJsonObject payload;
            payload.insert(QStringLiteral("analysisKey"), analysisKey);
            payload.insert(QStringLiteral("name"), sym.name);
            payload.insert(QStringLiteral("type"), sym.type);
            payload.insert(QStringLiteral("namespace"), sym.namespaceName);
            payload.insert(QStringLiteral("address"), hexOffset(sym.address));
            if (sym.fileOffset)
                payload.insert(QStringLiteral("fileOffset"), hexOffset(*sym.fileOffset));
            if (sym.fileOffset)
                payload.insert(QStringLiteral("navTarget"), QStringLiteral("ghidra:symbol:") + sym.name.left(240));
            ProjectKnowledgeEntity e;
            e.imageSha = input.imageSha.toLower();
            e.kind = QStringLiteral("symbol");
            e.stableKey = analysisKey + QStringLiteral(":%1:%2").arg(sym.address).arg(sym.name.left(128));
            e.name = cleanPreview(sym.name, 512);
            e.searchText = (sym.name + QLatin1Char(' ') + sym.type + QLatin1Char(' ') + sym.namespaceName + QLatin1Char(' ') + hexOffset(sym.address)).left(4096);
            e.payloadJson = jsonCompact(payload);
            if (appendEntity(result, maxEntities, std::move(e)))
                ++result.analysisEntities;
        }
        int xrefCount = 0;
        for (const GhidraFunction &fn : analysis.functions) {
            for (const GhidraXRef &xr : fn.xrefs) {
                if (xrefCount++ >= 2000)
                    break;
                QJsonObject payload;
                payload.insert(QStringLiteral("analysisKey"), analysisKey);
                payload.insert(QStringLiteral("from"), hexOffset(xr.from));
                payload.insert(QStringLiteral("to"), hexOffset(xr.to));
                payload.insert(QStringLiteral("type"), xr.type);
                if (xr.fromOffset)
                    payload.insert(QStringLiteral("fromFileOffset"), hexOffset(*xr.fromOffset));
                if (xr.toOffset)
                    payload.insert(QStringLiteral("toFileOffset"), hexOffset(*xr.toOffset));
                if (xr.fromOffset)
                    payload.insert(QStringLiteral("navTarget"), QStringLiteral("offset:%1:16").arg(*xr.fromOffset));
                ProjectKnowledgeEntity e;
                e.imageSha = input.imageSha.toLower();
                e.kind = QStringLiteral("xref");
                e.stableKey = analysisKey + QStringLiteral(":%1:%2:%3").arg(xr.from).arg(xr.to).arg(xr.type.left(32));
                e.name = tr("Cross-reference %1 -> %2 (%3)").arg(hexOffset(xr.from), hexOffset(xr.to), xr.type);
                e.searchText = e.name.left(1024);
                e.payloadJson = jsonCompact(payload);
                if (appendEntity(result, maxEntities, std::move(e)))
                    ++result.analysisEntities;
            }
        }
    }
}

} // namespace

KnowledgeBuildResult buildKnowledgeEntities(const KnowledgeBuildInput &input, int maxEntities)
{
    KnowledgeBuildResult result;
    if (!input.image || !input.image->root) {
        result.error = tr("No parsed firmware image is available for knowledge indexing.");
        return result;
    }
    if (input.imageSha.size() != 64) {
        result.error = tr("Knowledge indexing requires a 64-character image SHA-256 identifier.");
        return result;
    }
    const int cap = std::clamp(maxEntities, 1, 20000);
    QJsonObject artifact;
    artifact.insert(QStringLiteral("imageSha256"), input.imageSha.toLower());
    artifact.insert(QStringLiteral("label"), input.imageLabel);
    artifact.insert(QStringLiteral("size"), QString::number(input.image->imageSize));
    artifact.insert(QStringLiteral("format"), input.image->detection.description);
    artifact.insert(QStringLiteral("formatId"), input.image->detection.id);
    artifact.insert(QStringLiteral("parserVersion"), input.image->parserVersion);
    artifact.insert(QStringLiteral("navTarget"), QStringLiteral("image:summary"));
    ProjectKnowledgeEntity artifactEntity;
    artifactEntity.imageSha = input.imageSha.toLower();
    artifactEntity.kind = QStringLiteral("artifact");
    artifactEntity.stableKey = QStringLiteral("artifact");
    artifactEntity.name = input.imageLabel.isEmpty() ? tr("Firmware image") : input.imageLabel;
    artifactEntity.searchText = (input.imageLabel + QLatin1Char(' ') + input.imageSha + QLatin1Char(' ') +
                                 input.image->detection.description + QLatin1Char(' ') + input.image->parserVersion)
                                    .left(4096);
    artifactEntity.payloadJson = jsonCompact(artifact);
    result.entities.push_back(std::move(artifactEntity));

    addTreeNodes(input, result, cap);
    addStrings(input, result, cap);
    addFindings(input, result, cap);
    addExecutables(input, result, cap);
    addAcpiAndAml(input, result, cap);
    addComponentsAndEmbedded(input, result, cap);
    addGhidraAnalyses(input, result, cap);
    result.ok = true;
    return result;
}

bool storeKnowledgeEntities(ProjectStore &store, const QVector<ProjectKnowledgeEntity> &entities, QString *error)
{
    for (int offset = 0; offset < entities.size(); offset += ProjectStore::kMaxKnowledgeBatch) {
        const QVector<ProjectKnowledgeEntity> batch = entities.mid(offset, ProjectStore::kMaxKnowledgeBatch);
        if (!store.upsertKnowledgeEntities(batch, error))
            return false;
    }
    return true;
}

bool projectSupportsKnowledge(const ProjectStore &store) noexcept
{
    return store.schemaVersion() >= 3;
}

} // namespace fs
