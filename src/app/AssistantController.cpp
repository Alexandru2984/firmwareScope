#include "app/AppController.h"

#include "ai/Retrieval.h"
#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"

#include <QDateTime>

#include <algorithm>
#include <cstring>

namespace fs {

AiSettings AppController::currentAiSettings() const
{
    AiSettings s;
    s.provider = aiProvider_.trimmed().toLower();
    s.endpoint = aiEndpoint_.trimmed();
    s.model = aiModelName_.trimmed();
    s.contextBudgetTokens = aiContextBudget_;
    s.maxTokens = aiMaxTokens_;
    s.temperature = aiTemperature_;
    s.timeoutMs = aiTimeoutMs_;
    s.streaming = aiStreaming_;
    return s;
}

void AppController::updateAssistantStatus()
{
    assistantStatus_.clear();
    assistantStatus_.insert(QStringLiteral("provider"), aiProvider_);
    assistantStatus_.insert(QStringLiteral("endpoint"), aiEndpoint_);
    assistantStatus_.insert(QStringLiteral("model"), aiModelName_);
    assistantStatus_.insert(QStringLiteral("busy"), aiBusy_);
    assistantStatus_.insert(QStringLiteral("configured"), !aiModelName_.trimmed().isEmpty());
    assistantStatus_.insert(QStringLiteral("lastError"), aiLastError_);
    assistantStatus_.insert(QStringLiteral("lastStats"), aiLastStats_);
    assistantStatus_.insert(QStringLiteral("modelsCount"), aiModels_.size());
    assistantStatus_.insert(QStringLiteral("loopbackOnly"), true);
    assistantStatus_.insert(QStringLiteral("contextBudgetTokens"), aiContextBudget_);
    assistantStatus_.insert(QStringLiteral("maxTokens"), aiMaxTokens_);
    assistantStatus_.insert(QStringLiteral("timeoutMs"), aiTimeoutMs_);
    assistantStatus_.insert(QStringLiteral("temperature"), aiTemperature_);
    assistantStatus_.insert(QStringLiteral("streaming"), aiStreaming_);
    assistantStatus_.insert(QStringLiteral("saveToProject"), aiSaveToProject_);
}

void AppController::setAssistantDraft(const QString &text)
{
    if (assistantDraft_ == text)
        return;
    assistantDraft_ = text;
    emit assistantDraftChanged();
}

void AppController::setAiProvider(const QString &provider)
{
    const QString p = provider.trimmed().toLower();
    if ((p != QStringLiteral("ollama") && p != QStringLiteral("llamacpp")) || aiProvider_ == p)
        return;
    const QString oldDefault = aiProvider_ == QStringLiteral("ollama") ? QStringLiteral("http://127.0.0.1:11434") : QStringLiteral("http://127.0.0.1:8080");
    aiProvider_ = p;
    if (aiEndpoint_ == oldDefault)
        aiEndpoint_ = p == QStringLiteral("ollama") ? QStringLiteral("http://127.0.0.1:11434") : QStringLiteral("http://127.0.0.1:8080");
    saveSetting(QStringLiteral("ai/provider"), aiProvider_);
    saveSetting(QStringLiteral("ai/endpoint"), aiEndpoint_);
    aiLastError_.clear();
    aiModels_.clear();
    emit aiModelsChanged();
    updateAssistantStatus();
    emit aiSettingsChanged();
    emit assistantChanged();
}

void AppController::setAiEndpoint(const QString &endpoint)
{
    if (aiEndpoint_ == endpoint)
        return;
    aiEndpoint_ = endpoint.trimmed();
    saveSetting(QStringLiteral("ai/endpoint"), aiEndpoint_);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiModel(const QString &model)
{
    if (aiModelName_ == model)
        return;
    aiModelName_ = model.trimmed();
    saveSetting(QStringLiteral("ai/model"), aiModelName_);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiContextBudget(int value)
{
    const int v = std::clamp(value, 64, 32768);
    if (v == aiContextBudget_)
        return;
    aiContextBudget_ = v;
    saveSetting(QStringLiteral("ai/contextBudget"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiMaxTokens(int value)
{
    const int v = std::clamp(value, 1, 8192);
    if (v == aiMaxTokens_)
        return;
    aiMaxTokens_ = v;
    saveSetting(QStringLiteral("ai/maxTokens"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiTimeoutMs(int value)
{
    const int v = std::clamp(value, 1000, 600000);
    if (v == aiTimeoutMs_)
        return;
    aiTimeoutMs_ = v;
    saveSetting(QStringLiteral("ai/timeoutMs"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiTemperature(double value)
{
    const double v = std::clamp(value, 0.0, 2.0);
    if (qFuzzyCompare(v + 1.0, aiTemperature_ + 1.0))
        return;
    aiTemperature_ = v;
    saveSetting(QStringLiteral("ai/temperature"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiStreaming(bool value)
{
    if (aiStreaming_ == value)
        return;
    aiStreaming_ = value;
    saveSetting(QStringLiteral("ai/streaming"), value);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiSaveToProject(bool value)
{
    if (aiSaveToProject_ == value)
        return;
    aiSaveToProject_ = value;
    saveSetting(QStringLiteral("ai/saveToProject"), value);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::refreshAiModels()
{
    aiLastError_.clear();
    updateAssistantStatus();
    emit assistantChanged();
    aiClient_->requestModels(currentAiSettings());
}

QList<AiContextSection> AppController::buildAssistantSections(const QString &scopeRequested, QString &scopeTitle, QString &error)
{
    QList<AiContextSection> sections;
    scopeTitle.clear();
    error.clear();
    ImageDocument *doc = activeDocument();
    const QString requestedLower = scopeRequested.trimmed().toLower();
    if (requestedLower == QStringLiteral("laboratory")) {
        scopeTitle = trApp("Laboratory observations");
        return buildLaboratoryAssistantSections(QStringLiteral("laboratory"), scopeTitle, error);
    }
    if (requestedLower == QStringLiteral("investigation")) {
        scopeTitle = trApp("Investigation case evidence");
        return buildInvestigationAssistantSections(scopeTitle, error);
    }
    const bool autoDevelopmentScope = (requestedLower.isEmpty() || requestedLower == QStringLiteral("inspector") ||
                                       requestedLower == QStringLiteral("auto")) &&
                                      (currentPage_ == QStringLiteral("development") || currentPage_ == QStringLiteral("architecture") ||
                                       currentPage_ == QStringLiteral("matrix"));
    if (requestedLower == QStringLiteral("development") || requestedLower == QStringLiteral("architecture") || autoDevelopmentScope) {
        scopeTitle = trApp("Development Studio evidence");
        return buildDevelopmentAssistantSections(scopeTitle, error);
    }
    const bool autoBinaryScope = (requestedLower.isEmpty() || requestedLower == QStringLiteral("inspector") ||
                                  requestedLower == QStringLiteral("auto")) &&
                                 currentPage_ == QStringLiteral("binary");
    if (requestedLower == QStringLiteral("binary") || autoBinaryScope) {
        scopeTitle = trApp("Binary research evidence");
        return buildBinaryResearchAssistantSections(scopeTitle, error);
    }
    if (!doc || !doc->image_) {
        error = trApp("No firmware image is open.");
        return sections;
    }
    QString scope = requestedLower;
    if (scope.isEmpty() || scope == QStringLiteral("inspector") || scope == QStringLiteral("auto")) {
        if (currentPage_ == QStringLiteral("overview") || currentPage_ == QStringLiteral("reports") || currentPage_ == QStringLiteral("settings") || currentPage_ == QStringLiteral("assistant"))
            scope = QStringLiteral("summary");
        else if (currentPage_ == QStringLiteral("explorer"))
            scope = QStringLiteral("node");
        else if (currentPage_ == QStringLiteral("hex"))
            scope = QStringLiteral("hex");
        else if (currentPage_ == QStringLiteral("compare"))
            scope = QStringLiteral("comparison");
        else if (currentPage_ == QStringLiteral("executables"))
            scope = QStringLiteral("executable");
        else if (currentPage_ == QStringLiteral("disassembly"))
            scope = QStringLiteral("disassembly");
        else if (currentPage_ == QStringLiteral("acpi"))
            scope = QStringLiteral("acpi");
        else if (currentPage_ == QStringLiteral("graph"))
            scope = QStringLiteral("graph");
        else if (currentPage_ == QStringLiteral("ghidra"))
            scope = QStringLiteral("ghidra");
        else if (currentPage_ == QStringLiteral("strings"))
            scope = QStringLiteral("string");
        else if (currentPage_ == QStringLiteral("security"))
            scope = QStringLiteral("finding");
        else if (currentPage_ == QStringLiteral("securityinventory"))
            scope = QStringLiteral("securityinventory");
        else if (currentPage_ == QStringLiteral("components"))
            scope = QStringLiteral("components");
        else
            scope = QStringLiteral("summary");
    }
    if (scope == QStringLiteral("metadata"))
        scope = QStringLiteral("node");
    else if (scope == QStringLiteral("diff"))
        scope = QStringLiteral("comparison");
    else if (scope == QStringLiteral("function") || scope == QStringLiteral("decompiler"))
        scope = QStringLiteral("ghidra");
    else if (scope == QStringLiteral("security"))
        scope = QStringLiteral("findings");
    if (scope == QStringLiteral("inspector") || scope.isEmpty())
        scope = QStringLiteral("summary");
    auto add = [&](const QString &id, const QString &title, const QString &content, int priority = 50,
                   const QString &locator = {}, const QString &address = {}) {
        if (content.trimmed().isEmpty())
            return;
        AiContextSection section;
        section.id = id;
        section.title = title;
        section.content = content;
        section.priority = priority;
        section.locator = locator.left(512);
        section.address = address.left(256);
        if (scope == QStringLiteral("ghidra")) {
            section.evidenceType = QStringLiteral("ghidra_interpretation");
            section.confidence = QStringLiteral("tool_interpretation");
        } else if (scope == QStringLiteral("comparison")) {
            section.evidenceType = QStringLiteral("comparison_result");
            section.confidence = id.contains(QStringLiteral("structural")) ? QStringLiteral("probable") : QStringLiteral("confirmed");
        } else if (scope == QStringLiteral("disassembly")) {
            section.evidenceType = QStringLiteral("disassembly_interpretation");
            section.confidence = QStringLiteral("tool_interpretation");
        } else if (scope == QStringLiteral("string") || scope == QStringLiteral("signature")) {
            section.evidenceType = QStringLiteral("heuristic_observation");
            section.confidence = QStringLiteral("heuristic");
        } else if (scope == QStringLiteral("findings") || scope == QStringLiteral("finding")) {
            section.evidenceType = QStringLiteral("parser_finding");
            section.confidence = QStringLiteral("confirmed");
        } else {
            section.evidenceType = QStringLiteral("parser_fact");
            section.confidence = QStringLiteral("confirmed");
        }
        section.preview = content.simplified().left(180);
        if (section.preview.size() < content.simplified().size())
            section.preview += QStringLiteral("...");
        sections.append(std::move(section));
    };
    if (scope == QStringLiteral("summary")) {
        scopeTitle = trApp("Firmware summary");
        QStringList lines;
        const QVariantMap s = doc->summary_;
        lines << trApp("File: %1").arg(doc->name_)
              << trApp("SHA-256: %1").arg(doc->sha256_)
              << trApp("Detected format: %1 (confidence: %2)").arg(doc->detectionDescription(), doc->detectionConfidence_)
              << trApp("Detection evidence: %1").arg(doc->detectionEvidence())
              << trApp("Parser version: %1").arg(doc->parserVersion())
              << trApp("Firmware volumes: %1; FFS files: %2; sections: %3; decoded sections: %4; unsupported sections: %5")
                     .arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("unsupportedSectionCount")).toDouble()))
              << trApp("ACPI tables detected: %1; validated executables: %2; findings: %3")
                     .arg(static_cast<int>(doc->acpi_.tables.size()))
                     .arg(static_cast<int>(doc->execRecords_.size()))
                     .arg(static_cast<int>(doc->findings_.size()));
        if (!doc->image_->warnings.isEmpty())
            lines << trApp("Image-level parser notices: %1").arg(doc->image_->warnings.join(QStringLiteral(" | ")));
        if (doc->amlState_ == QStringLiteral("done"))
            lines << trApp("AML namespace analysis: %1 object(s), backend %2, %3 iasl/fallback/failed table(s); static evidence only")
                         .arg(doc->aml_.objects.size())
                         .arg(doc->aml_.backend)
                         .arg(QStringLiteral("%1/%2/%3").arg(doc->aml_.disassembledCount).arg(doc->aml_.fallbackCount).arg(doc->aml_.failedCount));
        if (doc->securityInventoryState_ == QStringLiteral("done"))
            lines << trApp("Security inventory: %1 item(s), %2 signature list(s), %3 certificate(s); verified/trusted/runtime = %4/%5/%6")
                         .arg(doc->securityInventory_.items.size())
                         .arg(doc->securityInventory_.signatureListCount)
                         .arg(doc->securityInventory_.certificateCount)
                         .arg(doc->securityInventory_.cryptographicallyVerifiedCount)
                         .arg(doc->securityInventory_.trustEstablishedCount)
                         .arg(doc->securityInventory_.runtimeConfigurationVerifiedCount);
        if (doc->componentInventoryState_ == QStringLiteral("done"))
            lines << trApp("Component inventory: %1 finding(s) (%2 confirmed, %3 probable, %4 referenced), %5 advisory match indicator(s); no version/license is invented")
                         .arg(doc->componentInventory_.components.size())
                         .arg(doc->componentInventory_.confirmedCount)
                         .arg(doc->componentInventory_.probableCount)
                         .arg(doc->componentInventory_.referencedCount)
                         .arg(doc->componentInventory_.advisories.size());
        if (doc->researchState_ == QStringLiteral("done") && doc->research_.ok)
            lines << trApp("Embedded research: %1; %2 artifact(s), %3 address range(s), %4 device tree(s), %5 boot component(s), %6 relationship(s); static evidence only, not proof of runtime boot behavior")
                         .arg(doc->research_.formatKey)
                         .arg(doc->research_.artifacts.size())
                         .arg(doc->research_.addressRanges.size())
                         .arg(doc->research_.deviceTrees.size())
                         .arg(doc->research_.bootComponents.size())
                         .arg(doc->research_.bootRelationships.size());
        if (semanticResult_.ok)
            lines << trApp("Semantic comparison: %1; potential functional changes require further investigation and are not vulnerability findings")
                         .arg(semanticResult_.summary);
        add(QStringLiteral("image:summary"), trApp("Firmware image summary"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("imageSha256=%1;size=%2").arg(doc->sha256_).arg(doc->image_->imageSize));
        if (doc->researchState_ == QStringLiteral("done") && doc->research_.ok) {
            QStringList researchLines;
            researchLines << trApp("Embedded research evidence classes: declared, observed, inferred and unknown are distinct; runtime boot behavior is not established.");
            int shown = 0;
            for (const BootComponent &c : doc->research_.bootComponents) {
                if (++shown > 40)
                    break;
                researchLines << trApp("%1 [%2] %3 (%4)").arg(researchEvidenceKey(c.evidence), c.kind, c.name, c.formatKey);
            }
            shown = 0;
            for (const BootRelationship &rel : doc->research_.bootRelationships) {
                if (++shown > 50)
                    break;
                researchLines << trApp("%1 --%2[%3]--> %4").arg(rel.fromId, rel.kind, researchEvidenceKey(rel.evidence), rel.resolved ? rel.toId : QStringLiteral("unresolved:%1").arg(rel.targetName));
            }
            add(QStringLiteral("embedded:research"), trApp("Embedded layout, device-tree and boot-chain evidence"),
                researchLines.join(QLatin1Char('\n')), 35, QStringLiteral("researchSchema=%1").arg(doc->research_.schema));
        }
        if (doc->entropyReady && doc->entropy_.ok) {
            add(QStringLiteral("entropy:summary"), trApp("Entropy summary"),
                trApp("Window size %1 bytes; mean %2, min %3, max %4 bits/byte; %5 windows at or above 7.5 bits/byte. High entropy is not proof of encryption.")
                    .arg(doc->entropy_.windowSize)
                    .arg(doc->entropy_.meanEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.minEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.maxEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.highEntropyWindows),
                30);
            if (!sections.isEmpty() && sections.last().id == QStringLiteral("entropy:summary")) {
                sections.last().evidenceType = QStringLiteral("heuristic_observation");
                sections.last().confidence = QStringLiteral("heuristic");
            }
        }
    } else if (scope == QStringLiteral("module")) {
        const int nodeId = doc->treeModel_->currentNodeId();
        FirmwareNode *node = doc->treeModel_->node(nodeId);
        if (!node) {
            error = trApp("Select a firmware file or module node in the Explorer first.");
            return sections;
        }
        const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
        const QString stableKey = info.value(QStringLiteral("stableKey")).toString();
        const QString displayName = info.value(QStringLiteral("name")).toString().isEmpty()
                                        ? (node->guid ? QString::fromStdString(node->guid->toString()) : trApp("unnamed module"))
                                        : info.value(QStringLiteral("name")).toString();
        scopeTitle = trApp("Selected module: %1").arg(displayName);
        QStringList lines;
        lines << trApp("Type: %1; name: %2; GUID: %3").arg(info.value(QStringLiteral("type")).toString(), displayName, info.value(QStringLiteral("guid")).toString())
              << trApp("Module role: %1 (%2)").arg(node->moduleRole.isEmpty() ? trApp("not classified as a firmware module") : node->moduleRole, node->moduleRoleEvidence.isEmpty() ? trApp("no file-type role evidence") : node->moduleRoleEvidence)
              << trApp("FFS file type: %1 (0x%2); attributes: %3; state evidence in parser metadata")
                     .arg(fileTypeLabel(static_cast<uint8_t>(node->fileType)))
                     .arg(node->fileType, 2, 16, QLatin1Char('0'))
                     .arg(info.value(QStringLiteral("attributes")).toString())
              << trApp("Physical offset: %1; logical offset: %2; size: %3 bytes; header: %4 bytes")
                     .arg(info.value(QStringLiteral("physicalOffset")).toString(), info.value(QStringLiteral("logicalOffset")).toString())
                     .arg(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble()))
                     .arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble()))
              << trApp("Provenance: %1; integrity: %2; parsing warnings: %3")
                     .arg(info.value(QStringLiteral("provenance")).toString(), info.value(QStringLiteral("integrity")).toString())
                     .arg(info.value(QStringLiteral("warnings")).toStringList().isEmpty() ? trApp("none") : info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | ")));
        int childCount = 0;
        for (const auto &child : node->children) {
            if (childCount >= 24) {
                lines << trApp("... further child entries omitted from module context");
                break;
            }
            lines << trApp("Child %1: %2 %3; size %4 bytes; integrity %5")
                         .arg(QString::fromLatin1(nodeTypeKey(child->type)), child->name,
                              child->guid ? QString::fromStdString(child->guid->toString()) : QString())
                         .arg(child->size)
                         .arg(child->integrity);
            ++childCount;
        }
        if (node->source && node->payloadSize() > 0) {
            const Bytes preview = node->source->read(node->payloadOffset(), std::min<uint64_t>(node->payloadSize(), 128));
            lines << trApp("Payload preview (first %1 byte(s), unparsed bytes): %2").arg(preview.size()).arg(bytesToHex(preview, true, true));
        }
        lines << trApp("Evidence classification: deterministic parser facts derived from FFS file type and tree structure only. No runtime behavior, execution order, vulnerability or signature-authenticity conclusion is implied.");
        add(QStringLiteral("module:%1").arg(stableKey), trApp("Selected module: %1").arg(displayName), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("nodeStableKey=%1;moduleRole=%2;physicalOffset=%3;logicalOffset=%4;size=%5")
                .arg(stableKey, node->moduleRole, info.value(QStringLiteral("physicalOffset")).toString(),
                     info.value(QStringLiteral("logicalOffset")).toString(), QString::number(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble()))));
        if (!sections.isEmpty() && info.value(QStringLiteral("integrity")).toString() != QStringLiteral("valid"))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("modules")) {
        scopeTitle = trApp("Cross-module firmware summary");
        QStringList summaryLines;
        const QVariantMap s = doc->summary_;
        summaryLines << trApp("Image: %1; SHA-256: %2; format: %3").arg(doc->name_, doc->sha256_, doc->detectionDescription())
                     << trApp("Firmware volumes: %1; FFS files: %2; sections: %3; decoded sections: %4; validated executables: %5; ACPI tables: %6; findings: %7")
                            .arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble()))
                            .arg(static_cast<int>(doc->execRecords_.size()))
                            .arg(static_cast<int>(doc->acpi_.tables.size()))
                            .arg(static_cast<int>(doc->findings_.size()));
        QList<QVariantMap> moduleRows;
        QHash<QString, int> guidCounts;
        QHash<QString, int> roleCounts;
        if (doc->image_ && doc->image_->root) {
            std::vector<std::pair<const FirmwareNode *, QString>> stack;
            stack.push_back({doc->image_->root.get(), QString()});
            const QString rootKey = firmwareNodeStableKey(doc->image_->root.get(), QString());
            stack.back().second = rootKey;
            int visited = 0;
            while (!stack.empty() && visited < 4000) {
                const auto entry = stack.back();
                stack.pop_back();
                const FirmwareNode *node = entry.first;
                if (!node)
                    continue;
                ++visited;
                const QString parentKey = entry.second;
                const QString nodeKey = firmwareNodeStableKey(node, parentKey);
                if (node->type == NodeType::File) {
                    const QString guid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                    if (!guid.isEmpty())
                        ++guidCounts[guid.toUpper()];
                    const QString role = node->moduleRole.isEmpty() ? QStringLiteral("unclassified") : node->moduleRole;
                    ++roleCounts[role];
                    bool hasExecutable = false;
                    bool hasCompressed = false;
                    int sectionCount = 0;
                    for (const auto &child : node->children) {
                        if (child->type == NodeType::Section)
                            ++sectionCount;
                        if (child->type == NodeType::Section ||
                            child->type == NodeType::CompressedSection || child->type == NodeType::GuidDefinedSection) {
                            if (child->sectionType == 0x10 || child->sectionType == 0x11)
                                hasExecutable = true;
                            if (child->type == NodeType::CompressedSection || child->type == NodeType::GuidDefinedSection || child->derived)
                                hasCompressed = true;
                        }
                    }
                    QVariantMap row;
                    row.insert(QStringLiteral("key"), nodeKey);
                    row.insert(QStringLiteral("name"), node->name.isEmpty() ? (node->guid ? guid : trApp("unnamed module")) : node->name);
                    row.insert(QStringLiteral("guid"), guid);
                    row.insert(QStringLiteral("role"), role);
                    row.insert(QStringLiteral("type"), fileTypeLabel(static_cast<uint8_t>(node->fileType)));
                    row.insert(QStringLiteral("physical"), formatOffset(node->physicalOffset));
                    row.insert(QStringLiteral("logical"), formatOffset(node->logicalOffset));
                    row.insert(QStringLiteral("size"), static_cast<qulonglong>(node->size));
                    row.insert(QStringLiteral("integrity"), node->integrity);
                    row.insert(QStringLiteral("sections"), sectionCount);
                    row.insert(QStringLiteral("executable"), hasExecutable);
                    row.insert(QStringLiteral("compressed"), hasCompressed);
                    moduleRows.append(row);
                }
                const int childStart = static_cast<int>(stack.size());
                for (const auto &child : node->children)
                    stack.push_back({child.get(), nodeKey});
                Q_UNUSED(childStart);
            }
        }
        QStringList roleParts;
        for (auto it = roleCounts.constBegin(); it != roleCounts.constEnd(); ++it)
            roleParts << QStringLiteral("%1=%2").arg(it.key()).arg(it.value());
        roleParts.sort();
        int duplicateGuids = 0;
        for (auto it = guidCounts.constBegin(); it != guidCounts.constEnd(); ++it) {
            if (it.value() > 1)
                ++duplicateGuids;
        }
        summaryLines << trApp("Module roles observed: %1").arg(roleParts.isEmpty() ? trApp("none") : roleParts.join(QStringLiteral(", ")))
                     << trApp("Modules listed in this context: %1 of %2 file(s); duplicate GUID groups: %3")
                            .arg(std::min<int>(48, moduleRows.size()))
                            .arg(moduleRows.size())
                            .arg(duplicateGuids)
                     << trApp("Cross-module relation note: file ordering and containment are structural parser facts only; no execution order, dependency satisfaction or vulnerability claim is implied.");
        add(QStringLiteral("modules:summary"), trApp("Cross-module firmware summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("imageSha256=%1;files=%2;listed=%3").arg(doc->sha256_).arg(moduleRows.size()).arg(std::min<int>(48, moduleRows.size())));
        for (int i = 0; i < std::min<int>(48, moduleRows.size()); ++i) {
            const QVariantMap &r = moduleRows[i];
            QStringList lines;
            lines << trApp("Module: %1; GUID: %2; FFS type: %3; role: %4").arg(r.value(QStringLiteral("name")).toString(), r.value(QStringLiteral("guid")).toString(), r.value(QStringLiteral("type")).toString(), r.value(QStringLiteral("role")).toString())
                  << trApp("Physical offset: %1; logical offset: %2; size: %3 bytes; integrity: %4")
                         .arg(r.value(QStringLiteral("physical")).toString(), r.value(QStringLiteral("logical")).toString())
                         .arg(r.value(QStringLiteral("size")).toULongLong())
                         .arg(r.value(QStringLiteral("integrity")).toString())
                  << trApp("Sections: %1; executable section present: %2; decoded/compressed layer present: %3")
                         .arg(r.value(QStringLiteral("sections")).toInt())
                         .arg(r.value(QStringLiteral("executable")).toBool() ? trApp("yes") : trApp("no"))
                         .arg(r.value(QStringLiteral("compressed")).toBool() ? trApp("yes") : trApp("no"));
            add(QStringLiteral("module:%1").arg(r.value(QStringLiteral("key")).toString()), trApp("Module: %1").arg(r.value(QStringLiteral("name")).toString()),
                lines.join(QLatin1Char('\n')), 20 + i,
                QStringLiteral("nodeStableKey=%1;physicalOffset=%2;size=%3").arg(r.value(QStringLiteral("key")).toString(), r.value(QStringLiteral("physical")).toString(), QString::number(r.value(QStringLiteral("size")).toULongLong())));
        }
        if (moduleRows.isEmpty()) {
            add(QStringLiteral("modules:none"), trApp("Cross-module firmware summary"),
                trApp("No FFS module files were parsed from this image. This is a parser-scope observation, not a conclusion about image safety."), 15);
        }
    } else if (scope == QStringLiteral("revision")) {
        if (!structReady_) {
            error = trApp("Run a structural comparison between two firmware images first.");
            return sections;
        }
        scopeTitle = trApp("Firmware revision comparison summary");
        QStringList lines;
        lines << trApp("Revision comparison: %1 (SHA-256 %2) vs %3 (SHA-256 %4)").arg(structNameA_, structShaA_, structNameB_, structShaB_)
              << trApp("Added: %1; removed: %2; content changed: %3; metadata changed: %4; moved/relocated: %5; unchanged: %6")
                     .arg(structResult_.added)
                     .arg(structResult_.removed)
                     .arg(structResult_.contentChanged)
                     .arg(structResult_.metadataChanged)
                     .arg(structResult_.moved)
                     .arg(structResult_.unchangedCount);
        if (revisionResult_.ok && !revisionResult_.evidenceSummary.isEmpty())
            lines << trApp("Detailed revision evidence summary: %1").arg(revisionResult_.evidenceSummary);
        if (revisionResult_.ok) {
            lines << trApp("Executable changes: %1; relocation changes: %2; padding-only changes: %3; compression-only changes: %4")
                         .arg(revisionResult_.executableChanges)
                         .arg(revisionResult_.relocationChanges)
                         .arg(revisionResult_.paddingOnlyChanges)
                         .arg(revisionResult_.compressionOnlyChanges);
            if (revisionResult_.functionsCompared)
                lines << trApp("Function comparison: entries %1; symbol identity matches %2; normalized matches %3; structural approx %4; ambiguous %5; only old %6; only new %7")
                             .arg(static_cast<int>(revisionResult_.functions.entries.size()))
                             .arg(revisionResult_.functions.symbolMatches)
                             .arg(revisionResult_.functions.normalizedMatches)
                             .arg(revisionResult_.functions.structuralMatches)
                             .arg(revisionResult_.functions.ambiguousMatches)
                             .arg(revisionResult_.functions.onlyOld)
                             .arg(revisionResult_.functions.onlyNew);
        }
        int shown = 0;
        for (const StructuralDiffEntry &e : structResult_.entries) {
            if (shown >= 40) {
                lines << trApp("... further structural changes omitted from this context (bounded)");
                break;
            }
            ++shown;
            lines << trApp("%1 | %2 | %3 | GUID %4 | A offset %5 | B offset %6 | confidence %7 | %8")
                         .arg(structuralChangeLabel(e.kind), e.nodeType, e.name, e.guid,
                              e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                              e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.confidence, e.details);
        }
        if (structResult_.entries.empty())
            lines << trApp("No structural difference entries were reported for the selected images; this does not prove behavioral equivalence.");
        lines << trApp("Interpretation rule: structural comparison reports parser-observed changes; relocated content matching is probabilistic where marked and cannot establish runtime behavior.");
        add(QStringLiteral("revision:summary"), trApp("Firmware revision summary"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("shaA=%1;shaB=%2;entries=%3;shown=%4").arg(structShaA_, structShaB_).arg(structResult_.entries.size()).arg(shown));
    } else if (scope == QStringLiteral("node")) {
        const int nodeId = doc->treeModel_->currentNodeId();
        FirmwareNode *node = doc->treeModel_->node(nodeId);
        if (!node) {
            error = trApp("Select a firmware tree node first.");
            return sections;
        }
        scopeTitle = trApp("Selected firmware node");
        const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
        QStringList lines;
        lines << trApp("Type: %1").arg(info.value(QStringLiteral("type")).toString())
              << trApp("Name: %1").arg(info.value(QStringLiteral("name")).toString())
              << trApp("GUID: %1").arg(info.value(QStringLiteral("guid")).toString())
              << trApp("Physical offset: %1").arg(info.value(QStringLiteral("physicalOffset")).toString())
              << trApp("Logical offset: %1").arg(info.value(QStringLiteral("logicalOffset")).toString())
              << trApp("Source stream: %1").arg(info.value(QStringLiteral("derived")).toBool() ? trApp("derived/decoded (not a physical offset in the original image)") : trApp("original image (physical offsets)"))
              << trApp("Provenance: %1").arg(info.value(QStringLiteral("provenance")).toString())
              << trApp("Size: %1 bytes; header: %2 bytes; payload: %3 bytes").arg(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("payloadSize")).toDouble()))
              << trApp("Integrity: %1; supported: %2").arg(info.value(QStringLiteral("integrity")).toString(), info.value(QStringLiteral("supported")).toBool() ? trApp("yes") : trApp("no"))
              << trApp("Attributes: %1").arg(info.value(QStringLiteral("attributes")).toString())
              << trApp("Detail: %1").arg(info.value(QStringLiteral("detail")).toString());
        if (!info.value(QStringLiteral("warnings")).toStringList().isEmpty())
            lines << trApp("Warnings: %1").arg(info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | ")));
        if (node->source && node->payloadSize() > 0) {
            const Bytes preview = node->source->read(node->payloadOffset(), std::min<uint64_t>(node->payloadSize(), 256));
            lines << trApp("Payload preview (first %1 byte(s), unparsed bytes):").arg(preview.size()) << bytesToHex(preview, true, true);
        }
        add(QStringLiteral("node:%1").arg(info.value(QStringLiteral("stableKey")).toString()), trApp("Selected node: %1").arg(info.value(QStringLiteral("name")).toString()), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("nodeStableKey=%1;physicalOffset=%2;logicalOffset=%3;size=%4;derived=%5")
                .arg(info.value(QStringLiteral("stableKey")).toString(), info.value(QStringLiteral("physicalOffset")).toString(),
                     info.value(QStringLiteral("logicalOffset")).toString(), info.value(QStringLiteral("size")).toString(),
                     info.value(QStringLiteral("derived")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")));
        if (!sections.isEmpty() && info.value(QStringLiteral("integrity")).toString() != QStringLiteral("valid"))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("hex")) {
        if (hexSelLength_ == 0 || !doc->hexSource_) {
            error = trApp("Select one or more bytes in the Hex Viewer first.");
            return sections;
        }
        scopeTitle = trApp("Hex byte selection");
        QStringList lines;
        lines << trApp("Stream: %1").arg(doc->hexDerived_ ? trApp("derived/decoded stream (logical offsets)") : trApp("original image bytes (physical offsets)"))
              << trApp("Provenance: %1").arg(doc->hexProvenance_);
        for (const QVariant &v : hexInspection_.value(QStringLiteral("fields")).toList()) {
            const QVariantMap fm = v.toMap();
            lines << QStringLiteral("%1: %2").arg(fm.value(QStringLiteral("name")).toString(), fm.value(QStringLiteral("value")).toString());
        }
        add(QStringLiteral("hex:selection"), trApp("Selected byte range"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;derived=%3").arg(hexSelStart_, 0, 16).arg(hexSelLength_, 0, 16).arg(doc->hexDerived_ ? QStringLiteral("yes") : QStringLiteral("no")));
    } else if (scope == QStringLiteral("acpi")) {
        if (selectedAcpiIndex_ < 0 || selectedAcpiIndex_ >= static_cast<int>(doc->acpi_.tables.size())) {
            error = trApp("Select a detected ACPI table first.");
            return sections;
        }
        const AcpiTable &t = doc->acpi_.tables[static_cast<size_t>(selectedAcpiIndex_)];
        scopeTitle = trApp("ACPI table %1").arg(t.signature);
        QStringList lines;
        lines << trApp("Table: %1 (%2)").arg(t.signature, t.summary)
              << trApp("Offset: %1; declared length: %2 bytes; checksum: %3%4").arg(formatOffset(t.offset)).arg(t.declaredLength).arg(t.checksumValid ? trApp("valid") : trApp("mismatch")).arg(t.truncated ? trApp("; truncated in source") : QString());
        for (const AcpiField &f : t.fields)
            lines << QStringLiteral("%1: %2").arg(f.name, f.value);
        if (!t.warnings.isEmpty())
            lines << trApp("Warnings: %1").arg(t.warnings.join(QStringLiteral(" | ")));
        lines << trApp("Note: fields are decoded from actual table bytes. AML is not executed and physical table addresses are not dereferenced.");
        add(QStringLiteral("acpi:%1").arg(selectedAcpiIndex_), trApp("ACPI table %1").arg(t.signature), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;checksum=%3").arg(t.offset, 0, 16).arg(t.declaredLength, 0, 16).arg(t.checksumValid ? QStringLiteral("valid") : QStringLiteral("mismatch")));
        if (!sections.isEmpty() && (!t.checksumValid || t.truncated || !t.warnings.isEmpty()))
            sections.last().confidence = QStringLiteral("probable");
        if (doc->amlState_ == QStringLiteral("done") && doc->aml_.ok) {
            QStringList amlLines;
            amlLines << trApp("AML backend: %1 (external iasl used: %2; version: %3)")
                            .arg(doc->aml_.backend, doc->aml_.usedExternal ? trApp("yes") : trApp("no"),
                                 doc->aml_.iaslVersion.isEmpty() ? trApp("not available") : doc->aml_.iaslVersion)
                     << trApp("Static namespace objects in this table (never executed):");
            int shown = 0;
            for (const AmlObject &obj : doc->aml_.objects) {
                if (obj.tableIndex != selectedAcpiIndex_)
                    continue;
                if (shown++ >= 60) {
                    amlLines << trApp("... further namespace objects omitted from context");
                    break;
                }
                amlLines << QStringLiteral("%1 %2 @ AML %3%4%5%6 | %7")
                                .arg(obj.kind, obj.name, formatOffset(obj.amlOffset),
                                     obj.offsetApproximate ? QStringLiteral("~") : QString(),
                                     obj.powerRelated ? trApp(" [power-related]") : QString(),
                                     obj.securityRelated ? trApp(" [security-related]") : QString(),
                                     obj.fromExternalTool ? trApp("ACPICA iasl tool interpretation") : trApp("internal heuristic observation"));
            }
            if (shown == 0)
                amlLines << trApp("No namespace objects were extracted for this table.");
            amlLines << trApp("Interpretation limit: namespace names and offsets are static observations only; absence of an object or power/security label does not prove safe or malicious behavior.");
            add(QStringLiteral("acpi:aml:%1").arg(selectedAcpiIndex_), trApp("AML namespace objects for %1").arg(t.signature),
                amlLines.join(QLatin1Char('\n')), 12,
                QStringLiteral("acpiTableIndex=%1;backend=%2;objects=%3").arg(selectedAcpiIndex_).arg(doc->aml_.backend).arg(doc->aml_.objects.size()));
            if (!sections.isEmpty()) {
                if (doc->aml_.usedExternal) {
                    sections.last().evidenceType = QStringLiteral("tool_interpretation");
                    sections.last().confidence = QStringLiteral("tool_interpretation");
                } else {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
            }
        }
    } else if (scope == QStringLiteral("executable")) {
        if (doc->selectedExecutableIndex_ < 0 || doc->executableDetail_.isEmpty()) {
            error = trApp("Select an executable image first.");
            return sections;
        }
        scopeTitle = trApp("Selected executable");
        QStringList lines;
        lines << trApp("Executable: %1").arg(doc->executableDetail_.value(QStringLiteral("name")).toString());
        for (const QVariant &v : doc->executableDetail_.value(QStringLiteral("fields")).toList()) {
            const QVariantMap fm = v.toMap();
            lines << QStringLiteral("%1: %2").arg(fm.value(QStringLiteral("name")).toString(), fm.value(QStringLiteral("value")).toString());
        }
        lines << trApp("Note: static header, section and import/export inspection only. Firmware executables are not assumed to behave like operating-system programs, and signatures are not verified.");
        const ExecutableRecord &selectedRec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
        const QString entryLocator = selectedRec.info.entryPointOffset == kInvalidOffset
                                         ? QStringLiteral("fileOffset=unmapped")
                                         : QStringLiteral("fileOffset=0x%1").arg(selectedRec.info.entryPointOffset, 0, 16);
        add(QStringLiteral("executable:%1").arg(doc->selectedExecutableIndex_), trApp("Executable inspection"), lines.join(QLatin1Char('\n')), 10,
            entryLocator + QStringLiteral(";size=0x%1;format=%2").arg(selectedRec.info.size, 0, 16).arg(selectedRec.info.format),
            formatOffset(selectedRec.info.entryPoint));
        if (!sections.isEmpty() && (selectedRec.info.truncated || !selectedRec.info.warnings.isEmpty()))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("disassembly")) {
        if (disasmState_ != QStringLiteral("done") || lastDisasmContext_.isEmpty()) {
            error = trApp("Run a disassembly first.");
            return sections;
        }
        scopeTitle = trApp("Static disassembly range");
        add(QStringLiteral("disasm:range"), trApp("Capstone disassembly"), lastDisasmContext_, 10,
            QStringLiteral("offset=%1;length=%2").arg(disasmSummary_.value(QStringLiteral("rangeOffset")).toString(), QString::number(static_cast<quint64>(disasmSummary_.value(QStringLiteral("rangeLength")).toDouble()))),
            disasmSummary_.value(QStringLiteral("baseAddress")).toString());
    } else if (scope == QStringLiteral("ghidra")) {
        if (doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) || doc->selectedGhidraFunction_ < 0 || doc->ghidraFunctionDetail_.isEmpty()) {
            error = trApp("Run Ghidra analysis and select an analyzed function first.");
            return sections;
        }
        const GhidraAnalysisResult &res = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
        const QVariantMap d = doc->ghidraFunctionDetail_;
        scopeTitle = trApp("Ghidra function");
        QStringList lines;
        lines << trApp("Firmware image SHA-256: %1; label: %2").arg(doc->sha256_, doc->name_)
              << trApp("Module GUID: %1; provenance: %2; source kind: %3").arg(res.moduleGuid, res.provenance, res.nodeSourceKind)
              << trApp("Ghidra project: %1; exported by trusted FirmwareScopeExport.java; Ghidra version: %2").arg(res.projectDir, res.ghidraVersion)
              << trApp("Payload SHA-256: %1; executable format: %2; language: %3; compiler: %4").arg(res.payloadSha256, res.executableFormat, res.languageId, res.compilerSpec)
              << trApp("Export SHA-256 provenance: %1; program SHA-256: %2; program MD5: %3; image base: %4; entry point: %5; sections: %6")
                     .arg(res.sourceHashVerified ? trApp("matches selected payload") : trApp("absent from export (context only)"),
                          res.programSha256.isEmpty() ? trApp("not exported") : res.programSha256,
                          res.programMd5.isEmpty() ? trApp("not exported") : res.programMd5,
                          formatOffset(res.imageBase),
                          res.programEntryPoint ? formatOffset(*res.programEntryPoint) : trApp("not exported"))
                     .arg(res.sections.size())
              << trApp("Original node physical/logical offset: %1 / %2; node size: %3 bytes").arg(formatOffset(res.nodePhysicalOffset), formatOffset(res.nodeLogicalOffset)).arg(res.nodeSize)
              << trApp("Function: %1; entry address: %2; RVA: %3; file offset mapping: %4").arg(d.value(QStringLiteral("name")).toString(), d.value(QStringLiteral("entry")).toString(), d.value(QStringLiteral("rva")).toString(), d.value(QStringLiteral("fileOffset")).toString())
              << trApp("Signature: %1; parameters: %2").arg(d.value(QStringLiteral("signature")).toString(), d.value(QStringLiteral("parameters")).toString())
              << trApp("Callers: %1").arg(d.value(QStringLiteral("callers")).toString())
              << trApp("Callees: %1").arg(d.value(QStringLiteral("callees")).toString())
              << trApp("Cross references: %1").arg(d.value(QStringLiteral("xrefs")).toString())
              << trApp("Constants: %1; labels: %2").arg(d.value(QStringLiteral("constants")).toString(), d.value(QStringLiteral("labels")).toString())
              << trApp("Ghidra-decompiled pseudocode (tool-generated interpretation, not verified C source):") << d.value(QStringLiteral("decompiled")).toString()
              << trApp("Exported instructions (address | bytes | mnemonic operands | file offset):");
        int count = 0;
        for (const QVariant &v : doc->ghidraInstructionsModel_->records()) {
            if (++count > 400) {
                lines << trApp("... further instructions omitted from context");
                break;
            }
            const QVariantMap im = v.toMap();
            lines << QStringLiteral("%1 | %2 | %3 %4 | %5").arg(im.value(QStringLiteral("address")).toString(), im.value(QStringLiteral("bytes")).toString(), im.value(QStringLiteral("mnemonic")).toString(), im.value(QStringLiteral("operands")).toString(), im.value(QStringLiteral("fileOffset")).toString());
        }
        add(QStringLiteral("ghidra:function:%1").arg(d.value(QStringLiteral("name")).toString()), trApp("Ghidra function: %1").arg(d.value(QStringLiteral("name")).toString()), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("fileOffset=%1;entry=%2;payloadSha256=%3").arg(d.value(QStringLiteral("fileOffset")).toString(), d.value(QStringLiteral("entry")).toString(), res.payloadSha256),
            d.value(QStringLiteral("entry")).toString());
    } else if (scope == QStringLiteral("comparison")) {
        if (!rawReady_ && !structReady_) {
            error = trApp("Run a raw or structural comparison first.");
            return sections;
        }
        scopeTitle = trApp("Firmware comparison");
        if (rawReady_) {
            QStringList lines;
            lines << trApp("Raw comparison: %1 vs %2").arg(rawNameA_, rawNameB_)
                  << trApp("SHA-256 A: %1; SHA-256 B: %2").arg(rawShaA_, rawShaB_)
                  << trApp("Equal bytes: %1; changed in A: %2; changed in B: %3; only in A: %4; only in B: %5")
                         .arg(rawResult_.equalBytes)
                         .arg(rawResult_.changedBytesA)
                         .arg(rawResult_.changedBytesB)
                         .arg(rawResult_.removedBytes)
                         .arg(rawResult_.insertedBytes)
                  << trApp("Algorithm note: %1").arg(rawResult_.algorithmNote);
            if (!compareDetail_.isEmpty() && compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                lines << trApp("Selected segment: %1").arg(compareDetail_.value(QStringLiteral("summary")).toString());
                lines << trApp("Selected A excerpt (HTML with highlighted bytes):") << compareDetail_.value(QStringLiteral("leftHtml")).toString();
                lines << trApp("Selected B excerpt (HTML with highlighted bytes):") << compareDetail_.value(QStringLiteral("rightHtml")).toString();
            }
            add(QStringLiteral("comparison:raw"), trApp("Raw binary comparison"), lines.join(QLatin1Char('\n')), 10,
                QStringLiteral("shaA=%1;shaB=%2;selectedOffsetA=%3;selectedOffsetB=%4").arg(rawShaA_, rawShaB_, compareDetail_.value(QStringLiteral("offsetA")).toString(), compareDetail_.value(QStringLiteral("offsetB")).toString()));
        }
        if (structReady_) {
            QStringList lines;
            lines << trApp("Structural comparison: %1 vs %2").arg(structNameA_, structNameB_)
                  << trApp("SHA-256 A: %1; SHA-256 B: %2").arg(structShaA_, structShaB_)
                  << trApp("Firmware volumes compared: %1; files compared: %2; unchanged matched files: %3")
                         .arg(structResult_.firmwareVolumesCompared)
                         .arg(structResult_.filesCompared)
                         .arg(structResult_.unchangedCount)
                  << trApp("Added: %1; removed: %2; content changed: %3; metadata changed: %4; moved/relocated: %5")
                         .arg(structResult_.added)
                         .arg(structResult_.removed)
                         .arg(structResult_.contentChanged)
                         .arg(structResult_.metadataChanged)
                         .arg(structResult_.moved);
            if (!structResult_.warnings.isEmpty())
                lines << trApp("Warnings: %1").arg(structResult_.warnings.join(QStringLiteral(" | ")));
            int count = 0;
            for (const StructuralDiffEntry &e : structResult_.entries) {
                if (++count > 60) {
                    lines << trApp("... further structural differences omitted from context");
                    break;
                }
                lines << trApp("%1 | %2 | %3 | GUID %4 | A offset %5 | B offset %6 | confidence %7 | %8")
                             .arg(structuralChangeLabel(e.kind), e.nodeType, e.name, e.guid,
                                  e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                                  e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.confidence, e.details);
            }
            if (!compareDetail_.isEmpty() && compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("structural"))
                lines << trApp("Currently selected structural difference: %1").arg(compareDetail_.value(QStringLiteral("summary")).toString());
            lines << trApp("Matching note: duplicate GUIDs are paired deterministically; content-identical moves are probable, not certain, identity matches.");
            if (revisionResult_.ok && !revisionResult_.evidenceSummary.isEmpty())
                lines << trApp("Detailed revision evidence summary: %1").arg(revisionResult_.evidenceSummary);
            add(QStringLiteral("comparison:structural"), trApp("Structural firmware comparison"), lines.join(QLatin1Char('\n')), 10,
                QStringLiteral("shaA=%1;shaB=%2;entries=%3;selectedOldOffset=%4;selectedNewOffset=%5")
                    .arg(structShaA_, structShaB_)
                    .arg(structResult_.entries.size())
                    .arg(compareDetail_.value(QStringLiteral("oldOffset")).toString(), compareDetail_.value(QStringLiteral("newOffset")).toString()));
            if (semanticResult_.ok) {
                QStringList semLines;
                semLines << trApp("Semantic comparison methodology: %1").arg(semanticResult_.methodology)
                         << trApp("Summary: %1").arg(semanticResult_.summary)
                         << trApp("Counts by class: potential functional changes %1, metadata-only %2, recompressed-equivalent (probable) %3, structural %4, moved-unchanged (probable) %5, added %6, removed %7")
                                .arg(semanticResult_.potentialFunctionalChanges)
                                .arg(semanticResult_.metadataOnly)
                                .arg(semanticResult_.recompressedEquivalent)
                                .arg(semanticResult_.structuralChanges)
                                .arg(semanticResult_.movedUnchanged)
                                .arg(semanticResult_.added)
                                .arg(semanticResult_.removed)
                         << trApp("ACPI: %1 table(s) modified, %2 unchanged, %3 added, %4 removed; methods added: %5; methods removed: %6")
                                .arg(semanticResult_.acpiTablesModified)
                                .arg(semanticResult_.acpiTablesUnchanged)
                                .arg(semanticResult_.acpiTablesAdded)
                                .arg(semanticResult_.acpiTablesRemoved)
                                .arg(semanticResult_.acpiMethodsAdded)
                                .arg(semanticResult_.acpiMethodsRemoved)
                         << trApp("Executable import/export changes: %1; metadata-only executable changes: %2; dependency-expression changes: %3; AMD directory changes: %4")
                                .arg(semanticResult_.executableImportExportChanges)
                                .arg(semanticResult_.executableMetadataChanges)
                                .arg(semanticResult_.depexChanges)
                                .arg(semanticResult_.amdDirectoryChanges);
                int shown = 0;
                for (const SemanticComponentEntry &e : semanticResult_.entries) {
                    if (shown++ >= 50) {
                        semLines << trApp("... further semantic entries omitted from context");
                        break;
                    }
                    semLines << QStringLiteral("%1 | %2 | %3 | %4 | %5 | old %6 -> new %7 | %8")
                                    .arg(e.changeClass, e.layer, e.nodeType, e.name, e.confidence,
                                         e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                                         e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.details);
                }
                if (!semanticResult_.acpiTables.isEmpty()) {
                    semLines << trApp("ACPI table comparisons (signature/oemTableId/change/backend):");
                    int tShown = 0;
                    for (const AcpiTableComparison &t : semanticResult_.acpiTables) {
                        if (t.change == QStringLiteral("unchanged"))
                            continue;
                        if (tShown++ >= 30) {
                            semLines << trApp("... further ACPI table differences omitted from context");
                            break;
                        }
                        semLines << QStringLiteral("%1 / %2 | %3 | %4 -> %5 | methods +%6 -%7 | %8")
                                        .arg(t.signature, t.oemTableId, t.change, t.oldBackend, t.newBackend)
                                        .arg(t.methodsAdded.mid(0, 12).join(QStringLiteral(", ")), t.methodsRemoved.mid(0, 12).join(QStringLiteral(", ")), t.details.left(220));
                    }
                }
                for (const QString &w : semanticResult_.warnings)
                    semLines << trApp("Warning: %1").arg(w);
                semLines << trApp("Interpretation limit: hash/metadata/structure similarity does not prove behavioral equivalence; potential functional changes require further investigation and are not vulnerability findings.");
                add(QStringLiteral("comparison:semantic"), trApp("Semantic firmware comparison"), semLines.join(QLatin1Char('\n')), 11,
                    QStringLiteral("shaA=%1;shaB=%2;semanticEntries=%3;potentialFunctional=%4")
                        .arg(structShaA_, structShaB_)
                        .arg(semanticResult_.entries.size())
                        .arg(semanticResult_.potentialFunctionalChanges));
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("comparison_result");
                    sections.last().confidence = QStringLiteral("probable");
                }
            }
        }
    } else if (scope == QStringLiteral("securityinventory")) {
        if (doc->securityInventoryState_ != QStringLiteral("done")) {
            error = trApp("Run the UEFI security inventory first.");
            return sections;
        }
        scopeTitle = trApp("UEFI security inventory");
        const SecurityInventoryResult &inv = doc->securityInventory_;
        QStringList summaryLines;
        summaryLines << trApp("Summary: %1").arg(inv.summary)
                     << trApp("Explicit verification counts: cryptographically verified=%1, trust established=%2, runtime configuration verified=%3. These are always zero for offline structural inspection.")
                            .arg(inv.cryptographicallyVerifiedCount)
                            .arg(inv.trustEstablishedCount)
                            .arg(inv.runtimeConfigurationVerifiedCount)
                     << trApp("Interpretation limit: detected certificates and metadata lists are structural observations only; no signature verification, trust-chain validation or runtime configuration inspection was performed.");
        add(QStringLiteral("security:inventory:summary"), trApp("Security inventory summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("items=%1;signatureLists=%2;certificates=%3;verified=%4")
                .arg(inv.items.size())
                .arg(inv.signatureListCount)
                .arg(inv.certificateCount)
                .arg(inv.cryptographicallyVerifiedCount));
        if (!sections.isEmpty()) {
            sections.last().evidenceType = QStringLiteral("parser_fact");
            sections.last().confidence = QStringLiteral("confirmed");
        }
        int count = 0;
        for (int i = 0; i < static_cast<int>(inv.items.size()); ++i) {
            if (++count > 24) {
                add(QStringLiteral("security:inventory:more"), trApp("Additional security items"),
                    trApp("... %1 further security inventory item(s) omitted from this bounded context.").arg(static_cast<int>(inv.items.size()) - 24), 60);
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
                break;
            }
            const SecurityInventoryItem &item = inv.items[static_cast<size_t>(i)];
            QStringList lines;
            lines << trApp("Category: %1; label: %2").arg(item.category, item.label)
                  << trApp("Parse state: %1; evidence confidence: %2; cryptographic verification: %3; trust established: %4; runtime verified: %5")
                         .arg(item.parseState, item.confidence,
                              item.signatureCryptographicallyVerified ? trApp("yes") : trApp("no (not performed)"),
                              item.trustEstablished ? trApp("yes") : trApp("no (not performed)"),
                              item.runtimeConfigurationVerified ? trApp("yes") : trApp("no (not performed)"))
                  << trApp("Offset: %1; source offset: %2; length: %3 bytes; derived stream: %4; file GUID: %5; provenance: %6")
                         .arg(formatOffset(item.offset), formatOffset(item.sourceOffset))
                         .arg(item.length)
                         .arg(item.derived ? trApp("yes") : trApp("no"), item.fileGuid.isEmpty() ? trApp("unknown") : item.fileGuid, item.provenance)
                  << trApp("Detail: %1").arg(item.detail);
            if (!item.fields.isEmpty())
                lines << trApp("Fields: %1").arg(item.fields.join(QStringLiteral(" | ")).left(600));
            lines << trApp("Interpretation limit: metadata presence is not proof that a protection is enabled or that a signature is valid.");
            add(QStringLiteral("security:item:%1").arg(i), trApp("Security item: %1").arg(item.label), lines.join(QLatin1Char('\n')), 20 + count,
                QStringLiteral("offset=0x%1;length=0x%2;fileGuid=%3;parseState=%4")
                    .arg(item.offset, 0, 16)
                    .arg(item.length, 0, 16)
                    .arg(item.fileGuid, item.parseState));
            if (!sections.isEmpty()) {
                const bool parsed = item.parseState == QStringLiteral("parsed") || item.parseState == QStringLiteral("parsed_with_warnings");
                sections.last().evidenceType = parsed ? QStringLiteral("parser_fact") : QStringLiteral("heuristic_observation");
                sections.last().confidence = parsed ? QStringLiteral("probable") : QStringLiteral("heuristic");
            }
        }
    } else if (scope == QStringLiteral("components")) {
        if (doc->componentInventoryState_ != QStringLiteral("done")) {
            error = trApp("Run the third-party component inventory first.");
            return sections;
        }
        scopeTitle = trApp("Third-party component inventory");
        const ComponentInventoryResult &inv = doc->componentInventory_;
        QStringList summaryLines;
        summaryLines << trApp("Summary: %1").arg(inv.summary)
                     << trApp("Reference database version: %1; loaded user reference entries: %2; loaded advisory entries: %3")
                            .arg(inv.referenceDbVersion.isEmpty() ? trApp("unknown") : inv.referenceDbVersion)
                            .arg(inv.loadedUserEntries)
                            .arg(inv.loadedAdvisoryEntries)
                     << trApp("Interpretation limit: component names are matched against a local reference database; versions are only reported when explicit evidence matched. Presence or absence is not proof of licensing, vulnerability or firmware behavior.");
        add(QStringLiteral("components:summary"), trApp("Component inventory summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("components=%1;confirmed=%2;probable=%3;referenced=%4;advisories=%5")
                .arg(inv.components.size())
                .arg(inv.confirmedCount)
                .arg(inv.probableCount)
                .arg(inv.referencedCount)
                .arg(inv.advisories.size()));
        if (!sections.isEmpty()) {
            sections.last().evidenceType = QStringLiteral("parser_fact");
            sections.last().confidence = QStringLiteral("confirmed");
        }
        int count = 0;
        for (int i = 0; i < static_cast<int>(inv.components.size()); ++i) {
            if (++count > 24) {
                add(QStringLiteral("components:more"), trApp("Additional component findings"),
                    trApp("... %1 further component finding(s) omitted from this bounded context.").arg(static_cast<int>(inv.components.size()) - 24), 60);
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
                break;
            }
            const ComponentFinding &c = inv.components[static_cast<size_t>(i)];
            QStringList lines;
            lines << trApp("Component: %1; vendor: %2; type: %3").arg(c.name, c.vendor.isEmpty() ? trApp("unknown/not established") : c.vendor, c.componentType.isEmpty() ? trApp("unknown") : c.componentType)
                  << trApp("Version: %1 (confidence: %2); identification state: %3; confidence: %4; source: %5")
                         .arg(c.version.isEmpty() ? trApp("not established") : c.version, c.versionConfidence, c.identificationState,
                              c.confidence, c.source.isEmpty() ? trApp("unknown") : c.source)
                  << trApp("Evidence: %1").arg(c.evidence.join(QStringLiteral(" | ")).left(600));
            if (!c.observedLicenseNotices.isEmpty())
                lines << trApp("Observed license/copyright notices (raw untrusted strings only; no legal conclusion): %1")
                             .arg(c.observedLicenseNotices.join(QStringLiteral(" | ")).left(600));
            if (!c.advisoryIds.isEmpty())
                lines << trApp("Related advisory identifiers (version-match indicators only, not vulnerability confirmation): %1").arg(c.advisoryIds.join(QStringLiteral(", ")));
            add(QStringLiteral("component:%1").arg(i), trApp("Component: %1").arg(c.name.isEmpty() ? c.id : c.name), lines.join(QLatin1Char('\n')), 20 + count,
                QStringLiteral("componentId=%1;version=%2;identification=%3").arg(c.id, c.version.isEmpty() ? QStringLiteral("unknown") : c.version, c.identificationState));
            if (!sections.isEmpty()) {
                const bool confirmed = c.identificationState == QStringLiteral("confirmed_present");
                sections.last().evidenceType = confirmed ? QStringLiteral("parser_fact") : QStringLiteral("heuristic_observation");
                sections.last().confidence = confirmed ? QStringLiteral("confirmed") : QStringLiteral("probable");
            }
        }
        if (!inv.advisories.isEmpty()) {
            QStringList advLines;
            advLines << trApp("Imported offline advisory version-match indicators. These do not confirm vulnerability applicability:");
            int shown = 0;
            for (const AdvisoryMatch &a : inv.advisories) {
                if (++shown > 20) {
                    advLines << trApp("... further advisory indicators omitted from context");
                    break;
                }
                advLines << QStringLiteral("%1 | %2 %3 | match state: %4 | %5 | source: %6 | applicability: %7")
                                .arg(a.advisoryId, a.componentName, a.matchedVersion, a.matchState, a.summary, a.source, a.applicabilityNote);
            }
            add(QStringLiteral("components:advisories"), trApp("Advisory version-match indicators"), advLines.join(QLatin1Char('\n')), 50,
                QStringLiteral("advisoryMatches=%1").arg(inv.advisories.size()));
            if (!sections.isEmpty()) {
                sections.last().evidenceType = QStringLiteral("heuristic_observation");
                sections.last().confidence = QStringLiteral("heuristic");
            }
        }
    } else if (scope == QStringLiteral("findings") || scope == QStringLiteral("security")) {
        scopeTitle = trApp("Security and integrity findings");
        QStringList lines;
        lines << trApp("Review scope: evidence-based offline structural and static observations. Not a security certification; signatures are not verified.");
        int count = 0;
        for (const Finding &f : doc->findings_) {
            if (++count > 60) {
                lines << trApp("... further findings omitted from context");
                break;
            }
            QStringList findingLines;
            findingLines << trApp("[%1] severity=%2 confidence=%3 category=%4 offset=%5").arg(f.id, f.severity, f.confidence, f.category, formatOffset(f.offset))
                         << trApp("  Title: %1").arg(f.title)
                         << trApp("  Description: %1").arg(f.description)
                         << trApp("  Evidence: %1").arg(f.evidence)
                         << trApp("  Reference: %1").arg(f.specRef)
                         << trApp("  Guidance: %1").arg(f.recommendation);
            add(QStringLiteral("finding:%1").arg(f.id), trApp("Finding %1: %2").arg(f.id, f.title), findingLines.join(QLatin1Char('\n')), 10 + count,
                QStringLiteral("offset=0x%1;length=0x%2").arg(f.offset, 0, 16).arg(f.length, 0, 16));
        }
        if (count == 0)
            add(QStringLiteral("findings:none"), trApp("Security review"), trApp("No evidence-based findings were produced for this image. Absence of findings is not a security certification."), 10);
    } else if (scope == QStringLiteral("finding")) {
        if (selectedFindingIndex_ < 0 || selectedFindingIndex_ >= static_cast<int>(doc->findings_.size())) {
            error = trApp("Select a finding in Security Review first.");
            return sections;
        }
        const Finding &f = doc->findings_[static_cast<size_t>(selectedFindingIndex_)];
        scopeTitle = trApp("Selected finding");
        QStringList lines;
        lines << trApp("Finding ID: %1").arg(f.id)
              << trApp("Severity: %1; confidence: %2; category: %3").arg(f.severity, f.confidence, f.category)
              << trApp("Offset: %1; length: %2 bytes; source: %3").arg(formatOffset(f.offset)).arg(f.length).arg(f.source)
              << trApp("Title: %1").arg(f.title)
              << trApp("Description: %1").arg(f.description)
              << trApp("Evidence: %1").arg(f.evidence)
              << trApp("Specification reference: %1").arg(f.specRef)
              << trApp("Recommended investigation: %1").arg(f.recommendation);
        add(QStringLiteral("finding:%1").arg(f.id), trApp("Integrity finding %1").arg(f.id), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;nodeId=%3").arg(f.offset, 0, 16).arg(f.length, 0, 16).arg(f.nodeId));
    } else if (scope == QStringLiteral("string")) {
        if (selectedStringIndex_ < 0 || selectedStringIndex_ >= doc->stringsModel_->count()) {
            error = trApp("Select an extracted string first.");
            return sections;
        }
        const QVariantMap r = doc->stringsModel_->recordAt(selectedStringIndex_);
        scopeTitle = trApp("Selected string");
        add(QStringLiteral("string:%1").arg(r.value(QStringLiteral("offset")).toString()), trApp("Extracted string"),
            trApp("Offset: %1\nEncoding (heuristic): %2\nByte length: %3\nText (untrusted data from the image): %4")
                .arg(r.value(QStringLiteral("offset")).toString(), r.value(QStringLiteral("encoding")).toString())
                .arg(r.value(QStringLiteral("length")).toInt())
                .arg(r.value(QStringLiteral("text")).toString()),
            10, QStringLiteral("offset=%1;length=%2").arg(r.value(QStringLiteral("offset")).toString()).arg(r.value(QStringLiteral("length")).toInt()));
    } else if (scope == QStringLiteral("signature")) {
        if (selectedSignatureIndex_ < 0 || selectedSignatureIndex_ >= doc->signaturesModel_->count()) {
            error = trApp("Select a signature hit first.");
            return sections;
        }
        const QVariantMap r = doc->signaturesModel_->recordAt(selectedSignatureIndex_);
        scopeTitle = trApp("Selected signature hit");
        add(QStringLiteral("signature:%1").arg(r.value(QStringLiteral("offset")).toString()), trApp("Signature candidate"),
            trApp("Offset: %1\nCandidate: %2\nCategory: %3\nConfidence: %4\nDetail: %5")
                .arg(r.value(QStringLiteral("offset")).toString(), r.value(QStringLiteral("name")).toString(), r.value(QStringLiteral("category")).toString(),
                     r.value(QStringLiteral("confidence")).toString(), r.value(QStringLiteral("detail")).toString()),
            10);
    } else if (scope == QStringLiteral("graph")) {
        if (selectedGraphGuid_.isEmpty()) {
            error = trApp("Select a node in the Dependency Graph first.");
            return sections;
        }
        scopeTitle = trApp("Dependency graph node");
        QStringList lines;
        lines << trApp("Selected GUID: %1").arg(selectedGraphGuid_);
        for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("nodes")).toList()) {
            const QVariantMap nm = v.toMap();
            if (nm.value(QStringLiteral("id")).toString() == selectedGraphGuid_) {
                lines << trApp("Name: %1; matching files: %2; unresolved: %3; cycle membership: %4")
                             .arg(nm.value(QStringLiteral("name")).toString())
                             .arg(nm.value(QStringLiteral("fileCount")).toInt())
                             .arg(nm.value(QStringLiteral("unresolved")).toBool() ? trApp("yes") : trApp("no"))
                             .arg(nm.value(QStringLiteral("cycle")).toBool() ? trApp("yes") : trApp("no"));
                break;
            }
        }
        for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("edges")).toList()) {
            const QVariantMap em = v.toMap();
            if (em.value(QStringLiteral("from")).toString() == selectedGraphGuid_)
                lines << trApp("Outgoing reference: %1 -> %2 (%3)").arg(selectedGraphGuid_, em.value(QStringLiteral("to")).toString(), em.value(QStringLiteral("kind")).toString());
            if (em.value(QStringLiteral("to")).toString() == selectedGraphGuid_)
                lines << trApp("Incoming reference: %1 -> %2 (%3)").arg(em.value(QStringLiteral("from")).toString(), selectedGraphGuid_, em.value(QStringLiteral("kind")).toString());
        }
        lines << trApp("Evidence: GUID references parsed statically from DXE/MM dependency expressions. No execution order is inferred from file order.");
        add(QStringLiteral("graph:%1").arg(selectedGraphGuid_), trApp("Dependency graph node"), lines.join(QLatin1Char('\n')), 10);
    } else {
        error = trApp("Unknown assistant context scope.");
    }
    return sections;
}

void AppController::askAssistant(const QString &scope)
{
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("Cancel or wait for the current local AI request before preparing a new context."));
        return;
    }
    ImageDocument *doc = activeDocument();
    const bool labScope = scope.trimmed().toLower() == QStringLiteral("laboratory");
    const bool investigationScope = scope.trimmed().toLower() == QStringLiteral("investigation");
    const bool binaryScope = scope.trimmed().toLower() == QStringLiteral("binary");
    const bool developmentScope = scope.trimmed().toLower() == QStringLiteral("development") ||
                                  scope.trimmed().toLower() == QStringLiteral("architecture");
    QString title, error;
    QList<AiContextSection> sections;
    if (doc)
        sections = buildAssistantSections(scope, title, error);
    else if (binaryScope) {
        sections = buildBinaryResearchAssistantSections(title, error);
        labAssistantLabel_ = trApp("Binary research evidence");
        labAssistantSha_.clear();
    } else if (investigationScope) {
        sections = buildInvestigationAssistantSections(title, error);
        labAssistantLabel_ = trApp("Investigation case evidence");
        labAssistantSha_ = investigationArtifactSha_;
    } else if (developmentScope) {
        sections = buildDevelopmentAssistantSections(title, error);
        labAssistantLabel_ = trApp("Development Studio evidence");
        labAssistantSha_.clear();
    } else if (labScope) {
        sections = buildLaboratoryAssistantSections(scope, title, error);
        labAssistantLabel_ = trApp("Laboratory observations");
        labAssistantSha_.clear();
        if (!labExperimentInfo_.value(QStringLiteral("firmwareCodeSha256")).toString().isEmpty())
            labAssistantSha_ = labExperimentInfo_.value(QStringLiteral("firmwareCodeSha256")).toString();
    } else
        error = trApp("No firmware image is open.");
    pendingBundle_ = AiContextBundle{};
    hasPendingBundle_ = false;
    pendingCandidateSections_ = sections;
    assistantContextInfo_.clear();
    if (error.isEmpty()) {
        const QString artifactLabel = doc ? doc->name_ : labAssistantLabel_;
        const QString artifactSha = doc ? doc->sha256_ : labAssistantSha_;
        pendingBundle_ = buildAssistantContext(title, artifactLabel, artifactSha, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), scope);
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), artifactLabel);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), artifactSha);
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
        assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
        assistantContextInfo_.insert(QStringLiteral("error"), QString());
        assistantContextInfo_.insert(QStringLiteral("evidenceIds"), pendingBundle_.includedIds);
        assistantDraft_ = language_ == QStringLiteral("ro")
                              ? trApp("Explica dovezile selectate. Citează fiecare afirmație tehnică cu [ev:<id>] și separă faptele confirmate de interpretări și ipoteze.")
                              : trApp("Explain the selected evidence. Cite every technical claim with [ev:<id>] and separate confirmed facts from interpretations and hypotheses.");
        emit assistantDraftChanged();
    } else {
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), scope);
        assistantContextInfo_.insert(QStringLiteral("scope"), scope);
        assistantContextInfo_.insert(QStringLiteral("title"), QString());
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), 0);
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), 0);
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), 0);
        assistantContextInfo_.insert(QStringLiteral("truncated"), false);
        assistantContextInfo_.insert(QStringLiteral("error"), error);
        aiLastError_ = error;
    }
    updateAssistantStatus();
    setCurrentPage(QStringLiteral("assistant"));
    emit assistantChanged();
}

void AppController::restoreChatForActiveDocument()
{
    ImageDocument *doc = activeDocument();
    if (doc && doc->chatHistory_.isEmpty()) {
        ProjectStore *docStore = storeForDocument(doc);
        if (!docStore)
            return;
        QString err;
        const auto saved = docStore->aiMessages(doc->sha256_, &err);
        for (const ProjectAiMessage &m : saved) {
            QVariantMap rec;
            rec.insert(QStringLiteral("role"), m.role);
            rec.insert(QStringLiteral("text"), m.content);
            rec.insert(QStringLiteral("model"), m.model);
            rec.insert(QStringLiteral("status"), QStringLiteral("done"));
            rec.insert(QStringLiteral("error"), QString());
            rec.insert(QStringLiteral("evidenceValid"), QStringList());
            rec.insert(QStringLiteral("evidenceInvalid"), QStringList());
            rec.insert(QStringLiteral("durationText"), QString());
            rec.insert(QStringLiteral("time"), m.createdAt);
            doc->chatHistory_.append(rec);
        }
    }
    if (!doc) {
        assistantModel_->setRecords(labChatHistory_.mid(std::max<int>(0, static_cast<int>(labChatHistory_.size()) - 200)));
        assistantEvidenceModel_->clear();
        return;
    }
    writeChatToModel();
    assistantEvidenceModel_->clear();
    if (doc) {
        for (auto it = doc->chatHistory_.rbegin(); it != doc->chatHistory_.rend(); ++it) {
            if (it->value(QStringLiteral("role")).toString() == QStringLiteral("assistant")) {
                QList<QVariantMap> rows;
                const QVariantMap titles = it->value(QStringLiteral("evidenceTitles")).toMap();
                for (const QVariant &id : it->value(QStringLiteral("evidenceValid")).toStringList())
                    rows.append(QVariantMap{{QStringLiteral("id"), id.toString()},
                                            {QStringLiteral("title"), titles.value(id.toString(), id.toString())},
                                            {QStringLiteral("valid"), true},
                                            {QStringLiteral("kind"), QString()},
                                            {QStringLiteral("confidence"), QString()},
                                            {QStringLiteral("preview"), trApp("Restored from saved conversation history; prepare the context again to rebuild the bounded evidence preview.")}});
                for (const QVariant &id : it->value(QStringLiteral("evidenceInvalid")).toStringList())
                    rows.append(QVariantMap{{QStringLiteral("id"), id.toString()},
                                            {QStringLiteral("title"), trApp("Citation not present in the supplied context")},
                                            {QStringLiteral("valid"), false},
                                            {QStringLiteral("kind"), QStringLiteral("invalid_citation")},
                                            {QStringLiteral("confidence"), QStringLiteral("unverified")},
                                            {QStringLiteral("preview"), QString()}});
                assistantEvidenceModel_->setRecords(rows);
                break;
            }
        }
    }
}

void AppController::writeChatToModel()
{
    QList<QVariantMap> rows;
    if (ImageDocument *doc = activeDocument())
        rows = doc->chatHistory_;
    assistantModel_->setRecords(rows);
}

void AppController::appendAssistantMessage(const QString &role, const QString &text, const QString &model, const QString &evidenceJson,
                                           const QString &invalidJson, const QString &status)
{
    Q_UNUSED(evidenceJson);
    Q_UNUSED(invalidJson);
    ImageDocument *doc = activeDocument();
    QVariantMap rec;
    rec.insert(QStringLiteral("role"), role);
    rec.insert(QStringLiteral("text"), text);
    rec.insert(QStringLiteral("model"), model);
    rec.insert(QStringLiteral("status"), status);
    rec.insert(QStringLiteral("error"), QString());
    rec.insert(QStringLiteral("evidenceValid"), QStringList());
    rec.insert(QStringLiteral("evidenceInvalid"), QStringList());
    rec.insert(QStringLiteral("durationText"), QString());
    rec.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    if (doc) {
        doc->chatHistory_.append(rec);
    } else {
        labChatHistory_.append(rec);
        while (labChatHistory_.size() > 200)
            labChatHistory_.removeFirst();
    }
    assistantModel_->appendRecord(rec);
    if (doc && aiSaveToProject_) {
        if (ProjectStore *docStore = storeForDocument(doc)) {
            QString err;
            if (!docStore->addAiMessage(doc->sha256_, role, text, model, &err))
                showMessage(QStringLiteral("warning"), err);
        }
    }
}

void AppController::sendAssistantMessage(const QString &text)
{
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("A local AI request is already in progress."));
        return;
    }
    ImageDocument *doc = activeDocument();
    const bool labContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("laboratory") || currentPage_ == QStringLiteral("laboratory");
    const bool investigationContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("investigation") || currentPage_ == QStringLiteral("investigation");
    const bool binaryContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("binary") || currentPage_ == QStringLiteral("binary");
    const bool noDocContext = labContext || investigationContext || binaryContext;
    const QString question = text.trimmed();
    if (!doc && !noDocContext) {
        aiLastError_ = trApp("No firmware image is open.");
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    if (question.isEmpty()) {
        aiLastError_ = trApp("Enter a question for the local assistant.");
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    if (!hasPendingBundle_) {
        // Build a bounded firmware-summary or laboratory context on demand.
        QString title, error;
        QList<AiContextSection> sections;
        if (binaryContext && !doc)
            sections = buildBinaryResearchAssistantSections(title, error);
        else if (doc)
            sections = buildAssistantSections(QStringLiteral("summary"), title, error);
        else if (investigationContext)
            sections = buildInvestigationAssistantSections(title, error);
        else
            sections = buildLaboratoryAssistantSections(QStringLiteral("laboratory"), title, error);
        if (!error.isEmpty()) {
            aiLastError_ = error;
            updateAssistantStatus();
            emit assistantChanged();
            return;
        }
        const QString artifactLabel = doc ? doc->name_ : (binaryContext ? trApp("Binary research evidence") : (investigationContext ? trApp("Investigation case evidence") : trApp("Laboratory observations")));
        const QString artifactSha = doc ? doc->sha256_ : (binaryContext ? QString() : (investigationContext ? investigationArtifactSha_ : labAssistantSha_));
        pendingCandidateSections_ = sections;
        pendingBundle_ = buildAssistantContext(title, artifactLabel, artifactSha, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), doc ? QStringLiteral("summary")
                                                                     : (binaryContext ? QStringLiteral("binary")
                                                                                      : (investigationContext ? QStringLiteral("investigation")
                                                                                                              : QStringLiteral("laboratory"))));
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), artifactLabel);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), artifactSha);
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
        assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
        assistantContextInfo_.insert(QStringLiteral("error"), QString());
    }
    // Deterministic bounded evidence retrieval runs against the prepared candidate sections
    // using the actual question before the bundle is serialized for generation.
    if (!pendingCandidateSections_.isEmpty() && question.size() >= 2) {
        const AiRetrievalResult retrieved = retrieveEvidenceForQuestion(question, pendingCandidateSections_, 16);
        if (!retrieved.sections.isEmpty()) {
            const QString scopeKey = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString();
            const bool isInvestigation = scopeKey == QStringLiteral("investigation");
            pendingBundle_ = buildAssistantContext(scopeKey.isEmpty() ? QStringLiteral("selected") : scopeKey,
                                                   doc ? doc->name_ : (isInvestigation ? trApp("Investigation case evidence") : trApp("Laboratory observations")),
                                                   doc ? doc->sha256_ : (isInvestigation ? investigationArtifactSha_ : labAssistantSha_), retrieved.sections, aiContextBudget_);
            hasPendingBundle_ = true;
            assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
            assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
            assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
            assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
            assistantContextInfo_.insert(QStringLiteral("evidenceIds"), pendingBundle_.includedIds);
        }
    }
    AiSettings settings = currentAiSettings();
    QString error;
    if (!validateAiSettings(settings, &error) || settings.model.trimmed().isEmpty()) {
        if (settings.model.trimmed().isEmpty())
            error = trApp("Select or enter a local model before sending a request.");
        aiLastError_ = error;
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    const bool romanian = language_ == QStringLiteral("ro");
    const QString userMessage = buildAssistantUserMessage(question, pendingBundle_, romanian);
    AiRequest request;
    request.model = settings.model;
    request.maxTokens = settings.maxTokens;
    request.temperature = settings.temperature;
    request.stream = settings.streaming;
    request.messages.append({QStringLiteral("system"), buildAssistantSystemPrompt(romanian)});
    // Include a short bounded slice of the conversation history for continuity.
    const QList<QVariantMap> &historyRef = doc ? doc->chatHistory_ : labChatHistory_;
    const int historyCount = std::min<int>(6, static_cast<int>(historyRef.size()));
    for (int i = static_cast<int>(historyRef.size()) - historyCount; i < static_cast<int>(historyRef.size()); ++i) {
        const QVariantMap &h = historyRef[i];
        const QString role = h.value(QStringLiteral("role")).toString();
        if ((role == QStringLiteral("user") || role == QStringLiteral("assistant")) && h.value(QStringLiteral("status")).toString() == QStringLiteral("done"))
            request.messages.append({role, h.value(QStringLiteral("text")).toString().left(8000)});
    }
    request.messages.append({QStringLiteral("user"), userMessage});

    aiLastError_.clear();
    aiLastStats_.clear();
    emit aiBusyChanged();
    emit assistantChanged();
    appendAssistantMessage(QStringLiteral("user"), question, settings.model);
    QVariantMap placeholder;
    placeholder.insert(QStringLiteral("role"), QStringLiteral("assistant"));
    placeholder.insert(QStringLiteral("text"), QString());
    placeholder.insert(QStringLiteral("model"), settings.model);
    placeholder.insert(QStringLiteral("status"), QStringLiteral("streaming"));
    placeholder.insert(QStringLiteral("error"), QString());
    placeholder.insert(QStringLiteral("evidenceValid"), QStringList());
    placeholder.insert(QStringLiteral("evidenceInvalid"), QStringList());
    placeholder.insert(QStringLiteral("durationText"), QString());
    placeholder.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    if (doc) {
        doc->chatHistory_.append(placeholder);
        streamingRow_ = doc->chatHistory_.size() - 1;
    } else {
        labChatHistory_.append(placeholder);
        streamingRow_ = labChatHistory_.size() - 1;
    }
    assistantModel_->appendRecord(placeholder);
    aiBusy_ = true;
    saveSetting(QStringLiteral("ai/model"), settings.model);
    updateAssistantStatus();
    emit aiBusyChanged();
    emit assistantChanged();
    updateInspector();
    aiClient_->send(settings, request);
}

void AppController::cancelAiRequest()
{
    if (!aiBusy_)
        return;
    aiClient_->cancel();
}

void AppController::clearAssistantConversation()
{
    if (aiBusy_) {
        showMessage(QStringLiteral("warning"), trApp("Cancel the active local AI request before clearing the conversation."));
        return;
    }
    ImageDocument *doc = activeDocument();
    if (!doc) {
        labChatHistory_.clear();
        assistantModel_->clear();
        assistantEvidenceModel_->clear();
        aiLastError_.clear();
        aiLastStats_.clear();
        updateAssistantStatus();
        emit assistantChanged();
        updateInspector();
        showMessage(QStringLiteral("info"), trApp("Cleared the laboratory assistant conversation."));
        return;
    }
    doc->chatHistory_.clear();
    writeChatToModel();
    assistantEvidenceModel_->clear();
    if (aiSaveToProject_) {
        if (ProjectStore *docStore = storeForDocument(doc)) {
            QString err;
            if (!docStore->clearAiMessages(doc->sha256_, &err))
                showMessage(QStringLiteral("warning"), err);
        }
    }
    aiLastError_.clear();
    aiLastStats_.clear();
    updateAssistantStatus();
    emit assistantChanged();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Cleared the assistant conversation for the active image."));
}

void AppController::navigateToEvidence(const QString &id)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const bool nodeEvidence = id.startsWith(QStringLiteral("node:")) || id.startsWith(QStringLiteral("module:"));
    if (nodeEvidence) {
        const QString key = id.mid(id.startsWith(QStringLiteral("node:")) ? 5 : 7);
        const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
        if (nodeId >= 0) {
            doc->treeModel_->selectStableKey(key);
            setCurrentPage(QStringLiteral("explorer"));
            selectTreeNode(nodeId);
        } else {
            showMessage(QStringLiteral("warning"), trApp("Evidence node is no longer present in the current image tree."));
        }
    } else if (id == QStringLiteral("hex:selection")) {
        setCurrentPage(QStringLiteral("hex"));
    } else if (id.startsWith(QStringLiteral("acpi:"))) {
        const int row = id.mid(5).toInt();
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(row);
    } else if (id.startsWith(QStringLiteral("executable:"))) {
        const int row = id.mid(11).toInt();
        setCurrentPage(QStringLiteral("executables"));
        selectExecutableRow(row);
    } else if (id.startsWith(QStringLiteral("finding:"))) {
        const QString fid = id.mid(8);
        for (int i = 0; i < static_cast<int>(doc->findings_.size()); ++i) {
            if (doc->findings_[static_cast<size_t>(i)].id == fid) {
                setCurrentPage(QStringLiteral("security"));
                selectFindingRow(i);
                break;
            }
        }
    } else if (id == QStringLiteral("findings:all")) {
        setCurrentPage(QStringLiteral("security"));
    } else if (id == QStringLiteral("disasm:range")) {
        setCurrentPage(QStringLiteral("disassembly"));
    } else if (id.startsWith(QStringLiteral("ghidra:function:"))) {
        const QString needle = id.mid(int(std::strlen("ghidra:function:")));
        for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
            const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
            for (int row = 0; row < static_cast<int>(analysis.functions.size()); ++row) {
                if (analysis.functions[static_cast<size_t>(row)].name == needle) {
                    doc->selectGhidraAnalysis(ai);
                    doc->selectGhidraFunction(row);
                    setCurrentPage(QStringLiteral("ghidra"));
                    updateInspector();
                    return;
                }
            }
        }
        setCurrentPage(QStringLiteral("ghidra"));
        showMessage(QStringLiteral("info"), trApp("The referenced Ghidra function is not present in the currently imported analyses."));
    } else if (id == QStringLiteral("comparison:raw") || id == QStringLiteral("comparison:structural")) {
        setCurrentPage(QStringLiteral("compare"));
    } else if (id.startsWith(QStringLiteral("graph:"))) {
        setCurrentPage(QStringLiteral("graph"));
        selectGraphNode(id.mid(6));
    } else if (id == QStringLiteral("image:summary") || id == QStringLiteral("summary")) {
        setCurrentPage(QStringLiteral("overview"));
    } else if (id.startsWith(QStringLiteral("string:")) || id.startsWith(QStringLiteral("signature:"))) {
        if (id.startsWith(QStringLiteral("string:"))) {
            for (int row = 0; row < doc->stringsModel_->count(); ++row) {
                if (doc->stringsModel_->recordAt(row).value(QStringLiteral("offset")).toString() == id.mid(7)) {
                    setCurrentPage(QStringLiteral("strings"));
                    selectStringRow(row);
                    return;
                }
            }
            setCurrentPage(QStringLiteral("strings"));
        } else {
            for (int row = 0; row < doc->signaturesModel_->count(); ++row) {
                if (doc->signaturesModel_->recordAt(row).value(QStringLiteral("offset")).toString() == id.mid(10)) {
                    setCurrentPage(QStringLiteral("security"));
                    selectedSignatureIndex_ = row;
                    updateInspector();
                    return;
                }
            }
            setCurrentPage(QStringLiteral("security"));
        }
    } else {
        showMessage(QStringLiteral("info"), trApp("No direct navigation target is registered for evidence '%1'.").arg(id));
    }
}

} // namespace fs
