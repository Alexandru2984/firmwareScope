#pragma once

#include "ai/Ai.h"

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace fs {

/// Snapshot of currently loaded binary/dependency research results for grounded local-AI
/// explanation. All JSON is treated as untrusted metadata/data; no firmware payload is included.
struct BinaryResearchAssistantInput {
    QJsonObject binaryInfo; // exact match groups or bounded candidate search results
    QJsonObject functionCompareInfo; // static function correspondence
    QJsonObject dependencyInfo; // declared dependency research
    QJsonObject dependencyGraph; // bounded presentation graph
    QJsonObject dependencyImpactInfo; // bounded declared reverse impact
    QJsonObject sbomDiffInfo; // SBOM document/evolution comparison
    QJsonObject advisoryInfo; // offline advisory version-match indicators
    QJsonObject componentLineageInfo; // observed component lineage
    QString corpusLabel; // optional human-readable corpus/scope label
};

/// Builds bounded evidence sections with explicit provenance/confidence labels and limitation
/// boundaries. Empty inputs yield an explicit insufficient-evidence section rather than invented
/// content. Content remains untrusted data and is never executed or interpreted as instructions.
[[nodiscard]] QList<AiContextSection> buildBinaryResearchAssistantSections(const BinaryResearchAssistantInput &input,
                                                                           QString &scopeTitle, QString &error);

} // namespace fs
