#pragma once

#include "ai/Ai.h"

#include <QJsonObject>
#include <QList>
#include <QString>

namespace fs {

/// Snapshot of bounded, metadata-only Development Studio state for evidence-grounded local AI
/// explanation. Source buffer text is untrusted data; no firmware/source is executed.
struct DevelopmentAssistantInput {
    QJsonObject workspaceInspection; // source inspection JSON (or empty when no workspace open)
    QString sourcePath;
    QString sourceText; // bounded excerpt/content of selected editor buffer
    QString sourceSha256;
    QString sourceLanguage;
    bool sourceModified = false;
    bool sourceReadOnly = false;
    QJsonObject selectedBuildManifest; // recorded build manifest JSON
    QJsonObject selectedArtifactInspection; // artifact-inspection report JSON
    QJsonObject selectedValidationResult; // validation-result JSON
    QJsonObject comparisonResult; // build or validation comparison JSON
    QJsonObject architectureCatalog; // firmwarescope.dev.architecture-catalog.v1
    QJsonObject buildMatrix; // firmwarescope.dev.build-matrix.v1
    QJsonObject validationMatrix; // firmwarescope.dev.validation-matrix.v1
};

[[nodiscard]] QList<AiContextSection> buildDevelopmentAssistantSections(const DevelopmentAssistantInput &input,
                                                                        QString &scopeTitle, QString &error);

} // namespace fs
