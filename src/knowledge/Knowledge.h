#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "analysis/Analysis.h"
#include "component/ComponentInventory.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "projects/ProjectStore.h"

#include <QString>
#include <QStringList>
#include <QVector>

#include <vector>

namespace fs {

struct KnowledgeBuildInput {
    QString imageSha;
    QString imageLabel;
    const FirmwareImage *image = nullptr;
    const std::vector<ExecutableInfo> *executables = nullptr;
    const std::vector<Finding> *findings = nullptr;
    const StringScanResult *strings = nullptr;
    const std::vector<GhidraAnalysisResult> *ghidraAnalyses = nullptr;
    const AcpiScanResult *acpi = nullptr;
    const AmlAnalysisResult *aml = nullptr;
    const ComponentInventoryResult *components = nullptr;
    const EmbeddedImageResult *embedded = nullptr;
    const EmbeddedAnalysisResult *embeddedAnalysis = nullptr;
};

struct KnowledgeBuildResult {
    bool ok = false;
    QString error;
    bool truncated = false;
    QStringList warnings;
    int nodeEntities = 0;
    int stringEntities = 0;
    int findingEntities = 0;
    int analysisEntities = 0;
    QVector<ProjectKnowledgeEntity> entities;
};

/// Build bounded, binary-free metadata entities from a parsed image and optional analyses.
/// Every entity carries an evidence navigation target where a stable byte/function location exists.
[[nodiscard]] KnowledgeBuildResult buildKnowledgeEntities(const KnowledgeBuildInput &input, int maxEntities = 6000);

/// Upsert knowledge entities in bounded SQLite transactions. ProjectStore must be used on its owner thread.
bool storeKnowledgeEntities(ProjectStore &store, const QVector<ProjectKnowledgeEntity> &entities,
                            QString *error = nullptr);

/// True when the persistent schema supports the unified knowledge tables.
[[nodiscard]] bool projectSupportsKnowledge(const ProjectStore &store) noexcept;

} // namespace fs
