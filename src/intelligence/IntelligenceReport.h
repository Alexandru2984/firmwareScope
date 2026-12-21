#pragma once

#include "component/ComponentInventory.h"
#include "intelligence/IntelligenceTypes.h"

#include <QByteArray>
#include <QString>

namespace fs {

struct IntelligenceReportOptions {
    QString timestamp; // empty = SOURCE_DATE_EPOCH or current UTC (volatile execution metadata only)
    QString toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    int maxHtmlRows = 2000;
    bool includeArtifacts = true;
};

/// Deterministic analytical JSON report with volatile execution metadata separated.
[[nodiscard]] QByteArray renderFirmwareAnalysisReportJson(const FirmwareAnalysisResult &analysis,
                                                          const IntelligenceReportOptions &options = {},
                                                          QString *error = nullptr);

/// Self-contained escaped HTML report (no scripts, no external resources).
[[nodiscard]] QByteArray renderFirmwareAnalysisReportHtml(const FirmwareAnalysisResult &analysis,
                                                          const IntelligenceReportOptions &options = {},
                                                          QString *error = nullptr);

[[nodiscard]] QByteArray renderFirmwareComparisonReportJson(const FirmwareAnalysisResult &baseline,
                                                            const FirmwareAnalysisResult &target,
                                                            const FirmwareComparisonResult &comparison,
                                                            const IntelligenceReportOptions &options = {},
                                                            QString *error = nullptr);

[[nodiscard]] QByteArray renderFirmwareComparisonReportHtml(const FirmwareAnalysisResult &baseline,
                                                            const FirmwareAnalysisResult &target,
                                                            const FirmwareComparisonResult &comparison,
                                                            const IntelligenceReportOptions &options = {},
                                                            QString *error = nullptr);

/// Reconstruct a ComponentInventoryResult from a snapshot for SBOM export/interoperability.
[[nodiscard]] ComponentInventoryResult componentInventoryFromSnapshot(const FirmwareAnalysisSnapshot &snapshot);

/// Export and validate SPDX 2.3 or CycloneDX 1.5 SBOM from an analysis snapshot.
/// `format` is "spdx" or "cyclonedx". Never invents unknown versions.
[[nodiscard]] QByteArray buildFirmwareSbom(const FirmwareAnalysisSnapshot &snapshot, const QString &format,
                                           const SbomOptions &options = {}, QString *error = nullptr);

} // namespace fs
