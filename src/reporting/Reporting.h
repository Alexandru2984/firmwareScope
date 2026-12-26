#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "component/ComponentInventory.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"
#include "security/SecurityInventory.h"

#include <QByteArray>
#include <QString>

namespace fs {

struct SemanticComparisonResult;
struct EmbeddedResearchResult;
struct UpdateSummary;

enum class ReportFormat {
    Json,
    Csv,
    Html,
    Pdf,
    Text,
};

struct ReportOptions {
    uint32_t maxStrings = 2000;
    uint32_t maxNodes = 20000;
    uint32_t maxSignatures = 2000;
};

struct ReportInput {
    QString imageLabel;
    QString imagePath;
    QString sha256;
    const FirmwareImage *image = nullptr;
    const AcpiScanResult *acpi = nullptr;
    const std::vector<ExecutableInfo> *executables = nullptr;
    const EntropyResult *entropy = nullptr;
    const StringScanResult *strings = nullptr;
    const SignatureScanResult *signatures = nullptr;
    const StatisticsResult *statistics = nullptr;
    const std::vector<Finding> *findings = nullptr;
    const RawCompareResult *rawCompare = nullptr;
    const StructuralCompareResult *structuralCompare = nullptr;
    const AmlAnalysisResult *aml = nullptr;
    const SecurityInventoryResult *securityInventory = nullptr;
    const ComponentInventoryResult *components = nullptr;
    const SemanticComparisonResult *semanticComparison = nullptr;
    const EmbeddedResearchResult *embeddedResearch = nullptr;
    QString comparisonNameA;
    QString comparisonNameB;
    QString comparisonShaA;
    QString comparisonShaB;
};

[[nodiscard]] QString reportFormatKey(ReportFormat format);
[[nodiscard]] bool parseReportFormat(const QString &key, ReportFormat &out);

/// Render a structured report in the selected format. All content is escaped for its target format.
[[nodiscard]] QByteArray renderReport(const ReportInput &input, ReportFormat format, const ReportOptions &options = {},
                                      QString *error = nullptr);

/// Render a structural comparison export (JSON, CSV or HTML) with source identity metadata.
[[nodiscard]] QByteArray renderComparisonExport(const StructuralCompareResult &comparison, ReportFormat format,
                                                const QString &nameA, const QString &nameB, const QString &shaA,
                                                const QString &shaB, QString *error = nullptr,
                                                const SemanticComparisonResult *semantic = nullptr);

/// Render an advanced revision comparison (structural + strings + imported functions) as a
/// deterministic JSON or self-contained HTML report. Heuristics remain explicitly labeled.
[[nodiscard]] QByteArray renderRevisionComparisonExport(const RevisionComparisonResult &comparison, ReportFormat format,
                                                        const QString &nameA, const QString &nameB, const QString &shaA,
                                                        const QString &shaB, QString *error = nullptr);

/// Render a firmware update summary as plain text, JSON or a self-contained HTML report.
[[nodiscard]] QByteArray renderUpdateSummary(const UpdateSummary &summary, ReportFormat format, const QString &oldName,
                                             const QString &newName, const QString &oldSha, const QString &newSha,
                                             QString *error = nullptr);

/// Atomic report writer. When overwrite is false, an existing destination is never replaced.
bool writeReportFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error = nullptr);

/// Minimal helper exposed for testing CSV formula-injection protection.
[[nodiscard]] QString csvCell(const QString &value);

} // namespace fs
