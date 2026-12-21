#pragma once

#include "core/Hash.h"
#include "intelligence/FirmwareComparison.h"
#include "intelligence/SecurityAnalysis.h"
#include "intelligence/IntelligenceTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kIntelligenceScratchOwner = "firmwarescope-intelligence-1";

/// Default project-local disk-backed workspace for intelligence persistence and snapshots.
[[nodiscard]] QString defaultIntelligenceWorkspace();
[[nodiscard]] QString intelligenceStorePath(const QString &workspaceDir);

struct FirmwareIntelligenceServiceOptions {
    QString workspaceDir; // empty = defaultIntelligenceWorkspace()
    FirmwareScanConfig scan;
    SecurityAuditOptions security;
};

[[nodiscard]] FirmwareIntelligenceServiceOptions defaultIntelligenceServiceOptions();

/// Analyze one firmware image through the bounded read-only ingestion/intelligence pipeline with
/// content-addressed persistence/cache. Online progress is reported as 0..100. On cancellation the
/// returned result has ok=false, cancelled=true and error "__fs_cancelled__", and temporary files
/// are cleaned before returning.
[[nodiscard]] FirmwareAnalysisResult analyzeFirmwareIntelligence(const QString &imagePath,
                                                                 const FirmwareIntelligenceServiceOptions &options,
                                                                 const CancellationToken &token,
                                                                 const ProgressFn &progress = {});

[[nodiscard]] QVector<QJsonObject> listIntelligenceHistory(const QString &workspaceDir, QString *error = nullptr);
[[nodiscard]] bool loadIntelligenceAnalysis(const QString &workspaceDir, const QString &cacheKey,
                                            FirmwareAnalysisResult *out, QString *error = nullptr);
[[nodiscard]] bool loadIntelligenceAnalysisBySha(const QString &workspaceDir, const QString &sha256,
                                                 FirmwareAnalysisResult *out, QString *error = nullptr);

struct FirmwareComparisonRunResult {
    bool ok = false;
    bool cancelled = false;
    QString error;
    QString comparisonId;
    FirmwareAnalysisResult baseline;
    FirmwareAnalysisResult target;
    FirmwareComparisonResult comparison;
};

/// Analyze (or reuse cached analyses of) two firmware images and compare their deterministic
/// snapshots. Persists the comparison in the intelligence workspace when successful.
[[nodiscard]] FirmwareComparisonRunResult compareFirmwareIntelligence(const QString &baselinePath, const QString &targetPath,
                                                                      const FirmwareIntelligenceServiceOptions &options,
                                                                      const CancellationToken &token,
                                                                      const ProgressFn &progress = {});

[[nodiscard]] QVector<QJsonObject> listIntelligenceComparisons(const QString &workspaceDir, QString *error = nullptr);
[[nodiscard]] bool loadIntelligenceComparison(const QString &workspaceDir, const QString &id,
                                              FirmwareComparisonResult *out, QString *error = nullptr);

/// Compare two already-loaded analysis results (e.g. selected history entries) in memory.
[[nodiscard]] FirmwareComparisonResult compareFirmwareIntelligenceResults(const FirmwareAnalysisResult &baseline,
                                                                          const FirmwareAnalysisResult &target,
                                                                          const FirmwareComparisonOptions &options = {},
                                                                          const CancellationToken &token = {});

struct FirmwarePreviewResult {
    bool ok = false;
    QString error;
    QString summary;
    QString content;
    bool isText = false;
    bool truncated = false;
};

/// Safely re-open a source image, verify its SHA-256 and produce a bounded text/hex preview of one
/// embedded node. Never executes or extracts content to disk; preview data is returned in memory only.
[[nodiscard]] FirmwarePreviewResult previewIntelligenceArtifact(const QString &imagePath, const QString &expectedSha256,
                                                                int nodeIndex, int maxBytes, const QString &workspaceDir,
                                                                const CancellationToken &token = {});

} // namespace fs
