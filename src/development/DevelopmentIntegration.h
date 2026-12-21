#pragma once

#include "development/DevelopmentStore.h"
#include "development/DevelopmentWorkspace.h"
#include "development/DevelopmentTypes.h"
#include "development/DevelopmentInspection.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>

namespace fs {

/// Adds metadata-only development records to the existing bounded research corpus (additive lab_records
/// kinds; no corpus schema bump, no source trees and no duplicate executable payloads copied).
[[nodiscard]] bool indexDevelopmentWorkspaceInCorpus(CorpusIndex &corpus, const DevelopmentWorkspaceContext &context,
                                                     QString *error = nullptr);
[[nodiscard]] bool indexDevelopmentBuildInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &buildId,
                                                 QString *error = nullptr);
[[nodiscard]] bool indexDevelopmentValidationInCorpus(CorpusIndex &corpus, DevelopmentStore &store,
                                                      const QString &validationId, QString *error = nullptr);
[[nodiscard]] bool indexDevelopmentComparisonInCorpus(CorpusIndex &corpus, DevelopmentStore &store,
                                                      const QString &comparisonId, QString *error = nullptr);
[[nodiscard]] bool indexDevelopmentBuildMatrixInCorpus(CorpusIndex &corpus, DevelopmentStore &store,
                                                       const QString &matrixId, QString *error = nullptr);
[[nodiscard]] bool indexDevelopmentValidationMatrixInCorpus(CorpusIndex &corpus, DevelopmentStore &store,
                                                            const QString &matrixId, QString *error = nullptr);

/// Computes and persists deterministic metadata-only build/validation comparison records.
[[nodiscard]] bool storeDevelopmentBuildComparison(DevelopmentStore &store, const QString &leftBuildId,
                                                   const QString &rightBuildId, QJsonObject *resultOut = nullptr,
                                                   QString *error = nullptr);
[[nodiscard]] bool storeDevelopmentValidationComparison(DevelopmentStore &store, const QString &leftValidationId,
                                                        const QString &rightValidationId, QJsonObject *resultOut = nullptr,
                                                        QString *error = nullptr);

/// Builds the metadata-only static artifact inspection report bound to a recorded development build.
[[nodiscard]] bool buildDevelopmentArtifactInspection(const QString &workspaceRoot, const DevelopmentStore &store,
                                                      const QString &buildId, const QString &artifactId,
                                                      QJsonObject &reportOut, bool *currentHashMatches = nullptr,
                                                      QString *error = nullptr);

/// Structured metadata-only report for development workspace, builds, validations and comparisons.
[[nodiscard]] QJsonObject buildDevelopmentWorkspaceReport(DevelopmentStore &store, const DevelopmentProjectManifest &manifest,
                                                          const DevelopmentSourceInspection &inspection, QString *error = nullptr);
[[nodiscard]] QString renderDevelopmentWorkspaceReportMarkdown(const QJsonObject &report);

} // namespace fs
