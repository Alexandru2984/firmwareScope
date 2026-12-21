#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentStore.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>

namespace fs {

struct DevelopmentBuildMatrixItem {
    QString id;
    QString architecture;
    QString backend;
    QString profileId;
    QString toolchainId;
    QString sourceRevision;
    QString state; // planned | unsupported | unavailable | ready | running | completed | failed | cancelled | timed_out
    QString reason;
    QString buildId;
    QString artifactId;
    QString artifactSha256;
    bool cacheHit = false;
    QString cacheSourceBuildId;
    qint64 durationMs = 0;
    QString error;
    QJsonObject details;
    QJsonArray diagnostics;
};

struct DevelopmentBuildMatrix {
    QString schema = QStringLiteral("firmwarescope.dev.build-matrix.v1");
    int formatVersion = 1;
    QString id;
    QString name;
    QString projectId;
    QString sourceRevision;
    QString state; // planned | completed | completed_with_unavailable | partial | failed | cancelled | timed_out
    bool allowCache = false;
    int maxConcurrency = 1;
    QString createdAt;
    QString updatedAt;
    QVector<DevelopmentBuildMatrixItem> items;
    QJsonObject summary;
};

struct DevelopmentValidationMatrixItem {
    QString id;
    QString buildId;
    QString architecture;
    QString platformId;
    QString validationProfileId;
    QString state; // planned | unsupported | unavailable | ready | running | completed | failed | cancelled | timed_out
    QString validationState;
    QString validationId;
    QString reason;
    QString error;
    qint64 durationMs = 0;
    QJsonObject details;
};

struct DevelopmentValidationMatrix {
    QString schema = QStringLiteral("firmwarescope.dev.validation-matrix.v1");
    int formatVersion = 1;
    QString id;
    QString name;
    QString projectId;
    QString buildMatrixId;
    QString state;
    int maxConcurrency = 1;
    QString createdAt;
    QString updatedAt;
    QVector<DevelopmentValidationMatrixItem> items;
    QJsonObject summary;
};

[[nodiscard]] QJsonObject developmentBuildMatrixItemToJson(const DevelopmentBuildMatrixItem &item);
[[nodiscard]] DevelopmentBuildMatrixItem developmentBuildMatrixItemFromJson(const QJsonObject &o);
[[nodiscard]] QJsonObject developmentBuildMatrixToJson(const DevelopmentBuildMatrix &matrix);
[[nodiscard]] DevelopmentBuildMatrix developmentBuildMatrixFromJson(const QJsonObject &o);
[[nodiscard]] QJsonObject developmentValidationMatrixItemToJson(const DevelopmentValidationMatrixItem &item);
[[nodiscard]] DevelopmentValidationMatrixItem developmentValidationMatrixItemFromJson(const QJsonObject &o);
[[nodiscard]] QJsonObject developmentValidationMatrixToJson(const DevelopmentValidationMatrix &matrix);
[[nodiscard]] DevelopmentValidationMatrix developmentValidationMatrixFromJson(const QJsonObject &o);

/// Plans and persists a bounded architecture-qualified build matrix. Each requested item is
/// independently classified ready/unsupported/unavailable from trusted toolchain and architecture
/// capabilities; unavailable combinations are never marked as planned successes. Request items
/// are objects {id?, architecture, backend, profileId}. Never executes a build.
[[nodiscard]] DevelopmentBuildMatrix planDevelopmentBuildMatrix(
    const QString &workspaceDir, const QString &name, const QVector<QJsonObject> &requestedItems,
    const QString &sourceRevision = {}, int maxConcurrency = 1, bool allowCache = false,
    const CancellationToken &token = {}, QString *error = nullptr);

[[nodiscard]] bool loadDevelopmentBuildMatrix(const DevelopmentStore &store, const QString &matrixId,
                                              DevelopmentBuildMatrix &out, QString *error = nullptr);

/// Executes ready items with bounded concurrency (1..4), per-item progress/cancellation and
/// failure isolation. Optional safe cache reuse requires matching project/source/architecture/
/// backend/profile/toolchain identity and revalidated artifact hash; cache hits are labelled.
[[nodiscard]] DevelopmentBuildMatrix runDevelopmentBuildMatrix(
    const QString &workspaceDir, const QString &matrixId, bool allowCache = false, int maxConcurrency = 1,
    const CancellationToken &token = {}, const std::function<void(const QString &, int)> &progress = {},
    QString *error = nullptr);

/// Plans and persists a validation matrix over completed registered builds and compatible
/// trusted virtual platforms/validation profiles. Never executes virtual machines during plan.
[[nodiscard]] DevelopmentValidationMatrix planDevelopmentValidationMatrix(
    const QString &workspaceDir, const QString &name, const QVector<QJsonObject> &requestedItems,
    const QString &buildMatrixId = {}, int maxConcurrency = 1, const CancellationToken &token = {},
    QString *error = nullptr);

[[nodiscard]] bool loadDevelopmentValidationMatrix(const DevelopmentStore &store, const QString &matrixId,
                                                   DevelopmentValidationMatrix &out, QString *error = nullptr);

[[nodiscard]] DevelopmentValidationMatrix runDevelopmentValidationMatrix(
    const QString &workspaceDir, const QString &matrixId, int maxConcurrency = 1,
    const CancellationToken &token = {}, const std::function<void(const QString &, int)> &progress = {},
    QString *error = nullptr);

/// Cross-architecture / cross-profile comparison over recorded matrix artifacts and validation
/// observations. Explicitly static metadata and observed markers only; no semantic equivalence claim.
[[nodiscard]] QJsonObject compareDevelopmentBuildMatrix(const DevelopmentStore &store,
                                                        const DevelopmentBuildMatrix &matrix, QString *error = nullptr);
[[nodiscard]] QJsonObject compareDevelopmentValidationMatrix(const DevelopmentStore &store,
                                                             const DevelopmentValidationMatrix &matrix,
                                                             QString *error = nullptr);
[[nodiscard]] QString renderDevelopmentBuildMatrixMarkdown(const DevelopmentBuildMatrix &matrix);
[[nodiscard]] QString renderDevelopmentValidationMatrixMarkdown(const DevelopmentValidationMatrix &matrix);
[[nodiscard]] QString renderDevelopmentMatrixComparisonMarkdown(const QJsonObject &comparison);

} // namespace fs
