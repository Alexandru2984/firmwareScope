#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>

namespace fs {

struct DevelopmentBuildProfile {
    QString schema = QStringLiteral("firmwarescope.dev.build-profile.v1");
    int formatVersion = 1;
    QString id;
    QString name;
    QString projectId;
    QString architecture = QStringLiteral("X64");
    QString backend = QStringLiteral("trusted_local_freestanding_uefi"); // trusted_local_freestanding_uefi | registered_edk2_tree
    QString toolchainId;
    QString target = QStringLiteral("DEBUG"); // DEBUG | RELEASE
    QString optimization = QStringLiteral("-O0"); // -O0 | -O1 | -O2 | -Os
    bool reproducibleTimestamp = true;
    bool includeDebugInfo = false;
    int jobs = 1;
    int timeoutMs = 120000;
    QString sourceRevision;
    QJsonObject compileDefines; // safe identifier -> safe token value
};

[[nodiscard]] QJsonObject developmentBuildProfileToJson(const DevelopmentBuildProfile &profile);
[[nodiscard]] DevelopmentBuildProfile developmentBuildProfileFromJson(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] bool validateDevelopmentBuildProfile(const DevelopmentBuildProfile &profile, QString *error = nullptr);
[[nodiscard]] QString developmentBuildProfileHash(const DevelopmentBuildProfile &profile);
[[nodiscard]] bool saveDevelopmentBuildProfile(DevelopmentStore &store, const DevelopmentBuildProfile &profile, bool allowReplace = false,
                                               QString *error = nullptr);

struct DevelopmentBuildResult {
    bool ok = false;
    QString state; // completed | failed | cancelled | timed_out
    QString error;
    QString buildId;
    QString profileId;
    QString workspaceDir;
    QString backend;
    QString sourceDigest;
    qint64 durationMs = 0;
    QString outputPath;
    QString outputSha256;
    QString manifestPath;
    QString logPath;
    DevelopmentBuildRecord record;
    DevelopmentBuildProfile profile;
    QVector<DevelopmentBuildArtifactRecord> artifacts;
    QVector<DescriptorDiagnostic> diagnostics;
    QJsonObject manifest;
    QJsonObject artifactAnalysis;
    QJsonObject sourceToArtifact;
    QJsonObject toolchainValidation;
    QStringList warnings;
    QStringList limitations;
};

/// Parse structured GCC-style compiler diagnostics and recognized linker error lines. Unrecognized
/// raw text is preserved only in the bounded build log and is not fabricated into diagnostics.
[[nodiscard]] QVector<DescriptorDiagnostic> parseDevelopmentCompilerDiagnostics(const QString &logText,
                                                                                const QString &buildId,
                                                                                const QString &workspaceRoot,
                                                                                int maxDiagnostics = 512);

/// Runs a controlled build for a registered, validated build profile in an explicitly authorized
/// workspace. Requires an explicitly registered trusted local toolchain whose paths/versions/hashes
/// still validate, stages a bounded source snapshot, invokes only allowlisted compiler/linker
/// argument vectors via posix_spawn, records diagnostics/artifacts/provenance/history and always
/// cleans temporary staging/processes. Never invokes a shell or arbitrary project script.
[[nodiscard]] DevelopmentBuildResult runDevelopmentBuild(
    const QString &workspaceDir, const QString &profileId, const CancellationToken &token = {},
    const std::function<void(const QString &, int)> &progress = {});

struct DevelopmentBuildCompareResult {
    bool ok = false;
    QString error;
    QJsonObject json;
};
[[nodiscard]] QJsonObject compareDevelopmentBuilds(const DevelopmentBuildRecord &left, const DevelopmentBuildRecord &right);

} // namespace fs
