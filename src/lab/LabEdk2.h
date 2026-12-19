#pragma once

#include "core/Cancellation.h"
#include "lab/LabTooling.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>

namespace fs {

/// Build a deterministic FAT16 UEFI ESP image in memory containing an owner-authored lab
/// application as \EFI\BOOT\BOOTX64.EFI, or a trusted shell + \EFI\LAB\LABAPP.EFI + a fixed
/// startup script for constrained shell scenarios. All names use FAT 8.3. No host filesystem
/// sharing or vvfat mapping is used.
[[nodiscard]] bool buildLabEspImage(const QByteArray &applicationBytes, const QString &applicationId,
                                    const QByteArray &shellBytes, const QString &shellScenario,
                                    QByteArray *outImage, QString *error = nullptr);

struct LabBuildArtifact {
    QString id;
    QString kind; // lab_app | ovmf_code | ovmf_vars | shell | build_manifest
    QString path;
    QString sha256;
    qint64 size = 0;
    QString provenance;
    QString variant;
    QJsonObject metadata;
};

struct LabBuildResult {
    bool ok = false;
    QString schema = QStringLiteral("firmwarescope.lab.build-manifest.v1");
    QString buildId;
    QString kind; // lab_app | ovmf_edk2
    QString variant; // reference | instrumented
    QString profile; // debug | release (for OVMF)
    QString state; // completed | failed | cancelled
    QString error;
    QString workspaceDir;
    QString buildDir;
    QString manifestPath;
    QString logPath;
    QString logExcerpt;
    QString startedAt;
    QString finishedAt;
    qint64 durationMs = 0;
    QString repository;
    QString sourceCommit;
    QString sourceTreeState;
    bool sourceDirty = false;
    QString sourceDigest;
    QString toolchainDescription;
    QString outputPath;
    QString outputSha256;
    QString instrumentationDescription;
    QVector<LabBuildArtifact> artifacts;
    QJsonObject manifest;
    QStringList warnings;
    QStringList limitations;
};

[[nodiscard]] QJsonObject labBuildResultToJson(const LabBuildResult &result);

/// Build the repository's owner-authored UEFI laboratory applications (reference and optional
/// source-level instrumented observer variant) into an explicit workspace build directory using
/// the discovered freestanding x86_64 UEFI compiler/linker. No firmware bytes are embedded in the
/// repository; source bytes come from bundled laboratory resources and their hashes are recorded.
[[nodiscard]] LabBuildResult buildLabUefiApplications(const QString &workspaceDir, const QString &variant,
                                                      const CancellationToken &token = {},
                                                      const std::function<void(const QString &, qint64)> &progress = {});

struct LabEdk2BuildOptions {
    QString profile = QStringLiteral("debug"); // debug | release
    QString architecture = QStringLiteral("X64");
    QString toolchain = QStringLiteral("GCCNOLTO");
    int jobs = 4;
    int timeoutMs = 1200000;
    bool buildShell = false;
    bool includeNetwork = false;
};

/// Run an EDK II OVMF build from a registered local source tree with validated structured
/// arguments. Requires existing BaseTools binaries in the registered source tree; never builds
/// or downloads BaseTools into unrelated locations. Outputs are copied into the workspace build
/// directory with hashes and a manifest.
[[nodiscard]] LabBuildResult runLabEdk2OvmfBuild(const QString &workspaceDir, const LabEdk2SourceInfo &source,
                                                 const LabEdk2BuildOptions &options = {},
                                                 const CancellationToken &token = {},
                                                 const std::function<void(const QString &, qint64)> &progress = {});

struct LabBuildComparison {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.lab.build-comparison.v1");
    QString leftBuildId;
    QString rightBuildId;
    QString sourceSame;
    QString toolchainSame;
    QString profileSame;
    bool allArtifactHashesEqual = false;
    QStringList artifactsSame;
    QStringList artifactsDifferent;
    QStringList differences;
    QString conclusion;
    QString limitation;
    QJsonObject toJson() const;
};
[[nodiscard]] LabBuildComparison compareLabBuildResults(const LabBuildResult &left, const LabBuildResult &right);
[[nodiscard]] bool loadLabBuildManifestFile(const QString &path, LabBuildResult &result, QString *error = nullptr);

/// Verify that a local firmware/application artifact is backed by a workspace-owned build
/// manifest with matching canonical path, SHA-256 and artifact kind. Imported profiles cannot
/// authorize arbitrary executables without this recorded provenance.
[[nodiscard]] bool labWorkspaceArtifactTrusted(const QString &workspaceDir, const QString &artifactPath,
                                               const QString &sha256, const QString &expectedKind,
                                               QString *error = nullptr);

/// Search built artifacts in a workspace manifest for a given kind/variant.
[[nodiscard]] bool findWorkspaceLabArtifact(const QString &workspaceDir, const QString &kind, const QString &variant,
                                            LabBuildArtifact &artifact, QString *error = nullptr);

} // namespace fs
