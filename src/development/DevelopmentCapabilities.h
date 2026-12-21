#pragma once

#include "core/Cancellation.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kArchX64 = "X64";
inline constexpr const char *kArchIa32 = "IA32";
inline constexpr const char *kArchAArch64 = "AARCH64";
inline constexpr const char *kArchRiscV64 = "RISCV64";
inline constexpr const char *kBackendFreestanding = "trusted_local_freestanding_uefi";
inline constexpr const char *kBackendUpstreamEdk2 = "registered_edk2_tree";

/// Independent architecture capability record. Static format recognition, artifact validation,
/// compiler availability, build backend readiness, emulator/firmware availability and actual
/// recorded verification are deliberately separate; no field implies execution of unavailable code.
struct DevelopmentArchitectureCapability {
    QString architecture; // X64 | IA32 | AARCH64 | RISCV64
    QString displayName;
    int pointerBits = 64;
    QStringList executableFormats;
    QStringList staticAnalysisSupport;
    bool artifactValidationSupported = false;
    QString compilerId;
    QString compilerPath;
    QString compilerVersion;
    QString compilerSha256;
    bool compilerAvailable = false;
    QJsonObject buildBackendStates; // backend -> available | unavailable | unsupported_architecture | unverified
    QString emulatorId;
    QString emulatorPath;
    QString emulatorVersion;
    bool emulatorAvailable = false;
    QString firmwareStatus; // trusted_available | unavailable
    QStringList firmwarePaths;
    QString platformId;
    QString platformState; // available | unavailable | unsupported
    bool buildBackendAvailable = false;
    bool virtualPlatformAvailable = false;
    int recordedCompletedBuilds = 0;
    int recordedPassedValidations = 0;
    bool actualBuildVerified = false;
    bool actualRuntimeVerified = false;
    QString state; // definition: static_supported | build_available | static_only | unavailable
    QStringList missingPrerequisites;
    QStringList limitations;
    QJsonObject toJson() const;
};

struct DevelopmentVirtualPlatformCapability {
    QString id;
    QString name;
    QString architecture; // X64 | IA32 | AARCH64 | RISCV64
    QString emulatorId;
    QString emulatorPath;
    QString emulatorVersion;
    bool emulatorAvailable = false;
    QString machine;
    QString cpuModel;
    QString acceleration = QStringLiteral("tcg");
    int minMemoryMiB = 64;
    int maxMemoryMiB = 2048;
    int maxCpus = 4;
    QString firmwareRole;
    QString firmwareCodePath;
    QString firmwareCodeSha256;
    QString firmwareVarsPath;
    QString firmwareVarsSha256;
    bool trustedFirmwareAvailable = false;
    QStringList observationChannels;
    QStringList compatibleArtifactFormats;
    QStringList isolationCapabilities;
    QStringList missingPrerequisites;
    QString validationState; // available | unavailable | unsupported_architecture
    bool runnable = false;
    QStringList limitations;
    QJsonObject toJson() const;
};

struct DevelopmentArchitectureCatalog {
    bool ok = false;
    QString schema = QStringLiteral("firmwarescope.dev.architecture-catalog.v1");
    QString discoveredAt;
    QVector<DevelopmentArchitectureCapability> architectures;
    QVector<DevelopmentVirtualPlatformCapability> platforms;
    QJsonObject toJson() const;
};

/// Probes local toolchains/emulators/trusted firmware read-only with bounded version queries.
/// Optionally reads a workspace's development store only to count recorded completed builds and
/// passed validations (never marks capabilities verified merely because a tool exists).
[[nodiscard]] DevelopmentArchitectureCatalog inspectDevelopmentArchitectures(const QString &workspaceRoot = {},
                                                                             const CancellationToken &token = {});
[[nodiscard]] QVector<DevelopmentArchitectureCapability> developmentArchitectureCapabilities(
    const QString &workspaceRoot = {}, const CancellationToken &token = {});
[[nodiscard]] QVector<DevelopmentVirtualPlatformCapability> developmentVirtualPlatforms(
    const QString &workspaceRoot = {}, const CancellationToken &token = {});
[[nodiscard]] const DevelopmentVirtualPlatformCapability *findDevelopmentVirtualPlatform(
    const QVector<DevelopmentVirtualPlatformCapability> &platforms, const QString &id);
[[nodiscard]] bool isKnownDevelopmentArchitecture(const QString &architecture);
[[nodiscard]] QString normalizedDevelopmentArchitecture(const QString &architecture);
[[nodiscard]] QString developmentEdk2ArchitectureToken(const QString &architecture);
[[nodiscard]] bool developmentBackendSupportsArchitecture(const QString &backend, const QString &architecture,
                                                          QString *error = nullptr);

struct DevelopmentEdk2Readiness {
    bool sourceFound = false;
    bool sourceValid = false;
    QString sourcePath;
    bool baseToolsDirectoryPresent = false;
    bool baseToolsBuilt = false;
    QString wrapperPath;
    bool wrapperExecutable = false;
    bool toolsPresent = false;
    bool toolsExecutable = false;
    bool buildEnvironmentCompatible = false;
    bool projectConfigurationAvailable = false;
    bool verifiedBuild = false;
    QString state; // source_unavailable | invalid_source | partial_missing_required_tools | partial_basetools_not_built | ready_for_controlled_build | verified_build
    QStringList missingPrerequisites;
    QStringList issues;
    QStringList limitations;
    QJsonObject toJson() const;
};

[[nodiscard]] DevelopmentEdk2Readiness inspectDevelopmentEdk2Readiness(const QString &sourcePath,
                                                                       const CancellationToken &token = {});

} // namespace fs
