#pragma once

#include "acpi/Aml.h"
#include "core/Cancellation.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct LabToolInfo {
    QString id;
    QString name;
    QString path;
    QString version;
    bool available = false;
    bool requiredFor = false;
    QString provenance;
    QString error;
};

struct LabQemuCapabilities {
    bool found = false;
    QString executable;
    QString version;
    QStringList accelerators;
    QStringList machines;
    QStringList cpus;
    QStringList devices;
    bool qmpSupported = false;
    bool sandboxSupported = false;
    QString sandboxArgument;
    bool kvmDevicePresent = false;
    bool softwareEmulationAvailable = false;
    QString error;
    QStringList warnings;
    QJsonObject toJson() const;
};

struct LabOvmfEntry {
    QString path;
    QString role; // code | vars | combined
    QString sha256;
    qint64 size = 0;
    QString trustClass; // trusted_system_ovmf | trusted_local_build | trusted_user_supplied | known_lab_fixture | unverified
    bool trusted = false;
    QString provenance;
    QString formatDetail;
    QStringList limitations;
};

struct LabOvmfCatalog {
    bool ok = false;
    QVector<LabOvmfEntry> entries;
    QStringList warnings;
    QJsonObject toJson() const;
};

struct LabEdk2SourceInfo {
    bool valid = false;
    QString path;
    QString repository;
    QString commit;
    QString submoduleState;
    bool dirty = false;
    QString sourceTreeState; // git_clean | git_dirty | non_git_tree | invalid
    QStringList packages;
    QString error;
    QString registeredAt;
    QJsonObject toJson() const;
};

struct LabToolchainInfo {
    QVector<LabToolInfo> tools;
    QString edk2SourcePath;
    LabEdk2SourceInfo edk2Source;
    bool mingwAppToolchainAvailable = false;
    bool edk2BuildToolchainAvailable = false;
    QJsonObject toJson() const;
};

/// Discover and verify QEMU using documented CLI introspection only (version/help listings).
/// Never installs QEMU, opens devices, probes KVM or executes guest code.
[[nodiscard]] LabQemuCapabilities discoverLabQemu(const QString &explicitPath = {},
                                                  const CancellationToken &token = {},
                                                  int timeoutMs = 8000);

/// Discover OVMF code/variable-template artifacts in standard locations and an optional directory.
/// Only known system OVMF paths are trusted by default; arbitrary files remain unverified unless
/// explicitly trusted through the structured arguments below.
[[nodiscard]] LabOvmfCatalog discoverLabOvmf(const QString &extraDirectory = {},
                                             const QString &explicitCode = {},
                                             const QString &explicitVars = {},
                                             bool trustExplicitUserFirmware = false,
                                             const QString &trustReason = {},
                                             const CancellationToken &token = {});
[[nodiscard]] bool validateLabOvmfCodeFile(const QString &path, LabOvmfEntry *out = nullptr, QString *error = nullptr);
[[nodiscard]] bool validateLabOvmfVarsFile(const QString &path, LabOvmfEntry *out = nullptr, QString *error = nullptr);

/// Discover local development/build tools. Existing static analysis works when any are absent.
[[nodiscard]] LabToolchainInfo discoverLabToolchain(const QString &edk2SourcePath = {},
                                                    const QString &iaslPath = {},
                                                    const CancellationToken &token = {});
[[nodiscard]] LabEdk2SourceInfo inspectLabEdk2Source(const QString &path, const CancellationToken &token = {});

/// Persist accepted EDK II source registrations in an explicit laboratory workspace.
[[nodiscard]] bool registerLabEdk2Source(const QString &workspaceDir, const QString &sourcePath,
                                         const QString &repository, const QString &commit,
                                         LabEdk2SourceInfo *out = nullptr, QString *error = nullptr);
[[nodiscard]] QVector<LabEdk2SourceInfo> listLabEdk2Sources(const QString &workspaceDir, QString *error = nullptr);
[[nodiscard]] QJsonObject labEdk2SourceToJson(const LabEdk2SourceInfo &source);
[[nodiscard]] QJsonObject labOvmfEntryToJson(const LabOvmfEntry &entry);
[[nodiscard]] QJsonObject labToolToJson(const LabToolInfo &tool);

} // namespace fs
