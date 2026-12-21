#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentStore.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct DevelopmentToolProbe {
    QString id;
    QString name;
    QString path;
    QString version;
    QString sha256;
    qint64 size = 0;
    bool available = false;
    bool requiredForLocalUefiBuild = false;
    bool requiredForEdk2Build = false;
    QString architectureSupport;
    QString compatibilityState; // available | unavailable
    QString provenance;
    QString error;
};

struct DevelopmentEdk2TreeInspection {
    bool valid = false;
    QString path;
    QString repository;
    QString commit;
    bool dirty = false;
    QString sourceTreeState; // git_clean | git_dirty | non_git_tree | invalid
    QStringList packages;
    bool hasOvmfPkg = false;
    bool baseToolsBuilt = false;
    QString wrapperPath;
    QString wrapperSha256;
    QString genFvPath;
    bool genFvPresent = false;
    QString error;
    QJsonObject toJson() const;
};

struct DevelopmentToolchainInspection {
    bool ok = false;
    QString error;
    QString explicitDirectory;
    QVector<DevelopmentToolProbe> tools;
    DevelopmentEdk2TreeInspection edk2Source;
    bool localUefiBuildReady = false;
    bool edk2BuildReady = false;
    QStringList missingForLocalUefiBuild;
    QStringList missingForEdk2Build;
    QString compatibilityState; // available | incompatible | unavailable
    QStringList warnings;
    QJsonObject toJson() const;
};

/// Inspect only explicitly configured local locations (when explicitDirectory is set) or PATH
/// discovery when it is empty. Runs bounded --version/--help style queries only; never installs
/// tools, modifies PATH/Java alternatives, executes scripts from projects or opens devices.
[[nodiscard]] DevelopmentToolchainInspection inspectDevelopmentToolchains(const QString &explicitDirectory = {},
                                                                          const QString &edk2SourcePath = {},
                                                                          const CancellationToken &token = {});
[[nodiscard]] DevelopmentEdk2TreeInspection inspectDevelopmentEdk2Tree(const QString &path,
                                                                       const CancellationToken &token = {});

struct DevelopmentToolchainRegisterOptions {
    QString id;
    QString name;
    QString explicitDirectory;
    QString edk2SourcePath;
};

[[nodiscard]] bool registerDevelopmentToolchain(DevelopmentStore &store, const DevelopmentToolchainRegisterOptions &options,
                                                DevelopmentToolchainRecord *out = nullptr, QString *error = nullptr,
                                                const CancellationToken &token = {});
[[nodiscard]] QJsonObject lookupDevelopmentToolchainJson(const DevelopmentToolchainRecord &record);

/// Revalidates recorded tool paths/versions/hashes and optional EDK II source state. Returns
/// status valid | modified | unavailable | incompatible and backend readiness flags.
[[nodiscard]] QJsonObject validateDevelopmentToolchain(const DevelopmentToolchainRecord &record, const QString &backend,
                                                       QString *error = nullptr, const CancellationToken &token = {});
[[nodiscard]] bool validateAndRefreshDevelopmentToolchain(DevelopmentStore &store, const QString &id, const QString &backend,
                                                          QJsonObject *validationOut = nullptr, QString *error = nullptr,
                                                          const CancellationToken &token = {});

} // namespace fs
