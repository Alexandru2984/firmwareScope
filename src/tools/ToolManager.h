#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>
#include <QVector>

namespace fs {

/// Persistent application-owned tool registry and offline verification. Managed tools live in a
/// user-space application data directory (never system paths or shell startup). Tool directories
/// without a FirmwareScope manifest are left untouched and reported as unmanaged/skipped.
struct ManagedToolRecord {
    QString id;
    QString name;
    QString relativePath;
    QString installPath;
    QString version;
    QString status; // ok | missing | modified | incompatible | unmanaged
    QString statusDetail;
    QString provenance;
    QString source;
    QString archiveSha256;
    QString manifestSha256;
    QString installedAt;
    QStringList recordedFiles;
};

struct ManagedToolScan {
    QString managedRoot;
    QString registryPath;
    bool registryOk = true;
    bool registryWritten = false;
    QString error;
    QVector<ManagedToolRecord> tools;

    [[nodiscard]] QVariantList toVariantList() const;
};

/// Default managed location: <QStandardPaths::AppDataLocation>/tools.
[[nodiscard]] QString defaultManagedToolsRoot();

/// Scan manifest-bearing managed tools, verify recorded file SHA-256 values and compatibility via
/// discoverGhidra(), detect missing/modified/incompatible states and refresh registry.json.
/// Never follows symlinks, never downloads, never modifies tool directory contents.
[[nodiscard]] ManagedToolScan scanManagedTools(const QString &managedRoot = QString(), bool updateRegistry = true);

/// JSON representation suitable for CLI doctor output.
[[nodiscard]] QVariantMap managedToolToVariant(const ManagedToolRecord &record);

/// Compute SHA-256 of one bounded regular non-symlink file inside an allowed root.
[[nodiscard]] bool hashManagedToolFile(const QString &root, const QString &relativePath, QString *sha256Out,
                                       qint64 *sizeOut = nullptr, QString *error = nullptr);

} // namespace fs
