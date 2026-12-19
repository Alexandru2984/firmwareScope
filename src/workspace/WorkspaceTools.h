#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

/// Options for a metadata-only workspace backup. Firmware artifacts are never copied. The backup
/// contains consistent SQLite snapshots of the selected project/corpus databases plus an integrity
/// manifest and optional non-secret UI settings JSON.
struct WorkspaceBackupOptions {
    QString projectPath;
    QString corpusDir;
    QJsonObject settings;
    QString note;
};

/// Read-only health inspection of a project database and/or research corpus. Never repairs or
/// modifies sources. verifyDigests optionally re-hashes indexed image files.
[[nodiscard]] QJsonObject inspectWorkspaceHealth(const QString &projectPath, const QString &corpusDir,
                                                 bool verifyDigests = false, QString *error = nullptr);

/// Create a new backup directory atomically. Refuses existing/symlink targets, copies no firmware
/// bytes and writes a manifest with schema versions, sizes and SHA-256 digests.
[[nodiscard]] QJsonObject createWorkspaceBackup(const QString &backupDir, const WorkspaceBackupOptions &options,
                                                QString *error = nullptr);

/// Verify backup manifest structure, digests and SQLite integrity entirely read-only.
[[nodiscard]] QJsonObject verifyWorkspaceBackup(const QString &backupDir, QString *error = nullptr);

/// Restore a verified backup into a brand-new destination directory. Migrations run only on the
/// restored copies; the backup is never modified and failure removes only the staging directory.
[[nodiscard]] QJsonObject restoreWorkspaceBackup(const QString &backupDir, const QString &targetDir,
                                                 QString *error = nullptr);

/// Validate and sanitize optional workspace settings for inclusion in a backup. Forbidden secret
/// keys are rejected, not silently included.
[[nodiscard]] bool sanitizeWorkspaceSettings(const QJsonObject &input, QJsonObject &out, QString *error = nullptr);

} // namespace fs
