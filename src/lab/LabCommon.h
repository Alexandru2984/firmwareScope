#pragma once

#include "core/Cancellation.h"

#include <QCoreApplication>

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

inline QString trLab(const char *text)
{
    return QCoreApplication::translate("Laboratory", text);
}

/// Bounded read of a regular non-symlink file. Rejects directories, devices, FIFOs, symlinks and
/// files above maxBytes. Never follows a symlink in any path component of the final file.
[[nodiscard]] bool labReadRegularFile(const QString &path, qint64 maxBytes, QByteArray &out,
                                      QString *error = nullptr);
/// SHA-256 of a regular non-symlink file using bounded chunks. Never follows symlinks.
[[nodiscard]] bool labSha256File(const QString &path, qint64 maxBytes, QString &sha256Out, qint64 *sizeOut = nullptr,
                                 QString *error = nullptr);
/// SHA-256 of bytes in memory.
[[nodiscard]] QString labSha256Bytes(const QByteArray &bytes);
/// Replace [a-zA-Z0-9_.-] runs with '_' and cap length for safe identifiers/file names.
[[nodiscard]] QString labSafeName(const QString &value, int maxLength = 64);
/// True when path is a regular non-symlink file and its absolute parent stays within parentRoot.
[[nodiscard]] bool labPathInside(const QString &parentRoot, const QString &path);
/// Atomic no-clobber JSON/text writer. Refuses existing targets unless overwrite is true, refuses
/// symlink targets, writes a temporary sibling with 0600 or 0644 and publishes via link/rename.
[[nodiscard]] bool labWriteFileAtomic(const QString &path, const QByteArray &bytes, bool overwrite = false,
                                      bool executable = false, QString *error = nullptr);
/// Overwrite a log or manifest of a finished run and add a warning when it cannot be written, so
/// a result never points at a missing or stale record without saying so.
void labWriteRecord(const QString &path, const QByteArray &bytes, QStringList &warnings);
/// Validate a JSON object parsed from untrusted input with bounded size and no trailing data.
[[nodiscard]] bool labParseJsonObject(const QByteArray &bytes, qint64 maxBytes, QJsonObject &out,
                                      QString *error = nullptr);
/// True when the string is a plain identifier safe for QEMU/profile fields (letters, digits, _-.).
[[nodiscard]] bool labPlainToken(const QString &value, int maxLength = 96);
/// Truncate a display string with an ellipsis without splitting surrogates unnecessarily.
[[nodiscard]] QString labClip(const QString &value, int maxLength);

/// Current UTC time in ISO 8601, or SOURCE_DATE_EPOCH when set for reproducible output.
[[nodiscard]] QString labUtcNow();

} // namespace fs
