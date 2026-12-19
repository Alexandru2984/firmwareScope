#pragma once

#include <QStringList>

namespace fs {

/// Dispatch for 0.8.0 virtual UEFI laboratory commands. Existing static commands are untouched.
[[nodiscard]] int runLabCli(const QString &command, const QStringList &args);

} // namespace fs
