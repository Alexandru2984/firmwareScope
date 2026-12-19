#pragma once

#include <QStringList>

namespace fs {

/// Dispatch for 0.9.0 interoperability, platform forensics, evidence/case and campaign commands.
[[nodiscard]] int runForensicsCli(const QString &command, const QStringList &args);
[[nodiscard]] const char *forensicsCliHelp();

} // namespace fs
