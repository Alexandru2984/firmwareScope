#pragma once

#include "core/Cancellation.h"

#include <QStringList>

namespace fs {

/// Shared CLI cancellation token set by SIGINT/SIGTERM handlers.
[[nodiscard]] CancellationToken cliCancellationToken();

/// Every command accepted by runCli, excluding the help/version aliases.
[[nodiscard]] const QStringList &cliCommandNames();

/// Headless command-line entry point. Caller must have created a QCoreApplication (not QGuiApplication).
int runCli(int argc, char **argv);

} // namespace fs
