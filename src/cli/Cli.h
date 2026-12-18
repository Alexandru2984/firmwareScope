#pragma once

#include "core/Cancellation.h"

namespace fs {

/// Shared CLI cancellation token set by SIGINT/SIGTERM handlers.
[[nodiscard]] CancellationToken cliCancellationToken();

/// Headless command-line entry point. Caller must have created a QCoreApplication (not QGuiApplication).
int runCli(int argc, char **argv);

} // namespace fs
