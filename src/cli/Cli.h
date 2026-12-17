#pragma once

namespace fs {

/// Headless command-line entry point. Caller must have created a QCoreApplication (not QGuiApplication).
int runCli(int argc, char **argv);

} // namespace fs
