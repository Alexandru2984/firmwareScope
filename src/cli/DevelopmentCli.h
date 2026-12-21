#pragma once

#include <QStringList>

namespace fs {

/// Dispatch for FirmwareScope Development Studio commands (`firmwareScope dev ...`).
[[nodiscard]] int runDevelopmentCli(const QStringList &args);

} // namespace fs
