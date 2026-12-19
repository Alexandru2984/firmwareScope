#pragma once

#include <QStringList>

namespace fs {

/// Dispatch for 0.7.0 research/corpus compatibility commands. Called by runCli after signal handling is installed.
[[nodiscard]] int runResearchCli(const QString &command, const QStringList &args);

} // namespace fs
