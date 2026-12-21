#pragma once

#include <QString>
#include <QStringList>

namespace fs {

/// Headless `firmwareScope intel ...` family: firmware analysis, findings, reports, SBOM,
/// comparison, history and safe previews. Returns documented CLI exit codes.
[[nodiscard]] int runIntelligenceCli(const QStringList &args);

} // namespace fs
