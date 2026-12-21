#pragma once

#include "core/Cancellation.h"
#include "intelligence/IntelligenceTypes.h"

namespace fs {

struct FirmwareComparisonOptions {
    int maxEntries = 30000;
    int maxFindings = 4000;
};

/// Deterministic differential analysis over two analysis snapshots. Compares normalized file
/// inventories, binary metadata/hardening, observed components, configuration metadata, embedded
/// certificates, startup-service paths and security finding sets (introduced/carried/resolved).
/// Findings are never equated with confirmed security regressions.
[[nodiscard]] FirmwareComparisonResult compareFirmwareAnalysisSnapshots(const FirmwareAnalysisSnapshot &baseline,
                                                                        const FirmwareAnalysisSnapshot &target,
                                                                        const FirmwareComparisonOptions &options = {},
                                                                        const CancellationToken &token = {});

} // namespace fs
