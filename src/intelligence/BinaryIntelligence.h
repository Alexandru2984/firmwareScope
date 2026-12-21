#pragma once

#include "core/Cancellation.h"
#include "formats/EmbeddedFirmware.h"
#include "intelligence/IntelligenceTypes.h"

#include <QByteArray>
#include <QStringList>
#include <QVector>

namespace fs {

struct BinaryInspectionOptions {
    int maxRecords = kMaxIntelligenceBinaries;
    uint64_t maxInspectBytes = 32ULL * 1024 * 1024;
    uint64_t maxTotalInspectBytes = 64ULL * 1024 * 1024;
    uint64_t maxSectionHashBytes = 16ULL * 1024 * 1024;
    bool includeBinaryInspection = true;
};

struct BinaryInspectionResult {
    QVector<FirmwareBinaryRecord> records;
    int skippedBySize = 0;
    int skippedByBudget = 0;
    int reusedByContentHash = 0; // duplicate executable payloads cloned from a prior parse

    QStringList warnings;
    QStringList limitations;
};

/// Inspect one already-read executable payload into a structured architecture-aware binary record.
/// Never executes or loads the image. `nodeIndex`/`path`/`sha256` identify provenance.
[[nodiscard]] FirmwareBinaryRecord inspectFirmwareBinaryPayload(int nodeIndex, const QString &path, const QByteArray &payload,
                                                                const QString &sha256, const QString &provenance,
                                                                uint64_t sectionHashBudget,
                                                                const CancellationToken &token = {});

/// Build deterministic binary records for embedded executables/libraries/modules and standalone
/// executable nodes. Respects record, single-payload and total inspection budgets.
[[nodiscard]] BinaryInspectionResult buildFirmwareBinaryIntelligence(const EmbeddedImageResult &embedded,
                                                                     const EmbeddedAnalysisResult &analysis,
                                                                     const BinaryInspectionOptions &options,
                                                                     const CancellationToken &token,
                                                                     const ProgressFn &progress = {});

} // namespace fs
