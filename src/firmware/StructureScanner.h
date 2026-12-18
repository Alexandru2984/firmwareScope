#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QString>
#include <QStringList>

#include <vector>

namespace fs {

struct StructureField {
    QString name;
    QString value;
};

/// A bounded, read-only structural observation found in a firmware image. Observations are kept
/// separate from the UEFI parser tree so unsupported/vendor formats never masquerade as validated
/// firmware volumes, files or sections.
struct FirmwareStructure {
    QString key; // stable within an image scan
    QString kind; // intel-flash-descriptor, intel-flash-region, intel-microcode, amd-psp-directory, ...
    QString parentKey;
    QString name;
    uint64_t physicalOffset = 0;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    QString confidence; // confirmed | probable | unsupported
    QString evidence;
    bool supported = true;
    bool truncated = false;
    QStringList warnings;
    std::vector<StructureField> fields;
};

struct StructureScanOptions {
    uint64_t maxMicrocodeScanBytes = 64ULL * 1024 * 1024;
    uint32_t maxMicrocodes = 256;
    uint32_t maxAmdDirectories = 64;
};

struct StructureScanResult {
    bool ok = true;
    QString error;
    uint64_t scannedBytes = 0;
    bool truncatedScan = false;
    QStringList warnings;
    std::vector<FirmwareStructure> structures;
};

/// Discover conservative, documented platform metadata without executing or modifying the image.
/// Unsupported signatures are surfaced explicitly rather than interpreted.
[[nodiscard]] StructureScanResult scanFirmwareStructures(const ByteSource &source,
                                                         const StructureScanOptions &options = {},
                                                         const CancellationToken &token = {},
                                                         const ProgressFn &progress = {});

/// Evidence-based module role derived only from the FFS file type field.
[[nodiscard]] QString firmwareFileModuleRole(uint8_t fileType);
[[nodiscard]] QString firmwareFileModuleRoleEvidence(uint8_t fileType);

} // namespace fs
