#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/Hash.h"

#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>
#include <vector>

namespace fs {

struct AcpiField {
    QString name;
    QString value;
};

struct AcpiTable {
    QString signature;
    uint64_t offset = 0;
    uint32_t declaredLength = 0;
    uint32_t availableLength = 0;
    uint8_t revision = 0;
    bool checksumValid = false;
    bool truncated = false;
    QString oemId;
    QString oemTableId;
    QString creatorId;
    uint32_t creatorRevision = 0;
    QString summary;
    QStringList warnings;
    QVector<AcpiField> fields;
};

struct AcpiScanResult {
    std::vector<AcpiTable> tables;
    bool rsdpPresent = false;
    bool rsdpChecksumValid = false;
    QStringList warnings;
    uint64_t scannedBytes = 0;
    bool truncatedScan = false;
};

/// Offline, read-only ACPI structure discovery and validation. AML payloads are never executed
/// and physical table addresses in RSDT/XSDT/RSDP are never dereferenced.
[[nodiscard]] AcpiScanResult scanAcpi(const ByteSource &source, const CancellationToken &token = {},
                                      const ProgressFn &progress = {});

} // namespace fs
