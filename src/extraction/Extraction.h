#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QString>

namespace fs {

struct ExtractionOptions {
    uint64_t maxBytes = 512ULL * 1024 * 1024;
};

struct ExtractionResult {
    bool ok = false;
    QString path;
    QString error;
};

/// Sanitize an untrusted name into a single safe filename component.
/// Removes traversal, separators, control characters, reserved names and excess length.
[[nodiscard]] QString sanitizeFileName(const QString &untrusted, const QString &fallback = QStringLiteral("extracted"));

/// Suggested safe filename for a parsed firmware node. Never includes directory components.
[[nodiscard]] QString suggestedFileName(const FirmwareNode &node, const QString &suffix = QString());

/// Write bytes to `directory` under `suggestedName` with no-clobber, no-symlink, atomic publication.
[[nodiscard]] ExtractionResult extractBytes(const ByteSource &source, uint64_t offset, uint64_t length,
                                            const QString &directory, const QString &suggestedName,
                                            const ExtractionOptions &options = {}, const CancellationToken &token = {});

/// Extract the complete node bytes (including headers).
[[nodiscard]] ExtractionResult extractNodeFull(const FirmwareNode &node, const QString &directory,
                                               const QString &suggestedName = {}, const ExtractionOptions &options = {},
                                               const CancellationToken &token = {});

/// Extract only the node payload (bytes after the structural header).
[[nodiscard]] ExtractionResult extractNodePayload(const FirmwareNode &node, const QString &directory,
                                                  const QString &suggestedName = {}, const ExtractionOptions &options = {},
                                                  const CancellationToken &token = {});

/// Extract decoded bytes from a supported compressed/GUID-defined section.
[[nodiscard]] ExtractionResult extractDecodedPayload(const FirmwareNode &node, const QString &directory,
                                                     const QString &suggestedName = {},
                                                     const ExtractionOptions &options = {}, const CancellationToken &token = {});

/// Writes the whole buffer to an open descriptor, retrying interrupted and partial writes.
[[nodiscard]] bool writeAll(int fd, const uint8_t *data, size_t size, const CancellationToken &token = {});

} // namespace fs
