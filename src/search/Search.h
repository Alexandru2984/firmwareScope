#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/Hash.h"

#include <QByteArray>
#include <QString>

#include <vector>

namespace fs {

struct BytePattern {
    QByteArray bytes;
    QByteArray mask; // 0xFF = compare all bits, 0x00 = wildcard, nibble masks supported
    bool valid = false;
    QString error;
};

/// Parse patterns such as "4D 5A ?? ?? 50 45" or "4D5A?0??". Each hex digit may be replaced by '?'.
[[nodiscard]] BytePattern parseBytePattern(const QString &text);

struct SearchResult {
    bool ok = false;
    QString error;
    bool truncated = false;
    uint64_t scannedBytes = 0;
    std::vector<uint64_t> hits;
};

/// Bounded wildcard byte search. Overlapping matches are reported. Search does not cross `start`.
[[nodiscard]] SearchResult searchBytes(const ByteSource &source, const BytePattern &pattern, uint64_t start = 0,
                                       uint64_t maxHits = 10000, const CancellationToken &token = {},
                                       const ProgressFn &progress = {});

} // namespace fs
