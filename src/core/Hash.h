#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QByteArray>
#include <QString>

#include <functional>

namespace fs {

using ProgressFn = std::function<void(uint64_t done, uint64_t total)>;

/// Streaming SHA-256 of a byte source. Never copies the whole source.
[[nodiscard]] QString sha256Hex(const ByteSource &source, const CancellationToken &token = {},
                                const ProgressFn &progress = {});
[[nodiscard]] QString sha256Hex(Bytes bytes);
[[nodiscard]] QByteArray sha256Raw(Bytes bytes);
[[nodiscard]] QString sha1Hex(Bytes bytes);
[[nodiscard]] QString md5Hex(Bytes bytes);

} // namespace fs
