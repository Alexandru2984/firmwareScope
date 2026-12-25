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
/// Streaming SHA-256 of [offset, offset + length) bounded to the source. When
/// releaseConsumedPages is true, mapped pages are released after each hashed chunk.
[[nodiscard]] QString sha256HexRange(const ByteSource &source, uint64_t offset, uint64_t length,
                                     const CancellationToken &token = {}, const ProgressFn &progress = {},
                                     bool releaseConsumedPages = false);
[[nodiscard]] QString sha256Hex(Bytes bytes);
[[nodiscard]] QByteArray sha256Raw(Bytes bytes);
[[nodiscard]] QString sha1Hex(Bytes bytes);
[[nodiscard]] QString md5Hex(Bytes bytes);
/// True only for exactly 64 lowercase hexadecimal characters.
[[nodiscard]] bool isSha256Hex(const QString &text);

} // namespace fs
