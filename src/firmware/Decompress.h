#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QString>

#include <vector>

namespace fs {

struct DecompressLimits {
    uint64_t maxInput = 64ULL * 1024 * 1024;
    uint64_t maxOutput = 96ULL * 1024 * 1024;
    uint64_t maxRatio = 512; // maxOutput / input, plus a small constant allowance
    uint64_t memoryLimit = 128ULL * 1024 * 1024;
    uint64_t maxTimeMs = 5000; // wall-clock bound per stream; 0 disables the time check
};

struct DecompressResult {
    bool ok = false;
    bool limitExceeded = false;
    bool trailingData = false;
    std::vector<uint8_t> data;
    QString error;
};

/// Decode an LZMA-alone (or .xz) stream with strict input/output/ratio limits.
/// Never throws for malformed streams; throws Cancelled only when cancellation is requested.
[[nodiscard]] DecompressResult decompressLzma(Bytes input, const DecompressLimits &limits,
                                              const CancellationToken &token = {});

/// Decode a zlib-wrapped stream (RFC 1950) with strict input/output/ratio/time limits.
/// Never throws for malformed streams; throws Cancelled only when cancellation is requested.
[[nodiscard]] DecompressResult decompressZlib(Bytes input, const DecompressLimits &limits,
                                              const CancellationToken &token = {});

/// Decode one LZ4 frame (magic 0x184D2204, no dictionary) with strict input/output/ratio/time
/// limits. Optional frame checksums are skipped, not verified.
/// Never throws for malformed streams; throws Cancelled only when cancellation is requested.
[[nodiscard]] DecompressResult decompressLz4Frame(Bytes input, const DecompressLimits &limits,
                                                  const CancellationToken &token = {});

} // namespace fs
