#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QString>

#include <cstdint>
#include <vector>

namespace fs {

enum class UefiCompressionVersion {
    UefiStandard = 1,
    Tiano = 2,
};

struct UefiDecompressLimits {
    uint64_t maxInput = 64ULL * 1024 * 1024;
    uint64_t maxOutput = 96ULL * 1024 * 1024;
    uint64_t maxRatio = 512;
    uint64_t maxTimeMs = 5000;
};

struct UefiDecompressResult {
    bool ok = false;
    bool limitExceeded = false;
    bool invalidData = false;
    bool trailingData = false;
    uint32_t declaredCompressedSize = 0;
    uint32_t declaredOutputSize = 0;
    uint32_t version = 0;
    std::vector<uint8_t> data;
    QString error;
};

/// Decode a UEFI standard (version 1) or Tiano (version 2) compressed stream.
/// The input begins with the 8-byte little-endian CompressedSize + OriginalSize header used by
/// EDK2's UefiDecompress/TianoDecompress routines. All reads, writes, tree traversals and output
/// expansion are bounded; malformed input returns an error instead of throwing.
[[nodiscard]] UefiDecompressResult decompressUefi(Bytes input, UefiCompressionVersion version,
                                                  const UefiDecompressLimits &limits = {},
                                                  const CancellationToken &token = {});

} // namespace fs
