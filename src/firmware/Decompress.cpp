#include "firmware/Decompress.h"

#include <QCoreApplication>

#include <array>
#include <chrono>
#include <limits>
#include <cstring>
#include <lzma.h>

namespace fs {

DecompressResult decompressLzma(Bytes input, const DecompressLimits &limits, const CancellationToken &token)
{
    DecompressResult result;
    if (input.empty()) {
        result.error = QCoreApplication::translate("Decompress", "Compressed input is empty.");
        return result;
    }
    if (input.size() > limits.maxInput) {
        result.limitExceeded = true;
        result.error = QCoreApplication::translate("Decompress", "Compressed input exceeds the configured input limit.");
        return result;
    }

    lzma_stream stream = LZMA_STREAM_INIT;
    const lzma_ret init = lzma_auto_decoder(&stream, limits.memoryLimit, 0);
    if (init != LZMA_OK) {
        result.error = QCoreApplication::translate("Decompress", "LZMA decoder initialization failed (code %1).").arg(int(init));
        return result;
    }

    stream.next_in = input.data();
    stream.avail_in = input.size();
    std::array<uint8_t, 64 * 1024> out{};
    const auto started = std::chrono::steady_clock::now();
    try {
        while (true) {
            token.throwIfCancelled();
            if (limits.maxTimeMs > 0) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started);
                if (static_cast<uint64_t>(elapsed.count()) > limits.maxTimeMs) {
                    result.limitExceeded = true;
                    result.error = QCoreApplication::translate("Decompress", "LZMA decompression exceeded the configured time limit (%1 ms).")
                                        .arg(limits.maxTimeMs);
                    lzma_end(&stream);
                    result.data.clear();
                    return result;
                }
            }
            stream.next_out = out.data();
            stream.avail_out = out.size();
            const lzma_ret ret = lzma_code(&stream, LZMA_FINISH);

            const size_t produced = out.size() - stream.avail_out;
            if (produced > 0) {
                // Ratio protection: output may not exceed maxRatio * consumedInput + a small header allowance.
                const uint64_t consumed = input.size() - stream.avail_in;
                uint64_t ratioPart = 0;
                uint64_t budgetByRatio = std::numeric_limits<uint64_t>::max();
                if (checkedMul(consumed, limits.maxRatio, ratioPart) && checkedAdd(ratioPart, 1024, budgetByRatio)) {
                    // use computed bound
                } else {
                    budgetByRatio = std::numeric_limits<uint64_t>::max();
                }
                const uint64_t newSize = static_cast<uint64_t>(result.data.size()) + produced;
                if (newSize > limits.maxOutput || newSize > budgetByRatio) {
                    result.limitExceeded = true;
                    result.error = QCoreApplication::translate("Decompress", "Decompressed output exceeds the configured size or ratio limit.");
                    lzma_end(&stream);
                    result.data.clear();
                    return result;
                }
                result.data.insert(result.data.end(), out.begin(), out.begin() + static_cast<std::ptrdiff_t>(produced));
            }

            if (ret == LZMA_STREAM_END)
                break;
            if (ret != LZMA_OK) {
                QString detail;
                switch (ret) {
                case LZMA_FORMAT_ERROR:
                    detail = QCoreApplication::translate("Decompress", "unrecognized stream format");
                    break;
                case LZMA_DATA_ERROR:
                    detail = QCoreApplication::translate("Decompress", "corrupt compressed data");
                    break;
                case LZMA_MEM_ERROR:
                    detail = QCoreApplication::translate("Decompress", "decoder memory allocation failed");
                    break;
                case LZMA_MEMLIMIT_ERROR:
                    detail = QCoreApplication::translate("Decompress", "decoder memory limit exceeded");
                    break;
                case LZMA_BUF_ERROR:
                    detail = QCoreApplication::translate("Decompress", "truncated compressed stream");
                    break;
                default:
                    detail = QCoreApplication::translate("Decompress", "decoder error code %1").arg(int(ret));
                    break;
                }
                result.error = QCoreApplication::translate("Decompress", "LZMA decompression failed: %1.").arg(detail);
                lzma_end(&stream);
                result.data.clear();
                return result;
            }
            if (stream.avail_in == 0 && produced == 0) {
                result.error = QCoreApplication::translate("Decompress", "LZMA decompression failed: truncated compressed stream.");
                lzma_end(&stream);
                result.data.clear();
                return result;
            }
        }
    } catch (...) {
        lzma_end(&stream);
        throw;
    }

    const size_t remaining = stream.avail_in;
    if (remaining > 0) {
        // Tolerate erased-flash padding after the stream, but report non-zero trailing bytes.
        bool allZero = true;
        for (size_t i = 0; i < remaining; ++i) {
            if (stream.next_in[i] != 0) {
                allZero = false;
                break;
            }
        }
        result.trailingData = !allZero;
    }
    lzma_end(&stream);

    if (result.trailingData) {
        result.error = QCoreApplication::translate("Decompress", "Compressed stream is followed by non-zero trailing data.");
        result.data.clear();
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace fs
