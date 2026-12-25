#include "firmware/Decompress.h"

#include <QCoreApplication>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <limits>
#include <lzma.h>
#include <zlib.h>

namespace fs {

namespace {

uint64_t ratioBudget(uint64_t inputSize, uint64_t maxRatio)
{
    uint64_t product = 0;
    if (!checkedMul(inputSize, maxRatio, product))
        return std::numeric_limits<uint64_t>::max();
    uint64_t budget = 0;
    return checkedAdd(product, 1024, budget) ? budget : std::numeric_limits<uint64_t>::max();
}

enum class Lz4Status {
    Ok,
    Malformed,
    OutputLimit,
};

// Appends one LZ4 block to `out`. Matches may reach back to `windowStart`.
Lz4Status decodeLz4Block(Bytes in, std::vector<uint8_t> &out, size_t windowStart, size_t maxOutput)
{
    size_t pos = 0;
    // Lengths of 15 or more continue in extra bytes until one is below 255.
    const auto readLength = [&](size_t &length) {
        uint8_t byte = 0xFF;
        while (byte == 0xFF) {
            if (pos >= in.size())
                return false;
            byte = in[pos++];
            length += byte;
        }
        return true;
    };
    while (pos < in.size()) {
        const uint8_t token = in[pos++];
        size_t literals = token >> 4;
        if (literals == 15 && !readLength(literals))
            return Lz4Status::Malformed;
        if (literals > in.size() - pos)
            return Lz4Status::Malformed;
        if (literals > maxOutput - out.size())
            return Lz4Status::OutputLimit;
        out.insert(out.end(), in.begin() + static_cast<ptrdiff_t>(pos), in.begin() + static_cast<ptrdiff_t>(pos + literals));
        pos += literals;
        if (pos == in.size())
            return Lz4Status::Ok; // the last sequence holds literals only
        if (in.size() - pos < 2)
            return Lz4Status::Malformed;
        const size_t distance = loadU16(in.data() + pos, Endian::Little);
        pos += 2;
        if (distance == 0 || distance > out.size() - windowStart)
            return Lz4Status::Malformed;
        size_t match = token & 0x0F;
        if (match == 15 && !readLength(match))
            return Lz4Status::Malformed;
        match += 4;
        if (match > maxOutput - out.size())
            return Lz4Status::OutputLimit;
        // The source may overlap the bytes being written, so copy one byte at a time.
        const size_t begin = out.size();
        out.resize(begin + match);
        for (size_t i = 0; i < match; ++i)
            out[begin + i] = out[begin + i - distance];
    }
    return Lz4Status::Malformed; // a block must end with a literal run
}

} // namespace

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
    // Ratio bound applies to the complete compressed input. Checking against only the bytes
    // liblzma has pulled so far falsely rejects valid streams that produce output from an
    // internal buffer before consuming more input.
    const uint64_t totalRatioBudget = ratioBudget(input.size(), limits.maxRatio);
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
                const uint64_t newSize = static_cast<uint64_t>(result.data.size()) + produced;
                if (newSize > limits.maxOutput || newSize > totalRatioBudget) {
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

DecompressResult decompressZlib(Bytes input, const DecompressLimits &limits, const CancellationToken &token)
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
    if (input.size() > std::numeric_limits<uInt>::max()) {
        result.limitExceeded = true;
        result.error = QCoreApplication::translate("Decompress", "Compressed input exceeds the maximum zlib stream size.");
        return result;
    }

    z_stream stream{};
    const int init = inflateInit(&stream);
    if (init != Z_OK) {
        result.error = QCoreApplication::translate("Decompress", "ZLIB decoder initialization failed (code %1).").arg(init);
        return result;
    }

    stream.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(input.data()));
    stream.avail_in = static_cast<uInt>(input.size());
    const uint64_t totalRatioBudget = ratioBudget(input.size(), limits.maxRatio);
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
                    result.error = QCoreApplication::translate("Decompress", "ZLIB decompression exceeded the configured time limit (%1 ms).")
                                       .arg(limits.maxTimeMs);
                    inflateEnd(&stream);
                    result.data.clear();
                    return result;
                }
            }
            stream.next_out = out.data();
            stream.avail_out = static_cast<uInt>(out.size());
            const int ret = inflate(&stream, Z_NO_FLUSH);
            const size_t produced = out.size() - stream.avail_out;
            if (produced > 0) {
                const uint64_t newSize = static_cast<uint64_t>(result.data.size()) + produced;
                if (newSize > limits.maxOutput || newSize > totalRatioBudget) {
                    result.limitExceeded = true;
                    result.error = QCoreApplication::translate("Decompress", "Decompressed output exceeds the configured size or ratio limit.");
                    inflateEnd(&stream);
                    result.data.clear();
                    return result;
                }
                result.data.insert(result.data.end(), out.begin(), out.begin() + static_cast<std::ptrdiff_t>(produced));
            }

            if (ret == Z_STREAM_END)
                break;
            if (ret == Z_OK) {
                if (produced == 0 && stream.avail_in == 0) {
                    result.error = QCoreApplication::translate("Decompress", "ZLIB decompression failed: truncated compressed stream.");
                    inflateEnd(&stream);
                    result.data.clear();
                    return result;
                }
                continue;
            }
            if (ret == Z_BUF_ERROR && produced > 0)
                continue;

            QString detail;
            switch (ret) {
            case Z_DATA_ERROR:
                detail = QCoreApplication::translate("Decompress", "corrupt compressed data");
                break;
            case Z_MEM_ERROR:
                detail = QCoreApplication::translate("Decompress", "decoder memory allocation failed");
                break;
            case Z_NEED_DICT:
                detail = QCoreApplication::translate("Decompress", "preset dictionary required");
                break;
            case Z_BUF_ERROR:
                detail = QCoreApplication::translate("Decompress", "truncated compressed stream");
                break;
            case Z_STREAM_ERROR:
                detail = QCoreApplication::translate("Decompress", "decoder stream state error");
                break;
            default:
                detail = QCoreApplication::translate("Decompress", "decoder error code %1").arg(ret);
                break;
            }
            result.error = QCoreApplication::translate("Decompress", "ZLIB decompression failed: %1.").arg(detail);
            inflateEnd(&stream);
            result.data.clear();
            return result;
        }
    } catch (...) {
        inflateEnd(&stream);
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
    inflateEnd(&stream);

    if (result.trailingData) {
        result.error = QCoreApplication::translate("Decompress", "Compressed stream is followed by non-zero trailing data.");
        result.data.clear();
        return result;
    }

    result.ok = true;
    return result;
}

DecompressResult decompressLz4Frame(Bytes input, const DecompressLimits &limits, const CancellationToken &token)
{
    DecompressResult result;
    const auto fail = [&](const QString &error, bool limit = false) {
        result.data.clear();
        result.limitExceeded = limit;
        result.error = error;
        return result;
    };
    if (input.size() > limits.maxInput)
        return fail(QCoreApplication::translate("Decompress", "Compressed input exceeds the configured input limit."), true);
    const QString malformed = QCoreApplication::translate("Decompress", "LZ4 frame is malformed or truncated.");
    constexpr uint32_t kMagic = 0x184D2204;
    if (input.size() < 7 || loadU32(input.data(), Endian::Little) != kMagic)
        return fail(malformed);
    const uint8_t flags = input[4];
    const uint8_t blockCode = (input[5] >> 4) & 0x07;
    const bool independentBlocks = (flags & 0x20) != 0;
    const bool blockChecksums = (flags & 0x10) != 0;
    const bool hasContentSize = (flags & 0x08) != 0;
    const bool contentChecksum = (flags & 0x04) != 0;
    if ((flags >> 6) != 1 || (flags & 0x03) != 0 || blockCode < 4)
        return fail(malformed); // unknown version, reserved bit, external dictionary or block size
    const size_t maxBlock = size_t(1) << (8 + 2 * blockCode); // 64 KiB, 256 KiB, 1 MiB or 4 MiB
    size_t pos = 6;
    uint64_t contentSize = 0;
    if (hasContentSize) {
        if (input.size() - pos < 9)
            return fail(malformed);
        contentSize = loadU64(input.data() + pos, Endian::Little);
        pos += 8;
    }
    ++pos; // header checksum

    const size_t maxOutput = static_cast<size_t>(std::min({limits.maxOutput, ratioBudget(input.size(), limits.maxRatio),
                                                           uint64_t(std::numeric_limits<size_t>::max())}));
    const auto started = std::chrono::steady_clock::now();
    for (;;) {
        token.throwIfCancelled();
        if (limits.maxTimeMs > 0 &&
            std::chrono::steady_clock::now() - started > std::chrono::milliseconds(static_cast<int64_t>(limits.maxTimeMs)))
            return fail(QCoreApplication::translate("Decompress", "LZ4 decompression exceeded the configured time limit (%1 ms).").arg(limits.maxTimeMs), true);
        if (input.size() - pos < 4)
            return fail(malformed);
        const uint32_t descriptor = loadU32(input.data() + pos, Endian::Little);
        pos += 4;
        if (descriptor == 0)
            break; // end mark
        const size_t blockSize = descriptor & 0x7FFFFFFFu;
        if (blockSize > maxBlock || blockSize > input.size() - pos)
            return fail(malformed);
        const Bytes block = input.subspan(pos, blockSize);
        pos += blockSize;
        const size_t blockStart = result.data.size();
        const size_t blockLimit = std::min(maxOutput, blockStart > std::numeric_limits<size_t>::max() - maxBlock ? maxOutput : blockStart + maxBlock);
        Lz4Status status = Lz4Status::Ok;
        if ((descriptor & 0x80000000u) != 0) {
            if (blockSize > blockLimit - blockStart)
                status = Lz4Status::OutputLimit;
            else
                result.data.insert(result.data.end(), block.begin(), block.end());
        } else {
            status = decodeLz4Block(block, result.data, independentBlocks ? blockStart : 0, blockLimit);
        }
        if (status == Lz4Status::OutputLimit && blockLimit == maxOutput)
            return fail(QCoreApplication::translate("Decompress", "Decompressed output exceeds the configured size or ratio limit."), true);
        if (status != Lz4Status::Ok)
            return fail(malformed);
        if (blockChecksums) {
            if (input.size() - pos < 4)
                return fail(malformed);
            pos += 4;
        }
    }
    if (contentChecksum) {
        if (input.size() - pos < 4)
            return fail(malformed);
        pos += 4;
    }
    if (hasContentSize && contentSize != result.data.size())
        return fail(malformed);
    result.trailingData = pos < input.size();
    result.ok = true;
    return result;
}

} // namespace fs
