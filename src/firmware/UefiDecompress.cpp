// Bounded UEFI/Tiano decompressor adapted from EDK2 BaseUefiDecompressLib.
//
// Original copyright:
//   Copyright (c) 2006 - 2019, Intel Corporation. All rights reserved.<BR>
//   Portions copyright (c) 2008 - 2009, Apple Inc. All rights reserved.<BR>
//   SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Source: MdePkg/Library/BaseUefiDecompressLib/BaseUefiDecompressLib.c and
//         BaseUefiDecompressLibInternals.h at EDK2 commit
//         6f73fbea977818342dd3992aa443f867957ad1c4.
// See third_party/edk2/LICENSE.txt and third_party/edk2/README.md.
//
// Modifications for FirmwareScope: C++ port with explicit bounded buffers, checked Huffman
// table construction/traversal, input/output/ratio/time limits, cancellation checks and
// structured errors. The algorithm and bitstream semantics are preserved.

#include "firmware/UefiDecompress.h"

#include <QCoreApplication>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <limits>

namespace fs {
namespace {

constexpr uint32_t kBitBufSize = 32;
constexpr uint32_t kMaxMatch = 256;
constexpr uint32_t kThreshold = 3;
constexpr uint32_t kCodeBit = 16;
constexpr uint32_t kBadTable = 0xFFFF;
constexpr uint32_t kBit8 = 0x100;

constexpr uint32_t kNC = 0xFF + kMaxMatch + 2 - kThreshold; // 510
constexpr uint32_t kCbit = 9;
constexpr uint32_t kMaxPBit = 5;
constexpr uint32_t kTbit = 5;
constexpr uint32_t kMaxNP = (1U << kMaxPBit) - 1; // 31
constexpr uint32_t kNT = kCodeBit + 3;            // 19
constexpr uint32_t kNPT = kNT > kMaxNP ? kNT : kMaxNP;
constexpr uint32_t kTreeNodes = 2 * kNC - 1; // 1019

QString trText(const char *text)
{
    return QCoreApplication::translate("Decompress", text);
}

struct Scratch {
    const uint8_t *src = nullptr;
    uint8_t *dst = nullptr;
    uint32_t outPos = 0;
    uint32_t inPos = 0;
    uint16_t bitCount = 0;
    uint32_t bitBuf = 0;
    uint32_t subBitBuf = 0;
    uint16_t blockSize = 0;
    uint32_t compSize = 0; // remaining compressed bytes (excluding the 8-byte header)
    uint32_t compLimit = 0; // bytes available after the header
    uint32_t origSize = 0;
    uint16_t badTableFlag = 0;
    std::array<uint16_t, kTreeNodes> left{};
    std::array<uint16_t, kTreeNodes> right{};
    std::array<uint8_t, kNC> cLen{};
    std::array<uint8_t, kNPT> ptLen{};
    std::array<uint16_t, 4096> cTable{};
    std::array<uint16_t, 256> ptTable{};
    uint8_t pBit = 0;
};

void setBadTable(Scratch &sd)
{
    sd.badTableFlag = kBadTable;
}

void fillBuf(Scratch &sd, uint32_t numOfBits)
{
    if (numOfBits > kBitBufSize) {
        setBadTable(sd);
        return;
    }
    sd.bitBuf = static_cast<uint32_t>(static_cast<uint64_t>(sd.bitBuf) << numOfBits);
    while (numOfBits > sd.bitCount) {
        numOfBits = static_cast<uint16_t>(numOfBits - sd.bitCount);
        sd.bitBuf |= static_cast<uint32_t>(static_cast<uint64_t>(sd.subBitBuf) << numOfBits);
        if (sd.compSize > 0 && sd.inPos < sd.compLimit) {
            sd.compSize--;
            sd.subBitBuf = sd.src[sd.inPos++];
            sd.bitCount = 8;
        } else {
            sd.subBitBuf = 0;
            sd.bitCount = 8;
        }
    }
    sd.bitCount = static_cast<uint16_t>(sd.bitCount - numOfBits);
    sd.bitBuf |= sd.subBitBuf >> sd.bitCount;
}

uint32_t getBits(Scratch &sd, uint32_t numOfBits)
{
    if (numOfBits == 0)
        return 0;
    if (numOfBits > kBitBufSize) {
        setBadTable(sd);
        return 0;
    }
    const uint32_t outBits = sd.bitBuf >> (kBitBufSize - numOfBits);
    fillBuf(sd, numOfBits);
    return outBits;
}

// Returns true on success; false sets BAD_TABLE.
bool makeTable(Scratch &sd, uint32_t numOfChar, const uint8_t *bitLen, uint32_t tableBits, uint16_t *table,
               uint32_t tableSize)
{
    if (tableBits > 16 || numOfChar == 0 || numOfChar > kNC)
        return false;

    std::array<uint16_t, 17> count{};
    std::array<uint16_t, 17> weight{};
    std::array<uint16_t, 18> start{};
    for (uint32_t index = 0; index < numOfChar; ++index) {
        if (bitLen[index] > 16)
            return false;
        count[bitLen[index]] = static_cast<uint16_t>(count[bitLen[index]] + 1);
    }

    start[0] = 0;
    start[1] = 0;
    for (uint32_t index = 1; index <= 16; ++index) {
        const uint16_t wordOfStart = start[index];
        const uint16_t wordOfCount = count[index];
        start[index + 1] = static_cast<uint16_t>(wordOfStart + (wordOfCount << (16 - index)));
    }
    if (start[17] != 0)
        return false;

    const uint32_t juBits = 16 - tableBits;
    weight[0] = 0;
    uint32_t index = 1;
    for (; index <= tableBits; ++index) {
        start[index] = static_cast<uint16_t>(start[index] >> juBits);
        weight[index] = static_cast<uint16_t>(1U << (tableBits - index));
    }
    for (; index <= 16; ++index)
        weight[index] = static_cast<uint16_t>(1U << (16 - index));

    uint32_t startIndex = static_cast<uint32_t>(start[tableBits + 1]) >> juBits;
    if (startIndex != 0) {
        const uint32_t tableEntries = 1U << tableBits;
        if (startIndex >= tableEntries)
            return false;
        if (startIndex < tableEntries)
            std::memset(table + startIndex, 0, (tableEntries - startIndex) * sizeof(*table));
    }

    uint32_t avail = numOfChar;
    const uint16_t mask = static_cast<uint16_t>(1U << (15 - tableBits));
    const uint32_t maxTableLength = 1U << tableBits;

    for (uint32_t ch = 0; ch < numOfChar; ++ch) {
        const uint32_t len = bitLen[ch];
        if (len == 0 || len >= 17)
            continue;

        const uint32_t nextCode = static_cast<uint32_t>(start[len]) + weight[len];
        if (len <= tableBits) {
            if (static_cast<uint32_t>(start[len]) >= nextCode || nextCode > maxTableLength)
                return false;
            for (uint32_t pos = start[len]; pos < nextCode; ++pos)
                table[pos] = static_cast<uint16_t>(ch);
        } else {
            uint32_t index3 = start[len];
            uint32_t pointerIndex = index3 >> juBits;
            if (pointerIndex >= tableSize)
                return false;
            uint16_t *pointer = &table[pointerIndex];
            uint32_t depth = len - tableBits;
            while (depth != 0) {
                if (*pointer == 0) {
                    if (avail >= kTreeNodes)
                        return false;
                    sd.left[avail] = 0;
                    sd.right[avail] = 0;
                    *pointer = static_cast<uint16_t>(avail++);
                }
                const uint32_t child = *pointer;
                if (child >= kTreeNodes)
                    return false;
                if ((index3 & mask) != 0)
                    pointer = &sd.right[child];
                else
                    pointer = &sd.left[child];
                index3 <<= 1;
                depth--;
            }
            *pointer = static_cast<uint16_t>(ch);
        }
        start[len] = static_cast<uint16_t>(nextCode);
    }
    return true;
}

uint32_t decodeP(Scratch &sd)
{
    uint16_t val = sd.ptTable[sd.bitBuf >> (kBitBufSize - 8)];
    if (val >= kMaxNP) {
        uint32_t mask = 1U << (kBitBufSize - 1 - 8);
        uint32_t depth = 0;
        while (val >= kMaxNP) {
            if (depth++ >= 32 || val >= kTreeNodes) {
                setBadTable(sd);
                return 0;
            }
            val = (sd.bitBuf & mask) != 0 ? sd.right[val] : sd.left[val];
            mask >>= 1;
        }
    }
    if (sd.badTableFlag != 0 || val >= kNPT) {
        setBadTable(sd);
        return 0;
    }
    fillBuf(sd, sd.ptLen[val]);
    uint32_t pos = val;
    if (val > 1) {
        if (val - 1 > kBitBufSize) {
            setBadTable(sd);
            return 0;
        }
        pos = (1U << (val - 1)) + getBits(sd, val - 1);
    }
    return pos;
}

uint16_t readPTLen(Scratch &sd, uint32_t nn, uint32_t nbit, uint32_t special)
{
    uint32_t number = getBits(sd, nbit);
    if (sd.badTableFlag != 0)
        return kBadTable;
    if (number == 0) {
        const uint32_t charC = getBits(sd, nbit);
        if (sd.badTableFlag != 0 || charC >= nn)
            return kBadTable;
        std::fill(sd.ptTable.begin(), sd.ptTable.end(), static_cast<uint16_t>(charC));
        std::fill(sd.ptLen.begin(), sd.ptLen.end(), 0);
        return 0;
    }

    uint32_t index = 0;
    while (index < number && index < kNPT) {
        uint32_t charC = sd.bitBuf >> (kBitBufSize - 3);
        if (charC == 7) {
            uint32_t mask = 1U << (kBitBufSize - 1 - 3);
            while ((mask != 0) && (sd.bitBuf & mask) != 0) {
                mask >>= 1;
                charC++;
            }
        }
        if (charC > 16)
            return kBadTable;
        fillBuf(sd, charC < 7 ? 3 : charC - 3);
        if (sd.badTableFlag != 0)
            return kBadTable;
        sd.ptLen[index++] = static_cast<uint8_t>(charC);

        if (index == special) {
            uint32_t zeroCount = getBits(sd, 2);
            if (sd.badTableFlag != 0)
                return kBadTable;
            while (zeroCount > 0 && index < kNPT) {
                sd.ptLen[index++] = 0;
                zeroCount--;
            }
        }
    }

    while (index < nn && index < kNPT)
        sd.ptLen[index++] = 0;

    return makeTable(sd, nn, sd.ptLen.data(), 8, sd.ptTable.data(), static_cast<uint32_t>(sd.ptTable.size()))
               ? 0
               : kBadTable;
}

bool readCLen(Scratch &sd)
{
    uint32_t number = getBits(sd, kCbit);
    if (sd.badTableFlag != 0)
        return false;
    if (number == 0) {
        const uint32_t charC = getBits(sd, kCbit);
        if (sd.badTableFlag != 0 || charC >= kNC)
            return false;
        sd.cLen.fill(0);
        std::fill(sd.cTable.begin(), sd.cTable.end(), static_cast<uint16_t>(charC));
        return true;
    }

    uint32_t index = 0;
    while (index < number && index < kNC) {
        uint16_t charC = sd.ptTable[sd.bitBuf >> (kBitBufSize - 8)];
        if (charC >= kNT) {
            uint32_t mask = 1U << (kBitBufSize - 1 - 8);
            uint32_t depth = 0;
            while (charC >= kNT) {
                if (depth++ >= 32 || charC >= kTreeNodes)
                    return false;
                charC = (sd.bitBuf & mask) != 0 ? sd.right[charC] : sd.left[charC];
                mask >>= 1;
            }
        }
        if (sd.badTableFlag != 0 || charC >= kNT)
            return false;
        fillBuf(sd, sd.ptLen[charC]);
        if (sd.badTableFlag != 0)
            return false;
        if (charC <= 2) {
            uint32_t run = 0;
            if (charC == 0)
                run = 1;
            else if (charC == 1)
                run = getBits(sd, 4) + 3;
            else
                run = getBits(sd, kCbit) + 20;
            if (sd.badTableFlag != 0)
                return false;
            while (run > 0 && index < kNC) {
                sd.cLen[index++] = 0;
                run--;
            }
        } else {
            sd.cLen[index++] = static_cast<uint8_t>(charC - 2);
        }
    }
    while (index < kNC)
        sd.cLen[index++] = 0;
    return makeTable(sd, kNC, sd.cLen.data(), 12, sd.cTable.data(), static_cast<uint32_t>(sd.cTable.size()));
}

uint16_t decodeC(Scratch &sd)
{
    if (sd.blockSize == 0) {
        sd.blockSize = static_cast<uint16_t>(getBits(sd, 16));
        if (sd.badTableFlag != 0)
            return 0;
        sd.badTableFlag = readPTLen(sd, kNT, kTbit, 3);
        if (sd.badTableFlag != 0)
            return 0;
        if (!readCLen(sd)) {
            setBadTable(sd);
            return 0;
        }
        sd.badTableFlag = readPTLen(sd, kMaxNP, sd.pBit, 0xFFFFFFFFU);
        if (sd.badTableFlag != 0)
            return 0;
    }

    sd.blockSize--;
    uint16_t index2 = sd.cTable[sd.bitBuf >> (kBitBufSize - 12)];
    if (index2 >= kNC) {
        uint32_t mask = 1U << (kBitBufSize - 1 - 12);
        uint32_t depth = 0;
        while (index2 >= kNC) {
            if (depth++ >= 32 || index2 >= kTreeNodes) {
                setBadTable(sd);
                return 0;
            }
            index2 = (sd.bitBuf & mask) != 0 ? sd.right[index2] : sd.left[index2];
            mask >>= 1;
        }
    }
    if (index2 >= kNC) {
        setBadTable(sd);
        return 0;
    }
    fillBuf(sd, sd.cLen[index2]);
    return index2;
}

} // namespace

UefiDecompressResult decompressUefi(Bytes input, UefiCompressionVersion version, const UefiDecompressLimits &limits,
                                    const CancellationToken &token)
{
    UefiDecompressResult result;
    result.version = static_cast<uint32_t>(version);
    if (version != UefiCompressionVersion::UefiStandard && version != UefiCompressionVersion::Tiano) {
        result.invalidData = true;
        result.error = trText("Unsupported UEFI compression algorithm version.");
        return result;
    }
    if (input.size() < 8) {
        result.invalidData = true;
        result.error = trText("UEFI/Tiano compressed stream is shorter than its 8-byte header.");
        return result;
    }
    if (input.size() > limits.maxInput) {
        result.limitExceeded = true;
        result.error = trText("UEFI/Tiano compressed input exceeds the configured input limit.");
        return result;
    }

    const uint32_t compSize = loadU32(input.data(), Endian::Little);
    const uint32_t origSize = loadU32(input.data() + 4, Endian::Little);
    result.declaredCompressedSize = compSize;
    result.declaredOutputSize = origSize;
    const uint64_t availableAfterHeader = static_cast<uint64_t>(input.size()) - 8;
    if (compSize == 0 && origSize > 0) {
        result.invalidData = true;
        result.error = trText("UEFI/Tiano compressed stream declares a zero-length payload for non-empty output.");
        return result;
    }
    if (static_cast<uint64_t>(compSize) > availableAfterHeader) {
        result.invalidData = true;
        result.error = trText("UEFI/Tiano header declares %1 compressed bytes but only %2 bytes are available.")
                           .arg(compSize)
                           .arg(availableAfterHeader);
        return result;
    }
    if (static_cast<uint64_t>(origSize) > limits.maxOutput) {
        result.limitExceeded = true;
        result.error = trText("UEFI/Tiano declared output size (%1 bytes) exceeds the configured output limit (%2 bytes).")
                           .arg(origSize)
                           .arg(limits.maxOutput);
        return result;
    }
    if (limits.maxRatio > 0) {
        uint64_t ratioBudget = std::numeric_limits<uint64_t>::max();
        const uint64_t ratioBase = std::max<uint64_t>(1, compSize);
        if (ratioBase <= (std::numeric_limits<uint64_t>::max() - 64) / limits.maxRatio)
            ratioBudget = ratioBase * limits.maxRatio + 64;
        if (static_cast<uint64_t>(origSize) > ratioBudget) {
            result.limitExceeded = true;
            result.error = trText("UEFI/Tiano declared output exceeds the configured compression ratio limit (%1x).")
                               .arg(limits.maxRatio);
            return result;
        }
    }
    if (token.cancelled())
        throw Cancelled();

    // Any bytes after the declared compressed payload must be zero padding; non-zero trailing data
    // is ambiguous and rejected rather than silently treated as part of the stream.
    for (uint64_t i = 8 + static_cast<uint64_t>(compSize); i < static_cast<uint64_t>(input.size()); ++i) {
        if (input[static_cast<size_t>(i)] != 0) {
            result.trailingData = true;
            result.invalidData = true;
            result.error = trText("UEFI/Tiano compressed stream is followed by non-zero trailing data.");
            return result;
        }
    }

    if (origSize == 0) {
        result.ok = true;
        return result;
    }

    result.data.resize(origSize);
    Scratch sd;
    sd.src = input.data() + 8;
    sd.dst = result.data.data();
    sd.compSize = compSize;
    sd.compLimit = compSize;
    sd.origSize = origSize;
    sd.pBit = version == UefiCompressionVersion::UefiStandard ? 4 : 5;

    fillBuf(sd, kBitBufSize);
    if (sd.badTableFlag != 0) {
        result.data.clear();
        result.invalidData = true;
        result.error = trText("UEFI/Tiano decompression failed while initializing the bitstream.");
        return result;
    }

    const auto started = std::chrono::steady_clock::now();
    uint64_t iterations = 0;
    auto checkLimits = [&]() -> bool {
        if ((iterations & 0x3FF) != 0)
            return true;
        if (token.cancelled())
            throw Cancelled();
        if (limits.maxTimeMs > 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started);
            if (static_cast<uint64_t>(elapsed.count()) > limits.maxTimeMs) {
                result.limitExceeded = true;
                result.error = trText("UEFI/Tiano decompression exceeded the configured time limit (%1 ms).")
                                   .arg(limits.maxTimeMs);
                return false;
            }
        }
        return true;
    };

    for (;;) {
        if (!checkLimits()) {
            result.data.clear();
            return result;
        }
        const uint16_t charC = decodeC(sd);
        if (sd.badTableFlag != 0) {
            result.data.clear();
            result.invalidData = true;
            result.error = trText("UEFI/Tiano decompression encountered a corrupt Huffman table.");
            return result;
        }
        if (charC < 256) {
            if (sd.outPos >= sd.origSize)
                break;
            sd.dst[sd.outPos++] = static_cast<uint8_t>(charC);
        } else {
            const uint32_t length = static_cast<uint32_t>(charC) - (kBit8 - kThreshold);
            const uint32_t position = decodeP(sd);
            if (sd.badTableFlag != 0) {
                result.data.clear();
                result.invalidData = true;
                result.error = trText("UEFI/Tiano decompression encountered an invalid back-reference position.");
                return result;
            }
            if (position >= sd.outPos) {
                result.data.clear();
                result.invalidData = true;
                result.error = trText("UEFI/Tiano decompression produced an out-of-range back-reference.");
                return result;
            }
            uint32_t dataIndex = sd.outPos - position - 1;
            for (uint32_t remaining = length; remaining > 0; --remaining) {
                if (sd.outPos >= sd.origSize)
                    break;
                if (dataIndex >= sd.origSize) {
                    result.data.clear();
                    result.invalidData = true;
                    result.error = trText("UEFI/Tiano decompression produced an out-of-range back-reference.");
                    return result;
                }
                sd.dst[sd.outPos++] = sd.dst[dataIndex++];
            }
            if (sd.outPos >= sd.origSize)
                break;
        }
        ++iterations;
    }

    if (sd.outPos != sd.origSize) {
        result.data.clear();
        result.invalidData = true;
        result.error = trText("UEFI/Tiano decompression ended with an unexpected output size.");
        return result;
    }

    result.ok = true;
    return result;
}

} // namespace fs
