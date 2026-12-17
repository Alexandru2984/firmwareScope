#pragma once

#include "acpi/Acpi.h"
#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

#include <array>
#include <vector>

namespace fs {

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

struct EntropyOptions {
    uint32_t windowSize = 4096;
};

struct EntropyPoint {
    uint64_t offset = 0;
    uint32_t length = 0;
    double entropy = 0.0;
};

struct EntropyResult {
    bool ok = false;
    QString error;
    uint32_t windowSize = 0;
    uint64_t totalBytes = 0;
    double meanEntropy = 0.0;
    double minEntropy = 0.0;
    double maxEntropy = 0.0;
    uint64_t highEntropyWindows = 0; // >= 7.5 bits/byte
    uint32_t highEntropyThresholdPermille = 7500;
    std::vector<EntropyPoint> points;
    bool truncated = false;
};

[[nodiscard]] double shannonEntropy(Bytes bytes);
[[nodiscard]] EntropyResult computeEntropy(const ByteSource &source, const EntropyOptions &options = {},
                                           const CancellationToken &token = {}, const ProgressFn &progress = {});

// ---------------------------------------------------------------------------
// String extraction
// ---------------------------------------------------------------------------

struct StringOptions {
    uint32_t minLength = 4;
    uint32_t maxStringLength = 1024;
    uint32_t maxResults = 20000;
    bool ascii = true;
    bool utf8 = true;
    bool utf16le = true;
    bool utf16be = true;
};

struct ExtractedString {
    uint64_t offset = 0;
    uint32_t byteLength = 0;
    QString encoding;
    QString text;
};

struct StringScanResult {
    bool truncated = false;
    uint64_t scannedBytes = 0;
    uint64_t totalFound = 0;
    std::vector<ExtractedString> strings;
};

[[nodiscard]] StringScanResult extractStrings(const ByteSource &source, const StringOptions &options = {},
                                              const CancellationToken &token = {}, const ProgressFn &progress = {});

// ---------------------------------------------------------------------------
// Signatures and statistics
// ---------------------------------------------------------------------------

struct SignatureOptions {
    uint32_t maxHits = 10000;
};

struct SignatureHit {
    uint64_t offset = 0;
    QString name;
    QString category;
    QString confidence; // validated | heuristic
    QString detail;
    uint32_t length = 0;
};

struct SignatureScanResult {
    bool truncated = false;
    uint64_t scannedBytes = 0;
    std::vector<SignatureHit> hits;
};

[[nodiscard]] SignatureScanResult scanSignatures(const ByteSource &source, const SignatureOptions &options = {},
                                                 const CancellationToken &token = {}, const ProgressFn &progress = {});

struct ByteRun {
    uint64_t offset = 0;
    uint64_t length = 0;
};

struct DuplicateBlockGroup {
    uint64_t blockSize = 0;
    QString sha256Hex;
    uint64_t occurrences = 0;
    std::vector<uint64_t> offsets; // capped list
};

struct StatisticsOptions {
    uint64_t minRunLength = 16;
    uint32_t maxRunResults = 64;
    uint32_t maxDuplicateGroups = 64;
    uint32_t maxBlocks = 4096;
};

struct StatisticsResult {
    uint64_t totalBytes = 0;
    std::array<uint64_t, 256> byteFrequency{};
    double printableRatio = 0.0;
    uint64_t zeroBytes = 0;
    uint64_t erasedBytes = 0;
    uint64_t zeroRunCount = 0;
    uint64_t erasedRunCount = 0;
    std::vector<ByteRun> zeroRuns;
    std::vector<ByteRun> erasedRuns;
    std::array<uint64_t, 8> nonZeroModulo8{};
    uint64_t duplicateBlockSize = 0;
    uint64_t analyzedBlocks = 0;
    uint64_t duplicateGroups = 0;
    std::vector<DuplicateBlockGroup> duplicates;
    bool truncated = false;
};

[[nodiscard]] StatisticsResult computeStatistics(const ByteSource &source, const StatisticsOptions &options = {},
                                                 const CancellationToken &token = {}, const ProgressFn &progress = {});

// ---------------------------------------------------------------------------
// Hexadecimal data inspection
// ---------------------------------------------------------------------------

struct InspectionField {
    QString name;
    QString value;
};

struct HexInspection {
    uint64_t offset = 0;
    uint64_t requestedLength = 0;
    uint64_t availableLength = 0;
    QByteArray bytes;
    QByteArray sha256;
    QVector<InspectionField> fields;
};

[[nodiscard]] HexInspection inspectBytes(Bytes bytes, uint64_t baseOffset = 0);

// ---------------------------------------------------------------------------
// Evidence-based security / integrity review
// ---------------------------------------------------------------------------

struct Finding {
    QString id;
    QString category;
    QString severity;   // high | medium | low | info
    QString confidence; // confirmed | heuristic | parser-limitation
    QString title;
    QString description;
    QString evidence;
    QString specRef;
    QString recommendation;
    QString source;
    uint64_t offset = 0;
    uint64_t length = 0;
    int nodeId = -1;
};

struct ReviewInputs {
    const FirmwareImage *image = nullptr;
    const AcpiScanResult *acpi = nullptr;
    const std::vector<ExecutableInfo> *executables = nullptr;
    const EntropyResult *entropy = nullptr;
};

[[nodiscard]] std::vector<Finding> buildSecurityReview(const ReviewInputs &inputs);

} // namespace fs
