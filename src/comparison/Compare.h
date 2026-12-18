#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "analysis/Analysis.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"

#include <QString>
#include <QStringList>

#include <vector>

namespace fs {

// ---------------------------------------------------------------------------
// Raw binary comparison
// ---------------------------------------------------------------------------

enum class RawChangeKind {
    Equal,
    Changed, // bytes present in both, content differs
    Removed, // bytes present only in A (old)
    Inserted, // bytes present only in B (new)
};

struct RawDiffSegment {
    RawChangeKind kind = RawChangeKind::Equal;
    uint64_t offsetA = 0;
    uint64_t offsetB = 0;
    uint64_t lengthA = 0;
    uint64_t lengthB = 0;
};

struct RawCompareOptions {
    uint64_t lookahead = 64 * 1024;
    uint32_t maxSegments = 200000;
    bool includeEqualSegments = true;
};

struct RawCompareResult {
    bool ok = false;
    QString error;
    uint64_t sizeA = 0;
    uint64_t sizeB = 0;
    uint64_t equalBytes = 0;
    uint64_t changedBytesA = 0;
    uint64_t changedBytesB = 0;
    uint64_t removedBytes = 0;
    uint64_t insertedBytes = 0;
    uint64_t segmentCount = 0; // total segments before any cap
    bool truncated = false;
    bool approximate = false;
    std::vector<RawDiffSegment> segments;
    QString algorithmNote;
};

/// Bounded raw comparison with resynchronization by 32-byte window hashing.
/// Memory use is linear in lookahead and segment count, not in file size.
[[nodiscard]] RawCompareResult compareRaw(const ByteSource &a, const ByteSource &b, const RawCompareOptions &options = {},
                                          const CancellationToken &token = {}, const ProgressFn &progress = {});

[[nodiscard]] QString rawChangeKey(RawChangeKind kind);
[[nodiscard]] QString rawChangeLabel(RawChangeKind kind);

// ---------------------------------------------------------------------------
// Structural firmware comparison
// ---------------------------------------------------------------------------

enum class StructuralChangeKind {
    Added,
    Removed,
    ContentChanged,
    MetadataChanged,
    Moved,
};

struct StructuralDiffEntry {
    StructuralChangeKind kind = StructuralChangeKind::ContentChanged;
    QString category = QStringLiteral("content"); // content | metadata | padding | compression | relocation | executable | moved | added | removed | layout
    QString nodeType; // localized
    QString nodeTypeKey;
    QString name;
    QString guid;
    QString key;
    QString oldStableKey;
    QString newStableKey;
    QString details;
    QString oldIntegrity;
    QString newIntegrity;
    QString oldHash;
    QString newHash;
    uint64_t oldOffset = kInvalidOffset;
    uint64_t newOffset = kInvalidOffset;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    QString confidence = QStringLiteral("confirmed"); // confirmed | probable | uncertain
    bool parserUncertainty = false;
    bool compressionOnly = false;
    bool paddingOnly = false;
    bool relocationMetadataChanged = false;
    int depth = 0;
};

struct StructuralCompareResult {
    bool ok = false;
    QString error;
    bool comparable = false;
    bool truncated = false;
    uint64_t entriesTotal = 0;
    uint64_t unchangedCount = 0;
    uint64_t added = 0;
    uint64_t removed = 0;
    uint64_t contentChanged = 0;
    uint64_t metadataChanged = 0;
    uint64_t moved = 0;
    uint64_t firmwareVolumesCompared = 0;
    uint64_t filesCompared = 0;
    QStringList warnings;
    std::vector<StructuralDiffEntry> entries;
};

[[nodiscard]] StructuralCompareResult compareStructures(const FirmwareImage &oldImage, const FirmwareImage &newImage,
                                                        const CancellationToken &token = {});
[[nodiscard]] QString structuralChangeKey(StructuralChangeKind kind);
[[nodiscard]] QString structuralChangeLabel(StructuralChangeKind kind);

// ---------------------------------------------------------------------------
// Advanced revision comparison: strings, executable metadata and imported functions
// ---------------------------------------------------------------------------

struct StringDiff {
    uint64_t uniqueA = 0;
    uint64_t uniqueB = 0;
    uint64_t commonUnique = 0;
    uint64_t onlyA = 0;
    uint64_t onlyB = 0;
    std::vector<QString> onlyASamples;
    std::vector<QString> onlyBSamples;
    bool truncated = false;
};

struct RevisionComparisonInput {
    const FirmwareImage *oldImage = nullptr;
    const FirmwareImage *newImage = nullptr;
    const StringScanResult *oldStrings = nullptr;
    const StringScanResult *newStrings = nullptr;
    const GhidraAnalysisResult *oldGhidra = nullptr;
    const GhidraAnalysisResult *newGhidra = nullptr;
    QString oldLabel;
    QString newLabel;
};

struct RevisionComparisonResult {
    bool ok = false;
    QString error;
    StructuralCompareResult structural;
    StringDiff strings;
    bool stringsCompared = false;
    bool functionsCompared = false;
    GhidraComparisonResult functions;
    uint64_t executableChanges = 0;
    uint64_t relocationChanges = 0;
    uint64_t metadataChanges = 0;
    uint64_t paddingOnlyChanges = 0;
    uint64_t compressionOnlyChanges = 0;
    QString evidenceSummary;
    QString methodology = QStringLiteral("firmwarescope.comparison.methodology.v3");
    QStringList warnings;
};

/// Compare exact string sets (excluding binary payloads), structural/executable differences and
/// optional imported function metadata. Matching heuristics are labeled and never promoted to
/// semantic equivalence from hashes alone.
[[nodiscard]] StringDiff compareExtractedStrings(const StringScanResult &oldStrings, const StringScanResult &newStrings);
[[nodiscard]] RevisionComparisonResult compareRevisions(const RevisionComparisonInput &input,
                                                        const CancellationToken &token = {});

} // namespace fs
