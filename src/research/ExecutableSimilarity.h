#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

enum class SimilarityLevel {
    ExactContent,
    ExactNormalizedContent,
    StructuralSimilarity,
    MetadataSimilarity,
    ImportedFunctionSimilarity,
    PartialMatchEvidence,
    Inconclusive,
};

[[nodiscard]] QString similarityLevelKey(SimilarityLevel level);
[[nodiscard]] QString similarityLevelLabel(SimilarityLevel level);
[[nodiscard]] int similarityLevelRank(SimilarityLevel level);

struct SimilarityEvidence {
    QString kind; // content_hash | normalized_content_hash | section_hash | section_layout | export_symbol |
        // import_symbol | library_dependency | build_id | soname | compiler_metadata | size_ratio | symbol_set
    QString detail;
    QString oldValue;
    QString newValue;
};

struct ExecutableSimilarityResult {
    bool ok = false;
    QString error;
    SimilarityLevel level = SimilarityLevel::Inconclusive;
    QString levelKey;
    QString levelLabel;
    QString summary;
    QString oldSha256;
    QString newSha256;
    QString oldFirmwareSha;
    QString newFirmwareSha;
    QString oldPath;
    QString newPath;
    QString oldFormat;
    QString newFormat;
    QString oldArchitecture;
    QString newArchitecture;
    bool sameArchitecture = false;
    bool instructionComparisonPerformed = false;
    bool byteIdentical = false;
    int matchedContentSections = 0;
    int changedContentSections = 0;
    int addedSections = 0;
    int removedSections = 0;
    int sharedImports = 0;
    int sharedExports = 0;
    int sharedLibraries = 0;
    double sectionOverlap = 0.0; // matched content sections / union; reported with counts
    double symbolOverlap = 0.0; // shared symbol names / union; reported with counts
    double sizeRatio = 0.0; // min/max byte size
    QStringList evidence;
    QVector<SimilarityEvidence> evidenceDetails;
    QString limitation;
};

struct ExecutableSimilarityOptions {
    int maxCandidates = 400;
    int maxResults = 200;
    int maxPairs = 2000;
    int maxPostingsPerToken = 64;
    int maxEvidence = 64;
    bool crossFirmwareOnly = true;
};

/// Compare two indexed executable artifact records using only their normalized metadata and hashes.
/// Exact content/normalized identity, section hashes, imports/exports, library dependencies and build
/// metadata are reported as explicit evidence. Different architectures never receive instruction-level
/// equivalence; matching bytes/strings/symbols do not prove behavioral or source equivalence.
[[nodiscard]] ExecutableSimilarityResult compareExecutableMetadata(const CorpusArtifactRecord &oldArtifact,
                                                                   const CorpusArtifactRecord &newArtifact,
                                                                   const CancellationToken &token = {});

/// Compare two executable payloads directly (normalized metadata only; no execution).
[[nodiscard]] ExecutableSimilarityResult compareExecutablePayloadsSimilarity(const QByteArray &oldPayload,
                                                                             const QByteArray &newPayload,
                                                                             const CancellationToken &token = {});

/// Find similar indexed executables for one target artifact SHA-256. Candidate selection is bounded
/// via an inverted metadata index and a top-candidate cap before pairwise comparison.
[[nodiscard]] QVector<ExecutableSimilarityResult> findSimilarExecutables(const CorpusIndex &corpus,
                                                                         const QString &targetSha256,
                                                                         const ExecutableSimilarityOptions &options = {},
                                                                         QString *error = nullptr,
                                                                         const CancellationToken &token = {});

/// Find similar executable pairs across indexed firmwares without all-to-all comparison. Candidate
/// pairs are generated from shared content/normalized hashes, section hashes, symbols, libraries and
/// build metadata, then bounded.
[[nodiscard]] QVector<ExecutableSimilarityResult> findSimilarExecutablePairs(const CorpusIndex &corpus,
                                                                             const ExecutableSimilarityOptions &options = {},
                                                                             QString *error = nullptr,
                                                                             const CancellationToken &token = {});

[[nodiscard]] QJsonObject executableSimilarityToJson(const ExecutableSimilarityResult &result);
[[nodiscard]] QJsonObject executableSimilarityReportToJson(const QVector<ExecutableSimilarityResult> &results,
                                                           const QString &schema = QStringLiteral("firmwarescope.executable-similarity.v1"));

} // namespace fs
