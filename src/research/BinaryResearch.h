#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kBinaryFeatureSchema = "firmwarescope.binary-features.v1";
inline constexpr int kBinaryFeatureSchemaVersion = 1;
inline constexpr const char *kBinaryFeatureAlgorithm = "firmwarescope.binary-feature-extraction.v1";
inline constexpr const char *kBinaryFeatureConfig = "format+arch+sections+imports+exports+libraries+build-metadata/v1";
inline constexpr const char *kBinarySimilarityAlgorithm = "firmwarescope.structural-weighted-jaccard.v1";
inline constexpr const char *kBinarySimilarityPolicy = "firmwarescope.similarity-policy.v1";
inline constexpr const char *kBinaryCandidateSchema = "firmwarescope.binary-candidates.v1";

struct BinarySectionFeature {
    QString name;
    uint64_t size = 0;
    QString sha256;
    bool executable = false;
    bool writable = false;
    bool metadata = false;
};

struct BinarySegmentFeature {
    uint32_t type = 0;
    uint64_t size = 0;
    QString sha256;
    bool executable = false;
    bool writable = false;
};

/// Versioned normalized executable feature record. Structural feature tokens are deterministic
/// derived evidence, not cryptographic identities of source code or behavior.
struct BinaryFeatureRecord {
    QString schemaVersion = QString::fromLatin1(kBinaryFeatureSchema);
    int schemaVersionNumber = kBinaryFeatureSchemaVersion;
    QString extractionAlgorithm = QString::fromLatin1(kBinaryFeatureAlgorithm);
    QString extractionConfig = QString::fromLatin1(kBinaryFeatureConfig);
    bool ok = false;
    QString error;
    QString firmwareSha;
    QString artifactSha;
    QString path;
    QString artifactKind;
    QString formatKey;
    QString formatLabel;
    QString architecture;
    QString endianness;
    int bits = 0;
    uint64_t size = 0;
    QString rawSha256;
    QString normalizedContentSha256;
    QString soname;
    QString interpreter;
    QString buildId;
    QString compilerComment;
    QStringList needed;
    QStringList rpath;
    QStringList runpath;
    QStringList dependencyLibraries;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    bool strippedForSymbols = true;
    int symbolCount = 0;
    int functionSymbolCount = 0;
    QVector<BinarySectionFeature> sections;
    QVector<BinarySegmentFeature> segments;
    QString contentIdentityBasis; // sections | pt_load_segments | unavailable
    QStringList limitations;
};

[[nodiscard]] BinaryFeatureRecord extractBinaryFeaturesFromPayload(const QByteArray &payload,
                                                                   const CancellationToken &token = {});
[[nodiscard]] BinaryFeatureRecord extractBinaryFeaturesFromArtifact(const CorpusArtifactRecord &artifact,
                                                                    const CancellationToken &token = {});

/// Deterministic per-dimension token sets used for explainable approximate similarity: section_content,
/// section_layout, imports, exports, libraries and build_metadata. Tokens are sorted and unique.
[[nodiscard]] QHash<QString, QStringList> binaryFeatureDimensionTokens(const BinaryFeatureRecord &record);
[[nodiscard]] QJsonObject binaryFeaturesToJson(const BinaryFeatureRecord &record);
[[nodiscard]] BinaryFeatureRecord binaryFeaturesFromJson(const QJsonObject &object);
[[nodiscard]] bool validateBinaryFeaturesJson(const QJsonObject &object, QString *error = nullptr);

struct BinarySimilarityOptions {
    double weightSectionContent = 0.30;
    double weightSectionLayout = 0.15;
    double weightImports = 0.15;
    double weightExports = 0.15;
    double weightLibraries = 0.15;
    double weightBuildMetadata = 0.10;
    double strongThreshold = 0.75;
    double partialThreshold = 0.50;
    double weakThreshold = 0.30;
    int maxSamplesPerDimension = 8;
    int maxTotalMatchSamples = 24;
    int maxTotalConflictSamples = 24;
};

struct BinarySimilarityDimension {
    QString key;
    QString label;
    bool availableOld = false;
    bool availableNew = false;
    bool compared = false;
    bool skippedForArchitectureBoundary = false;
    double weight = 0.0;
    double score = 0.0;
    int shared = 0;
    int oldCount = 0;
    int newCount = 0;
    QStringList sharedSamples;
    QStringList oldOnlySamples;
    QStringList newOnlySamples;
    QString explanation;
};

struct BinarySimilarityResult {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.binary-similarity.v1");
    QString algorithm = QString::fromLatin1(kBinarySimilarityAlgorithm);
    QString featureSchema = QString::fromLatin1(kBinaryFeatureSchema);
    QString policyVersion = QString::fromLatin1(kBinarySimilarityPolicy);
    QString oldArtifactSha256;
    QString newArtifactSha256;
    QString oldFirmwareSha;
    QString newFirmwareSha;
    QString oldPath;
    QString newPath;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    QString oldFormat;
    QString newFormat;
    QString oldArchitecture;
    QString newArchitecture;
    bool sameArchitecture = false;
    bool sameFormat = false;
    bool architecturesCompatible = false;
    bool byteIdentical = false;
    bool normalizedContentIdentical = false;
    bool exactSectionContentMatch = false;
    bool exactSegmentContentMatch = false;
    QString oldContentIdentityBasis;
    QString newContentIdentityBasis;
    bool instructionComparisonPerformed = false;
    bool featureCoverageSufficient = false;
    QString identityClass; // exact_full_bytes | exact_normalized_content | exact_section_content | exact_segment_content | approximate | none
    QString relation; // exact_full_content | exact_normalized_content | exact_section_content | exact_segment_content | high_similarity_candidate |
        // partial_similarity_candidate | weak_similarity_candidate | cross_architecture_metadata_candidate |
        // cross_format_metadata_candidate | inconclusive_compatible | inconclusive_architecture_boundary | unavailable
    QString relationLabel;
    double score = 0.0; // weighted Jaccard score over compared dimensions; not a probability
    double featureCoverage = 0.0; // compared weight sum before normalization; not a confidence probability
    double thresholdUsed = 0.0;
    QString thresholdPolicy;
    QVector<BinarySimilarityDimension> dimensions;
    QStringList matchingFeatures;
    QStringList conflictingFeatures;
    QStringList comparedDimensions;
    QStringList unavailableDimensions;
    QStringList retrievalReasons;
    QString explanation;
    QString limitation;
};

/// Compare two versioned executable feature records. Scores are deterministic weighted Jaccard
/// evidence indicators over documented dimensions, never probabilities of common origin or proof
/// of behavioral equivalence. Cross-architecture/format comparisons are metadata/interface-only.
[[nodiscard]] BinarySimilarityResult compareBinaryFeatures(const BinaryFeatureRecord &oldFeatures,
                                                           const BinaryFeatureRecord &newFeatures,
                                                           const BinarySimilarityOptions &options = {},
                                                           const CancellationToken &token = {});

/// Convenience direct-payload comparison using static feature extraction only.
[[nodiscard]] BinarySimilarityResult compareBinaryPayloads(const QByteArray &oldPayload, const QByteArray &newPayload,
                                                           const BinarySimilarityOptions &options = {},
                                                           const CancellationToken &token = {});

struct BinaryCandidateOptions {
    int maxPostingsPerToken = 128;
    int maxCandidates = 256;
    int maxComparisons = 512;
    int maxResults = 100;
    double minSizeRatio = 0.25;
    bool includeSameFirmware = true;
    bool includeCrossArchitectureMetadata = false;
    bool includeSameArtifactOccurrence = false;
};

struct BinaryCandidateSearchResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kBinaryCandidateSchema);
    QString algorithm = QString::fromLatin1(kBinarySimilarityAlgorithm);
    QString featureSchema = QString::fromLatin1(kBinaryFeatureSchema);
    QString policyVersion = QString::fromLatin1(kBinarySimilarityPolicy);
    QString targetArtifactSha256;
    QString targetFirmwareSha256;
    QString targetPath;
    int indexedFeatureCount = 0;
    int candidatesGenerated = 0;
    int candidatesCompared = 0;
    int resultCount = 0;
    QStringList candidateBasis;
    bool truncated = false;
    QStringList truncationReasons;
    QVector<BinarySimilarityResult> results;
    QString explanation;
    QString limitation;
};

/// Bounded inverted-index candidate retrieval over feature records. Candidate generation is kept
/// separate from detailed scoring and never performs an unrestricted all-pairs comparison.
class BinaryFeatureIndex {
public:
    explicit BinaryFeatureIndex(const QVector<BinaryFeatureRecord> &records = {});

    [[nodiscard]] bool add(const BinaryFeatureRecord &record);
    [[nodiscard]] int size() const noexcept { return static_cast<int>(records_.size()); }
    [[nodiscard]] const QVector<BinaryFeatureRecord> &records() const noexcept { return records_; }
    [[nodiscard]] bool findTarget(const QVector<BinaryFeatureRecord> &records, const QString &artifactSha256,
                                  const QString &firmwareSha256, const QString &path, int *outIndex) const;

    [[nodiscard]] BinaryCandidateSearchResult search(const QString &targetArtifactSha256,
                                                     const BinaryCandidateOptions &options = {},
                                                     const QString &targetFirmwareSha256 = {},
                                                     const QString &targetPath = {},
                                                     const CancellationToken &token = {}) const;

private:
    QVector<BinaryFeatureRecord> records_;
    QHash<QString, QVector<int>> byRawSha_;
    QHash<QString, QVector<int>> byNormalizedSha_;
    QHash<QString, QVector<int>> bySectionHash_;
    QHash<QString, QVector<int>> byToken_;
    int skippedRecords_ = 0;
};

[[nodiscard]] QJsonObject binarySimilarityResultToJson(const BinarySimilarityResult &result);
[[nodiscard]] QJsonObject binaryCandidateSearchToJson(const BinaryCandidateSearchResult &result);
[[nodiscard]] QJsonObject binarySimilarityReportToJson(const QVector<BinarySimilarityResult> &results,
                                                       const QString &schema = QStringLiteral("firmwarescope.binary-similarity-report.v1"));

struct BinaryExactMatchOccurrence {
    QString artifactSha256;
    QString firmwareSha;
    QString firmwareLabel;
    QString kind;
    QString scope;
    QString path;
    QString name;
    QString origin;
    bool derived = false;
    uint64_t sourceOffset = kInvalidOffset;
    QString provenance;
};

struct BinaryExactMatchGroup {
    QString identityClass; // exact_full_bytes | exact_normalized_content | exact_section_content | exact_segment_content
    QString explanation;
    QVector<BinaryExactMatchOccurrence> occurrences;
};

struct BinaryExactMatchResult {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.binary-exact-matches.v1");
    QString targetArtifactSha256;
    QString targetFirmwareSha256;
    QString targetPath;
    bool targetFound = false;
    QVector<BinaryExactMatchGroup> groups;
    QString limitation;
};

/// Find explicit exact identity groups across indexed occurrences: full bytes, normalized content
/// sections and identical supported section-content sets. Metadata-only similarity is never included.
[[nodiscard]] BinaryExactMatchResult findExactBinaryMatches(const CorpusIndex &corpus, const QString &artifactSha256,
                                                            const QString &firmwareSha256 = {},
                                                            const QString &path = {},
                                                            const CancellationToken &token = {});
[[nodiscard]] QJsonObject binaryExactMatchToJson(const BinaryExactMatchResult &result);

/// Deterministic metadata-only Markdown reports suitable for research archives. They include
/// methodology, compared scopes, evidence samples and limitations; no executable bytes are embedded.
[[nodiscard]] QByteArray renderBinarySimilarityMarkdown(const BinarySimilarityResult &result);
[[nodiscard]] QByteArray renderBinaryCandidateSearchMarkdown(const BinaryCandidateSearchResult &result);
[[nodiscard]] QByteArray renderBinaryExactMatchMarkdown(const BinaryExactMatchResult &result);

} // namespace fs
