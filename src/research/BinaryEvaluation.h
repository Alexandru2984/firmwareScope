#pragma once

#include "core/Cancellation.h"

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kBinaryEvalDatasetSchema = "firmwarescope.binary-eval-dataset.v1";
inline constexpr const char *kBinaryEvalResultSchema = "firmwarescope.binary-eval-result.v1";

struct BinaryEvalEntry {
    QString id;
    QString path; // resolved local path (never executed)
    QString declaredArchitecture;
    QString declaredFormat;
    QString family;
    QString transformation;
    QString description;
    QString sha256; // copied input bytes digest, not the manifest file
    QString manifestPath;
    QString manifestSourcePath;
};

struct BinaryEvalPairResult {
    QString oldId;
    QString newId;
    QString groundTruth; // exact_duplicate | related_variant | unrelated
    QString transformation;
    QString relation;
    QString relationLabel;
    bool predictedCandidate = false;
    bool predictedExactFull = false;
    bool groundTruthPositive = false;
    double score = 0.0;
    double featureCoverage = 0.0;
    bool architectureCompatible = false;
    bool instructionComparisonPerformed = false;
    QStringList retrievalReasons;
    QString limitation;
};

struct BinaryEvalThresholdMetrics {
    double threshold = 0.0;
    int truePositive = 0;
    int falsePositive = 0;
    int trueNegative = 0;
    int falseNegative = 0;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    double accuracy = 0.0;
};

struct BinaryFunctionEvalPair {
    QString oldId;
    QString newId;
    QString oldName;
    QString newName;
    QString expectedClass; // match | exact | plausible | ambiguous
    QString predictedKind;
    QString predictedNewName;
    QString status; // true_positive | false_positive | false_negative
    QString detail;
};

struct BinaryFunctionEvalMetrics {
    int pairsEvaluated = 0;
    int pairsIncomparable = 0;
    int expectedMappings = 0;
    int truePositive = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    bool scopeOnly = true;
    QString scopeNote;
    QVector<BinaryFunctionEvalPair> entries;
    QStringList warnings;
};

struct BinaryEvaluationResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kBinaryEvalResultSchema);
    QString datasetName;
    QString datasetSchema;
    QString datasetPath;
    QString datasetSha256;
    QString sourceProvenance;
    QString featureSchema = QStringLiteral("firmwarescope.binary-features.v1");
    QString featureAlgorithm = QStringLiteral("firmwarescope.binary-feature-extraction.v1");
    QString similarityAlgorithm = QStringLiteral("firmwarescope.structural-weighted-jaccard.v1");
    QString similarityPolicy = QStringLiteral("firmwarescope.similarity-policy.v1");
    int entryCount = 0;
    int pairCount = 0;
    int relatedPairCount = 0;
    int unrelatedPairCount = 0;
    int exactDuplicatePairCount = 0;
    QHash<QString, int> labelCounts;
    QHash<QString, int> transformationCounts;
    QHash<QString, int> architectureEntryCounts;
    int truePositive = 0;
    int falsePositive = 0;
    int trueNegative = 0;
    int falseNegative = 0;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    double accuracy = 0.0;
    int exactGroundTruthCount = 0;
    int exactTruePositive = 0;
    int exactFalsePositive = 0;
    int exactFalseNegative = 0;
    double exactPrecision = 0.0;
    double exactRecall = 0.0;
    double exactF1 = 0.0;
    int candidateQueries = 0;
    int candidateHits = 0;
    double candidateRetrievalRecall = 0.0;
    int crossArchitecturePairs = 0;
    int crossFormatPairs = 0;
    int boundaryViolations = 0;
    QStringList boundaryViolationDetails;
    QVector<BinaryEvalPairResult> pairs;
    QVector<BinaryEvalThresholdMetrics> thresholds;
    BinaryFunctionEvalMetrics functionMetrics;
    bool truncated = false;
    QStringList warnings;
    QString limitation;
    QString methodology;
};

/// Execute a deterministic labelled evaluation dataset containing local harmless binaries. Does
/// not execute fixtures; computes static features, pairwise similarity outcomes, threshold sweep,
/// exact-match metrics, candidate-retrieval recall and optional function-correspondence metrics
/// against manifest-declared ground truth only.
[[nodiscard]] BinaryEvaluationResult evaluateBinaryDataset(const QString &manifestPath, const QString &fixtureDir,
                                                           int maxEntries = 128, int maxPairs = 4096,
                                                           const CancellationToken &token = {});
[[nodiscard]] QJsonObject binaryEvaluationToJson(const BinaryEvaluationResult &result);

} // namespace fs
