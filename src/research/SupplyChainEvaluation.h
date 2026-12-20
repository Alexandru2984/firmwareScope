#pragma once

#include "core/Cancellation.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kSupplyChainEvalDatasetSchema = "firmwarescope.supply-chain-eval-dataset.v1";
inline constexpr const char *kSupplyChainEvalResultSchema = "firmwarescope.supply-chain-eval-result.v1";

struct SupplyChainEvalOptions {
    int maxCases = 64;
    int maxFixtureBytes = 64 * 1024 * 1024;
};

struct ComponentEvalExpectation {
    QString componentId;
    QString state;
    QString version;
    bool conflictExpected = false;
};

struct ComponentEvalCaseResult {
    QString id;
    QString description;
    int expectedPositives = 0;
    int truePositive = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    bool trueNegativeCase = false;
    bool exactCaseMatch = false;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    int conflictExpectedCount = 0;
    int conflictDetectedCount = 0;
    QStringList predictedComponents;
    QStringList missingExpected;
    QStringList unexpectedPredicted;
    QStringList stateOrVersionMismatches;
    QStringList warnings;
};

struct DependencyEvalExpectation {
    QString fromContains;
    QString declarationKind;
    QString targetName;
    QString state;
    int candidateCount = -1;
};

struct DependencyEvalCaseResult {
    QString id;
    QString description;
    int expectedCount = 0;
    int truePositive = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    int ambiguousEdgeCount = 0;
    int unresolvedEdgeCount = 0;
    int totalGraphNodes = 0;
    int totalGraphEdges = 0;
    bool truncated = false;
    QStringList missingExpected;
    QStringList unexpectedPredicted;
    QStringList stateMismatches;
    QStringList warnings;
};

struct AmbiguityEvalCaseResult {
    QString id;
    QString kind;
    QString description;
    bool detected = false;
    int expectedCandidates = 0;
    int detectedCandidates = 0;
    QString detail;
};

struct SupplyChainEvaluationResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kSupplyChainEvalResultSchema);
    QString datasetName;
    QString datasetPath;
    QString datasetSha256;
    QString sourceProvenance;
    int componentCaseCount = 0;
    int componentExpectedTotal = 0;
    int componentTruePositive = 0;
    int componentFalsePositive = 0;
    int componentFalseNegative = 0;
    int componentTrueNegativeCases = 0;
    int componentExactCaseMatches = 0;
    double componentPrecision = 0.0;
    double componentRecall = 0.0;
    double componentF1 = 0.0;
    double componentCaseAccuracy = 0.0;
    int dependencyCaseCount = 0;
    int dependencyExpectedTotal = 0;
    int dependencyTruePositive = 0;
    int dependencyFalsePositive = 0;
    int dependencyFalseNegative = 0;
    double dependencyPrecision = 0.0;
    double dependencyRecall = 0.0;
    double dependencyF1 = 0.0;
    int ambiguityCaseCount = 0;
    int ambiguityDetected = 0;
    double ambiguityRecall = 0.0;
    QVector<ComponentEvalCaseResult> componentResults;
    QVector<DependencyEvalCaseResult> dependencyResults;
    QVector<AmbiguityEvalCaseResult> ambiguityResults;
    QStringList warnings;
    QString methodology;
    QString limitation;
};

/// Execute deterministic labelled supply-chain evaluation cases: actual embedded component
/// identification (reference metadata, package manifests, ELF symbols) and actual declared
/// dependency resolution over generated synthetic CPIO fixtures, plus ambiguity detection cases.
/// Fixtures are parsed statically and never executed. Results are regression measurements on a
/// bounded synthetic dataset, not production accuracy guarantees.
[[nodiscard]] SupplyChainEvaluationResult evaluateSupplyChainDataset(const QString &manifestPath, const QString &fixtureDir,
                                                                     const SupplyChainEvalOptions &options = {},
                                                                     const CancellationToken &token = {});
[[nodiscard]] QJsonObject supplyChainEvaluationToJson(const SupplyChainEvaluationResult &result);

} // namespace fs
