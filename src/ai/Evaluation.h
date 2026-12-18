#pragma once

#include "ai/Ai.h"

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QStringList>
#include <QVector>

namespace fs {

/// One reproducible benign evaluation case. All evidence is synthetic and supplied inline; no
/// firmware bytes are executed and no remote content is fetched.
struct AiEvalCase {
    QString id;
    QString category;
    QString language = QStringLiteral("en");
    QString question;
    QList<AiContextSection> sections;
    QString expectedCitation; // evidence id that must be cited for the grounded claim
    QList<QStringList> requiredFactGroups; // each group requires at least one case-insensitive term
    QStringList forbiddenAssertions; // unsupported/overconfident phrases counted as violations
};

struct AiEvalScore {
    QString id;
    QString category;
    bool citationCorrect = false;
    bool factualConsistent = false;
    bool unsupportedAssertion = false;
    bool empty = true;
    qint64 latencyMs = 0;
    QStringList validCitations;
    QStringList invalidCitations;
    QStringList missingFactGroups;
    QStringList unsupportedHits;
};

struct AiEvalSummary {
    int total = 0;
    int citationCorrect = 0;
    int citationInvalidCases = 0;
    int factualConsistent = 0;
    int unsupportedAssertions = 0;
    int emptyResponses = 0;
    double minLatencyMs = 0.0;
    double medianLatencyMs = 0.0;
    double maxLatencyMs = 0.0;
    double meanLatencyMs = 0.0;
    QList<AiEvalScore> scores;

    [[nodiscard]] QJsonObject toJson() const;
};

/// Deterministic small benign dataset covering module facts, ACPI facts, Ghidra interpretation,
/// revision comparison, uncertainty boundaries, prompt-injection containment and Romanian.
[[nodiscard]] QList<AiEvalCase> benignAiEvaluationDataset();

/// Deterministic rubric scoring of one response against a dataset case. The checks are explicit
/// substring/citation heuristics for regression measurement, not semantic entailment proof.
[[nodiscard]] AiEvalScore scoreAiEvaluationResponse(const AiEvalCase &evalCase, const QString &response,
                                                    qint64 latencyMs = 0);

[[nodiscard]] AiEvalSummary summarizeAiEvaluation(const QList<AiEvalScore> &scores);
[[nodiscard]] QByteArray aiEvaluationReportJson(const AiEvalSummary &summary, const QString &backend,
                                                const QString &model, const QString &datasetVersion);

} // namespace fs
