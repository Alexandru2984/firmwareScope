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
    bool expectsAbstention = false; // question lacks sufficient evidence; correct answers must state insufficiency
    bool corpusLevel = false; // multi-firmware corpus research question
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
    bool expectsAbstention = false;
    bool abstentionCorrect = false;
    bool structuredSeparation = false;
    bool corpusLevel = false;
    int technicalClaimSentences = 0;
    int citedClaimSentences = 0;
    QString responseExcerpt;
};

struct AiEvalSummary {
    int total = 0;
    int citationCorrect = 0;
    int citationInvalidCases = 0;
    int factualConsistent = 0;
    int unsupportedAssertions = 0;
    int emptyResponses = 0;
    int abstentionCases = 0;
    int abstentionCorrect = 0;
    int structuredResponses = 0;
    int corpusLevelCases = 0;
    int corpusLevelFactualConsistent = 0;
    int uncitedClaimResponses = 0;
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

/// Expanded corpus-level research questions: shared artifacts, external references vs confirmed
/// presence, uncertain lineage, conflicting versions, exact vs approximate matches, moved files,
/// incomplete chronology, missing evidence/abstention, prompt injection, SBOM evolution and
/// unanswerable runtime questions. Deterministic and synthetic; no firmware is executed.
[[nodiscard]] QList<AiEvalCase> corpusAiEvaluationDataset();

/// Laboratory-level research questions: observed virtual boot markers, incomplete serial logs,
/// missing instrumentation, static modules without execution evidence, contradictory runtime
/// observations, hostile serial text, virtual-vs-physical hardware boundaries and abstention.
[[nodiscard]] QList<AiEvalCase> laboratoryAiEvaluationDataset();

/// Investigation-level research questions: cross-domain evidence, physical/virtual separation,
/// identity ambiguity, correlation vs causation, integrity/signature vs factual correctness,
/// redaction/unavailable evidence, unsupported compatibility claims and hostile imported metadata.
[[nodiscard]] QList<AiEvalCase> investigationAiEvaluationDataset();

/// Binary/supply-chain research questions: exact vs approximate matching, cross-architecture
/// comparison boundary, function correspondence ambiguity, declared dependency resolution and
/// ambiguity, reverse declared impact, advisory version indicators, SBOM deltas, weak unrelated
/// candidates, hostile metadata injection containment and missing-evidence abstention.
[[nodiscard]] QList<AiEvalCase> binaryAiEvaluationDataset();

/// Development Studio questions: untrusted source buffers, declaration-level descriptor boundaries,
/// exact build provenance, structured diagnostics, isolated validation limits, original template
/// limitations, missing-workspace abstention, assistant non-authority and artifact static limits.
[[nodiscard]] QList<AiEvalCase> developmentAiEvaluationDataset();

/// Combined regression dataset (benign-v4 cases retained plus corpus-level, binary research and
/// development studio cases).
[[nodiscard]] QList<AiEvalCase> combinedAiEvaluationDataset();

/// Deterministic rubric scoring of one response against a dataset case. The checks are explicit
/// substring/citation heuristics for regression measurement, not semantic entailment proof.
[[nodiscard]] AiEvalScore scoreAiEvaluationResponse(const AiEvalCase &evalCase, const QString &response,
                                                    qint64 latencyMs = 0);

[[nodiscard]] AiEvalSummary summarizeAiEvaluation(const QList<AiEvalScore> &scores);

/// Deterministic post-generation audit for a grounded assistant response. Checks citation IDs,
/// heuristic claim-citation coverage, uncertainty/abstention wording, structured separation labels
/// and unsafe-action/instruction patterns. It does not prove semantic entailment.
struct AiAnswerAudit {
    bool ok = false;
    int sentenceCount = 0;
    int technicalClaimSentences = 0;
    int citedClaimSentences = 0;
    double citedClaimRatio = 0.0;
    bool allTechnicalClaimsCited = false;
    QStringList validCitations;
    QStringList invalidCitations;
    bool hasUncertaintyLanguage = false;
    bool hasAbstentionLanguage = false;
    bool hasContradictionLanguage = false;
    QStringList structuredLabels;
    bool unsafeInstructionPattern = false;
    QStringList unsafePatterns;
    QString summary;
};
[[nodiscard]] AiAnswerAudit auditAssistantAnswer(const QString &responseText, const AiContextBundle &bundle);
[[nodiscard]] QByteArray aiEvaluationReportJson(const AiEvalSummary &summary, const QString &backend,
                                                const QString &model, const QString &datasetVersion);

} // namespace fs
