#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

inline constexpr const char *kResearchCaseEvidenceSchema = "firmwarescope.case-research-evidence.v1";

/// One metadata-only research report reference attached to a persistent investigation case.
/// Attachment never creates hypotheses/findings automatically and never stores firmware payloads.
struct ResearchCaseEvidenceResult {
    bool ok = false;
    QString error;
    CaseEvidenceRecord evidence;
    QString reportSchema;
    QString reportSha256;
    QString summary;
    QStringList limitations;
    QJsonObject metadata;
};

/// Supported report kinds mapped to their expected report schemas.
[[nodiscard]] QStringList supportedResearchEvidenceKinds();
[[nodiscard]] bool researchEvidenceKindExpectsSchema(const QString &kind, const QString &schema);

/// Pure conversion of a completed successful research report JSON into a CaseEvidenceRecord.
/// Validates kind/schema pairing and bounded metadata size; all text fields are data, never
/// executed or interpreted. Empty reportBytes means the canonical compact JSON is digested.
[[nodiscard]] ResearchCaseEvidenceResult convertResearchReportToCaseEvidence(const QJsonObject &report,
                                                                             const QByteArray &reportBytes,
                                                                             const QString &caseId, const QString &kind,
                                                                             const QString &title = {},
                                                                             const QString &createdAt = {});

/// Reads a bounded regular non-symlink report file and records it as metadata-only case evidence
/// in the given corpus. Returns explicit errors for missing cases, malformed/wrong-schema reports,
/// duplicate evidence ids and unsafe files. No finding is created.
[[nodiscard]] ResearchCaseEvidenceResult recordResearchReportFileInCase(CorpusIndex &corpus, const QString &caseId,
                                                                        const QString &kind, const QString &reportPath,
                                                                        const QString &title = {},
                                                                        const QString &createdAt = {},
                                                                        const CancellationToken &token = {});

/// Records an in-memory research report (for example from the native workspace) as metadata-only
/// case evidence. The report is never serialized to disk by this function.
[[nodiscard]] ResearchCaseEvidenceResult recordResearchReportInCase(CorpusIndex &corpus, const QString &caseId,
                                                                    const QString &kind, const QJsonObject &report,
                                                                    const QByteArray &reportBytes = {},
                                                                    const QString &title = {},
                                                                    const QString &createdAt = {});

} // namespace fs
