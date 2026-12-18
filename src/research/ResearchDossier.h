#pragma once

#include "core/Cancellation.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct DossierFirmwareRef {
    QString sha256;
    QString label;
    QString manufacturer;
    QString deviceFamily;
    QString deviceModel;
    QString versionLabel;
    QString architecture;
    QString formatKey;
    QString operatingSystem;
    QString provenance;
    qint64 size = 0;
    QString parserVersion;
    QStringList limitations;
    QJsonObject externalTools;
};

struct DossierEvidenceRef {
    QString id;
    QString kind; // firmware_image | artifact | component | comparison | certificate | finding | note | external_tool | observation
    QString description;
    QString firmwareSha;
    QString artifactSha;
    QString artifactPath;
    QString classification; // confirmed_observation | probable | heuristic | user_supplied | tool_output | unresolved
    QString source;
    QString limitation;
};

struct DossierFinding {
    QString id;
    QString title;
    QString statement;
    QString classification; // confirmed | probable | heuristic | unresolved | contradictory
    QStringList evidenceRefs;
    QStringList contradictions;
    QStringList limitations;
    QJsonObject details;
};

struct DossierComparison {
    QString id;
    QString kind; // executable_similarity | function_compare | component_lineage | filesystem_evolution | sbom_evolution | source_provenance | research_graph | external_tool
    QString title;
    QString oldFirmwareSha;
    QString newFirmwareSha;
    QJsonObject payload;
    QString limitation;
};

struct DossierNote {
    QString id;
    QString text;
    QString createdAt;
    QString authorLabel;
};

struct ResearchDossierInput {
    QString title;
    QString scope;
    QString methodology;
    QString createdAt;
    QString corpusFingerprint;
    QVector<DossierFirmwareRef> firmwares;
    QVector<DossierEvidenceRef> evidence;
    QVector<DossierFinding> findings;
    QVector<DossierComparison> comparisons;
    QVector<DossierNote> notes;
    QStringList knownLimitations;
    QStringList unresolvedQuestions;
    QStringList toolVersions;
    bool containsUserNotes = true;
};

struct ResearchDossier {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.research-dossier.v1");
    QString title;
    QString scope;
    QString methodology;
    QString createdAt;
    QString corpusFingerprint;
    QVector<DossierFirmwareRef> firmwares;
    QVector<DossierEvidenceRef> evidence;
    QVector<DossierFinding> findings;
    QVector<DossierComparison> comparisons;
    QVector<DossierNote> notes;
    QStringList knownLimitations;
    QStringList unresolvedQuestions;
    QStringList toolVersions;
    QStringList contradictions;
    QStringList warnings;
    bool containsUserNotes = true;
};

struct DossierInspection {
    bool ok = false;
    QString error;
    QString bundleSchema;
    QString dossierSchema;
    QString title;
    QString scope;
    QString exportedAt;
    QString sourceLabel;
    QString sourceSha256;
    int firmwareCount = 0;
    int evidenceCount = 0;
    int findingCount = 0;
    int comparisonCount = 0;
    int noteCount = 0;
    int limitationCount = 0;
    int unresolvedQuestionCount = 0;
    int contradictionCount = 0;
    QStringList classifications;
    QStringList warnings;
    QString safetyNote;
};

/// Build a bounded research dossier. Evidence references, finding classifications and all text are
/// validated/clipped; no firmware bytes or extracted executable payloads are included.
[[nodiscard]] ResearchDossier buildResearchDossier(const ResearchDossierInput &input, const CancellationToken &token = {});

/// Serialize as an extended portable investigation bundle (inline API, no shell helpers).
[[nodiscard]] QByteArray serializeResearchDossier(const ResearchDossier &dossier);
[[nodiscard]] QByteArray serializeResearchDossierEnvelope(const QJsonObject &envelope, QString *error = nullptr);

/// Parse and validate a dossier exported by serializeResearchDossier (bounded untrusted JSON; never
/// executes or follows any instruction-like text).
[[nodiscard]] DossierInspection inspectResearchDossier(const QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] DossierInspection readResearchDossierFile(const QString &path);
[[nodiscard]] QJsonObject dossierInspectionToJson(const DossierInspection &inspection);
[[nodiscard]] QJsonObject researchDossierToJson(const ResearchDossier &dossier);

/// Human-readable Markdown report (all values treated as plain text).
[[nodiscard]] QByteArray renderResearchDossierMarkdown(const ResearchDossier &dossier);

/// Safe no-clobber/symlink-safe dossier writer (reuses the investigation bundle writer bounds).
[[nodiscard]] bool writeResearchDossierFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error = nullptr);

} // namespace fs
