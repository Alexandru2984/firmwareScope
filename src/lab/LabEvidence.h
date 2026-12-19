#pragma once

#include "core/Cancellation.h"
#include "lab/LabTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

class CorpusIndex;
struct LabBuildResult;

/// Index metadata-only laboratory observation records into an existing research corpus.
[[nodiscard]] bool indexLabExperimentInCorpus(CorpusIndex &idx, const LabExperimentResult &r, QString *error = nullptr);
[[nodiscard]] bool indexLabBuildInCorpus(CorpusIndex &idx, const LabBuildResult &b, QString *error = nullptr);

/// Parse raw serial output into bounded raw lines and structured laboratory events. This is a
/// pure parser: it never executes or interprets content as commands. Structured markers must
/// start with "FSLAB:". ANSI terminal escapes are stripped from parsed lines but preserved on disk.
[[nodiscard]] LabSerialTrace parseLabSerialTrace(const QByteArray &raw, int maxLines = 8000,
                                                 int maxLineLength = 1000);
[[nodiscard]] bool labMarkerPresent(const LabSerialTrace &trace, const QString &expectedMarker);
[[nodiscard]] QJsonObject labSerialEventToJson(const LabSerialEvent &event);
[[nodiscard]] QJsonObject labSerialTraceToJson(const LabSerialTrace &trace);
[[nodiscard]] QJsonObject labMemoryDescriptorToJson(const LabMemoryDescriptor &d);
[[nodiscard]] QJsonObject labAcpiObservationToJson(const LabAcpiObservation &a);
[[nodiscard]] QJsonObject labSmbiosObservationToJson(const LabSmbiosObservation &s);

/// Parse either a standard or authenticated EDK II variable-store record stream from a regular
/// non-symlink file or in-memory image. Bounded file size and record counts. Only metadata and
/// value hashes are retained; data bytes stay in memory during parsing.
[[nodiscard]] LabNvramStore parseLabNvramStore(const QByteArray &bytes, const QString &sourceLabel = {});
[[nodiscard]] LabNvramStore parseLabNvramFile(const QString &path, QString *error = nullptr);
[[nodiscard]] LabNvramDiff compareLabNvramStores(const LabNvramStore &before, const LabNvramStore &after);
[[nodiscard]] QJsonObject labNvramStoreToJson(const LabNvramStore &store, bool includeValues = false);
[[nodiscard]] QJsonObject labNvramDiffToJson(const LabNvramDiff &diff);

/// Collect bounded static firmware observations using the existing read-only firmware parser and
/// ACPI scanner (and optional ACPICA iasl analysis through the existing AML pipeline).
struct LabStaticObserveOptions {
    bool analyzeAcpi = true;
    bool useExternalIasl = true;
    QString iaslPath;
    int maxAcpiTables = 96;
    int maxNodes = 200000;
};
[[nodiscard]] LabStaticObservations collectLabStaticObservations(const QString &firmwarePath,
                                                                 const LabStaticObserveOptions &options = {},
                                                                 const CancellationToken &token = {});
[[nodiscard]] QJsonObject labStaticObservationsToJson(const LabStaticObservations &obs);

/// Correlate bounded static firmware evidence with a recorded experiment observation.
[[nodiscard]] LabRuntimeCorrelation correlateLabRuntimeEvidence(const LabStaticObservations &staticObs,
                                                                const LabExperimentResult &experiment,
                                                                const CancellationToken &token = {});
[[nodiscard]] QJsonObject labRuntimeCorrelationToJson(const LabRuntimeCorrelation &c);

/// Compare two recorded experiments. Environmental differences are labelled separately from
/// observed firmware/application behavior differences; observed equality is never proof of
/// complete behavioral equivalence.
[[nodiscard]] LabExperimentComparison compareLabExperiments(const LabExperimentResult &left,
                                                            const LabExperimentResult &right);
[[nodiscard]] QJsonObject labExperimentComparisonToJson(const LabExperimentComparison &c);

/// Deterministic HardwareScope-ready observation export (versioned; no network dependency).
[[nodiscard]] QJsonObject buildHardwareScopeObservationExport(const LabExperimentResult &result,
                                                              const LabStaticObservations *staticObs = nullptr,
                                                              const LabExperimentComparison *comparison = nullptr,
                                                              const LabRuntimeCorrelation *correlation = nullptr);

/// Research dossier integration: build a metadata-only ResearchDossier from one or two experiment
/// results and optional static observations, then serialize inside the existing investigation
/// bundle envelope with an additional validated laboratoryObservation section. No firmware bytes,
/// private keys, shell command lines or host credentials are included.
struct LabDossierInput {
    QString title;
    QString scope;
    QString createdAt;
    QStringList notes;
    QStringList unresolvedQuestions;
    QVector<LabExperimentResult> experiments;
    QVector<LabStaticObservations> staticObservations;
    const LabExperimentComparison *comparison = nullptr;
    const LabRuntimeCorrelation *correlation = nullptr;
};
[[nodiscard]] QByteArray exportLabResearchDossier(const LabDossierInput &input, QString *error = nullptr);
struct LabDossierInspection {
    bool ok = false;
    QString error;
    QString dossierSchema;
    QString laboratorySchema;
    QString bundleSchema;
    QString title;
    int experimentCount = 0;
    int evidenceCount = 0;
    int comparisonCount = 0;
    int observationCount = 0;
    QStringList warnings;
    QStringList limitations;
    QJsonObject sectionSummary;
    QJsonObject toJson() const;
};
[[nodiscard]] LabDossierInspection inspectLabResearchDossier(const QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] bool writeLabDossierFile(const QString &path, const QByteArray &bytes, bool overwrite,
                                       QString *error = nullptr);

} // namespace fs
