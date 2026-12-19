#pragma once

#include "core/Cancellation.h"
#include "forensics/ForensicsTypes.h"
#include "lab/LabTypes.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

/// Bounded, domain-labelled platform snapshot derived only from an explicit source. Empty values
/// mean unavailable; no field is synthesized from product-name similarity or host probing.
struct PlatformSnapshot {
    QString snapshotId;
    QString sourceLabel;
    QString observationDomain;
    QString sourceKind;
    QString documentSha256;
    QString observedAt;
    bool synthetic = false;
    QJsonObject provenance;
    QString firmwareSha256;
    QString firmwareFormat;
    QString firmwareParserVersion;
    QString firmwareRevision;
    QString firmwareVendor;
    QString firmwareVersion;
    QString manufacturer;
    QString productName;
    QString boardManufacturer;
    QString boardProduct;
    QString boardVersion;
    QString systemSerial;
    QString systemUuid;
    QString hostname;
    QString cpuArchitecture;
    QString cpuModel;
    int cpuLogicalCount = 0;
    bool hasMemory = false;
    double memoryTotalMiB = 0.0;
    QStringList pciDeviceIds;
    QStringList acpiTableSignatures;
    QStringList smbiosStructureTypes;
    QStringList firmwareRevisionLabels;
    QJsonObject telemetrySummary;
    QJsonObject powerThermal;
    QJsonObject metadata;
    QStringList missingFields;
    QStringList inferredFields;
    QStringList conflictingFields;
    QStringList redactedFields;
};

struct PlatformIdentityMatch {
    QString leftId;
    QString rightId;
    QString leftDomain;
    QString rightDomain;
    QString status; // exact | partial | ambiguous | conflicting | unavailable
    QString scope; // firmware_artifact_identity | platform_identity | unavailable
    QStringList matchedFields;
    QStringList mismatchedFields;
    QStringList unavailableFields;
    QStringList evidence;
    QString explanation;
    bool domainSeparated = false;
};

struct PlatformDiscrepancyRow {
    QString field;
    QString status; // consistent | different | missing_source_a | missing_source_b | incomparable | ambiguous | unsupported
    QJsonValue leftValue;
    QJsonValue rightValue;
    QString normalizationRule;
    QString explanation;
    bool domainSeparated = false;
    QStringList evidence;
};

struct PlatformDiscrepancyReport {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.platform.discrepancy-matrix.v1");
    PlatformSnapshot left;
    PlatformSnapshot right;
    PlatformIdentityMatch identity;
    QVector<PlatformDiscrepancyRow> rows;
    QJsonObject summary;
    QStringList limitations;
};

[[nodiscard]] PlatformSnapshot platformSnapshotFromHardwareObservation(const HardwareObservation &obs);
[[nodiscard]] PlatformSnapshot platformSnapshotFromLabExperiment(const LabExperimentResult &result,
                                                                 const LabStaticObservations *staticObs = nullptr);
[[nodiscard]] PlatformSnapshot platformSnapshotFromStaticFirmware(const LabStaticObservations &staticObs,
                                                                  const CorpusFirmwareRecord *record = nullptr);
[[nodiscard]] PlatformSnapshot platformSnapshotFromCorpusRecord(const CorpusFirmwareRecord &record);
[[nodiscard]] PlatformSnapshot platformSnapshotFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QJsonObject platformSnapshotToJson(const PlatformSnapshot &snapshot);
[[nodiscard]] PlatformIdentityMatch resolvePlatformIdentityPair(const PlatformSnapshot &left, const PlatformSnapshot &right);
[[nodiscard]] QVector<PlatformIdentityMatch> resolvePlatformIdentities(const QVector<PlatformSnapshot> &snapshots, int maxPairs = 128);
[[nodiscard]] PlatformDiscrepancyReport comparePlatformEvidence(const PlatformSnapshot &left, const PlatformSnapshot &right,
                                                                const QVector<QString> &fields = {});
[[nodiscard]] QJsonObject platformIdentityMatchToJson(const PlatformIdentityMatch &match);
[[nodiscard]] QJsonObject platformDiscrepancyReportToJson(const PlatformDiscrepancyReport &report);
/// Resolve a CLI/UI source specification (observation:, firmware:, experiment:, corpus-firmware:, observation-sha:).
[[nodiscard]] bool platformSnapshotFromSourceSpec(CorpusIndex *corpus, const QString &spec, const QString &iaslPath, bool noIasl,
                                                  PlatformSnapshot &out, QString *error = nullptr);
[[nodiscard]] QStringList platformComparableFields();

} // namespace fs
