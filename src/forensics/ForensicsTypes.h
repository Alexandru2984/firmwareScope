#pragma once

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kExchangeSchema = "firmwarescope.hardwarescope.exchange.v1";
inline constexpr const char *kLegacyVirtualObservationSchema = "firmwarescope.lab.hardware-scope-observation.v1";
inline constexpr const char *kEvidenceManifestSchema = "firmwarescope.evidence.manifest.v1";
inline constexpr const char *kEvidenceSignatureSchema = "firmwarescope.evidence.signature.v1";
inline constexpr const char *kInvestigationBundleSchema = "firmwarescope.investigation.bundle.v2";
inline constexpr const char *kCampaignSchema = "firmwarescope.lab.campaign.v1";
inline constexpr const char *kCampaignResultSchema = "firmwarescope.lab.campaign-result.v1";
inline constexpr int kExchangeMajor = 1;
inline constexpr int kExchangeMinor = 0;

// Explicit observation domains. Values from one domain are never relabelled as another.
[[nodiscard]] QStringList observationDomains();
[[nodiscard]] bool isKnownObservationDomain(const QString &domain);
[[nodiscard]] bool isPhysicalObservationDomain(const QString &domain);
[[nodiscard]] bool isVirtualObservationDomain(const QString &domain);
[[nodiscard]] bool isSyntheticDomain(const QString &domain);
[[nodiscard]] QString observationDomainDescription(const QString &domain);

struct ExchangeDiagnostic {
    QString severity; // error | warning | info
    QString code;
    QString field;
    QString message;
};

struct ExchangeProvenance {
    QString sourceId;
    QString sourceKind; // static_parser | hardwarescope_import | lab_experiment | synthetic_fixture | analyst | external_tool
    QString producer = QStringLiteral("FirmwareScope");
    QString producerVersion;
    QString collectionMethod;
    QString createdAt;
    QString notes;
    bool synthetic = false;
    // Legacy conversion provenance (preserved as optional exchange provenance fields).
    QString legacySourceSchema;
    QString legacySourceCanonicalSha256;
    QString legacySourceRawSha256;
};

struct ExchangeNegotiation {
    bool compatible = false;
    QString reason;
    QStringList acceptedRequired;
    QStringList acceptedOptional;
    QStringList unsupportedRequired;
    QStringList unsupportedOptional;
    QStringList warnings;
};

struct ExchangeDocument {
    bool ok = false;
    QString error;
    QVector<ExchangeDiagnostic> diagnostics;
    QString schema;
    int contractMajor = 0;
    int contractMinor = 0;
    QString documentType;
    QString observationDomain;
    QString documentId;
    QString createdAt;
    QString producerName;
    QString producerVersion;
    QJsonObject capabilities;
    ExchangeProvenance provenance;
    QJsonObject payload;
    QJsonObject integrity;
    QJsonObject redaction;
    QJsonObject raw;
    QString canonicalSha256;
    // Canonical exchange JSON bytes for the validated representation (converted envelope for legacy input).
    QByteArray canonicalExchangeBytes;
    // Original input identity/profile digests kept distinct from canonicalSha256.
    QString sourceCanonicalSha256;
    QString rawBytesSha256;
    QString priorQtCanonicalSha256;
    // Converted v1 envelope when fromLegacySchema is true.
    QJsonObject convertedDocument;
    bool fromLegacySchema = false;
    bool synthetic = false;
    ExchangeNegotiation negotiation;
};

struct HardwareObservation {
    bool ok = false;
    QString error;
    QString id;
    QString documentType;
    QString schema;
    QString documentSha256;
    QString observationDomain;
    QString observedAt;
    bool synthetic = false;
    ExchangeProvenance provenance;
    QJsonObject identity;
    QJsonObject inventory;
    QJsonObject cpu;
    QJsonObject memory;
    QJsonObject powerThermal;
    QJsonObject telemetryContext;
    QJsonArray pciDevices;
    QJsonArray acpiTables;
    QJsonArray smbiosStructures;
    QJsonArray firmwareRevisions;
    QJsonArray metrics;
    QJsonArray windows;
    QStringList missingFields;
    QStringList inferredFields;
    QStringList conflictingFields;
    QStringList redactedFields;
    QStringList evidenceRefs;
    QJsonObject payload;
    QJsonObject redaction;
    QJsonObject rawDocument;
};

struct TelemetryWindowRecord {
    QString id;
    QString observationId;
    QString documentSha256;
    QString domain;
    bool synthetic = false;
    QString startedAt;
    QString endedAt;
    qint64 durationMs = 0;
    int sampleCount = 0;
    int missingSamples = 0;
    double coveragePercent = 0.0;
    QString aggregation;
    QStringList units;
    QJsonArray metrics;
    QJsonObject provenance;
};

struct IncidentSummaryRecord {
    QString id;
    QString observationId;
    QString documentSha256;
    QString domain;
    bool synthetic = false;
    QString title;
    QString severity;
    QString status;
    QString startedAt;
    QString endedAt;
    QString firmwareSha256;
    QString firmwareRevision;
    QString summary;
    QStringList evidenceRefs;
    QStringList affectedComponents;
    QJsonObject payload;
    QJsonObject provenance;
};

struct BenchmarkSummaryRecord {
    QString id;
    QString observationId;
    QString documentSha256;
    QString domain;
    bool synthetic = false;
    QString name;
    QString toolName;
    QString toolVersion;
    QString startedAt;
    QString endedAt;
    int windowCount = 0;
    int sampleCount = 0;
    QJsonArray metrics;
    QJsonArray windows;
    QJsonObject payload;
    QJsonObject provenance;
};

struct FirmwareRevisionObservation {
    QString id;
    QString observationId;
    QString documentSha256;
    QString domain;
    bool synthetic = false;
    QString firmwareSha256;
    QString firmwareRevision;
    QString versionLabel;
    QString observedAt;
    QString note;
    QJsonObject provenance;
};

struct EvidenceReferenceRecord {
    QString id;
    QString kind;
    QString domain;
    QString sha256;
    QString description;
    QString availability;
    QStringList relatedIds;
    QJsonObject metadata;
};

struct RedactionPolicy {
    bool redactPaths = true;
    bool redactNotes = false;
    bool redactSerialNumbers = true;
    bool redactSmbiosUuids = true;
    bool redactHostnames = true;
    bool redactUsernames = true;
    bool redactMacAddresses = true;
    bool redactStorageIds = true;
    bool redactNvramValues = true;
    bool redactTelemetryValues = false;
    bool redactSoftware = false;
};

struct RedactionResult {
    QJsonObject document;
    QJsonObject summary;
    int redactedFields = 0;
    QStringList redactedCategories;
    QStringList warnings;
};

} // namespace fs
