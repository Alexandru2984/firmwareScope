#pragma once

#include "core/Cancellation.h"
#include "forensics/ForensicsTypes.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct LabExperimentResult;

[[nodiscard]] QStringList exchangeSupportedDocumentTypes();
[[nodiscard]] QStringList exchangeKnownFeatures();
[[nodiscard]] QJsonObject exchangeCatalogJson();
[[nodiscard]] ExchangeNegotiation negotiateExchangeCapabilities(const QJsonObject &capabilities,
                                                                const QStringList &supportedFeatures = {});

/// Bounded read-only exchange parser/validator. Never executes content, never writes files.
/// Accepts the versioned exchange envelope and converts the legacy 0.8.0 virtual observation
/// export (`firmwarescope.lab.hardware-scope-observation.v1`) into the virtual laboratory
/// document type. Invalid documents return ok=false with structured diagnostics and are never
/// partially imported.
[[nodiscard]] ExchangeDocument parseExchangeDocument(const QByteArray &bytes, const CancellationToken &token = {});
[[nodiscard]] ExchangeDocument parseExchangeObject(const QJsonObject &object, const CancellationToken &token = {});
[[nodiscard]] bool loadExchangeDocumentFile(const QString &path, ExchangeDocument &out, QString *error = nullptr,
                                            const CancellationToken &token = {});
[[nodiscard]] QByteArray serializeExchangeDocument(const ExchangeDocument &doc);
[[nodiscard]] QJsonObject exchangeDocumentToJson(const ExchangeDocument &doc);
[[nodiscard]] QJsonObject exchangeDiagnosticsToJson(const QVector<ExchangeDiagnostic> &diagnostics);

// Builders produce valid versioned metadata-only exchange documents. The caller supplies
// provenance and identity; builders never collect host data automatically.
[[nodiscard]] QJsonObject makeExchangeEnvelope(const QString &documentType, const QString &observationDomain,
                                               const QString &documentId, const ExchangeProvenance &provenance,
                                               const QJsonObject &payload, const QStringList &requiredFeatures = {},
                                               const QStringList &optionalFeatures = {});
[[nodiscard]] QByteArray buildFirmwareIdentityExchange(const QJsonObject &identity, const ExchangeProvenance &provenance,
                                                       const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildHardwareInventoryExchange(const QJsonObject &observationPayload, const ExchangeProvenance &provenance,
                                                        const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildTelemetryWindowExchange(const QJsonObject &telemetryPayload, const ExchangeProvenance &provenance,
                                                      const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildIncidentSummaryExchange(const QJsonObject &incidentPayload, const ExchangeProvenance &provenance,
                                                      const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildBenchmarkMetadataExchange(const QJsonObject &benchmarkPayload, const ExchangeProvenance &provenance,
                                                        const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildEvidenceReferencesExchange(const QJsonArray &references, const ExchangeProvenance &provenance,
                                                         const QString &documentId, QString *error = nullptr);
[[nodiscard]] QByteArray buildFirmwareRevisionObservationsExchange(const QJsonArray &revisions, const ExchangeProvenance &provenance,
                                                                   const QString &documentId, QString *error = nullptr);
[[nodiscard]] QJsonObject virtualExperimentExchangePayload(const LabExperimentResult &result);
[[nodiscard]] QByteArray buildVirtualExperimentExchange(const LabExperimentResult &result, const ExchangeProvenance &provenance = {},
                                                        QString *error = nullptr);

// Typed projections over already validated exchange documents.
[[nodiscard]] HardwareObservation hardwareObservationFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QVector<TelemetryWindowRecord> telemetryWindowsFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QVector<IncidentSummaryRecord> incidentsFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QVector<BenchmarkSummaryRecord> benchmarksFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QVector<FirmwareRevisionObservation> firmwareRevisionsFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QVector<EvidenceReferenceRecord> evidenceReferencesFromExchange(const ExchangeDocument &doc, QString *error = nullptr);
[[nodiscard]] QJsonObject hardwareObservationToJson(const HardwareObservation &obs);
[[nodiscard]] QJsonObject telemetryWindowToJson(const TelemetryWindowRecord &r);
[[nodiscard]] QJsonObject incidentSummaryToJson(const IncidentSummaryRecord &r);
[[nodiscard]] QJsonObject benchmarkSummaryToJson(const BenchmarkSummaryRecord &r);
[[nodiscard]] QJsonObject firmwareRevisionObservationToJson(const FirmwareRevisionObservation &r);
[[nodiscard]] QJsonObject evidenceReferenceToJson(const EvidenceReferenceRecord &r);

/// Historical FirmwareScope canonical deterministic JSON serialization used for evidence
/// manifests, case bundles, campaigns and signatures: object keys are sorted by Qt UTF-16 order,
/// arrays preserve order, arrays/objects compact. Do not use for exchange document identity.
[[nodiscard]] QByteArray canonicalJson(const QJsonValue &value, QString *error = nullptr);

/// Canonicalize raw UTF-8 JSON bytes using the documented Exchange Contract v1 canonical JSON
/// profile (Unicode/UTF-8 key ordering, strict UTF-8/duplicate-key/surrogate handling, exact
/// integers and shortest-round-trip finite binary64 formatting). This is the identity profile
/// used for exchange document canonicalSha256 digests.
[[nodiscard]] QByteArray canonicalExchangeJson(const QByteArray &jsonBytes, QString *error = nullptr);

} // namespace fs
