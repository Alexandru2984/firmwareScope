#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct SbomEvolutionOptions {
    int maxEntries = 4000;
    bool includeEvidenceChanges = true;
};

struct SbomComponentDelta {
    QString key; // layer|componentId
    QString componentId;
    QString name;
    QString layer;
    QString change; // added | removed | version_changed | version_became_unresolved | version_newly_resolved |
        // identification_became_uncertain | identification_newly_resolved | conflicting_evidence | evidence_changed | unchanged
    QString oldVersion;
    QString newVersion;
    QString oldVersionConfidence;
    QString newVersionConfidence;
    QString oldIdentificationState;
    QString newIdentificationState;
    QString oldConfidence;
    QString newConfidence;
    QStringList oldConflicts;
    QStringList newConflicts;
    QStringList oldEvidenceIds;
    QStringList newEvidenceIds;
    QStringList details;
    QString limitation;
};

struct SbomPackageDelta {
    QString manager;
    QString name;
    QString change; // added | removed | version_changed | dependency_declaration_changed | unchanged
    QString oldVersion;
    QString newVersion;
    QString oldDepends;
    QString newDepends;
    QStringList details;
};

struct SbomEvolutionResult {
    bool ok = false;
    QString error;
    QString oldFirmwareSha;
    QString newFirmwareSha;
    QString oldLabel;
    QString newLabel;
    int oldComponentCount = 0;
    int newComponentCount = 0;
    int added = 0;
    int removed = 0;
    int versionChanged = 0;
    int newlyResolvedVersions = 0;
    int nowUnresolvedVersions = 0;
    int newlyResolvedIdentities = 0;
    int becameUncertain = 0;
    int evidenceChanged = 0;
    int conflicting = 0;
    int unchanged = 0;
    int packageAdded = 0;
    int packageRemoved = 0;
    int packageVersionChanged = 0;
    int dependencyDeclarationChanged = 0;
    QStringList addedComponents;
    QStringList removedComponents;
    QStringList changedVersions;
    QStringList unresolvedVersions;
    QStringList newlyResolved;
    QStringList becameUncertainComponents;
    QStringList dependencyChanges;
    QStringList addedPackages;
    QStringList removedPackages;
    QStringList changedPackages;
    QVector<SbomComponentDelta> components;
    QVector<SbomPackageDelta> packages;
    QString summary;
    QString limitation;
};

[[nodiscard]] SbomEvolutionResult compareSbomInventories(const QVector<CorpusComponentRecord> &oldComponents,
                                                         const QVector<CorpusComponentRecord> &newComponents,
                                                         const QVector<CorpusPackageRecord> &oldPackages,
                                                         const QVector<CorpusPackageRecord> &newPackages,
                                                         const SbomEvolutionOptions &options = {},
                                                         const CancellationToken &token = {});

[[nodiscard]] SbomEvolutionResult compareCorpusSbomEvolution(const CorpusIndex &corpus, const QString &oldFirmwareSha,
                                                             const QString &newFirmwareSha,
                                                             const SbomEvolutionOptions &options = {},
                                                             const CancellationToken &token = {},
                                                             QString *error = nullptr);

struct SbomDocumentSummary {
    bool ok = false;
    QString error;
    QString kind; // spdx_2.3 | cyclonedx_1.5
    QString documentName;
    QString documentId;
    QString toolLabel;
    QString createdAt;
    bool generatedByFirmwareScope = false;
    QString inventoryBasis; // tool_generated_observation | externally_supplied_or_unknown
    int packageCount = 0;
    int relationshipCount = 0;
    QStringList warnings;
};

struct SbomDocumentEntry {
    QString key;
    QString name;
    QString version;
    QString license;
    QString metadataSummary;
};

struct SbomDocumentDelta {
    QString key;
    QString name;
    QString change; // added | removed | version_changed | version_became_unknown | version_newly_observed | license_changed | metadata_changed | unchanged
    QString oldVersion;
    QString newVersion;
    QString oldLicense;
    QString newLicense;
    QStringList details;
    QString limitation;
};

struct SbomDocumentCompareOptions {
    int maxEntries = 5000;
    int maxRelationships = 10000;
    int maxSamples = 40;
};

struct SbomDocumentCompareResult {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.sbom-document-compare.v1");
    SbomDocumentSummary oldDocument;
    SbomDocumentSummary newDocument;
    int added = 0;
    int removed = 0;
    int versionChanged = 0;
    int licenseMetadataChanged = 0;
    int metadataChanged = 0;
    int unchanged = 0;
    int relationshipsAdded = 0;
    int relationshipsRemoved = 0;
    QVector<SbomDocumentDelta> entries;
    QStringList addedKeys;
    QStringList removedKeys;
    QStringList changedKeys;
    QStringList relationshipsAddedSamples;
    QStringList relationshipsRemovedSamples;
    QString summary;
    QString limitation;
};

/// Parse, validate and compare two SPDX 2.3 or CycloneDX 1.5 JSON documents. Generated/tool
/// inventories are distinguished from externally supplied SBOMs; metadata/version differences
/// are observations only and do not establish vulnerability, license compliance or provenance.
[[nodiscard]] SbomDocumentCompareResult compareSbomDocuments(const QByteArray &oldDocument, const QByteArray &newDocument,
                                                             const SbomDocumentCompareOptions &options = {},
                                                             const CancellationToken &token = {});
[[nodiscard]] QJsonObject sbomDocumentCompareToJson(const SbomDocumentCompareResult &result);
[[nodiscard]] QByteArray renderSbomDocumentCompareMarkdown(const SbomDocumentCompareResult &result);

[[nodiscard]] QJsonObject sbomEvolutionToJson(const SbomEvolutionResult &result);
[[nodiscard]] bool validateSbomEvolutionDocument(const QByteArray &json, QString *error = nullptr);
[[nodiscard]] QByteArray renderSbomEvolutionMarkdown(const SbomEvolutionResult &result);

} // namespace fs
