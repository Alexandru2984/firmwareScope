#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct SourceReferenceEntry {
    QString id;
    QString componentId;
    QString componentName;
    QString sourceProject;
    QString sourceVersion;
    QString licenseMetadata;
    QString referenceUrlOrNote;
    QString provenance;
    QStringList copyrightNotices;
    QStringList versionStrings;
    QStringList buildIds;
    QStringList compilerMetadata;
    QStringList sourcePaths;
    QStringList exportedSymbols;
    QStringList importedSymbols;
    QStringList binarySha256;
};

struct SourceReferenceDatabase {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.source-references.v1");
    QString sourceLabel;
    QString provenance;
    QVector<SourceReferenceEntry> entries;
    QStringList warnings;
};

enum class SourceAssociationClass {
    SourceExplicitlyIdentified,
    ExactReproducibleBinary,
    StrongComponentIdentification,
    ProbableSourceAssociation,
    ExternalReferenceOnly,
    ConflictingEvidence,
    InsufficientEvidence,
};

[[nodiscard]] QString sourceAssociationKey(SourceAssociationClass cls);
[[nodiscard]] QString sourceAssociationLabel(SourceAssociationClass cls);

struct SourceMatchOptions {
    int maxMatches = 1000;
    int maxSignalQueriesPerReference = 64;
    int maxQueryResults = 100;
    int maxNoticesPerReference = 8;
    int maxSymbolsPerReference = 32;
    int maxFirmwareArtifactCache = 200000;
    bool includeStringOnly = true;
    bool includeInsufficientEntries = true;
};

struct SourceEvidenceMatch {
    QString referenceId;
    SourceAssociationClass associationClass = SourceAssociationClass::InsufficientEvidence;
    QString associationKey;
    QString associationLabel;
    QString firmwareSha;
    QString artifactSha;
    QString artifactKind;
    QString artifactPath;
    QString componentId;
    QString componentName;
    QString referenceProject;
    QString referenceVersion;
    QString referenceProvenance;
    QStringList evidence;
    QStringList contradictions;
    bool exactBinaryMatch = false;
    bool explicitMetadataMatch = false;
    bool componentPresenceEstablished = false;
    QString limitation;
};

struct SourceProvenanceResult {
    bool ok = false;
    QString error;
    QString referenceSourceLabel;
    QString referenceProvenance;
    QString summary;
    QString limitation;
    int referencesEvaluated = 0;
    int candidatesEvaluated = 0;
    int matchesProduced = 0;
    QVector<SourceEvidenceMatch> matches;
    QStringList warnings;
    QHash<QString, int> classCounts;
};

/// Parse bounded authorized local reference-source metadata JSON. No network access, repository
/// download or execution is performed; every field is treated as untrusted text metadata.
[[nodiscard]] SourceReferenceDatabase parseSourceReferencesJson(const QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] SourceReferenceDatabase loadSourceReferencesFile(const QString &path, QString *error = nullptr);

/// Match indexed corpus artifacts/components/strings against explicitly configured local reference
/// metadata. Association levels distinguish declared metadata, reproducible binary hashes,
/// corroborated component evidence, probable associations, external-only mentions, conflicts and
/// insufficient evidence. Shared strings alone never establish a source build relationship.
[[nodiscard]] SourceProvenanceResult matchSourceReferences(const CorpusIndex &corpus,
                                                           const SourceReferenceDatabase &references,
                                                           const SourceMatchOptions &options = {},
                                                           const CancellationToken &token = {});
[[nodiscard]] QJsonObject sourceProvenanceResultToJson(const SourceProvenanceResult &result);
[[nodiscard]] QJsonObject sourceReferenceDatabaseToJson(const SourceReferenceDatabase &db);

} // namespace fs
