#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kAdvisoryDatasetSchema = "firmwarescope.advisory-db.v1";
inline constexpr const char *kAdvisoryResearchSchema = "firmwarescope.advisory-research.v1";

struct AdvisoryRecord {
    QString id;
    QString component; // advisory-declared component identifier/name
    QString componentName; // optional human-readable name
    QStringList affectedVersions;
    QStringList versionPrefixes;
    QString summary;
    QString source;
    QStringList references;
    QString applicabilityNote;
};

struct AdvisoryDatasetOptions {
    int maxEntries = 1024;
    uint64_t maxFileBytes = 8ULL * 1024 * 1024;
};

struct AdvisoryDataset {
    bool ok = false;
    QString error;
    QString schema;
    QString path;
    QString sha256;
    QString datasetId;
    QString datasetVersion;
    QString datasetSource;
    QString datasetUpdatedAt;
    QString provenanceNote;
    QVector<AdvisoryRecord> advisories;
    QStringList warnings;
    QStringList limitations;
};

/// Load an explicitly owner-supplied local offline advisory dataset. Never downloads data, never
/// executes content and never treats a name/version match as confirmed vulnerability applicability.
[[nodiscard]] AdvisoryDataset loadOfflineAdvisoryDataset(const QString &path, const AdvisoryDatasetOptions &options = {},
                                                         const CancellationToken &token = {});

struct AdvisoryResearchOptions {
    QString firmwareSha; // optional filter; empty = all indexed firmware
    int maxFirmwares = 64;
    int maxObservations = 2000;
    int maxReferences = 16;
};

struct AdvisoryObservation {
    QString advisoryId;
    QString componentId;
    QString componentName;
    QString observedVersion;
    QString matchedVersion;
    QString observedKind; // component | package
    QString manager;
    QString layer;
    QString firmwareSha;
    QString firmwareLabel;
    QString identificationState;
    QString versionConfidence;
    QString matchBasis; // component_id_exact | observed_name_exact | package_name_exact
    QString matchState; // potential_version_match_unconfirmed | probable_version_match_unconfirmed | name_match_version_unknown | reference_only_not_presence
    QString matchStateLabel;
    QString summary;
    QString advisorySource;
    QStringList references;
    QString applicabilityNote;
    QStringList evidenceIds;
    QStringList sourcePaths;
    QString limitation;
};

struct AdvisoryResearchResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kAdvisoryResearchSchema);
    QString datasetId;
    QString datasetVersion;
    QString datasetSource;
    QString datasetUpdatedAt;
    QString datasetSha256;
    int firmwaresInspected = 0;
    int observedComponents = 0;
    int observedPackages = 0;
    int advisoryEntries = 0;
    int observations = 0;
    int potentialVersionMatches = 0;
    int probableVersionMatches = 0;
    int nameOnlyMatches = 0;
    int referenceOnlyObservations = 0;
    bool truncated = false;
    QStringList warnings;
    QVector<AdvisoryObservation> matches;
    QString summary;
    QString limitation;
};

[[nodiscard]] AdvisoryResearchResult matchAdvisoriesAgainstCorpus(const CorpusIndex &corpus, const AdvisoryDataset &dataset,
                                                                  const AdvisoryResearchOptions &options = {},
                                                                  const CancellationToken &token = {});
[[nodiscard]] QJsonObject advisoryDatasetToJson(const AdvisoryDataset &dataset);
[[nodiscard]] QJsonObject advisoryResearchToJson(const AdvisoryResearchResult &result);

} // namespace fs
