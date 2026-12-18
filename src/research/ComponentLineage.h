#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct LineageOptions {
    int minSharedArtifactsForCandidate = 2;
    double minSharedArtifactRatioForCandidate = 0.01;
    int maxComponents = 5000;
    int maxAppearancesPerComponent = 128;
    int maxRelationEvidence = 16;
};

struct LineageAppearance {
    QString firmwareSha;
    QString layer;
    QString componentId;
    QString name;
    QString vendor;
    QString componentType;
    QString version;
    QString versionConfidence;
    QString identificationState;
    QString confidence;
    QStringList evidenceIds;
    QStringList sourcePaths;
    QStringList conflicts;
    QStringList artifactSha256s;
    QStringList packageVersions;
    bool referencedOnly = false;
};

struct LineageComponentHistory {
    QString key; // layer|componentId
    QString componentId;
    QString layer;
    QString name;
    QString vendor;
    QString componentType;
    int firstSeenOrder = 0;
    int lastSeenOrder = 0;
    QString firstSeenFirmware;
    QString lastSeenFirmware;
    QString firstObservedVersion;
    QString lastObservedVersion;
    QString state; // exact_preserved_content | modified_content | rebuilt_component | renamed_artifact | moved_artifact |
        // conflicting_evidence | referenced_only | single_observation | ambiguous_lineage
    QString confidence; // observed | heuristic | reference_only
    bool contentEvidenceAvailable = false;
    bool versionChanged = false;
    bool conflictDetected = false;
    bool observedOnlyOnce = false;
    bool firstSeenAfterTimelineStart = false;
    bool notObservedInLaterFirmware = false;
    QStringList evidence;
    QStringList conflicts;
    QVector<LineageAppearance> appearances;
    QString limitation;
};

struct FirmwareTimelineEntry {
    QString sha256;
    QString label;
    QString versionLabel;
    QString releaseDate;
    QString parentSha;
    QString manufacturer;
    QString deviceFamily;
    QString importedAt;
    QString chronologyBasis; // documented_release_date | import_order_observation_only
    int order = 0;
    bool truncated = false;
    int componentCount = 0;
    int artifactCount = 0;
};

struct LineageRelation {
    QString parentSha;
    QString childSha;
    QString relation; // explicit_parent | shared_content_candidate
    QString confidence; // confirmed_user_metadata | heuristic_shared_content_only
    bool inferredAncestry = false;
    int sharedArtifacts = 0;
    double sharedArtifactRatio = 0.0;
    QStringList evidence;
    QString limitation;
};

struct ComponentLineageResult {
    bool ok = false;
    QString error;
    QString timelineBasis;
    QString summary;
    QVector<FirmwareTimelineEntry> timeline;
    QVector<LineageComponentHistory> components;
    QVector<LineageRelation> relations;
    int exactPreserved = 0;
    int modified = 0;
    int rebuilt = 0;
    int renamedArtifacts = 0;
    int movedArtifacts = 0;
    int ambiguous = 0;
    int referencedOnly = 0;
    int singleObservation = 0;
    int addedCandidates = 0;
    int removedCandidates = 0;
    int explicitRelations = 0;
    int heuristicRelations = 0;
    QStringList warnings;
    QString limitation;
};

/// Analyze observed component evolution across indexed corpus firmwares. Chronology is derived from
/// documented release dates or import order with an explicit basis; version labels never imply
/// direct descent, and inferred ancestry is never asserted from shared content alone.
[[nodiscard]] ComponentLineageResult analyzeComponentLineage(const CorpusIndex &corpus, const LineageOptions &options = {},
                                                             const CancellationToken &token = {});
[[nodiscard]] QJsonObject componentLineageToJson(const ComponentLineageResult &result);

} // namespace fs
