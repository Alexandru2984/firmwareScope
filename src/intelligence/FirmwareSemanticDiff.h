#pragma once

#include "core/Cancellation.h"
#include "intelligence/IntelligenceTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kSemanticDiffSchema = "firmwarescope.semantic.intelligence-diff.v1";

struct SemanticModuleChange {
    QString moduleId;
    QString guid;
    QString name;
    QString path;
    QString change; // added | removed | modified
    QString role;
    QString oldSha256;
    QString newSha256;
    QStringList details;
    QString classification = QStringLiteral("structural_change"); // structural_change | potential_security_regression | uncertain_heuristic
    QString confidence = QStringLiteral("confirmed");
    QString provenance;
    QStringList limitations;
    bool bootChainRelevant = false;
    bool hasCertificateTableMetadata = false;
    bool oldHasCertificateTableMetadata = false;
    QStringList architectures;
    QStringList oldArchitectures;
    QStringList executableFormats;
    QStringList oldExecutableFormats;
    QStringList componentIds;
    bool depexPresent = false;
    bool oldDepexPresent = false;
    QString depexSummary;
    QString oldDepexSummary;
    QString securityState;
    QString oldSecurityState;

    QJsonObject toJson() const;
};

struct SemanticVolumeChange {
    QString volumeId;
    QString guid;
    QString name;
    QString change; // added | removed | modified
    QStringList details;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("confirmed");

    QJsonObject toJson() const;
};

struct SemanticBootStageChange {
    QString key;
    QString label;
    QString change; // added | removed | changed
    QStringList addedModuleIds;
    QStringList removedModuleIds;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("confirmed");
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticDependencyChange {
    QString fromModuleId;
    QString toModuleId;
    QString targetGuid;
    QString kind;
    QString change; // added | removed
    QString confidence;
    QString provenance;
    QString limitation;

    QJsonObject toJson() const;
};

struct SemanticExecutableChange {
    QString path;
    QString change; // added | removed | modified
    QString oldArchitecture;
    QString newArchitecture;
    QString oldFormat;
    QString newFormat;
    QStringList hardeningRemoved;
    QStringList hardeningAdded;
    QStringList metadataChanges;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("confirmed");
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticConfigChange {
    QString path;
    QString change; // added | removed | modified
    QString oldSha256;
    QString newSha256;
    bool bootRelated = false;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("confirmed");
    QString summary;
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticCertificateChange {
    QString path;
    QString change; // added | removed | changed
    QString oldSubject;
    QString newSubject;
    QString oldNotAfter;
    QString newNotAfter;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("parsed_metadata");
    QStringList details;
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticComponentChange {
    QString componentId;
    QString name;
    QString change;
    QString oldVersion;
    QString newVersion;
    QString classification = QStringLiteral("structural_change");
    QString confidence = QStringLiteral("probable");
    QStringList details;
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticFindingChange {
    QString findingId;
    QString ruleId;
    QString title;
    QString change; // introduced | resolved | carried_over
    QString severity;
    QString confidence;
    QString path;
    QString classification = QStringLiteral("structural_change");
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticSecurityCheck {
    QString ruleId;
    QString severity; // high | medium | low | info
    QString confidence; // confirmed | probable | heuristic
    QString title;
    QString explanation;
    QString recommendation;
    QString affectedModuleId;
    QString affectedPath;
    QStringList evidence;
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticUncertainMatch {
    QString kind; // heuristics such as renamed_same_offset, unparsable_version, capped_entries
    QString description;
    QString confidence;
    QStringList references;
    QStringList limitations;

    QJsonObject toJson() const;
};

struct SemanticDiffResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kSemanticDiffSchema);
    QString toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    QString baselineSha256;
    QString targetSha256;
    QString baselineSnapshotDigest;
    QString targetSnapshotDigest;
    QString scanConfigDigest;
    bool truncated = false;

    QJsonObject summary;
    QVector<SemanticModuleChange> moduleChanges;
    QVector<SemanticVolumeChange> volumeChanges;
    QVector<SemanticBootStageChange> bootStageChanges;
    QVector<SemanticDependencyChange> dependencyChanges;
    QVector<SemanticExecutableChange> executableChanges;
    QVector<SemanticConfigChange> configChanges;
    QVector<SemanticCertificateChange> certificateChanges;
    QVector<SemanticComponentChange> componentChanges;
    QVector<SemanticFindingChange> findingChanges;
    QVector<SemanticSecurityCheck> securityChecks;
    QVector<SemanticUncertainMatch> uncertainMatches;
    QStringList warnings;
    QStringList limitations;

    QJsonObject toJson() const;
    static SemanticDiffResult fromJson(const QJsonObject &o);
    [[nodiscard]] QString analyticalDigest() const;
};

struct SemanticDiffOptions {
    int maxChangesPerCategory = 2000;
    int maxSecurityChecks = 500;
    int maxUncertain = 200;
};

/// Deterministic semantic differential analysis beyond whole-file hashes. Compares UEFI volumes,
/// modules, sections/depex, boot-stage projection, executable metadata, configuration artifacts,
/// certificates, component inventory and security findings. Classifications distinguish structural
/// changes, conservative potential security regressions and uncertain heuristics; no difference is
/// treated as proof of compromise, vulnerability or security improvement.
[[nodiscard]] SemanticDiffResult compareFirmwareSemantics(const FirmwareAnalysisSnapshot &baseline,
                                                          const FirmwareAnalysisSnapshot &target,
                                                          const SemanticDiffOptions &options = {},
                                                          const CancellationToken &token = {});

/// Compare already-produced base comparison results while reusing available snapshots for semantic
/// detail. When snapshots are absent, derives only metadata that the comparison itself recorded.
[[nodiscard]] SemanticDiffResult compareFirmwareSemanticsForComparison(const FirmwareAnalysisSnapshot &baseline,
                                                                       const FirmwareAnalysisSnapshot &target,
                                                                       const FirmwareComparisonResult &baseComparison,
                                                                       const SemanticDiffOptions &options = {},
                                                                       const CancellationToken &token = {});

[[nodiscard]] QString semanticClassificationLabel(const QString &key);

} // namespace fs
