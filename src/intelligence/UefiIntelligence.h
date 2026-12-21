#pragma once

#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "firmware/FirmwareParser.h"
#include "intelligence/IntelligenceTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

/// Stable path helpers shared by ingestion and the UEFI intelligence module.
[[nodiscard]] QString uefiTreeNodeSegment(const FirmwareNode *node);
[[nodiscard]] QString uefiTreeNodePath(const FirmwareNode *node, const QString &parentPath);

struct UefiModuleSectionRecord {
    QString id;
    QString sectionTypeKey;
    QString sectionTypeLabel;
    QString name;
    QString description;
    uint64_t physicalOffset = 0;
    uint64_t payloadOffset = 0;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    bool derived = false;
    bool supported = true;
    bool truncated = false;
    bool hasPayload = false;
    QString compression; // empty when not a decode/compression layer
    QString provenance;
    QString sha256;
    bool hashTruncated = false;
    QString uiName;
    QString versionText;
    QString depexSummary;
    bool depexValid = false;
    bool depexComplete = false;
    bool depexTruncated = false;
    QStringList dependencyGuids;
    int childCount = 0;
    QStringList warnings;

    QJsonObject toJson() const;
    static UefiModuleSectionRecord fromJson(const QJsonObject &o);
};

struct UefiModuleRecord {
    QString id; // stable within image: GUID when available, otherwise deterministic path hash
    QString guid;
    QString name; // UI section/name or parser/FFS fallback; never invented from unknown GUID
    QString fileType;
    QString fileTypeKey;
    QString role; // sec | pei | dxe | smm | mm | combined | other (file-type-derived declaration)
    QString roleEvidence;
    QString artifactPath; // normalized path also present in snapshot artifact/inventory records
    QString parentVolumeId;
    QString parentVolumeName;
    uint64_t physicalOffset = 0;
    uint64_t logicalOffset = 0;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    bool derived = false;
    bool supported = true;
    bool truncated = false;
    QString provenance;
    QString sha256;
    bool hashTruncated = false;
    QStringList architectures;
    QStringList executableFormats;
    QStringList sectionTypes;
    int sectionCount = 0;
    int compressedSectionCount = 0;
    int unsupportedSectionCount = 0;
    QVector<UefiModuleSectionRecord> sections;
    QStringList dependencyGuids;
    QStringList resolvedDependencyModuleIds;
    QStringList unresolvedDependencyGuids;
    QStringList beforeGuids;
    QStringList afterGuids;
    QString depexSummary;
    bool depexPresent = false;
    bool depexValid = false;
    bool depexComplete = false;
    bool depexTruncated = false;
    QStringList compressionChain;
    QStringList componentIds;
    QString securityState = QStringLiteral("no_signature_metadata_observed");
    bool hasCertificateTableMetadata = false;
    bool bootChainRelevant = false;
    bool duplicateGuid = false;
    QStringList warnings;
    QString confidence = QStringLiteral("confirmed_structure");

    QJsonObject toJson() const;
    static UefiModuleRecord fromJson(const QJsonObject &o);
};

struct UefiVolumeRecord {
    QString id;
    QString name;
    QString guid;
    uint64_t physicalOffset = 0;
    uint64_t logicalOffset = 0;
    uint64_t size = 0;
    uint64_t headerLength = 0;
    int layoutIndex = 0;
    bool derived = false;
    bool supported = true;
    bool truncated = false;
    QString provenance;
    QStringList attributes;
    QStringList moduleIds;
    int fileCount = 0;
    QStringList warnings;

    QJsonObject toJson() const;
    static UefiVolumeRecord fromJson(const QJsonObject &o);
};

struct UefiDependencyEdge {
    QString fromModuleId;
    QString toModuleId; // set when a module with matching GUID exists
    QString targetGuid;
    QString kind; // resolved_dependency | unresolved_guid_reference | before_constraint | after_constraint
    QString confidence; // confirmed_declaration | heuristic_ambiguous
    QString provenance;
    bool runtimeDispatchVerified = false;

    QJsonObject toJson() const;
    static UefiDependencyEdge fromJson(const QJsonObject &o);
};

struct UefiBootStageRecord {
    QString key;
    QString label;
    QString evidence;
    QString limitation;
    QStringList moduleIds;
    QStringList moduleNames;

    QJsonObject toJson() const;
    static UefiBootStageRecord fromJson(const QJsonObject &o);
};

struct UefiVendorStructureRecord {
    QString key;
    QString kind;
    QString name;
    QString parentKey;
    uint64_t physicalOffset = 0;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    QString confidence;
    QString evidence;
    bool supported = true;
    bool truncated = false;
    QJsonObject fields;
    QStringList warnings;

    QJsonObject toJson() const;
    static UefiVendorStructureRecord fromJson(const QJsonObject &o);
};

struct UefiIntelligence {
    QString schema = QStringLiteral("firmwarescope.uefi.intelligence.v1");
    bool ok = false;
    bool isUefi = false;
    bool truncated = false;
    QString error;
    QString summary;
    QString parserVersion;
    QString imageSha256;
    uint64_t imageSize = 0;
    int volumeCount = 0;
    int moduleCount = 0;
    int sectionCount = 0;
    int peModuleCount = 0;
    int teModuleCount = 0;
    int compressedSectionCount = 0;
    int unsupportedSectionCount = 0;
    int depexModuleCount = 0;
    int resolvedDependencyEdgeCount = 0;
    int unresolvedDependencyEdgeCount = 0;
    QVector<UefiVolumeRecord> volumes;
    QVector<UefiModuleRecord> modules;
    QVector<UefiDependencyEdge> dependencies;
    QVector<UefiBootStageRecord> bootStages;
    QVector<UefiVendorStructureRecord> vendorStructures;
    QStringList warnings;
    QStringList limitations;

    [[nodiscard]] QJsonObject toJson() const;
    static UefiIntelligence fromJson(const QJsonObject &o);
    [[nodiscard]] const UefiModuleRecord *moduleById(const QString &id) const;
    [[nodiscard]] const UefiModuleRecord *moduleByPath(const QString &path) const;
};

struct UefiIntelligenceOptions {
    uint64_t maxModuleHashBytes = 8ULL * 1024 * 1024;
    uint64_t maxTotalHashBytes = 64ULL * 1024 * 1024;
    uint64_t maxSectionHashBytes = 2ULL * 1024 * 1024;
    uint64_t maxTotalSectionHashBytes = 16ULL * 1024 * 1024;
    bool includeVendorStructures = true;
    bool includeDependencies = true;
    bool includeBootStages = true;
};

/// Read-only UEFI firmware intelligence over a parsed FirmwareImage tree. Extracts firmware volumes,
/// FFS modules, section hierarchy, PE/TE section linkage, dependency metadata (static Depex parse),
/// declared boot-stage projection and validated Intel/AMD vendor structures. Never executes or
/// modifies firmware, never evaluates Depex expressions and never claims runtime dispatch/trust.
[[nodiscard]] UefiIntelligence analyzeUefiIntelligence(const FirmwareImage &image,
                                                       const QVector<FirmwareBinaryRecord> &binaries,
                                                       const QVector<ComponentFinding> &components,
                                                       const UefiIntelligenceOptions &options = {},
                                                       const CancellationToken &token = {},
                                                       const ProgressFn &progress = {});

/// Locate a module/executable leaf payload in a parsed UEFI image for optional external
/// reverse-engineering tools. Bounded and cancellation-aware; never executes content.
struct UefiPayloadSelection {
    bool ok = false;
    QString error;
    QString moduleId;
    QString modulePath;
    QString guid;
    QString format;
    QString architecture;
    QString sha256;
    uint64_t physicalOffset = 0;
    uint64_t logicalOffset = 0;
    bool derived = false;
    QString provenance;
    QByteArray payload;
};

[[nodiscard]] UefiPayloadSelection readUefiModulePayload(const FirmwareImage &image, const QString &moduleSelector,
                                                         uint64_t maxPayloadBytes = 64ULL * 1024 * 1024,
                                                         const CancellationToken &token = {});

/// Find an executable (PE/TE) payload in a parsed UEFI image by module id or artifact path.
[[nodiscard]] QVector<QString> uefiExecutableModuleIds(const UefiIntelligence &intelligence);

} // namespace fs
