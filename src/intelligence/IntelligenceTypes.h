#pragma once

#include "core/Cancellation.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>

namespace fs {

inline constexpr const char *kIntelligenceEngineVersion = "firmwarescope.intelligence.engine.v2";
inline constexpr const char *kIntelligenceEngineVersionV1 = "firmwarescope.intelligence.engine.v1";
inline constexpr const char *kIntelligenceSnapshotSchema = "firmwarescope.intelligence.snapshot.v1";
inline constexpr const char *kIntelligenceReportSchema = "firmwarescope.intelligence.report.v1";
inline constexpr const char *kIntelligenceComparisonSchema = "firmwarescope.intelligence.comparison.v1";
inline constexpr const char *kIntelligenceReportVersion = "1.6.0-dev";

inline constexpr int kMaxIntelligenceNodes = 30000;
inline constexpr int kMaxIntelligenceInventory = 24000;
inline constexpr int kMaxIntelligenceBinaries = 256;
inline constexpr int kMaxIntelligenceFindings = 2000;
inline constexpr int kMaxIntelligenceComponents = 256;

/// Normalize an untrusted firmware-internal path into a bounded display key:
/// POSIX separators, collapsed slashes, no "." segments, ".." clamped at root, printable UTF-8.
/// Never used as a host filesystem path.
[[nodiscard]] QString normalizeFirmwarePath(const QString &path);

/// Stable finding identifier derived from rule id and a rule-specific subject key. Offsets and
/// hashes are not part of the id unless the rule elects to include them in subjectKey.
[[nodiscard]] QString stableIntelFindingId(const QString &ruleId, const QString &subjectKey);

/// Deterministic SHA-256 of a canonical compact JSON document (object keys sorted by Qt JSON).
[[nodiscard]] QString intelligenceJsonDigest(const QJsonObject &object);

/// Collapse whitespace/control characters for bounded evidence text.
[[nodiscard]] QString boundedEvidenceText(const QString &text, int maxLength = 240);

/// Mode mask helpers for firmware-internal permissions only (never applied to host files).
[[nodiscard]] bool modeIsSetuid(uint32_t mode);
[[nodiscard]] bool modeIsSetgid(uint32_t mode);
[[nodiscard]] bool modeIsWorldWritable(uint32_t mode);
[[nodiscard]] bool modeIsExecutable(uint32_t mode);
[[nodiscard]] QString modeOctal(uint32_t mode);

struct FirmwareEvidenceRef {
    QString kind; // file_path | binary_header | binary_section | config_line | certificate | component | rule | image
    QString label;
    QString path; // normalized firmware path when applicable
    int nodeIndex = -1;
    uint64_t offset = 0;
    uint64_t length = 0;
    QString sha256;
    QString provenance;
    QString detail;
    QString confidence; // confirmed | probable | heuristic

    QJsonObject toJson() const;
    static FirmwareEvidenceRef fromJson(const QJsonObject &o);
};

struct FirmwareFinding {
    QString id; // stable FSI-<hex>
    QString ruleId;
    QString title;
    QString category;
    QString severity; // high | medium | low | info
    QString severityExplanation;
    QString confidence; // confirmed | probable | heuristic
    QString confidenceExplanation;
    QString affectedPath;
    QString affectedComponent;
    QString subjectKey;
    QString explanation;
    QString remediation;
    QStringList limitations;
    QStringList tags;
    QVector<FirmwareEvidenceRef> evidence;

    QJsonObject toJson() const;
    static FirmwareFinding fromJson(const QJsonObject &o);
};

struct FirmwareRuleInfo {
    QString ruleId;
    QString title;
    QString category;
    QString defaultSeverity;
    QString defaultConfidence;
    QString description;
    QString remediation;
    QStringList limitations;
    QString source; // builtin | custom_rule_pack
    QString version;

    QJsonObject toJson() const;
    static FirmwareRuleInfo fromJson(const QJsonObject &o);
};

struct FirmwareArtifactNode {
    int index = -1;
    int parent = -1;
    int depth = 0;
    QString id;
    QString kind;
    QString name;
    QString path;
    QString formatId;
    QString description;
    QString provenance;
    QString fileType;
    QString linkTarget;
    uint64_t originalOffset = 0;
    uint64_t sourceOffset = 0;
    uint64_t size = 0;
    bool hasOriginalOffset = false;
    bool derived = false;
    bool directSourceMapping = false;
    bool executable = false;
    bool truncated = false;
    bool hashTruncated = false;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t mtime = 0; // parsed firmware/filesystem metadata; never treated as trusted release chronology
    QString sha256;
    QStringList warnings;
    QJsonObject attributes;

    QJsonObject toJson() const;
    static FirmwareArtifactNode fromJson(const QJsonObject &o);
};

struct FirmwareInventoryEntry {
    QString path; // normalized stable path
    QString className; // file | symlink | hardlink | device | socket | fifo | directory
    QString category; // executable | library | kernel_module | config | script | startup_service | certificate | symlink | device | archive | regular | directory | other
    uint64_t size = 0;
    QString sha256;
    bool hashComplete = false;
    bool hashTruncated = false;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    bool executable = false;
    bool setuid = false;
    bool setgid = false;
    bool worldWritable = false;
    QString fileType;
    QString formatId;
    QString linkTarget;
    int nodeIndex = -1;
    int parentIndex = -1;
    QString provenance;
    QString confidence;
    bool derived = false;
    QStringList warnings;

    QJsonObject toJson() const;
    static FirmwareInventoryEntry fromJson(const QJsonObject &o);
};

struct FirmwareSectionRecord {
    QString name;
    uint64_t virtualAddress = 0;
    uint64_t virtualSize = 0;
    uint64_t rawOffset = 0;
    uint64_t rawSize = 0;
    uint64_t flags = 0;
    QString flagsText;
    bool readable = false;
    bool writable = false;
    bool executable = false;
    QString sha256;
    // Bounded evenly-sampled Shannon entropy observation of section bytes (statistical only).
    double entropy = 0.0;
    uint64_t entropySampledBytes = 0;
    bool entropyComputed = false;

    QJsonObject toJson() const;
    static FirmwareSectionRecord fromJson(const QJsonObject &o);
};

struct FirmwareSegmentRecord {
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t offset = 0;
    uint64_t virtualAddress = 0;
    uint64_t fileSize = 0;
    uint64_t memorySize = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;

    QJsonObject toJson() const;
    static FirmwareSegmentRecord fromJson(const QJsonObject &o);
};

struct FirmwareHardeningIndicator {
    QString id; // nx | pie | relro | canary | fortify | aslr | cfg | high_entropy_va | force_integrity | wx_segment | wx_section | rpath
    QString label;
    QString status; // present | absent | unknown | not_applicable | observation
    QString confidence; // confirmed | probable | heuristic
    QString detail;
    QString evidence;
    uint64_t offset = 0;

    QJsonObject toJson() const;
    static FirmwareHardeningIndicator fromJson(const QJsonObject &o);
};

struct FirmwareBinaryRecord {
    int nodeIndex = -1;
    QString path;
    QString format;
    QString formatKey;
    QString magicHex;
    QString architecture;
    QString archKey;
    QString endianness;
    int bits = 0;
    uint64_t size = 0;
    QString sha256;
    uint64_t entryPoint = 0;
    bool entryPointValid = false;
    uint64_t entryPointOffset = 0;
    bool hasEntryPointOffset = false;
    bool isPie = false;
    bool isDynamic = false;
    bool isSharedLibrary = false;
    bool isRelocatable = false;
    bool strippedForSymbols = false;
    bool hasInterpreter = false;
    QString interpreter;
    QString soname;
    QString buildId;
    QString compilerComment;
    QString subsystem;
    uint16_t dllCharacteristics = 0;
    uint32_t peTimestamp = 0; // PE COFF TimeDateStamp metadata (build metadata, not release chronology)
    QStringList neededLibraries;
    QStringList rpath;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    QStringList embeddedStrings;
    int importedSymbolCount = 0;
    int exportedSymbolCount = 0;
    uint64_t relocationCount = 0;
    bool hasCertificateTable = false;
    bool truncated = false;
    // Bounded evenly-sampled Shannon entropy observation of the executable file bytes (statistical only).
    double fileEntropy = 0.0;
    uint64_t fileEntropySampledBytes = 0;
    bool fileEntropyComputed = false;
    QVector<FirmwareSectionRecord> sections;
    QVector<FirmwareSegmentRecord> segments;
    QVector<FirmwareHardeningIndicator> hardening;
    QStringList warnings;
    QString provenance;

    QJsonObject toJson() const;
    static FirmwareBinaryRecord fromJson(const QJsonObject &o);
};

struct FirmwareComponentRecord {
    QString id;
    QString name;
    QString vendor;
    QString componentType;
    QString version;
    QString versionConfidence;
    QString identificationState;
    QString confidence;
    QString source;
    QString provenanceSummary;
    QStringList evidence;
    QStringList sourcePaths;
    QStringList evidenceIds;
    QStringList advisoryIds;
    QStringList conflicts;
    QStringList observedLicenseNotices;
    bool conflictDetected = false;

    QJsonObject toJson() const;
    static FirmwareComponentRecord fromJson(const QJsonObject &o);
};

struct FirmwareAdvisoryRecord {
    QString advisoryId;
    QString componentId;
    QString componentName;
    QString matchedVersion;
    QString matchState; // potential | confirmed_version_match
    QString summary;
    QString source;
    QString applicabilityNote;

    QJsonObject toJson() const;
    static FirmwareAdvisoryRecord fromJson(const QJsonObject &o);
};

struct FirmwareCertificateRecord {
    QString path;
    QString format; // pem | der
    bool parsed = false;
    QString subject;
    QString issuer;
    QString serialHex;
    QString signatureAlgorithm;
    QString publicKeyAlgorithm;
    QString notBefore;
    QString notAfter;
    QString sha256;
    QString provenance;
    QString error;

    QJsonObject toJson() const;
    static FirmwareCertificateRecord fromJson(const QJsonObject &o);
};

struct FirmwareScanConfig {
    int maxNodes = kMaxIntelligenceNodes;
    int maxDepth = 12;
    int maxFiles = 15000;
    int maxFilesystemEntries = 20000;
    int maxBinaries = kMaxIntelligenceBinaries;
    int maxComponents = kMaxIntelligenceComponents;
    int maxFindings = kMaxIntelligenceFindings;
    int maxTextFileBytes = 512 * 1024;
    int maxTextScanBytes = 16 * 1024 * 1024;
    uint64_t maxInputBytes = 512ULL * 1024 * 1024;
    uint64_t maxSingleDecompressedBytes = 96ULL * 1024 * 1024;
    uint64_t maxTotalDecompressedBytes = 384ULL * 1024 * 1024;
    uint64_t maxDecompressionRatio = 512;
    uint64_t maxBinaryInspectBytes = 32ULL * 1024 * 1024;
    uint64_t timeoutMs = 120000;
    bool includeBinaryInspection = true;
    bool includeHeuristics = true;
    bool includeEntropy = true;
    QString rulePackPath;
    QString rulePackSha256;
    QString componentReferenceDbPath;
    QString advisoryDbPath;
    QStringList enabledRules;
    QStringList disabledRules;

    QJsonObject toJson() const;
    static FirmwareScanConfig fromJson(const QJsonObject &o);
};

struct FirmwareAnalysisSnapshot {
    QString schema = QString::fromLatin1(kIntelligenceSnapshotSchema);
    QString engineVersion = QString::fromLatin1(kIntelligenceEngineVersion);
    QString toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    QString scanProfile = QStringLiteral("static-readonly");

    // Deterministic firmware identity (host path is volatile execution metadata).
    QString imageName;
    uint64_t imageSize = 0;
    QString sha256;
    QString formatKey;
    QString formatLabel;
    QString formatConfidence;
    QString formatEvidence;
    bool formatSupported = false;
    QString supportStatus; // supported | partial | unsupported | unrecognized
    QString embeddedFormatKey;
    QString embeddedFormatLabel;
    QString primaryArchitecture;
    QStringList architectures;
    uint64_t nodeCount = 0;
    uint64_t fileCount = 0;
    uint64_t filesystemCount = 0;
    uint64_t executableCount = 0;
    uint64_t nestedImageCount = 0;
    uint64_t decompressedBytes = 0;

    bool entropyComputed = false;
    uint32_t entropyWindowSize = 0;
    double entropyMean = 0.0;
    double entropyMin = 0.0;
    double entropyMax = 0.0;
    uint64_t highEntropyWindows = 0;
    bool entropyTruncated = false;

    QString osReleasePrettyName;
    QString osReleaseVersion;
    QString kernelVersion;
    QString busyboxVersion;

    FirmwareScanConfig scanConfig;
    QString rulesetDigest;
    QString rulesetVersion;
    QVector<FirmwareRuleInfo> rules;
    QStringList enabledRuleIds;
    QString componentReferenceDbVersion;
    QString componentSummary;

    QVector<FirmwareArtifactNode> artifacts;
    QVector<FirmwareInventoryEntry> inventory;
    QVector<FirmwareBinaryRecord> binaries;
    QVector<FirmwareComponentRecord> components;
    QVector<FirmwareAdvisoryRecord> advisories;
    QVector<FirmwareCertificateRecord> certificates;
    QStringList configPaths;
    QStringList startupServices;
    QVector<FirmwareFinding> findings;
    QJsonObject findingSummary;
    QJsonObject uefi; // firmwarescope.uefi.intelligence.v1 structured module/volume/dependency map (when present)

    QStringList warnings;
    QStringList limitations;
    QStringList errors;

    QJsonObject toAnalyticalJson() const;
    static FirmwareAnalysisSnapshot fromJson(const QJsonObject &o);
    [[nodiscard]] QString analyticalDigest() const;
};

struct FirmwareAnalysisResult {
    bool ok = false;
    bool cancelled = false;
    bool partial = false;
    QString error;
    bool cacheHit = false;
    QString cacheKey;
    QString sourcePath;
    QString analysisTimestamp;
    int progressPercent = 100;
    QString message;
    FirmwareAnalysisSnapshot snapshot;

    QJsonObject toSnapshotJson() const;
};

struct FirmwareFileDiffEntry {
    QString path;
    QString change; // added | removed | modified | metadata_only
    QString category;
    QString oldSha256;
    QString newSha256;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    bool modeChanged = false;
    QString oldMode;
    QString newMode;
    bool executableChanged = false;
    bool oldExecutable = false;
    bool newExecutable = false;
    bool ownershipChanged = false;
    bool linkTargetChanged = false;
    bool onlyMetadataChange = false;
    QString summary;
    QStringList evidence;
    QStringList textDiff;
    bool textDiffTruncated = false;
    QString limitation;

    QJsonObject toJson() const;
    static FirmwareFileDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareBinaryDiffEntry {
    QString path;
    QString change; // added | removed | modified
    QString oldFormat;
    QString newFormat;
    QString oldArchitecture;
    QString newArchitecture;
    QString oldSha256;
    QString newSha256;
    QStringList metadataChanges;
    QStringList hardeningChanges;
    bool executableBitChanged = false;
    QStringList evidence;

    QJsonObject toJson() const;
    static FirmwareBinaryDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareComponentDiffEntry {
    QString componentId;
    QString name;
    QString change; // added | removed | version_changed | identification_changed | advisory_changed | conflict | unchanged
    QString oldVersion;
    QString newVersion;
    QString oldIdentificationState;
    QString newIdentificationState;
    QString oldConfidence;
    QString newConfidence;
    QStringList details;

    QJsonObject toJson() const;
    static FirmwareComponentDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareConfigDiffEntry {
    QString path;
    QString change; // added | removed | modified
    QString oldSha256;
    QString newSha256;
    QString summary;
    QStringList diffLines;
    bool diffTruncated = false;

    QJsonObject toJson() const;
    static FirmwareConfigDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareCertificateDiffEntry {
    QString path;
    QString change; // added | removed | changed
    QString oldSha256;
    QString newSha256;
    QString oldSubject;
    QString newSubject;
    QString oldNotAfter;
    QString newNotAfter;
    QStringList details;

    QJsonObject toJson() const;
    static FirmwareCertificateDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareStartupDiffEntry {
    QString path;
    QString change; // added | removed | modified
    QString oldSha256;
    QString newSha256;
    QStringList details;

    QJsonObject toJson() const;
    static FirmwareStartupDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareFindingDiffEntry {
    QString change; // introduced | carried_over | resolved
    QString findingId;
    QString ruleId;
    QString title;
    QString category;
    QString severity;
    QString confidence;
    QString path;
    QString explanation;
    QStringList evidence;

    QJsonObject toJson() const;
    static FirmwareFindingDiffEntry fromJson(const QJsonObject &o);
};

struct FirmwareComparisonSummary {
    int filesAdded = 0;
    int filesRemoved = 0;
    int filesModified = 0;
    int filesMetadataOnly = 0;
    int filesUnchanged = 0;
    int modeChanges = 0;
    int executableBitChanges = 0;
    int binaryAdded = 0;
    int binaryRemoved = 0;
    int binaryModified = 0;
    int componentAdded = 0;
    int componentRemoved = 0;
    int componentVersionChanged = 0;
    int componentStateChanged = 0;
    int configAdded = 0;
    int configRemoved = 0;
    int configModified = 0;
    int certificateAdded = 0;
    int certificateRemoved = 0;
    int certificateChanged = 0;
    int startupAdded = 0;
    int startupRemoved = 0;
    int startupModified = 0;
    int findingsIntroduced = 0;
    int findingsCarriedOver = 0;
    int findingsResolved = 0;

    QJsonObject toJson() const;
    static FirmwareComparisonSummary fromJson(const QJsonObject &o);
};

struct FirmwareComparisonResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kIntelligenceComparisonSchema);
    QString engineVersion = QString::fromLatin1(kIntelligenceEngineVersion);
    QString toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    QString baselineSha256;
    QString baselineName;
    uint64_t baselineSize = 0;
    QString targetSha256;
    QString targetName;
    uint64_t targetSize = 0;
    QString analysisConfigDigest;
    FirmwareComparisonSummary summary;
    QVector<FirmwareFileDiffEntry> files;
    QVector<FirmwareBinaryDiffEntry> binaries;
    QVector<FirmwareComponentDiffEntry> components;
    QVector<FirmwareConfigDiffEntry> configs;
    QVector<FirmwareCertificateDiffEntry> certificates;
    QVector<FirmwareStartupDiffEntry> startupServices;
    QVector<FirmwareFindingDiffEntry> findings;
    QStringList warnings;
    QStringList limitations;
    QJsonObject semantic; // optional firmwarescope.semantic.intelligence-diff.v1 payload

    QJsonObject toAnalyticalJson() const;
    static FirmwareComparisonResult fromJson(const QJsonObject &o);
    [[nodiscard]] QString analyticalDigest() const;
};

/// Escaping helper for generated self-contained HTML reports.
[[nodiscard]] QString intelligenceHtmlEscape(const QString &text);

} // namespace fs
