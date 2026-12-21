#pragma once

#include "core/Cancellation.h"
#include "formats/DeviceTree.h"
#include "formats/EmbeddedFirmware.h"
#include "executables/Executable.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>
#include <QVector>

#include <cstdint>
#include <optional>

namespace fs {

/// Evidence categories for platform observations. They are intentionally separate so a static
/// declaration is never presented as an observed hardware fact or as inferred behavior.
enum class ResearchEvidence {
    Declared,
    Observed,
    Inferred,
    Unknown,
};

[[nodiscard]] QString researchEvidenceKey(ResearchEvidence evidence);
[[nodiscard]] QString researchEvidenceLabel(ResearchEvidence evidence);

struct FormatSupportEntry {
    QString formatKey;
    QString label;
    QString detection; // confirmed | probable | signature-only | unsupported
    QString structure; // full | partial | summary | unsupported
    QString semantics; // full | partial | metadata | unsupported
    QString extraction; // safe-lazy | read-only-slice | supports-regions | unsupported
    QString writeSupport = QStringLiteral("none-by-design");
    QStringList limitations;
};

/// Honest, static support matrix for 1.2.0-dev embedded formats. It describes capabilities
/// implemented in this repository and does not imply external tool validation.
[[nodiscard]] QVector<FormatSupportEntry> embeddedResearchSupportMatrix();
[[nodiscard]] QJsonObject embeddedResearchSupportMatrixToJson();

// ---------------------------------------------------------------------------
// Intel Flash Descriptor
// ---------------------------------------------------------------------------

struct IntelFlashRegion {
    int index = 0;
    QString key;
    QString name;
    uint32_t flreg = 0;
    uint64_t base = 0;
    uint64_t rawLimit = 0;
    uint64_t rawSize = 0;
    uint64_t accessibleOffset = 0;
    uint64_t accessibleSize = 0;
    bool used = false;
    bool reversed = false;
    bool presentInImage = false;
    bool truncated = false;
    bool supported = true;
    QStringList warnings;
};

struct IntelDescriptorInfo {
    bool ok = false;
    QString error;
    uint64_t signatureOffset = kInvalidOffset;
    uint32_t flvalsig = 0;
    uint32_t flmap0 = 0;
    uint32_t flmap1 = 0;
    uint32_t flmap2 = 0;
    uint32_t flcomp = 0;
    uint64_t componentBase = 0;
    uint64_t regionBase = 0;
    uint64_t masterBase = 0;
    uint64_t ichStrapBase = 0;
    uint64_t mchStrapBase = 0;
    int declaredRegionCount = 0;
    bool truncated = false;
    QStringList warnings;
    QVector<IntelFlashRegion> regions;
};

/// Parse an Intel Flash Descriptor at [offset, offset+available). Register base addresses are
/// derived from FLMAP0/FLMAP1/FLMAP2 fields; malformed/out-of-bounds bases are rejected or marked.
[[nodiscard]] IntelDescriptorInfo parseIntelDescriptor(const ByteSource &source, uint64_t offset, uint64_t available,
                                                       const CancellationToken &token = {});
[[nodiscard]] QJsonObject intelDescriptorToJson(const IntelDescriptorInfo &info);

// ---------------------------------------------------------------------------
// coreboot CBFS
// ---------------------------------------------------------------------------

struct CbfsAttribute {
    uint32_t tag = 0;
    QString tagKey;
    uint32_t length = 0;
    uint64_t offset = 0;
    uint32_t compressionId = 0;
    QString compressionName;
    uint64_t decompressedSize = 0;
    uint64_t loadAddress = 0;
    uint32_t entryOffset = 0;
    uint32_t memoryLength = 0;
    uint32_t alignment = 0;
    uint32_t position = 0;
    QByteArray rawPrefix;
    bool rawTruncated = false;
    bool supported = true;
    QStringList warnings;
};

struct CbfsFileEntry {
    int index = 0;
    uint64_t headerOffset = 0;
    uint64_t dataOffset = 0;
    uint64_t dataLength = 0;
    uint32_t type = 0;
    QString typeName;
    QString name;
    bool emptyEntry = false;
    bool supported = true;
    bool truncated = false;
    uint32_t compressionId = 0;
    QString compressionName;
    uint64_t decompressedSize = 0;
    bool hasStageHeader = false;
    uint64_t loadAddress = 0;
    uint32_t entryOffset = 0;
    uint32_t memoryLength = 0;
    QVector<CbfsAttribute> attributes;
    QStringList warnings;
};

struct CbfsInfo {
    bool ok = false;
    QString error;
    bool truncated = false;
    uint64_t masterHeaderOffset = 0;
    uint32_t magic = 0;
    uint32_t version = 0;
    int versionNumber = 0;
    uint32_t romSize = 0;
    uint32_t bootblockSize = 0;
    uint32_t alignment = 0;
    uint32_t filesStart = 0;
    uint32_t architecture = 0;
    QString architectureName;
    QVector<CbfsFileEntry> files;
    QStringList warnings;
};

/// Locate and parse a bounded coreboot CBFS image. Searches a bounded prefix for the master
/// header magic, validates header fields and walks 64-byte-aligned LARCHIVE entries.
[[nodiscard]] CbfsInfo parseCbfs(const ByteSource &source, uint64_t offset, uint64_t available,
                                 const EmbeddedLimits &limits = {}, const CancellationToken &token = {});
[[nodiscard]] QJsonObject cbfsInfoToJson(const CbfsInfo &info);

// ---------------------------------------------------------------------------
// MBR / GPT partition tables
// ---------------------------------------------------------------------------

struct PartitionEntry {
    int index = 0;
    QString scheme; // mbr | gpt
    QString name;
    QString typeGuid;
    QString uniqueGuid;
    QByteArray rawTypeGuid; // mixed-endian on-disk 16 bytes
    QByteArray rawUniqueGuid;
    uint8_t mbrType = 0;
    uint8_t mbrStatus = 0;
    bool bootable = false;
    bool protective = false;
    uint32_t attributes = 0;
    uint64_t startLba = 0;
    uint64_t sectorCount = 0;
    uint64_t byteOffset = 0;
    uint64_t byteLength = 0;
    bool used = false;
    bool inBounds = false;
    bool truncated = false;
    bool overlapsPrevious = false;
    QStringList warnings;
};

struct PartitionTableInfo {
    bool ok = false;
    QString error;
    bool truncated = false;
    QString scheme; // mbr | gpt
    uint32_t sectorSize = 512;
    uint64_t tableOffset = 0;
    uint64_t diskSize = 0;
    bool protectiveMbr = false;
    uint32_t mbrDiskSignature = 0;
    uint32_t gptRevision = 0;
    uint32_t gptHeaderSize = 0;
    uint32_t gptEntryCount = 0;
    uint32_t gptEntrySize = 0;
    uint64_t gptEntriesLba = 0;
    uint64_t gptFirstUsableLba = 0;
    uint64_t gptLastUsableLba = 0;
    uint64_t gptBackupLba = 0;
    uint64_t gptEntryArrayOffset = 0;
    uint64_t gptEntryArrayBytes = 0;
    QString diskGuid;
    bool headerCrcValid = false;
    bool headerCrcChecked = false;
    bool entryArrayCrcValid = false;
    bool entryArrayCrcChecked = false;
    bool backupHeaderChecked = false;
    bool backupHeaderValid = false;
    QStringList warnings;
    QVector<PartitionEntry> partitions;
};

/// Parse MBR (including a protective MBR with GPT) or a GPT header at LBA 1. All sector,
/// entry-array and byte ranges use checked arithmetic; truncated images report clipping explicitly.
[[nodiscard]] PartitionTableInfo parsePartitionTable(const ByteSource &source, uint64_t offset, uint64_t available,
                                                     const CancellationToken &token = {});
[[nodiscard]] QJsonObject partitionTableToJson(const PartitionTableInfo &info);

// ---------------------------------------------------------------------------
// Android boot image and Android sparse image
// ---------------------------------------------------------------------------

struct AndroidBootComponent {
    QString key; // kernel | ramdisk | second | recovery_dtbo | dtb | signature
    QString label;
    uint64_t offset = 0; // absolute offset in the supplied byte source
    uint64_t relativeOffset = 0; // offset relative to the boot image header
    uint64_t size = 0;
    bool present = false;
    bool inBounds = false;
    QString sha256; // bounded digest when component hashing was requested and bytes are in bounds
};

struct AndroidBootInfo {
    bool ok = false;
    QString error;
    uint64_t headerOffset = 0;
    uint64_t totalSize = 0; // page-aligned required image length (may exceed available when truncated)
    uint32_t headerVersion = 0;
    uint32_t headerSize = 0;
    uint32_t pageSize = 0;
    uint32_t osVersionRaw = 0;
    QString osVersion; // decoded A.B.C header declaration, not runtime OS evidence
    QString securityPatchLevel; // decoded YYYY-MM header declaration when valid
    QString name;
    QString cmdline;
    QString storedIdHex; // v0-v2 id[8] stored header bytes only; not verified as a signature
    uint32_t kernelSize = 0;
    uint32_t ramdiskSize = 0;
    uint32_t secondSize = 0;
    uint32_t recoveryDtboSize = 0;
    uint32_t dtbSize = 0;
    uint32_t signatureSize = 0;
    uint64_t kernelAddr = 0;
    uint64_t ramdiskAddr = 0;
    uint64_t secondAddr = 0;
    uint64_t tagsAddr = 0;
    uint64_t dtbAddr = 0;
    uint64_t recoveryDtboDeclaredOffset = 0;
    bool pageSizeValid = false;
    bool layoutValid = false;
    bool truncated = false;
    QVector<AndroidBootComponent> components;
    QStringList warnings;
};

/// Parse and structurally validate an Android boot image header (v0-v4). All offsets/sizes are
/// checked with overflow-safe arithmetic; component digests are bounded by maxComponentHashBytes.
[[nodiscard]] AndroidBootInfo parseAndroidBootImage(const ByteSource &source, uint64_t offset, uint64_t available,
                                                    const CancellationToken &token = {},
                                                    bool hashComponents = true,
                                                    uint64_t maxComponentHashBytes = 8ULL * 1024 * 1024);
[[nodiscard]] QJsonObject androidBootInfoToJson(const AndroidBootInfo &info);

struct AndroidSparseChunk {
    int index = 0;
    uint64_t headerOffset = 0; // absolute source offset of the chunk header
    uint64_t dataOffset = 0; // absolute source offset of chunk payload (0 when absent)
    uint64_t outputOffset = 0; // expanded-image byte offset
    uint64_t outputSize = 0;
    uint32_t type = 0;
    QString typeName;
    uint32_t blockCount = 0;
    uint64_t totalSize = 0; // declared chunk header + payload bytes
    bool hasFillValue = false;
    uint32_t fillValue = 0;
    uint32_t crc32 = 0;
};

struct AndroidSparseInfo {
    bool ok = false;
    QString error;
    uint64_t headerOffset = 0;
    uint64_t totalSize = 0; // byte length of header + all declared chunk headers/payloads
    uint16_t majorVersion = 0;
    uint16_t minorVersion = 0;
    uint16_t fileHeaderSize = 0;
    uint16_t chunkHeaderSize = 0;
    uint32_t blockSize = 0;
    uint32_t totalBlocks = 0;
    uint32_t totalChunks = 0;
    uint32_t imageChecksum = 0;
    bool imageChecksumPresent = false;
    bool imageChecksumChecked = false;
    bool imageChecksumValid = true;
    bool chunkCrcChecked = false;
    bool chunkCrcValid = true;
    bool layoutValid = false;
    bool truncated = false;
    uint64_t expandedSize = 0; // checked totalBlocks * blockSize
    QVector<AndroidSparseChunk> chunks;
    QHash<QString, int> chunkTypeCounts;
    QStringList warnings;
};

/// Parse and structurally validate an Android sparse image header and chunk table. No expansion
/// is performed; the chunk count is capped and chunk bounds are checked with overflow-safe math.
[[nodiscard]] AndroidSparseInfo parseAndroidSparseImage(const ByteSource &source, uint64_t offset, uint64_t available,
                                                        const CancellationToken &token = {},
                                                        int maxChunks = 4096);
[[nodiscard]] QJsonObject androidSparseInfoToJson(const AndroidSparseInfo &info);

/// Safely expand an Android sparse image into bounded memory for nested analysis. Enforces maximum
/// output bytes, ratio against sparse input size, cancellation, chunk CRC-32 checks and optional
/// image checksum verification. Never executes or writes extracted content.
[[nodiscard]] bool expandAndroidSparseImage(const ByteSource &source, uint64_t offset, uint64_t available,
                                            uint64_t maxOutputBytes, double maxRatio, QByteArray &out,
                                            const CancellationToken &token = {}, QString *error = nullptr,
                                            AndroidSparseInfo *infoOut = nullptr);

// ---------------------------------------------------------------------------
// U-Boot legacy image and FIT
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// U-Boot legacy image and FIT
// ---------------------------------------------------------------------------

struct UImageInfo {
    bool ok = false;
    QString error;
    uint64_t headerOffset = 0;
    uint32_t magic = 0;
    uint32_t headerCrc = 0;
    uint32_t timestamp = 0;
    uint32_t dataSize = 0;
    uint32_t loadAddress = 0;
    uint32_t entryPoint = 0;
    uint32_t dataCrc = 0;
    uint8_t osId = 0;
    uint8_t archId = 0;
    uint8_t typeId = 0;
    uint8_t compressionId = 0;
    QString name;
    QString osName;
    QString archName;
    QString typeName;
    QString compressionName;
    bool headerCrcValid = false;
    bool dataCrcPresent = false;
    bool dataCrcChecked = false;
    bool dataCrcValid = true;
    uint64_t payloadOffset = 64;
    uint64_t payloadSize = 0;
    uint64_t totalSize = 0;
    QStringList warnings;
};

[[nodiscard]] UImageInfo parseUImageLegacy(const ByteSource &source, uint64_t offset, uint64_t available,
                                           const CancellationToken &token = {});
[[nodiscard]] QJsonObject uImageInfoToJson(const UImageInfo &info);

struct FitHashInfo {
    QString algorithm;
    QString expectedHex;
    QString actualHex;
    bool present = true;
    bool checked = false;
    bool verified = false;
    bool supported = true;
    QString note;
};

struct FitSignatureInfo {
    QString algorithm;
    QString keyNameHint;
    int valueSize = 0;
    bool verified = false; // always false: static metadata inspection does not perform crypto here
    QString note;
};

struct FitImageEntry {
    int index = 0;
    int nodeIndex = -1;
    QString name;
    QString path;
    QString description;
    QString type;
    QString arch;
    QString os;
    QString compression;
    QString loadAddress;
    QString entryPoint;
    bool hasPhandle = false;
    uint32_t phandle = 0;
    bool hasInlineData = false;
    bool hasExternalData = false;
    bool dataResolved = false;
    uint64_t dataOffset = 0;
    uint64_t dataSize = 0;
    bool dataTruncated = false;
    QVector<FitHashInfo> hashes;
    QVector<FitSignatureInfo> signatures;
    QStringList warnings;
};

struct FitConfigEntry {
    int index = 0;
    int nodeIndex = -1;
    QString name;
    QString path;
    QString description;
    QString kernel;
    QString fdt;
    QString ramdisk;
    QString loadables;
    int kernelImage = -1;
    int fdtImage = -1;
    int ramdiskImage = -1;
    int loadableImage = -1;
    QVector<FitHashInfo> hashes;
    QVector<FitSignatureInfo> signatures;
    QStringList warnings;
};

struct FitInfo {
    bool ok = false;
    QString error;
    bool truncated = false;
    QString description;
    QString defaultConfiguration;
    uint64_t fitSize = 0;
    DeviceTreeDocument tree;
    QVector<FitImageEntry> images;
    QVector<FitConfigEntry> configurations;
    bool signaturePresent = false;
    bool signaturesVerified = false;
    QStringList warnings;
};

/// Parse FIT metadata from a parsed FDT document. Inline/external data offsets are resolved and
/// bounds checked; hashes are verified when supported and the backing source is supplied.
[[nodiscard]] FitInfo parseFitImage(const DeviceTreeDocument &tree, uint64_t availableBytes, const ByteSource *source,
                                    const CancellationToken &token = {});
[[nodiscard]] QJsonObject fitInfoToJson(const FitInfo &info);

// ---------------------------------------------------------------------------
// Unified artifacts, address ranges, topology and boot-chain model
// ---------------------------------------------------------------------------

struct ArtifactRecord {
    int index = -1;
    int embeddedNodeIndex = -1;
    QString id;
    QString parentId;
    QString kind; // e.g. embedded node kind key, executable, filesystem, file
    QString name;
    QString path;
    QString formatKey;
    QString formatLabel;
    uint64_t physicalOffset = kInvalidOffset; // confirmed only for non-derived direct mappings
    uint64_t containerOffset = 0;
    uint64_t size = 0;
    bool derived = false;
    bool truncated = false;
    bool executable = false;
    QString provenance;
    QString sha256;
    bool hashComplete = false;
    bool hashTruncated = false;
    QString confidence = QStringLiteral("probable");
    QString evidence;
    QStringList warnings;
    QVariantMap attributes;
};

struct AddressRangeRecord {
    int index = -1;
    QString id;
    QString space; // physical-flash | image-bytes | cpu-address | executable-virtual | executable-file
    QString kind; // artifact | ifd-region | partition | system-memory | reserved-memory | bus-window | segment | section
    uint64_t start = 0;
    uint64_t length = 0;
    uint64_t endExclusive = 0;
    bool overflow = false;
    bool supported = true;
    bool truncated = false;
    QString label;
    QString artifactId;
    QString provenance;
    ResearchEvidence evidence = ResearchEvidence::Unknown;
    QVariantMap attributes;
};

struct ExecutableResearchRecord {
    int index = -1;
    int artifactIndex = -1;
    QString artifactId;
    QString path;
    QString provenance;
    QString sha256;
    bool derived = false;
    ExecutableInfo info;
    QString archKey;
    QString ghidraLanguageHint;
    QString ghidraCompilerHint;
    bool architectureConfirmed = false;
    QStringList architectureEvidence;
    QString abiLabel;
    bool abiDeclared = false;
    uint8_t abiVersion = 0;
    QString compilerComment;
    QString buildId;
    QStringList needed;
    QStringList warnings;
};

struct PlatformTopologyNodeRecord {
    int index = -1;
    QString id;
    QString sourceArtifactId;
    int dtNodeIndex = -1;
    QString path;
    QString name;
    QString kind;
    QString label;
    QStringList compatible;
    int parent = -1;
};

struct PlatformTopologyEdgeRecord {
    int index = -1;
    int from = -1;
    int to = -1;
    QString fromId;
    QString toId;
    QString kind;
    QString property;
    ResearchEvidence evidence = ResearchEvidence::Declared;
    QString detail;
    QString sourceArtifactId;
};

struct BootComponent {
    int index = -1;
    QString id;
    QString name;
    QString kind; // root | ifd-region | partition | cbfs-file | uimage | fit-image | fit-config | device-tree | executable | filesystem | file
    QString formatKey;
    QString path;
    int artifactIndex = -1;
    QString architecture;
    QString os;
    QString compression;
    QString loadAddress;
    QString entryPoint;
    QString sha256;
    bool resolved = true;
    bool present = true;
    ResearchEvidence evidence = ResearchEvidence::Unknown;
    QStringList limitations;
};

struct BootRelationship {
    int index = -1;
    QString id;
    QString fromId;
    QString toId;
    QString targetName; // used for unresolved declared references
    QString kind; // contains | references | clock | interrupt | phandle | loads
    ResearchEvidence evidence = ResearchEvidence::Unknown;
    bool resolved = true;
    QString property;
    QString explanation;
};

struct EmbeddedResearchResult {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.embedded-research.v1");
    QString formatKey;
    QString formatLabel;
    QString summary;
    QString imageName;
    QString imageSha256;
    bool truncated = false;
    QStringList warnings;
    QStringList limitations;

    EmbeddedProbeOptions probeOptions;
    EmbeddedImageResult embedded;
    QVector<ArtifactRecord> artifacts;
    QVector<AddressRangeRecord> addressRanges;
    QVector<ExecutableResearchRecord> executables;
    QVector<DeviceTreeDocument> deviceTrees;
    QVector<QString> deviceTreeArtifacts;
    QVector<IntelDescriptorInfo> intelDescriptors;
    QVector<CbfsInfo> cbfsImages;
    QVector<PartitionTableInfo> partitionTables;
    QVector<UImageInfo> uImages;
    QVector<AndroidBootInfo> androidBootImages;
    QVector<AndroidSparseInfo> androidSparseImages;
    QVector<FitInfo> fitImages;
    QVector<PlatformTopologyNodeRecord> topologyNodes;
    QVector<PlatformTopologyEdgeRecord> topologyEdges;
    QVector<BootComponent> bootComponents;
    QVector<BootRelationship> bootRelationships;
    QVector<FormatSupportEntry> supportMatrix;
};

struct EmbeddedResearchOptions {
    EmbeddedProbeOptions probe;
    uint64_t maxSemanticPayloadBytes = 32ULL * 1024 * 1024;
    uint64_t maxHashBytes = 192ULL * 1024 * 1024;
    int maxDeviceTrees = 32;
    int maxExecutables = 512;
    int maxArtifacts = 100000;
    int maxAddressRanges = 20000;
    int maxArtifactsHashed = 4096;
};

/// Analyze an image into a unified bounded model: embedded artifact tree, byte provenance and
/// bounded hashes, generalized address-space ranges, device-tree semantics, flash/partition/CBFS
/// regions, executable metadata, platform topology and an evidence-classified boot-chain model.
[[nodiscard]] EmbeddedResearchResult analyzeEmbeddedResearch(std::shared_ptr<const ByteSource> source,
                                                             const EmbeddedResearchOptions &options = {},
                                                             const CancellationToken &token = {},
                                                             const ProgressFn &progress = {});

[[nodiscard]] QJsonObject embeddedResearchToJson(const EmbeddedResearchResult &result, bool includeArtifacts = true,
                                                 bool includeAddressRanges = true, bool includeSupportMatrix = true);

struct ResearchDifference {
    QString category;
    QString key;
    QString change; // added | removed | changed
    QString left;
    QString right;
    QString detail;
};

/// Semantic comparison of two already-analyzed research models (artifacts, address ranges,
/// device trees, FIT/U-Boot/FDT metadata and executable architecture summaries).
struct EmbeddedResearchComparison {
    bool ok = false;
    QString error;
    bool truncated = false;
    QStringList warnings;
    int added = 0;
    int removed = 0;
    int changed = 0;
    QVector<ResearchDifference> differences;
    QJsonObject summary;
    QJsonObject deviceTreeComparison;
};

[[nodiscard]] EmbeddedResearchComparison compareEmbeddedResearch(const EmbeddedResearchResult &left,
                                                                 const EmbeddedResearchResult &right,
                                                                 int maxDifferences = 2048);
[[nodiscard]] QJsonObject embeddedResearchComparisonToJson(const EmbeddedResearchComparison &comparison);

} // namespace fs
