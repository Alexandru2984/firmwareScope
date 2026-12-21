#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/FormatDetection.h"
#include "core/Hash.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>
#include <QVector>

#include <functional>
#include <memory>
#include <optional>

namespace fs {

/// Bounded resource limits shared by embedded format parsers, filesystem readers and safe extraction.
struct EmbeddedLimits {
    int maxDepth = 12;
    int maxNodes = 30000;
    int maxFiles = 15000;
    int maxNestedImages = 64;
    int maxFilesystemEntries = 20000;
    int maxDirectoryDepth = 64;
    int maxCpuTimeMs = 15000;
    uint64_t maxSingleDecompressedBytes = 96ULL * 1024 * 1024;
    uint64_t maxTotalDecompressedBytes = 384ULL * 1024 * 1024;
    uint64_t maxDecompressionRatio = 512;
    uint64_t maxMetadataBytes = 32ULL * 1024 * 1024;
    uint64_t maxHashBytes = 192ULL * 1024 * 1024;
    uint64_t maxReadBytes = 64ULL * 1024 * 1024;
    uint64_t maxFileExtractBytes = 128ULL * 1024 * 1024;
    uint64_t maxExtractTotalBytes = 512ULL * 1024 * 1024;
    int maxExtractFiles = 20000;
    int maxSubprocessMs = 30000;
    uint64_t maxSubprocessOutputBytes = 8ULL * 1024 * 1024;
};

enum class EmbeddedFormat {
    Unknown,
    UefiFirmwareVolume,
    UefiCapsule,
    UefiRawFirmware,
    Pe,
    Te,
    Elf,
    AcpiTable,
    AcpiRsdp,
    RawContainer,
    Trx,
    UImage,
    AndroidBoot,
    AndroidSparse,
    FitImage,
    DeviceTreeBlob,
    IntelFlashDescriptor,
    Cbfs,
    MbrPartitionTable,
    GptPartitionTable,
    SquashFs,
    CramFs,
    CpioNewc,
    CpioCrc,
    ExtFilesystem,
    Ubi,
    Ubifs,
    Gzip,
    Xz,
    LzmaAlone,
    Zstd,
    Bzip2,
    Lz4Legacy,
    EncryptedOrOpaque,
};

[[nodiscard]] QString embeddedFormatKey(EmbeddedFormat format);
[[nodiscard]] QString embeddedFormatLabel(EmbeddedFormat format);
[[nodiscard]] bool isFilesystemFormat(EmbeddedFormat format) noexcept;
[[nodiscard]] bool isCompressedWrapperFormat(EmbeddedFormat format) noexcept;

struct FormatCandidate {
    QString id;
    QString description;
    QString evidence;
    Confidence confidence = Confidence::Heuristic;
    uint64_t offset = kInvalidOffset;
    uint64_t length = 0;
    QVariantMap details;
};

struct FormatProbeResult {
    FormatCandidate primary;
    QVector<FormatCandidate> candidates;
    QStringList warnings;
    bool truncated = false;
};

/// Evidence-based format probe over a byte source. It uses structural validation, bounds, checksums
/// and contextual evidence; magic bytes alone never yield confirmed results.
[[nodiscard]] FormatProbeResult probeEmbeddedFormats(const ByteSource &source, const EmbeddedLimits &limits = {},
                                                     const CancellationToken &token = {});

enum class EmbeddedNodeKind {
    Container,
    Image,
    Partition,
    Filesystem,
    Directory,
    File,
    Symlink,
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Kernel,
    FilesystemImage,
    Certificate,
    Other,
};

[[nodiscard]] QString embeddedNodeKindKey(EmbeddedNodeKind kind);
[[nodiscard]] QString embeddedNodeKindLabel(EmbeddedNodeKind kind);

/// Lazy bounded reader for one embedded file/stream. Implementations never execute content and never
/// hold the entire filesystem image in memory.
struct EmbeddedContentReader {
    using ReadFn = std::function<QByteArray(uint64_t offset, uint64_t length, QString *error, const CancellationToken &)>;
    uint64_t size = 0;
    ReadFn read;
};

struct EmbeddedNode {
    int index = -1;
    int parent = -1;
    int depth = 0;
    EmbeddedNodeKind kind = EmbeddedNodeKind::Other;
    QString id;
    QString name;
    QString path;
    QString formatId;
    QString description;
    QString provenance;
    QString sha256;
    QString linkTarget;
    QString fileType; // elf, pe, te, script, config, certificate, kernel-module, web-asset, ...
    QString originalModeText;
    uint64_t originalOffset = kInvalidOffset; // byte offset in the original source snapshot when directly mapped
    uint64_t sourceOffset = 0; // offset in owning container/derived stream
    uint64_t size = 0;
    uint64_t flags = 0;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t mtime = 0;
    uint64_t inode = 0;
    uint32_t nlink = 0;
    bool derived = false;
    bool directSourceMapping = false; // true only when content is a direct bounded slice of non-derived backing bytes
    bool truncated = false;
    bool hashTruncated = false;
    bool executable = false;
    QStringList warnings;
    QVariantMap attributes;
    std::shared_ptr<EmbeddedContentReader> content;
};

struct EmbeddedImageResult {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.embedded.v1");
    EmbeddedFormat format = EmbeddedFormat::Unknown;
    QString formatKey;
    QString formatLabel;
    QString evidence;
    Confidence confidence = Confidence::Heuristic;
    QString summary;
    QStringList warnings;
    QVector<FormatCandidate> detectedCandidates;
    QVector<EmbeddedNode> nodes;
    QVector<int> roots;
    bool truncated = false;
    uint64_t bytesRead = 0;
    uint64_t bytesDecompressed = 0;
    int filesystemCount = 0;
    int fileCount = 0;
    int executableCandidateCount = 0;
    int nestedImageCount = 0;
    QHash<QString, int> formatCounts;
    std::shared_ptr<const ByteSource> source;

    [[nodiscard]] int nodeCount() const { return static_cast<int>(nodes.size()); }
};

struct EmbeddedProbeOptions {
    EmbeddedLimits limits;
    bool includeUefi = true;
    bool scanEmbedded = true;
};

/// Parse a firmware image into a unified bounded embedded artifact tree. Composite images may contain
/// nested containers, kernels, filesystems, files, symlinks and executables. Filesystem data is read
/// lazily through EmbeddedContentReader; no content is executed or mounted.
[[nodiscard]] EmbeddedImageResult analyzeEmbeddedImage(std::shared_ptr<const ByteSource> source,
                                                       const EmbeddedProbeOptions &options = {},
                                                       const CancellationToken &token = {},
                                                       const ProgressFn &progress = {});

/// Read a bounded slice of one embedded node's content. Never exceeds limits.maxReadBytes.
[[nodiscard]] QByteArray readEmbeddedNode(const EmbeddedNode &node, uint64_t offset, uint64_t length,
                                          QString *error = nullptr, const CancellationToken &token = {},
                                          uint64_t maxBytes = 64ULL * 1024 * 1024);

/// Read the complete content of a node within an explicit bound.
[[nodiscard]] QByteArray readEmbeddedNodeAll(const EmbeddedNode &node, QString *error = nullptr,
                                             const CancellationToken &token = {},
                                             uint64_t maxBytes = 64ULL * 1024 * 1024);

[[nodiscard]] QJsonObject embeddedNodeToJson(const EmbeddedNode &node, bool includeContentPreview = false);
[[nodiscard]] QJsonObject embeddedImageToJson(const EmbeddedImageResult &result, const QString &imageName = {},
                                              const QString &imageSha256 = {});
[[nodiscard]] QVariantMap embeddedImageSummary(const EmbeddedImageResult &result);

/// Decompress one bounded compressed payload into a byte vector. Returns false on corrupt/unsupported
/// input or when a configured bound is exceeded. No shell or external process is used.
enum class CompressionKind {
    Gzip,
    Xz,
    LzmaAlone,
    Zstd,
    Bzip2,
};

[[nodiscard]] bool decompressBounded(CompressionKind kind, Bytes input, QByteArray &out, uint64_t maxOutput,
                                     double maxRatio, const CancellationToken &token, QString *error = nullptr);

/// Safe bounded extraction of filesystem nodes to an application-chosen destination. Symlinks and
/// special files are represented in metadata only; no host mounts, symlinks, device nodes, setuid bits
/// or overwrites are created.
struct EmbeddedExtractionOptions {
    EmbeddedLimits limits;
    QString rootName; // empty = derived from image label/format
    bool includeMetadataSidecar = true;
    bool includeZeroSizeFiles = true;
};

struct EmbeddedExtractionResult {
    bool ok = false;
    bool cancelled = false;
    QString error;
    QString destination; // final extraction directory
    QString metadataPath;
    int filesWritten = 0;
    int directoriesCreated = 0;
    int skippedSymlinks = 0;
    int skippedSpecial = 0;
    int hardlinksCreated = 0;
    int duplicateHashes = 0;
    uint64_t bytesWritten = 0;
    bool truncated = false;
    QStringList warnings;
    QHash<QString, int> formatCounts;
};

[[nodiscard]] EmbeddedExtractionResult extractEmbeddedFilesystem(const EmbeddedImageResult &image,
                                                                 const QString &destinationParent,
                                                                 const QString &imageLabel = {},
                                                                 const EmbeddedExtractionOptions &options = {},
                                                                 const CancellationToken &token = {},
                                                                 const ProgressFn &progress = {});

// ---------------------------------------------------------------------------
// Embedded Linux firmware analysis
// ---------------------------------------------------------------------------

struct ElfSectionSummary {
    QString name;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t address = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t entrySize = 0;
    QString sha256;
    bool executable = false;
    bool writable = false;
    bool allocated = false;
};

struct ElfSegmentSummary {
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t offset = 0;
    uint64_t virtualAddress = 0;
    uint64_t fileSize = 0;
    QString sha256;
};

struct ElfMetadata {
    bool ok = false;
    bool elf64 = false;
    Endian endian = Endian::Little;
    uint16_t type = 0;
    uint16_t machine = 0;
    QString arch;
    QString endianness;
    int bits = 0;
    bool pie = false;
    bool sharedObject = false;
    bool executable = false;
    bool relocatable = false;
    bool strippedForSymbols = true;
    bool hasInterpreter = false;
    QString interpreter;
    QString soname;
    QStringList needed;
    QStringList rpath;
    QStringList runpath;
    QString buildId;
    QString compilerComment;
    uint64_t symbolCount = 0;
    uint64_t dynamicSymbolCount = 0;
    uint64_t functionSymbolCount = 0;
    uint64_t segmentCount = 0;
    uint64_t sectionCount = 0;
    QVector<ElfSegmentSummary> segments;
    QVector<ElfSectionSummary> sections;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    uint64_t undefinedSymbolCount = 0;
    uint64_t definedFunctionCount = 0;
    QStringList warnings;
};

[[nodiscard]] ElfMetadata parseElfMetadata(Bytes data, const CancellationToken &token = {});

struct EmbeddedExecutable {
    int nodeIndex = -1;
    QString path;
    QString format;
    QString arch;
    QString endianness;
    int bits = 0;
    bool isSharedLibrary = false;
    bool isPie = false;
    bool isDynamic = false;
    bool isStrippedForSymbols = true;
    QString soname;
    QString interpreter;
    QStringList needed;
    QStringList rpath;
    QString buildId;
    QString compilerComment;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    uint64_t size = 0;
    QString sha256;
    QStringList warnings;
};

struct EmbeddedCertificateRef {
    int nodeIndex = -1;
    QString path;
    QString format; // pem | der
    QString subject;
    QString issuer;
    QString serialHex;
    QString notBefore;
    QString notAfter;
    QString sha256;
    bool parsed = false;
    bool signatureVerified = false; // always false in structural embedded analysis
    QString provenance;
    QString error;
};

struct EmbeddedPackageRecord {
    int nodeIndex = -1;
    QString sourcePath;
    QString manager; // opkg | dpkg | os-release | apk | unknown
    QString name;
    QString version;
    QString architecture;
    QString status;
    QString depends;
    QStringList evidence;
};

struct EmbeddedTextFinding {
    int nodeIndex = -1;
    QString path;
    QString classification; // config | init | script | web | package | kernel | other
    uint64_t size = 0;
    QString summary;
    QStringList references;
    QStringList evidenceLines;
};

struct EmbeddedServiceReference {
    int sourceNodeIndex = -1;
    QString sourcePath;
    QString reference;
    QString kind; // service | network | binary | config | library | module | path
    QString evidence;
    QString confidence; // observed_reference_only | declared_in_config
    QString interpretationLimit;
    bool targetPresentInImage = false;
};

struct EmbeddedAnalysisResult {
    bool ok = false;
    QString error;
    QString summary;
    QStringList warnings;
    bool truncated = false;
    QVector<EmbeddedExecutable> executables;
    QVector<EmbeddedExecutable> sharedLibraries;
    QVector<EmbeddedExecutable> kernelModules;
    QVector<EmbeddedCertificateRef> certificates;
    QVector<EmbeddedPackageRecord> packages;
    QVector<EmbeddedTextFinding> configs;
    QVector<EmbeddedTextFinding> startupScripts;
    QVector<EmbeddedTextFinding> webAssets;
    QVector<EmbeddedTextFinding> kernelArtifacts;
    QVector<EmbeddedServiceReference> references;
    QVector<int> symlinkNodeIndices;
    QVector<int> hardlinkNodeIndices;
    QHash<QString, int> fileTypeCounts;
    QHash<int, QString> fileTypes;
    QString osReleasePrettyName;
    QString osReleaseVersion;
    QString kernelVersion;
    QString busyboxVersion;
    QStringList initSystemHints;
    int declaredFileCount = 0; // actual files present in extracted/embedded FS
    int referenceOnlyCount = 0; // references appearing in text/metadata, not proven present
};

[[nodiscard]] EmbeddedAnalysisResult analyzeEmbeddedLinux(const EmbeddedImageResult &image, const EmbeddedLimits &limits = {},
                                                          const CancellationToken &token = {},
                                                          const ProgressFn &progress = {});

[[nodiscard]] QJsonObject embeddedAnalysisToJson(const EmbeddedAnalysisResult &result);
[[nodiscard]] QJsonObject elfMetadataToJson(const ElfMetadata &metadata);

/// Collect one embedded executable payload (for bypassing stale paths in comparison/Ghidra workflows).
[[nodiscard]] QByteArray readEmbeddedNodePayload(const EmbeddedImageResult &image, int nodeIndex, QString *error = nullptr,
                                                 const CancellationToken &token = {}, uint64_t maxBytes = 64ULL * 1024 * 1024);

} // namespace fs
