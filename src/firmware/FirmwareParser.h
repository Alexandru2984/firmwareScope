#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/FormatDetection.h"
#include "core/Guid.h"
#include "core/Hash.h"
#include "core/Version.h"

#include <QString>
#include <QStringList>

#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace fs {

inline constexpr const char *kParserVersion = kAppVersion;

enum class NodeType {
    Image,
    FirmwareVolume,
    Capsule,
    FmpImage,
    CbfsFile,
    CbfsSegment,
    FreeSpace,
    Padding,
    File,
    Section,
    CompressedSection,
    GuidDefinedSection,
    Unknown,
};

struct FirmwareNode {
    NodeType type = NodeType::Unknown;
    QString name;
    std::optional<Guid> guid;
    uint64_t physicalOffset = 0; // physical location in the original image (anchor for derived data)
    uint64_t logicalOffset = 0; // offset within this node's byte stream (decoded offset for derived data)
    uint64_t sourceOffset = 0; // offset of this node in `source`
    uint64_t size = 0;
    uint64_t headerSize = 0;
    uint64_t attributes = 0;
    uint32_t fileType = 0; // EFI_FV_FILETYPE for File nodes
    uint32_t sectionType = 0; // EFI_SECTION_TYPE for section nodes
    QString moduleRole; // evidence-derived role from FFS file type: pei/dxe/smm/...
    QString moduleRoleEvidence;
    QString attributesText;
    QString integrity = QStringLiteral("unverified"); // valid | invalid | unverified | unsupported | not-applicable
    QStringList warnings;
    bool derived = false;
    bool supported = true;
    QString provenance; // e.g. "original image" or "LZMA-decoded stream from GUID-defined section at 0x..."
    QString detail; // additional structural metadata (section type, compression, etc.)

    std::shared_ptr<const ByteSource> source;
    std::shared_ptr<const ByteSource> decodedSource; // decoded bytes for compressed/GUID-defined nodes
    uint64_t decodedSize = 0;

    FirmwareNode *parent = nullptr;
    std::vector<std::unique_ptr<FirmwareNode>> children;

    [[nodiscard]] uint64_t payloadOffset() const noexcept { return sourceOffset + headerSize; }
    [[nodiscard]] uint64_t payloadSize() const noexcept { return size > headerSize ? size - headerSize : 0; }
    [[nodiscard]] bool hasChildren() const noexcept { return !children.empty(); }
};

struct ParseOptions {
    int maxDepth = 24;
    uint64_t maxNodes = 250000;
    uint32_t maxFilesPerVolume = 65536;
    uint32_t maxFirmwareVolumes = 64;
    uint64_t maxDecompressedPerStream = 96ULL * 1024 * 1024;
    uint64_t maxTotalDecompressed = 384ULL * 1024 * 1024;
    uint64_t maxDecompressionRatio = 512;
    uint64_t maxDecompressionTimeMs = 5000; // wall-clock bound per stream; 0 disables the time check
    uint64_t maxInputBytesPerVolume = 0; // 0 = no extra cap beyond source size
};

struct ParseStatistics {
    uint64_t nodeCount = 0;
    uint64_t firmwareVolumeCount = 0;
    uint64_t fileCount = 0;
    uint64_t sectionCount = 0;
    uint64_t compressedSectionCount = 0;
    uint64_t decodedSectionCount = 0;
    uint64_t unsupportedSectionCount = 0;
    uint64_t freeSpaceBytes = 0;
    uint64_t decompressedBytes = 0;
    uint64_t executableSectionCount = 0;
    int maxDepthReached = 0;
    bool nodeLimitReached = false;
};

struct FirmwareImage {
    std::shared_ptr<const ByteSource> source;
    std::unique_ptr<FirmwareNode> root;
    FormatDetection detection;
    ParseStatistics stats;
    QStringList warnings;
    QString parserVersion = QString::fromLatin1(kParserVersion);
    uint64_t imageSize = 0;
};

[[nodiscard]] const char *nodeTypeKey(NodeType type) noexcept;
[[nodiscard]] QString nodeTypeLabel(NodeType type);
[[nodiscard]] QString sectionTypeLabel(uint8_t type);
[[nodiscard]] QString fileTypeLabel(uint8_t type);
[[nodiscard]] QString sectionTypeKey(uint8_t type);
[[nodiscard]] QString fileTypeKey(uint8_t type);
/// Decode the NUL-terminated little-endian UCS-2 string of a UI or version section.
[[nodiscard]] QString ucs2Text(Bytes data, qsizetype maxChars);
/// Stable identity key for a parsed node, matching FirmwareTreeModel navigation keys.
[[nodiscard]] QString firmwareNodeStableKey(const FirmwareNode *node, const QString &parentKey = {});

/// Parse a firmware image defensively. Never throws for malformed input; only for cancellation
/// or unrecoverable allocation/OS errors.
[[nodiscard]] std::unique_ptr<FirmwareImage> parseFirmware(std::shared_ptr<const ByteSource> source,
                                                           const ParseOptions &options = {},
                                                           const CancellationToken &token = {},
                                                           const ProgressFn &progress = {});

} // namespace fs
