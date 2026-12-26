#include "firmware/FirmwareParser.h"

#include "firmware/Decompress.h"
#include "firmware/StructureScanner.h"
#include "firmware/UefiDecompress.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QStringDecoder>

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>

namespace fs {
namespace {

constexpr uint8_t kSectionCompression = 0x01;
constexpr uint8_t kSectionGuidDefined = 0x02;
constexpr uint8_t kSectionDisposable = 0x03;
constexpr uint8_t kSectionPe32 = 0x10;
constexpr uint8_t kSectionPic = 0x11;
constexpr uint8_t kSectionTe = 0x12;
constexpr uint8_t kSectionDxeDepex = 0x13;
constexpr uint8_t kSectionVersion = 0x14;
constexpr uint8_t kSectionUserInterface = 0x15;
constexpr uint8_t kSectionCompat16 = 0x16;
constexpr uint8_t kSectionFvImage = 0x17;
constexpr uint8_t kSectionFreeformGuid = 0x18;
constexpr uint8_t kSectionRaw = 0x19;
constexpr uint8_t kSectionPeiDepex = 0x1B;
constexpr uint8_t kSectionMmDepex = 0x1C;

constexpr uint8_t kFileRaw = 0x01;
constexpr uint8_t kFilePad = 0xF0;

QString tr(const char *text)
{
    return QCoreApplication::translate("FirmwareParser", text);
}

const Guid &lzmaGuid()
{
    static const Guid g = *Guid::parse("EE4E5898-3914-4259-9D6E-DC7BD79403CF");
    return g;
}

const Guid &tianoGuid()
{
    static const Guid g = *Guid::parse("A31280AD-481E-41B6-95E8-127F4C984779");
    return g;
}

const Guid &amdZlibGuid()
{
    static const Guid g = *Guid::parse("CE3233F5-2CD6-4D87-9152-4A238BB6D1C4");
    return g;
}

// Same AMD layout, but the decoded bytes are a memory image holding volumes instead of sections.
const Guid &amdZlibBiosGuid()
{
    static const Guid g = *Guid::parse("991EFAC0-E260-416B-A4B8-3B153072B804");
    return g;
}

// EFI_SYSTEM_NV_DATA_FV_GUID
const Guid &nvramVolumeGuid()
{
    static const Guid g = *Guid::parse("FFF12B8D-7696-4C8B-A985-2747075B4F50");
    return g;
}

bool isPrintableUcs2Char(uint16_t c)
{
    if (c == 0x09 || c == 0x0A || c == 0x0D)
        return true;
    if (c < 0x20 || c == 0x7F)
        return false;
    if (c >= 0xD800 && c <= 0xDFFF)
        return false;
    return true;
}

QString firstUcs2Name(Bytes payload)
{
    const uint64_t limit = std::min<uint64_t>(payload.size(), 4096);
    QString best;
    uint64_t i = 0;
    while (i + 1 < limit) {
        // Try runs aligned to any byte; UI strings are usually 2-byte aligned inside the payload.
        QString current;
        while (i + 1 < limit) {
            const uint16_t ch = static_cast<uint16_t>(payload[static_cast<size_t>(i)] | (uint16_t(payload[static_cast<size_t>(i + 1)]) << 8));
            if (!isPrintableUcs2Char(ch))
                break;
            current.append(QChar(ch));
            i += 2;
        }
        if (current.size() >= 2) {
            const QString trimmed = current.trimmed();
            if (trimmed.size() >= 2 && (best.isEmpty() || trimmed.size() > best.size()))
                best = trimmed.left(120);
        }
        i += 2;
    }
    return best;
}

QString sectionKeyInternal(uint8_t type)
{
    switch (type) {
    case kSectionCompression: return QStringLiteral("compression");
    case kSectionGuidDefined: return QStringLiteral("guid-defined");
    case kSectionDisposable: return QStringLiteral("disposable");
    case kSectionPe32: return QStringLiteral("pe32");
    case kSectionPic: return QStringLiteral("pic");
    case kSectionTe: return QStringLiteral("te");
    case kSectionDxeDepex: return QStringLiteral("dxe-depex");
    case kSectionVersion: return QStringLiteral("version");
    case kSectionUserInterface: return QStringLiteral("user-interface");
    case kSectionCompat16: return QStringLiteral("compat16");
    case kSectionFvImage: return QStringLiteral("fv-image");
    case kSectionFreeformGuid: return QStringLiteral("freeform-guid");
    case kSectionRaw: return QStringLiteral("raw");
    case kSectionPeiDepex: return QStringLiteral("pei-depex");
    case kSectionMmDepex: return QStringLiteral("mm-depex");
    default: return QStringLiteral("unknown-0x%1").arg(type, 2, 16, QLatin1Char('0'));
    }
}

QString fileKeyInternal(uint8_t type)
{
    switch (type) {
    case 0x01: return QStringLiteral("raw");
    case 0x02: return QStringLiteral("freeform");
    case 0x03: return QStringLiteral("security-core");
    case 0x04: return QStringLiteral("pei-core");
    case 0x05: return QStringLiteral("dxe-core");
    case 0x06: return QStringLiteral("peim");
    case 0x07: return QStringLiteral("driver");
    case 0x08: return QStringLiteral("combined-peim-driver");
    case 0x09: return QStringLiteral("application");
    case 0x0A: return QStringLiteral("smm");
    case 0x0B: return QStringLiteral("firmware-volume-image");
    case 0x0C: return QStringLiteral("combined-smm-dxe");
    case 0x0D: return QStringLiteral("smm-core");
    case 0x0E: return QStringLiteral("mm");
    case 0x0F: return QStringLiteral("mm-core");
    case 0xF0: return QStringLiteral("pad");
    default: return QStringLiteral("unknown-0x%1").arg(type, 2, 16, QLatin1Char('0'));
    }
}

bool fileMayContainSections(uint8_t type)
{
    return type >= 0x02 && type <= 0x0F;
}

} // namespace

// The forward declaration above is intentionally unused; declarations below keep helpers local.
namespace {

struct StreamCtx {
    std::shared_ptr<const ByteSource> source;
    uint64_t anchorPhysical = 0;
    bool derived = false;
    QString provenance;
};

class ParserImpl {
public:
    ParserImpl(std::shared_ptr<const ByteSource> source, ParseOptions options, CancellationToken token,
               ProgressFn progress)
        : source_(std::move(source)), options_(options), token_(std::move(token)), progress_(std::move(progress))
    {
        image_ = std::make_unique<FirmwareImage>();
        image_->source = source_;
        image_->imageSize = source_->size();
    }

    std::unique_ptr<FirmwareImage> run()
    {
        image_->detection = detectFormat(*source_, token_);
        reportProgress(0, source_->size());

        auto root = std::make_unique<FirmwareNode>();
        root->type = NodeType::Image;
        root->name = tr("Firmware image");
        root->physicalOffset = 0;
        root->logicalOffset = 0;
        root->sourceOffset = 0;
        root->size = source_->size();
        root->headerSize = 0;
        root->integrity = QStringLiteral("unverified");
        root->source = source_;
        root->provenance = tr("Original image bytes");
        root->detail = image_->detection.description;
        FirmwareNode *rootPtr = root.get();
        image_->root = std::move(root);
        countNode();

        const StreamCtx original{source_, 0, false, tr("Original image bytes")};
        switch (image_->detection.kind) {
        case FormatKind::FirmwareVolume: {
            const FirmwareNode *first = parseFv(rootPtr, 0, source_->size(), 1, original, true);
            // Flash images often start with a volume and continue with more of them.
            if (first && first->type == NodeType::FirmwareVolume && first->size < source_->size())
                parseEmbeddedContent(rootPtr, first->size, source_->size() - first->size, 1, original, VolumeEvidence::HeaderChecksum);
            break;
        }
        case FormatKind::RawFirmware:
            parseRawFirmware(rootPtr, original);
            break;
        case FormatKind::Capsule:
        case FormatKind::FmpCapsule:
            parseCapsule(rootPtr, 0, source_->size(), 1, original, image_->detection.kind == FormatKind::FmpCapsule);
            break;
        default:
            break;
        }
        reportProgress(source_->size(), source_->size());
        image_->stats.nodeCount = nodeCount_;
        image_->stats.maxDepthReached = std::max(image_->stats.maxDepthReached, maxDepthSeen_);
        return std::move(image_);
    }

private:
    void reportProgress(uint64_t done, uint64_t total)
    {
        if (progress_)
            progress_(done, total);
    }

    void countNode()
    {
        ++nodeCount_;
        image_->stats.nodeCount = nodeCount_;
    }

    void consumeBudget()
    {
        ++budgetTick_;
        if ((budgetTick_ & 0x3FFu) == 0) {
            token_.throwIfCancelled();
            reportProgress(std::min(source_->size(), budgetTick_ * 64), source_->size());
        }
    }

    void addImageWarning(const QString &message)
    {
        if (image_->warnings.size() < 512)
            image_->warnings.append(message);
    }

    FirmwareNode *addNode(FirmwareNode *parent, NodeType type, const StreamCtx &ctx, uint64_t sourceOffset,
                          uint64_t size, uint64_t headerSize, int depth, const QString &provenanceOverride = {})
    {
        if (nodeCount_ >= options_.maxNodes) {
            image_->stats.nodeLimitReached = true;
            if (!nodeLimitWarned_) {
                nodeLimitWarned_ = true;
                const QString msg = tr("Node limit (%1) reached; remaining structures were not expanded.").arg(options_.maxNodes);
                addImageWarning(msg);
                if (parent && parent->warnings.size() < 64)
                    parent->warnings.append(msg);
            }
            return nullptr;
        }
        auto node = std::make_unique<FirmwareNode>();
        node->type = type;
        node->source = ctx.source;
        node->sourceOffset = sourceOffset;
        node->size = size;
        node->headerSize = headerSize;
        node->logicalOffset = sourceOffset;
        node->derived = ctx.derived;
        node->physicalOffset = ctx.derived ? ctx.anchorPhysical : sourceOffset;
        node->provenance = provenanceOverride.isEmpty() ? ctx.provenance : provenanceOverride;
        node->parent = parent;
        node->integrity = QStringLiteral("valid");
        maxDepthSeen_ = std::max(maxDepthSeen_, depth);
        image_->stats.maxDepthReached = std::max(image_->stats.maxDepthReached, depth);
        FirmwareNode *ptr = node.get();
        parent->children.push_back(std::move(node));
        countNode();
        return ptr;
    }

    bool depthAllowed(FirmwareNode *parent, int depth)
    {
        if (depth <= options_.maxDepth)
            return true;
        const QString msg = tr("Maximum nesting depth (%1) reached; nested structures were not expanded.").arg(options_.maxDepth);
        if (parent->warnings.size() < 64)
            parent->warnings.append(msg);
        addImageWarning(msg);
        return false;
    }

    void warn(FirmwareNode *node, const QString &message, bool invalid = false)
    {
        if (node->warnings.size() < 64)
            node->warnings.append(message);
        if (invalid) {
            if (node->integrity == QStringLiteral("valid") || node->integrity == QStringLiteral("unverified"))
                node->integrity = QStringLiteral("invalid");
        }
    }

    bool sourceRangeValid(const StreamCtx &ctx, uint64_t offset, uint64_t length) const
    {
        return ctx.source && ctx.source->inRange(offset, length);
    }

    void parseRawFirmware(FirmwareNode *root, const StreamCtx &ctx)
    {
        parseEmbeddedContent(root, 0, source_->size(), 1, ctx, VolumeEvidence::Structure);
    }

    // Evidence required before bytes found by searching are treated as a firmware volume.
    enum class VolumeEvidence {
        Structure, // consistent length fields; used where the container is already known to hold volumes
        HeaderChecksum, // additionally a valid 16-bit header checksum
    };

    static bool volumeHeaderChecksumValid(Bytes header)
    {
        uint32_t sum = 0;
        for (size_t i = 0; i + 1 < header.size(); i += 2)
            sum += loadU16(header.data() + i, Endian::Little);
        return (sum & 0xFFFFu) == 0;
    }

    // Finds every offset of `magic` in a bounded range without assuming an alignment.
    template <typename Visitor>
    void forEachMagic(const StreamCtx &ctx, uint64_t begin, uint64_t end, std::string_view magic, Visitor &&visit)
    {
        constexpr uint64_t kChunk = 1024 * 1024;
        for (uint64_t pos = begin; pos + magic.size() <= end; pos += kChunk) {
            token_.throwIfCancelled();
            // Overlap by the magic length so a match crossing a chunk boundary is still seen once.
            const uint64_t length = std::min<uint64_t>(kChunk + magic.size() - 1, end - pos);
            const Bytes chunk = ctx.source->read(pos, length);
            const std::string_view view(reinterpret_cast<const char *>(chunk.data()), chunk.size());
            for (size_t hit = view.find(magic); hit != std::string_view::npos; hit = view.find(magic, hit + 1)) {
                if (!visit(pos + hit))
                    return;
            }
        }
    }

    // Searches a bounded range for firmware volumes. Offsets aligned to eight bytes relative to the
    // range follow the requested evidence level; any other offset needs a valid header checksum.
    std::vector<uint64_t> findFirmwareVolumes(const StreamCtx &ctx, uint64_t begin, uint64_t end, VolumeEvidence evidence)
    {
        std::vector<uint64_t> offsets;
        if (end - begin < 0x38)
            return offsets;
        forEachMagic(ctx, begin + 0x28, end, "_FVH", [&](uint64_t magicAt) {
            const uint64_t off = magicAt - 0x28;
            const uint64_t remaining = end - off;
            if (remaining < 0x38)
                return false;
            const Bytes head = ctx.source->read(off, 0x38);
            const uint64_t volumeLength = loadU64(head.data() + 0x20, Endian::Little);
            const uint64_t headerLength = loadU16(head.data() + 0x30, Endian::Little);
            if (headerLength < 0x38 || volumeLength < headerLength || volumeLength > remaining)
                return true;
            const bool needsChecksum = evidence == VolumeEvidence::HeaderChecksum || ((off - begin) & 7u) != 0;
            if (needsChecksum && !volumeHeaderChecksumValid(ctx.source->read(off, headerLength)))
                return true;
            offsets.push_back(off);
            return offsets.size() < options_.maxFirmwareVolumes;
        });
        return offsets;
    }

    // Parses the firmware volumes and coreboot files found in a range whose container format does not
    // describe where they are. Returns the number of structures added below `parent`.
    int parseEmbeddedContent(FirmwareNode *parent, uint64_t rangeAbs, uint64_t rangeLength, int depth,
                             const StreamCtx &ctx, VolumeEvidence evidence)
    {
        if (!sourceRangeValid(ctx, rangeAbs, rangeLength))
            return 0;
        const uint64_t rangeEnd = rangeAbs + rangeLength;
        const std::vector<uint64_t> volumes = findFirmwareVolumes(ctx, rangeAbs, rangeEnd, evidence);
        const std::vector<CbfsFile> cbfsFiles = findCbfsFiles(ctx, rangeAbs, rangeEnd);
        int parsed = 0;
        uint64_t lastEnd = rangeAbs;
        auto cbfs = cbfsFiles.begin();
        const auto parseCbfsFilesBefore = [&](uint64_t limit) {
            for (; cbfs != cbfsFiles.end() && cbfs->offset < limit; ++cbfs) {
                if (cbfs->offset < lastEnd)
                    continue;
                if (parseCbfsFile(parent, *cbfs, depth, ctx))
                    ++parsed;
                lastEnd = cbfs->dataOffset + cbfs->dataLength;
            }
        };
        for (uint64_t off : volumes) {
            parseCbfsFilesBefore(off);
            if (off < lastEnd)
                continue; // contained in the structure parsed before it
            const FirmwareNode *fv = parseFv(parent, off, rangeEnd - off, depth, ctx, false);
            if (fv) {
                lastEnd = off + fv->size;
                ++parsed;
            } else {
                addImageWarning(tr("Candidate firmware volume at %1 did not pass structural validation.").arg(formatOffset(off)));
            }
        }
        parseCbfsFilesBefore(rangeEnd);
        if (volumes.size() >= options_.maxFirmwareVolumes) {
            const QString msg = tr("Firmware volume scan stopped at the configured limit (%1).").arg(options_.maxFirmwareVolumes);
            addImageWarning(msg);
            if (parent->type != NodeType::Image)
                warn(parent, msg);
        }
        return parsed;
    }

    struct CbfsSegment {
        uint32_t type = 0;
        uint32_t compression = 0;
        uint64_t offset = 0; // relative to the file data
        uint64_t length = 0;
        uint64_t memoryLength = 0;
    };

    struct CbfsFile {
        uint64_t offset = 0;
        uint64_t dataOffset = 0;
        uint64_t dataLength = 0;
        uint32_t type = 0;
        QString name;
        std::vector<CbfsSegment> segments;
    };

    static constexpr uint32_t kCbfsTypePayload = 0x20;
    static constexpr uint32_t kCbfsTypeRaw = 0x50;
    static constexpr uint32_t kCbfsTypeFsp = 0x60;
    static constexpr uint32_t kSegmentCode = 0x434F4445; // "CODE"
    static constexpr uint32_t kSegmentData = 0x44415441; // "DATA"

    // coreboot keeps UEFI code in the payload, in the Intel FSP and sometimes in raw files. They are
    // usually compressed, so they have to be decoded here to be analyzed at all. Every other CBFS
    // file is left to the embedded structure inspector.
    std::vector<CbfsFile> findCbfsFiles(const StreamCtx &ctx, uint64_t begin, uint64_t end)
    {
        constexpr uint64_t kFileHeader = 24;
        constexpr size_t kMaxFiles = 256;
        std::vector<CbfsFile> found;
        uint64_t lastEnd = begin;
        forEachMagic(ctx, begin, end, "LARCHIVE", [&](uint64_t off) {
            if (off < lastEnd)
                return true;
            const uint64_t remaining = end - off;
            if (remaining < kFileHeader)
                return false;
            const Bytes head = ctx.source->read(off, kFileHeader);
            const uint64_t length = loadU32(head.data() + 8, Endian::Big);
            const uint64_t attributes = loadU32(head.data() + 16, Endian::Big);
            const uint64_t data = loadU32(head.data() + 20, Endian::Big);
            const uint64_t nameEnd = attributes != 0 ? attributes : data;
            CbfsFile file;
            file.type = loadU32(head.data() + 12, Endian::Big);
            if ((file.type != kCbfsTypePayload && file.type != kCbfsTypeFsp && file.type != kCbfsTypeRaw) || nameEnd <= kFileHeader || nameEnd > data ||
                data > remaining || length == 0 || length > remaining - data)
                return true;
            file.offset = off;
            file.dataOffset = off + data;
            file.dataLength = length;
            for (uint8_t c : ctx.source->read(off + kFileHeader, std::min<uint64_t>(nameEnd - kFileHeader, 256))) {
                if (c == 0)
                    break;
                file.name.append(c >= 0x20 && c < 0x7F ? QLatin1Char(char(c)) : QLatin1Char('?'));
            }
            const bool valid = file.type == kCbfsTypePayload
                                   ? readPayloadSegments(ctx, file)
                                   : readFileCompression(ctx, file, attributes != 0 ? off + attributes : file.dataOffset);
            if (!valid)
                return true;
            lastEnd = file.dataOffset + file.dataLength;
            found.push_back(std::move(file));
            return found.size() < kMaxFiles;
        });
        return found;
    }

    // Payloads start with a table of 28-byte big-endian segment headers ending in an entry point.
    static bool readPayloadSegments(const StreamCtx &ctx, CbfsFile &file)
    {
        constexpr uint64_t kSegmentHeader = 28;
        constexpr uint32_t kBss = 0x42535320; // "BSS "
        constexpr uint32_t kParams = 0x50415241; // "PARA"
        constexpr uint32_t kEntry = 0x454E5452; // "ENTR"
        uint64_t previousEnd = 0;
        for (uint64_t rel = 0; file.dataLength - rel >= kSegmentHeader && file.segments.size() < 64; rel += kSegmentHeader) {
            const Bytes h = ctx.source->read(file.dataOffset + rel, kSegmentHeader);
            const CbfsSegment s{loadU32(h.data(), Endian::Big), loadU32(h.data() + 4, Endian::Big), loadU32(h.data() + 8, Endian::Big),
                                loadU32(h.data() + 20, Endian::Big), loadU32(h.data() + 24, Endian::Big)};
            if (s.type == kEntry)
                return !file.segments.empty();
            if (s.type == kSegmentCode || s.type == kSegmentData) {
                // Overlapping segments would let a small file multiply the amount of nested parsing.
                if (s.offset < previousEnd || s.offset > file.dataLength || s.length > file.dataLength - s.offset)
                    return false;
                previousEnd = s.offset + s.length;
            } else if (s.type != kBss && s.type != kParams) {
                return false;
            }
            file.segments.push_back(s);
        }
        return false;
    }

    // Other files are one stream whose compression is described by an optional file attribute.
    static bool readFileCompression(const StreamCtx &ctx, CbfsFile &file, uint64_t attributesAbs)
    {
        constexpr uint32_t kCompressionTag = 0x42435A4C; // "BCZL"
        CbfsSegment whole{kSegmentCode, 0, 0, file.dataLength, file.dataLength};
        uint64_t pos = attributesAbs;
        while (file.dataOffset - pos >= 16) {
            const Bytes a = ctx.source->read(pos, 16);
            const uint64_t length = loadU32(a.data() + 4, Endian::Big);
            if (length < 8 || length > file.dataOffset - pos)
                break;
            if (loadU32(a.data(), Endian::Big) == kCompressionTag && length >= 16) {
                whole.compression = loadU32(a.data() + 8, Endian::Big);
                whole.memoryLength = loadU32(a.data() + 12, Endian::Big);
                break;
            }
            pos += length;
        }
        file.segments.push_back(whole);
        return true;
    }

    bool parseCbfsFile(FirmwareNode *parent, const CbfsFile &cbfs, int depth, const StreamCtx &ctx)
    {
        if (!depthAllowed(parent, depth))
            return false;
        const auto decode = [&](const CbfsSegment &s) {
            return decodeStream(s.compression == 1 ? decompressLzma : decompressLz4Frame, ctx, cbfs.dataOffset + s.offset, s.length);
        };
        std::optional<DecompressResult> rawContent;
        if (cbfs.type == kCbfsTypeRaw) {
            // Raw files hold arbitrary data; only those containing a firmware volume belong here.
            const CbfsSegment &whole = cbfs.segments.front();
            if (whole.compression == 0) {
                if (findFirmwareVolumes(ctx, cbfs.dataOffset, cbfs.dataOffset + cbfs.dataLength, VolumeEvidence::HeaderChecksum).empty())
                    return false;
            } else {
                if (whole.compression > 2)
                    return false;
                rawContent = decode(whole);
                StreamCtx content;
                content.source = std::make_shared<VectorByteSource>(rawContent->data, "CBFS raw file");
                if (!rawContent->ok || findFirmwareVolumes(content, 0, rawContent->data.size(), VolumeEvidence::HeaderChecksum).empty()) {
                    // Discarded output still counts against the image-wide decompression budget.
                    image_->stats.decompressedBytes += rawContent->data.size();
                    return false;
                }
            }
        }
        const uint64_t headerSize = cbfs.dataOffset - cbfs.offset;
        FirmwareNode *file = addNode(parent, NodeType::CbfsFile, ctx, cbfs.offset, headerSize + cbfs.dataLength, headerSize, depth);
        if (!file)
            return false;
        const bool payload = cbfs.type == kCbfsTypePayload;
        file->name = cbfs.name;
        file->integrity = QStringLiteral("unverified");
        file->attributesText = payload                     ? tr("coreboot payload; %1 segments").arg(cbfs.segments.size())
                               : cbfs.type == kCbfsTypeFsp ? tr("Intel FSP stored in CBFS")
                                                           : tr("Raw CBFS file holding a firmware volume");
        file->detail = QStringLiteral("cbfsType=0x%1; segments=%2").arg(cbfs.type, 0, 16).arg(cbfs.segments.size());
        for (const CbfsSegment &s : cbfs.segments) {
            token_.throwIfCancelled();
            if ((s.type != kSegmentCode && s.type != kSegmentData) || s.length == 0)
                continue;
            const uint64_t segmentAbs = cbfs.dataOffset + s.offset;
            FirmwareNode *node = addNode(file, NodeType::CbfsSegment, ctx, segmentAbs, s.length, 0, depth + 1);
            if (!node)
                break;
            node->integrity = QStringLiteral("unverified");
            node->name = !payload ? tr("File data") : s.type == kSegmentCode ? tr("Payload code segment")
                                                                             : tr("Payload data segment");
            node->attributes = s.compression;
            node->attributesText = tr("Compression %1; memory size %2 bytes").arg(s.compression).arg(s.memoryLength);
            node->detail = QStringLiteral("cbfsCompression=%1; memorySize=%2").arg(s.compression).arg(s.memoryLength);
            if (s.compression == 0) {
                parseEmbeddedContent(node, segmentAbs, s.length, depth + 2, ctx, VolumeEvidence::HeaderChecksum);
            } else if (s.compression == 1 || s.compression == 2) {
                const QString algorithm = s.compression == 1 ? QStringLiteral("LZMA") : QStringLiteral("LZ4");
                DecompressResult decoded = rawContent ? std::move(*rawContent) : decode(s);
                if (!decoded.ok) {
                    markDecodeFailed(node, tr("%1 decompression failed: %2").arg(algorithm, decoded.error));
                    continue;
                }
                if (decoded.data.size() != s.memoryLength)
                    warn(node, tr("Decoded segment is %1 bytes but its header declares %2 bytes.").arg(decoded.data.size()).arg(s.memoryLength));
                const StreamCtx derived = adoptDecodedStream(node, std::move(decoded.data), algorithm);
                if (node->decodedSize > 0)
                    parseEmbeddedContent(node, 0, node->decodedSize, depth + 2, derived, VolumeEvidence::HeaderChecksum);
            } else {
                node->supported = false;
                node->integrity = QStringLiteral("unsupported");
                warn(node, tr("Unsupported compression type %1. Raw compressed bytes remain available.").arg(s.compression));
                ++image_->stats.unsupportedSectionCount;
            }
        }
        return true;
    }

    FirmwareNode *parseFv(FirmwareNode *parent, uint64_t absOff, uint64_t available, int depth, const StreamCtx &ctx,
                          bool allowInvalidNode)
    {
        if (!depthAllowed(parent, depth))
            return nullptr;
        if (!sourceRangeValid(ctx, absOff, 0) || absOff > ctx.source->size())
            return nullptr;
        const uint64_t limit = std::min<uint64_t>(available, ctx.source->size() - absOff);
        if (limit < 0x38) {
            if (allowInvalidNode) {
                FirmwareNode *bad = addNode(parent, NodeType::Unknown, ctx, absOff, limit, 0, depth);
                if (!bad)
                    return nullptr;
                bad->name = tr("Truncated firmware volume");
                warn(bad, tr("Firmware volume header is truncated (%1 bytes available).").arg(limit), true);
                return bad;
            }
            return nullptr;
        }

        const Bytes head = ctx.source->read(absOff, std::min<uint64_t>(limit, 0x38));
        const bool sigOk = std::memcmp(head.data() + 0x28, "_FVH", 4) == 0;
        if (!sigOk) {
            if (allowInvalidNode) {
                FirmwareNode *bad = addNode(parent, NodeType::Unknown, ctx, absOff, limit, 0, depth);
                if (!bad)
                    return nullptr;
                bad->name = tr("Invalid firmware volume image");
                warn(bad, tr("Expected _FVH signature at offset 0x28 was not found."), true);
                return bad;
            }
            return nullptr;
        }

        const Guid fsGuid = Guid::fromRaw(head.data() + 0x10);
        const uint64_t declaredLen = loadU64(head.data() + 0x20, Endian::Little);
        const uint64_t headerLen = loadU16(head.data() + 0x30, Endian::Little);
        const uint16_t headerChecksum = loadU16(head.data() + 0x32, Endian::Little);
        const uint32_t attrs = loadU32(head.data() + 0x2C, Endian::Little);
        const uint16_t extOffset = loadU16(head.data() + 0x34, Endian::Little);
        const uint8_t revision = head[0x37];

        if (headerLen < 0x38 || headerLen > limit || headerLen > 0x10000 || declaredLen < headerLen) {
            if (allowInvalidNode) {
                const uint64_t nodeSize = std::min<uint64_t>(limit, declaredLen >= 0x38 && declaredLen <= limit ? declaredLen : limit);
                FirmwareNode *bad = addNode(parent, NodeType::FirmwareVolume, ctx, absOff, nodeSize, 0, depth);
                if (!bad)
                    return nullptr;
                bad->guid = fsGuid;
                bad->name = tr("Firmware volume (invalid header)");
                bad->attributes = attrs;
                bad->attributesText = tr("Attributes=0x%1, declared length=%2, header length=%3")
                                          .arg(attrs, 8, 16, QLatin1Char('0'))
                                          .arg(declaredLen)
                                          .arg(headerLen);
                warn(bad, tr("Firmware volume length fields are inconsistent (volume length %1, header length %2, available %3).").arg(declaredLen).arg(headerLen).arg(limit), true);
                return bad;
            }
            return nullptr;
        }

        const uint64_t effectiveLen = std::min<uint64_t>(declaredLen, limit);
        FirmwareNode *fv = addNode(parent, NodeType::FirmwareVolume, ctx, absOff, effectiveLen, headerLen, depth);
        if (!fv)
            return nullptr;
        fv->guid = fsGuid;
        fv->attributes = attrs;
        fv->name = tr("Firmware volume");
        ++image_->stats.firmwareVolumeCount;

        QStringList attrParts;
        attrParts << tr("Revision %1").arg(revision);
        attrParts << tr("Block map covers %1 bytes").arg(declaredLen);
        attrParts << tr("Header=%1 bytes").arg(headerLen);
        if (declaredLen > limit) {
            warn(fv, tr("Declared firmware volume length %1 exceeds available bytes %2; parsing was clamped to the available range.").arg(declaredLen).arg(limit), true);
            attrParts << tr("truncated");
        }
        if (headerChecksum != 0) {
            // Validate below; this is just the raw field.
        }

        // Validate block map: sequence of (block count, block length) ending in (0, 0).
        bool blockMapValid = false;
        uint64_t mappedBytes = 0;
        {
            const Bytes headerBytes = ctx.source->read(absOff, headerLen);
            uint64_t pos = 0x38;
            int entries = 0;
            while (pos + 8 <= headerLen && entries < 64) {
                const uint32_t blocks = loadU32(headerBytes.data() + pos, Endian::Little);
                const uint32_t blockLen = loadU32(headerBytes.data() + pos + 4, Endian::Little);
                pos += 8;
                ++entries;
                if (blocks == 0 && blockLen == 0) {
                    blockMapValid = true;
                    break;
                }
                if (blockLen == 0 || (blockLen & (blockLen - 1)) != 0)
                    break;
                uint64_t part = 0;
                if (!checkedMul(blocks, blockLen, part) || !checkedAdd(mappedBytes, part, mappedBytes))
                    break;
            }
            if (!blockMapValid) {
                warn(fv, tr("Firmware volume block map is missing, malformed or not terminated."), true);
            } else if (mappedBytes != declaredLen) {
                warn(fv, tr("Firmware volume block map covers %1 bytes but the header declares %2 bytes.").arg(mappedBytes).arg(declaredLen), true);
            }
        }

        // Validate the 16-bit header checksum with carry folding.
        {
            const Bytes headerBytes = ctx.source->read(absOff, headerLen);
            uint32_t sum = 0;
            for (uint64_t i = 0; i + 1 < headerLen; i += 2)
                sum += uint16_t(headerBytes[static_cast<size_t>(i)] | (uint16_t(headerBytes[static_cast<size_t>(i + 1)]) << 8));
            if ((sum & 0xFFFFu) != 0)
                warn(fv, tr("Firmware volume header checksum mismatch (stored 0x%1).").arg(headerChecksum, 4, 16, QLatin1Char('0')), true);
        }
        if (revision != 2)
            warn(fv, tr("Firmware volume header revision is %1 (revision 2 is expected by the PI specification).").arg(revision));

        uint64_t filesStart = alignUp(headerLen, 8);
        uint64_t extEnd = 0;
        if (extOffset != 0) {
            if (extOffset + 20 <= effectiveLen) {
                const Bytes ext = ctx.source->read(absOff + extOffset, 20);
                const Guid extGuid = Guid::fromRaw(ext.data());
                const uint32_t extSize = loadU32(ext.data() + 16, Endian::Little);
                if (extSize >= 20 && extOffset + uint64_t(extSize) <= effectiveLen) {
                    extEnd = uint64_t(extOffset) + extSize;
                    attrParts << tr("Extended header %1 (%2 bytes)").arg(QString::fromStdString(extGuid.toString())).arg(extSize);
                } else {
                    warn(fv, tr("Extended firmware volume header size %1 is invalid or exceeds the volume.").arg(extSize), true);
                }
            } else {
                warn(fv, tr("Extended firmware volume header offset 0x%1 is outside the volume.").arg(extOffset, 0, 16), true);
            }
        }
        filesStart = alignUp(std::max<uint64_t>(filesStart, extEnd), 8);
        fv->attributesText = tr("Attributes=0x%1; %2").arg(attrs, 8, 16, QLatin1Char('0')).arg(attrParts.join(QStringLiteral("; ")));

        if (filesStart >= effectiveLen) {
            if (filesStart > effectiveLen)
                warn(fv, tr("Firmware volume header ends beyond the volume length; no file area is available."), true);
            return fv;
        }

        if (fsGuid == nvramVolumeGuid()) {
            // The body is a variable store, not a firmware file system; walking it as FFS would
            // report variable bytes as corrupt files.
            fv->name = tr("NVRAM variable volume");
            fv->detail += QStringLiteral("contents=variable-store");
            return fv;
        }

        parseFileArea(fv, absOff, filesStart, effectiveLen, depth, ctx);
        return fv;
    }

    void parseFileArea(FirmwareNode *fv, uint64_t fvAbs, uint64_t startRel, uint64_t volumeLen, int depth,
                       const StreamCtx &ctx)
    {
        uint64_t rel = startRel;
        uint32_t filesParsed = 0;
        bool stop = false;
        while (rel < volumeLen && !stop) {
            token_.throwIfCancelled();
            consumeBudget();
            if (filesParsed >= options_.maxFilesPerVolume) {
                warn(fv, tr("File limit (%1) reached in this firmware volume.").arg(options_.maxFilesPerVolume), true);
                addImageWarning(tr("File limit reached in firmware volume at %1.").arg(formatOffset(fvAbs)));
                break;
            }
            const uint64_t remaining = volumeLen - rel;
            if (remaining < 24) {
                FirmwareNode *pad = addNode(fv, NodeType::Padding, ctx, fvAbs + rel, remaining, 0, depth + 1);
                if (pad) {
                    pad->name = tr("Trailing bytes");
                    pad->integrity = QStringLiteral("not-applicable");
                    pad->detail = tr("Remainder smaller than an FFS file header.");
                }
                break;
            }
            const Bytes probe = ctx.source->read(fvAbs + rel, std::min<uint64_t>(remaining, 24));
            bool allErased = true;
            for (uint8_t b : probe) {
                if (b != 0xFF) {
                    allErased = false;
                    break;
                }
            }
            if (allErased) {
                FirmwareNode *freeNode = addNode(fv, NodeType::FreeSpace, ctx, fvAbs + rel, remaining, 0, depth + 1);
                if (freeNode) {
                    freeNode->name = tr("Free space (erased)");
                    freeNode->integrity = QStringLiteral("not-applicable");
                    freeNode->detail = tr("Erased flash region (all 0xFF bytes).");
                }
                image_->stats.freeSpaceBytes += remaining;
                break;
            }

            const Guid fileGuid = Guid::fromRaw(probe.data());
            const uint8_t checksumHeader = probe[16];
            const uint8_t checksumFile = probe[17];
            const uint8_t fileType = probe[18];
            const uint8_t attributes = probe[19];
            const uint32_t size24 = uint32_t(probe[20]) | (uint32_t(probe[21]) << 8) | (uint32_t(probe[22]) << 16);
            const uint8_t state = probe[23];

            uint64_t headerSize = 24;
            uint64_t declaredSize = size24;
            if (attributes & 0x01) {
                if (remaining < 32) {
                    FirmwareNode *bad = addNode(fv, NodeType::File, ctx, fvAbs + rel, remaining, 0, depth + 1);
                    if (bad) {
                        bad->name = tr("Truncated extended FFS header");
                        bad->guid = fileGuid;
                        warn(bad, tr("Large-file FFS header is truncated."), true);
                    }
                    break;
                }
                const Bytes ext = ctx.source->read(fvAbs + rel + 24, 8);
                declaredSize = loadU64(ext.data(), Endian::Little);
                headerSize = 32;
            }

            if (declaredSize < headerSize || declaredSize == 0 || declaredSize == 0xFFFFFFu) {
                FirmwareNode *bad = addNode(fv, NodeType::Unknown, ctx, fvAbs + rel, remaining, 0, depth + 1);
                if (bad) {
                    bad->name = tr("Invalid FFS file header");
                    bad->guid = fileGuid;
                    warn(bad, tr("FFS file at %1 declares an invalid size (%2 bytes); the remainder of this volume was not parsed.").arg(formatOffset(fvAbs + rel)).arg(declaredSize), true);
                }
                break;
            }

            const bool truncated = declaredSize > remaining;
            const uint64_t effectiveSize = truncated ? remaining : declaredSize;
            FirmwareNode *file = addNode(fv, NodeType::File, ctx, fvAbs + rel, effectiveSize, headerSize, depth + 1);
            if (!file)
                break;
            ++filesParsed;
            ++image_->stats.fileCount;
            file->guid = fileGuid;
            file->attributes = attributes;
            file->fileType = fileType;
            file->name = QString();
            file->moduleRole = firmwareFileModuleRole(fileType);
            file->moduleRoleEvidence = firmwareFileModuleRoleEvidence(fileType);
            file->detail = QStringLiteral("fileType=%1; state=0x%2").arg(fileKeyInternal(fileType)).arg(state, 2, 16, QLatin1Char('0'));
            if (!file->moduleRole.isEmpty())
                file->detail += QStringLiteral("; moduleRole=%1").arg(file->moduleRole);

            QStringList attrText;
            attrText << tr("Type=%1 (%2)").arg(fileTypeLabel(fileType)).arg(fileType, 2, 16, QLatin1Char('0'));
            if (!file->moduleRole.isEmpty())
                attrText << tr("Module role=%1 (%2)").arg(file->moduleRole, file->moduleRoleEvidence);
            if (attributes & 0x01)
                attrText << tr("large file");
            if (attributes & 0x04)
                attrText << tr("fixed location");
            if (attributes & 0x40)
                attrText << tr("data checksum");
            const uint8_t alignValue = static_cast<uint8_t>((attributes & 0x38) >> 3);
            if (alignValue != 0)
                attrText << tr("data alignment code %1").arg(alignValue);
            attrText << tr("State=0x%1").arg(state, 2, 16, QLatin1Char('0'));
            file->attributesText = attrText.join(QStringLiteral("; "));

            if (truncated) {
                warn(file, tr("FFS file declares %1 bytes but only %2 bytes remain in the firmware volume; parsing was clamped.").arg(declaredSize).arg(remaining), true);
            }

            // FFS header checksum: State and both checksum bytes are treated as zero.
            {
                const Bytes whole = ctx.source->read(fvAbs + rel, effectiveSize);
                uint32_t hsum = 0;
                for (uint64_t i = 0; i < headerSize; ++i) {
                    if (i == 16 || i == 17 || i == 23)
                        continue;
                    hsum += whole[static_cast<size_t>(i)];
                }
                if (((hsum + checksumHeader) & 0xFFu) != 0) {
                    warn(file, tr("FFS file header checksum mismatch (stored 0x%1).").arg(checksumHeader, 2, 16, QLatin1Char('0')), true);
                }
                if (attributes & 0x40) {
                    uint32_t dsum = checksumFile;
                    for (uint64_t i = headerSize; i < effectiveSize; ++i)
                        dsum += whole[static_cast<size_t>(i)];
                    if ((dsum & 0xFFu) != 0)
                        warn(file, tr("FFS file data checksum mismatch (stored 0x%1).").arg(checksumFile, 2, 16, QLatin1Char('0')), true);
                } else if (checksumFile != 0xAA) {
                    warn(file, tr("FFS file integrity check byte is 0x%1 but 0xAA is required when the checksum attribute is clear.").arg(checksumFile, 2, 16, QLatin1Char('0')), true);
                }
            }

            const uint64_t payloadSize = effectiveSize > headerSize ? effectiveSize - headerSize : 0;
            const uint64_t payloadAbs = fvAbs + rel + headerSize;
            const bool rawSectionStream = fileType == kFileRaw && payloadSize > 0 && isExactSectionStream(*ctx.source, payloadAbs, payloadSize);
            if (payloadSize > 0 && (fileMayContainSections(fileType) || rawSectionStream)) {
                bool parseAsSections = true;
                if (fileType == 0x02) {
                    // FREEFORM files may legally hold raw non-section payloads (for example
                    // vendor audio/data blobs). Only parse as sections when the first header is
                    // structurally plausible and uses a known section-type range.
                    const Bytes head = ctx.source->read(payloadAbs, std::min<uint64_t>(payloadSize, 8));
                    bool plausible = head.size() >= 4;
                    uint64_t sectionHeader = 4;
                    uint64_t sectionSize = 0;
                    if (plausible) {
                        const uint32_t size24 = uint32_t(head[0]) | (uint32_t(head[1]) << 8) | (uint32_t(head[2]) << 16);
                        const uint8_t sectionType = head[3];
                        sectionSize = size24;
                        if (size24 == 0xFFFFFFu) {
                            if (head.size() < 8) {
                                plausible = false;
                            } else {
                                sectionHeader = 8;
                                sectionSize = loadU32(head.data() + 4, Endian::Little);
                            }
                        }
                        if (sectionType == 0 || sectionType > 0x1C || sectionSize < sectionHeader || sectionSize > payloadSize)
                            plausible = false;
                    }
                    if (!plausible) {
                        parseAsSections = false;
                        file->detail += QStringLiteral("; rawFreeformPayload=%1").arg(payloadSize);
                        file->attributesText += tr("; raw freeform payload (not a section stream)");
                    }
                }
                if (rawSectionStream)
                    file->detail += QStringLiteral("; rawSectionStream=yes");
                if (parseAsSections) {
                    parseSections(file, payloadAbs, payloadSize, depth + 1, ctx, true, file);
                    if (file->name.isEmpty())
                        file->name = encapsulatedUiName(*file);
                } else {
                    parseEmbeddedContent(file, payloadAbs, payloadSize, depth + 2, ctx, VolumeEvidence::HeaderChecksum);
                }
            } else if (fileType == kFileRaw && payloadSize > 0) {
                file->detail += QStringLiteral("; rawPayload=%1").arg(payloadSize);
                parseEmbeddedContent(file, payloadAbs, payloadSize, depth + 2, ctx, VolumeEvidence::HeaderChecksum);
            }

            // This parser retains only metadata/offsets, never byte spans. Drop the processed
            // file's mapped pages so large images do not stay fully resident during parsing.
            ctx.source->releaseRange(fvAbs + rel, effectiveSize);

            if (truncated) {
                stop = true;
            } else {
                const uint64_t next = alignUp(rel + declaredSize, 8);
                if (next <= rel) {
                    warn(fv, tr("File alignment did not advance; parsing stopped to avoid a loop."), true);
                    break;
                }
                rel = next;
            }
        }
    }

    // Compressed files keep their UI section inside the encapsulation section. Volumes nested in the
    // file are skipped because their UI sections name other files.
    static QString encapsulatedUiName(const FirmwareNode &node)
    {
        for (const auto &child : node.children) {
            if (child->type == NodeType::Section && child->sectionType == kSectionUserInterface) {
                if (child->name != sectionTypeLabel(kSectionUserInterface))
                    return child->name;
            } else if (child->type == NodeType::CompressedSection || child->type == NodeType::GuidDefinedSection ||
                       (child->type == NodeType::Section && child->sectionType == kSectionDisposable)) {
                const QString name = encapsulatedUiName(*child);
                if (!name.isEmpty())
                    return name;
            }
        }
        return {};
    }

    // RAW FFS files normally hold opaque data, but vendors sometimes store a complete section
    // stream there. Accept that interpretation only when headers walk exactly to the end of the
    // file payload without truncation or implausible types.
    bool isExactSectionStream(const ByteSource &source, uint64_t absOff, uint64_t length)
    {
        if (length < 4)
            return false;
        uint64_t rel = 0;
        int sections = 0;
        while (rel < length) {
            token_.throwIfCancelled();
            if (++sections > 65536 || length - rel < 4)
                return false;
            const Bytes head = source.read(absOff + rel, std::min<uint64_t>(length - rel, 8));
            if (head.size() < 4)
                return false;
            uint64_t size = uint64_t(head[0]) | (uint64_t(head[1]) << 8) | (uint64_t(head[2]) << 16);
            const uint8_t type = head[3];
            uint64_t headerSize = 4;
            if (size == 0xFFFFFFu) {
                if (head.size() < 8)
                    return false;
                size = loadU32(head.data() + 4, Endian::Little);
                headerSize = 8;
            }
            if (type == 0 || type > 0x1C || size < headerSize || size > length - rel)
                return false;
            uint64_t next = 0;
            if (!checkedAdd(rel, size, next))
                return false;
            if (next == length)
                return true; // the last section needs no trailing alignment
            next = alignUp(next, 4);
            if (next <= rel || next > length)
                return false;
            rel = next;
        }
        return rel == length;
    }

    // Parses a sequence of EFI sections. `fileOwner` is set when parsing a file's direct children.
    void parseSections(FirmwareNode *parent, uint64_t absOff, uint64_t length, int depth, const StreamCtx &ctx,
                       bool directFileSections, FirmwareNode *fileOwner = nullptr, uint64_t startRel = 0)
    {
        if (!depthAllowed(parent, depth))
            return;
        if (!sourceRangeValid(ctx, absOff, length)) {
            warn(parent, tr("Section area lies outside its source byte stream."), true);
            return;
        }
        uint64_t rel = startRel;
        int guard = 0;
        while (rel < length) {
            token_.throwIfCancelled();
            consumeBudget();
            if (++guard > 1'000'000) {
                warn(parent, tr("Section iteration limit reached."), true);
                break;
            }
            const uint64_t remaining = length - rel;
            if (remaining < 4) {
                FirmwareNode *pad = addNode(parent, NodeType::Padding, ctx, absOff + rel, remaining, 0, depth);
                if (pad) {
                    pad->name = tr("Section padding");
                    pad->integrity = QStringLiteral("not-applicable");
                }
                break;
            }
            const Bytes common = ctx.source->read(absOff + rel, std::min<uint64_t>(remaining, 8));
            const uint32_t size24 = uint32_t(common[0]) | (uint32_t(common[1]) << 8) | (uint32_t(common[2]) << 16);
            const uint8_t sectionType = common[3];
            if (size24 == 0xFFFFFFu && common[4] == 0xFF && common[5] == 0xFF && common[6] == 0xFF && common[7] == 0xFF) {
                FirmwareNode *pad = addNode(parent, NodeType::Padding, ctx, absOff + rel, remaining, 0, depth);
                if (pad) {
                    pad->name = tr("Erased section padding");
                    pad->integrity = QStringLiteral("not-applicable");
                }
                break;
            }

            uint64_t headerSize = 4;
            uint64_t sectionSize = size24;
            if (size24 == 0xFFFFFFu) {
                if (remaining < 8) {
                    FirmwareNode *bad = addNode(parent, NodeType::Unknown, ctx, absOff + rel, remaining, 0, depth);
                    if (bad) {
                        bad->name = tr("Truncated extended section header");
                        warn(bad, tr("Extended section header is truncated."), true);
                    }
                    break;
                }
                sectionSize = uint64_t(common[4]) | (uint64_t(common[5]) << 8) | (uint64_t(common[6]) << 16) | (uint64_t(common[7]) << 24);
                headerSize = 8;
            }
            if (sectionSize == 0 || sectionSize < headerSize) {
                FirmwareNode *bad = addNode(parent, NodeType::Unknown, ctx, absOff + rel, remaining, 0, depth);
                if (bad) {
                    bad->name = tr("Invalid section header");
                    warn(bad, tr("Section at %1 declares an invalid size (%2 bytes); the remaining section stream was not parsed.").arg(formatOffset(absOff + rel)).arg(sectionSize), true);
                }
                break;
            }

            const bool truncated = sectionSize > remaining;
            const uint64_t effectiveSize = truncated ? remaining : sectionSize;
            const NodeType nodeType = sectionType == kSectionCompression   ? NodeType::CompressedSection
                                      : sectionType == kSectionGuidDefined ? NodeType::GuidDefinedSection
                                                                           : NodeType::Section;
            FirmwareNode *section = addNode(parent, nodeType, ctx, absOff + rel, effectiveSize, headerSize, depth);
            if (!section)
                break;
            ++image_->stats.sectionCount;
            if (sectionType == kSectionCompression)
                ++image_->stats.compressedSectionCount;
            if (sectionType == kSectionPe32 || sectionType == kSectionTe || sectionType == kSectionPic)
                ++image_->stats.executableSectionCount;
            section->attributes = sectionType;
            section->sectionType = sectionType;
            section->name = sectionTypeLabel(sectionType);
            section->detail = QStringLiteral("sectionType=0x%1; key=%2").arg(sectionType, 2, 16, QLatin1Char('0')).arg(sectionKeyInternal(sectionType));
            section->attributesText = tr("Section type 0x%1 (%2); header %3 bytes")
                                          .arg(sectionType, 2, 16, QLatin1Char('0'))
                                          .arg(sectionTypeLabel(sectionType))
                                          .arg(headerSize);
            if (truncated) {
                warn(section, tr("Section declares %1 bytes but only %2 bytes remain in its parent; parsing was clamped.").arg(sectionSize).arg(remaining), true);
            }
            if (sectionType == kSectionRaw || sectionType == kSectionPe32 || sectionType == kSectionTe || sectionType == kSectionPic)
                section->integrity = QStringLiteral("unverified");

            handleSection(section, sectionType, absOff + rel, effectiveSize, headerSize, depth, ctx, directFileSections, fileOwner);

            if (truncated) {
                warn(parent, tr("Section at %1 is truncated; the remainder of the section stream was not parsed.").arg(formatOffset(absOff + rel)), true);
                break;
            }
            const uint64_t next = alignUp(rel + sectionSize, 4);
            if (next <= rel) {
                warn(parent, tr("Section alignment did not advance; parsing stopped to avoid a loop."), true);
                break;
            }
            rel = next;
        }
    }

    void handleDecodedStream(FirmwareNode *section, std::vector<uint8_t> decodedData, const QString &algorithm, int depth)
    {
        const StreamCtx derived = adoptDecodedStream(section, std::move(decodedData), algorithm);
        if (section->decodedSize > 0)
            parseSections(section, 0, section->decodedSize, depth + 1, derived, false);
    }

    // Attaches decoded bytes to `node` and returns the context for parsing them.
    StreamCtx adoptDecodedStream(FirmwareNode *node, std::vector<uint8_t> decodedData, const QString &algorithm)
    {
        image_->stats.decompressedBytes += decodedData.size();
        ++image_->stats.decodedSectionCount;
        node->detail += QStringLiteral("; decodedBytes=%1").arg(decodedData.size());
        node->decodedSource = std::make_shared<VectorByteSource>(std::move(decodedData), (algorithm + QStringLiteral("-decoded section data")).toStdString());
        node->decodedSize = node->decodedSource->size();
        StreamCtx derived;
        derived.source = node->decodedSource;
        derived.anchorPhysical = node->physicalOffset;
        derived.derived = true;
        derived.provenance = tr("%1-decoded stream from section at %2")
                                 .arg(algorithm, formatOffset(node->physicalOffset));
        return derived;
    }

    using StreamDecoder = DecompressResult (*)(Bytes, const DecompressLimits &, const CancellationToken &);

    DecompressResult decodeStream(StreamDecoder decoder, const StreamCtx &ctx, uint64_t dataAbs, uint64_t dataLength)
    {
        DecompressLimits limits;
        limits.maxInput = options_.maxDecompressedPerStream;
        limits.maxOutput = std::min(options_.maxDecompressedPerStream, remainingDecompressedBudget());
        limits.maxRatio = options_.maxDecompressionRatio;
        limits.maxTimeMs = options_.maxDecompressionTimeMs;
        DecompressResult decoded;
        try {
            decoded = decoder(ctx.source->read(dataAbs, dataLength), limits, token_);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            decoded.ok = false;
            decoded.error = QString::fromUtf8(e.what());
        }
        return decoded;
    }

    void markDecodeFailed(FirmwareNode *node, const QString &message)
    {
        node->supported = false;
        node->integrity = QStringLiteral("invalid");
        node->detail += QStringLiteral("; decode=failed");
        warn(node, message);
        ++image_->stats.unsupportedSectionCount;
    }

    [[nodiscard]] uint64_t remainingDecompressedBudget() const
    {
        return options_.maxTotalDecompressed > image_->stats.decompressedBytes
                   ? options_.maxTotalDecompressed - image_->stats.decompressedBytes
                   : 0;
    }

    [[nodiscard]] UefiDecompressLimits uefiLimitsForStream() const
    {
        UefiDecompressLimits limits;
        limits.maxInput = options_.maxDecompressedPerStream;
        limits.maxOutput = std::min(options_.maxDecompressedPerStream, remainingDecompressedBudget());
        limits.maxRatio = options_.maxDecompressionRatio;
        limits.maxTimeMs = options_.maxDecompressionTimeMs;
        return limits;
    }

    void handleSection(FirmwareNode *section, uint8_t sectionType, uint64_t absOff, uint64_t sectionSize,
                       uint64_t headerSize, int depth, const StreamCtx &ctx, bool directFileSections,
                       FirmwareNode *fileOwner)
    {
        const uint64_t payloadOff = absOff + headerSize;
        const uint64_t payloadLen = sectionSize - headerSize;

        if (sectionType == kSectionUserInterface) {
            if (payloadLen > 0) {
                const Bytes payload = ctx.source->read(payloadOff, std::min<uint64_t>(payloadLen, 4096));
                const QString name = firstUcs2Name(payload);
                if (!name.isEmpty()) {
                    section->name = name;
                    if (directFileSections && fileOwner && fileOwner->name.isEmpty())
                        fileOwner->name = name;
                }
            }
            return;
        }

        if (sectionType == kSectionFreeformGuid) {
            if (payloadLen < 16) {
                warn(section, tr("Freeform subtype GUID section is shorter than a GUID."), true);
                return;
            }
            section->guid = Guid::fromRaw(ctx.source->read(payloadOff, 16).data());
            return;
        }

        if (sectionType == kSectionVersion) {
            if (payloadLen >= 2) {
                const uint16_t build = loadU16(ctx.source->read(payloadOff, 2).data(), Endian::Little);
                section->detail += QStringLiteral("; buildNumber=%1").arg(build);
                section->name = tr("Version %1").arg(build);
            }
            return;
        }

        if (sectionType == kSectionDisposable) {
            parseSections(section, payloadOff, payloadLen, depth + 1, ctx, false);
            return;
        }

        if (sectionType == kSectionFvImage) {
            parseFv(section, payloadOff, payloadLen, depth + 1, ctx, true);
            return;
        }

        if (sectionType == kSectionRaw) {
            parseEmbeddedContent(section, payloadOff, payloadLen, depth + 1, ctx, VolumeEvidence::HeaderChecksum);
            return;
        }

        if (sectionType == kSectionCompression) {
            if (payloadLen < 5) {
                warn(section, tr("Compression section is too short for its compression header."), true);
                return;
            }
            const Bytes hdr = ctx.source->read(payloadOff, 5);
            const uint32_t uncompressedLen = loadU32(hdr.data(), Endian::Little);
            const uint8_t compressionType = hdr[4];
            const uint64_t dataOff = payloadOff + 5;
            const uint64_t dataLen = payloadLen - 5;
            section->attributes = compressionType;
            section->sectionType = sectionType;
            section->attributesText += tr("; compressionType=%1; declared uncompressed length=%2").arg(compressionType).arg(uncompressedLen);
            section->detail += QStringLiteral("; compressionType=%1").arg(compressionType);
            if (compressionType == 0) {
                if (uncompressedLen != dataLen)
                    warn(section, tr("Uncompressed section declares length %1 but contains %2 bytes of section data.").arg(uncompressedLen).arg(dataLen), true);
                const auto decoded = std::make_shared<SliceByteSource>(ctx.source, dataOff, dataLen, "uncompressed sections");
                section->decodedSource = decoded;
                section->decodedSize = dataLen;
                // No decoding occurred: nested offsets remain physical offsets in the same source.
                parseSections(section, dataOff, dataLen, depth + 1, ctx, false);
            } else if (compressionType == 1) {
                const uint64_t remainingBudget = remainingDecompressedBudget();
                UefiDecompressLimits limits = uefiLimitsForStream();
                limits.maxOutput = std::min(options_.maxDecompressedPerStream, remainingBudget);
                UefiDecompressResult decoded;
                try {
                    decoded = decompressUefi(ctx.source->read(dataOff, dataLen), UefiCompressionVersion::UefiStandard, limits, token_);
                } catch (const Cancelled &) {
                    throw;
                } catch (const std::exception &e) {
                    decoded.ok = false;
                    decoded.error = QString::fromUtf8(e.what());
                }
                if (!decoded.ok) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; algorithm=uefi-standard; decode=failed");
                    warn(section, tr("UEFI standard decompression failed: %1").arg(decoded.error));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                if (decoded.declaredOutputSize != uncompressedLen) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; algorithm=uefi-standard; decode=failed");
                    warn(section, tr("UEFI standard compressed-stream header output size (%1) does not match the section's declared uncompressed length (%2).")
                                      .arg(decoded.declaredOutputSize)
                                      .arg(uncompressedLen));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                section->detail += QStringLiteral("; algorithm=uefi-standard");
                handleDecodedStream(section, std::move(decoded.data), tr("UEFI standard"), depth);
            } else {
                section->supported = false;
                section->integrity = QStringLiteral("unsupported");
                warn(section, tr("Unsupported compression type %1. Raw compressed bytes remain available.").arg(compressionType));
                ++image_->stats.unsupportedSectionCount;
            }
            return;
        }

        if (sectionType == kSectionGuidDefined) {
            if (payloadLen < 20) {
                warn(section, tr("GUID-defined section is too short for its header."), true);
                return;
            }
            const Bytes hdr = ctx.source->read(payloadOff, 20);
            const Guid definitionGuid = Guid::fromRaw(hdr.data());
            const uint16_t dataOffset = loadU16(hdr.data() + 16, Endian::Little);
            const uint16_t attributes = loadU16(hdr.data() + 18, Endian::Little);
            section->guid = definitionGuid;
            section->attributes = attributes;
            QStringList attrParts;
            attrParts << tr("Definition GUID %1").arg(QString::fromStdString(definitionGuid.toString()));
            attrParts << tr("Data offset 0x%1").arg(dataOffset, 0, 16);
            attrParts << tr("Attributes=0x%1").arg(attributes, 4, 16, QLatin1Char('0'));
            if (attributes & 0x01)
                attrParts << tr("processing required");
            if (attributes & 0x02)
                attrParts << tr("auth status valid");
            attrParts << tr("dataOffset=%1").arg(dataOffset);
            section->attributesText += QStringLiteral("; ") + attrParts.join(QStringLiteral("; "));
            section->detail += QStringLiteral("; definitionGuid=%1; dataOffset=%2; guidAttributes=%3")
                                   .arg(QString::fromStdString(definitionGuid.toString()))
                                   .arg(dataOffset)
                                   .arg(attributes);

            if (dataOffset < headerSize + 20 || dataOffset > sectionSize) {
                warn(section, tr("GUID-defined section data offset (%1) is invalid for a %2-byte section.").arg(dataOffset).arg(sectionSize), true);
                return;
            }
            const uint64_t dataAbs = absOff + dataOffset;
            const uint64_t dataLen = sectionSize - dataOffset;
            if (definitionGuid == lzmaGuid()) {
                section->name = tr("LZMA GUID-defined section");
                section->detail += QStringLiteral("; algorithm=lzma");
                DecompressResult decoded = decodeStream(decompressLzma, ctx, dataAbs, dataLen);
                if (!decoded.ok) {
                    markDecodeFailed(section, tr("LZMA decompression failed: %1").arg(decoded.error));
                    return;
                }
                handleDecodedStream(section, std::move(decoded.data), QStringLiteral("LZMA"), depth);
            } else if (definitionGuid == amdZlibGuid() || definitionGuid == amdZlibBiosGuid()) {
                section->name = tr("AMD ZLIB GUID-defined section");
                section->detail += QStringLiteral("; algorithm=amd-zlib");
                // AMD vendor layout: 256-byte zero-padded header at DataOffset with CompressedSize
                // at byte offset 20, then exactly CompressedSize bytes of a zlib stream.
                constexpr uint64_t kAmdHeaderSize = 0x100;
                if (dataLen < kAmdHeaderSize) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; decode=failed");
                    warn(section, tr("AMD ZLIB GUID-defined section is too short for its %1-byte header.").arg(kAmdHeaderSize));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                const Bytes amdHeader = ctx.source->read(dataAbs, kAmdHeaderSize);
                const uint64_t compressedSize = loadU32(amdHeader.data() + 20, Endian::Little);
                const uint64_t compressedAbs = dataAbs + kAmdHeaderSize;
                const uint64_t compressedLen = dataLen - kAmdHeaderSize;
                if (compressedSize == 0 || compressedSize != compressedLen) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; decode=failed; amdCompressedSize=%1; amdCompressedBytes=%2")
                                           .arg(compressedSize)
                                           .arg(compressedLen);
                    warn(section, tr("AMD ZLIB header compressed size (%1) does not match the %2 payload bytes available.")
                                      .arg(compressedSize)
                                      .arg(compressedLen));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                DecompressLimits limits;
                limits.maxInput = options_.maxDecompressedPerStream;
                limits.maxOutput = std::min(options_.maxDecompressedPerStream, remainingDecompressedBudget());
                limits.maxRatio = options_.maxDecompressionRatio;
                limits.maxTimeMs = options_.maxDecompressionTimeMs;
                DecompressResult decoded;
                try {
                    decoded = decompressZlib(ctx.source->read(compressedAbs, compressedLen), limits, token_);
                } catch (const Cancelled &) {
                    throw;
                } catch (const std::exception &e) {
                    decoded.ok = false;
                    decoded.error = QString::fromUtf8(e.what());
                }
                if (!decoded.ok) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; decode=failed");
                    warn(section, tr("AMD ZLIB decompression failed: %1").arg(decoded.error));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                if (definitionGuid == amdZlibBiosGuid()) {
                    const StreamCtx derived = adoptDecodedStream(section, std::move(decoded.data), QStringLiteral("ZLIB"));
                    if (section->decodedSize > 0)
                        parseEmbeddedContent(section, 0, section->decodedSize, depth + 1, derived, VolumeEvidence::HeaderChecksum);
                    return;
                }
                handleDecodedStream(section, std::move(decoded.data), QStringLiteral("ZLIB"), depth);
            } else if (definitionGuid == tianoGuid()) {
                section->name = tr("Tiano GUID-defined section");
                section->detail += QStringLiteral("; algorithm=tiano");
                UefiDecompressLimits limits = uefiLimitsForStream();
                UefiDecompressResult decoded;
                try {
                    decoded = decompressUefi(ctx.source->read(dataAbs, dataLen), UefiCompressionVersion::Tiano, limits, token_);
                } catch (const Cancelled &) {
                    throw;
                } catch (const std::exception &e) {
                    decoded.ok = false;
                    decoded.error = QString::fromUtf8(e.what());
                }
                if (!decoded.ok) {
                    section->supported = false;
                    section->integrity = QStringLiteral("invalid");
                    section->detail += QStringLiteral("; decode=failed");
                    warn(section, tr("Tiano decompression failed: %1").arg(decoded.error));
                    ++image_->stats.unsupportedSectionCount;
                    return;
                }
                handleDecodedStream(section, std::move(decoded.data), QStringLiteral("Tiano"), depth);
            } else {
                section->supported = false;
                section->integrity = QStringLiteral("unsupported");
                section->name = tr("GUID-defined section (unsupported processing)");
                section->detail += QStringLiteral("; algorithm=unsupported");
                warn(section, tr("Unsupported GUID-defined section processing. The raw payload remains available, but its structure was not interpreted."));
                ++image_->stats.unsupportedSectionCount;
            }
            return;
        }

        // Other sections carry raw payloads for specialized analysis tools.
        if (sectionType == kSectionDxeDepex || sectionType == kSectionPeiDepex || sectionType == kSectionMmDepex) {
            if (sectionType == kSectionPeiDepex)
                section->detail += QStringLiteral("; dependencyGrammar=pei-unsupported");
            else
                section->detail += QStringLiteral("; dependencyGrammar=uefi-depex");
        }
    }

    void parseCapsule(FirmwareNode *root, uint64_t absOff, uint64_t available, int depth, const StreamCtx &ctx,
                      bool fmp)
    {
        if (available < 28)
            return;
        const Bytes head = ctx.source->read(absOff, std::min<uint64_t>(available, 0x100));
        const Guid capsuleGuid = Guid::fromRaw(head.data());
        const uint32_t headerSize = loadU32(head.data() + 16, Endian::Little);
        const uint32_t flags = loadU32(head.data() + 20, Endian::Little);
        const uint32_t imageSize = loadU32(head.data() + 24, Endian::Little);
        // UEFI CapsuleImageSize includes the capsule header and bounds the complete capsule.
        if (headerSize < 28 || imageSize < headerSize || imageSize > available || imageSize == 0)
            return;
        const uint64_t payloadLength = uint64_t(imageSize) - headerSize;

        FirmwareNode *capsule = addNode(root, NodeType::Capsule, ctx, absOff, imageSize, headerSize, depth);
        if (!capsule)
            return;
        capsule->guid = capsuleGuid;
        capsule->name = fmp ? tr("FMP capsule") : tr("UEFI capsule");
        capsule->attributes = flags;
        capsule->attributesText = tr("Capsule GUID %1; header size %2 bytes; flags 0x%3; image size %4 bytes")
                                      .arg(QString::fromStdString(capsuleGuid.toString()))
                                      .arg(headerSize)
                                      .arg(flags, 8, 16, QLatin1Char('0'))
                                      .arg(imageSize);
        capsule->detail = QStringLiteral("capsuleGuid=%1; headerSize=%2; flags=0x%3; imageSizeIncludesHeader=yes")
                              .arg(QString::fromStdString(capsuleGuid.toString()))
                              .arg(headerSize)
                              .arg(flags, 0, 16);
        if (fmp) {
            parseFmpCapsule(capsule, absOff + headerSize, payloadLength, depth + 1, ctx);
        } else {
            // Vendor capsule layout is not interpreted. Scan the bounded payload for validated
            // embedded firmware volumes so standard UEFI structures inside vendor capsules are
            // still exposed without guessing vendor-specific container semantics.
            if (parseEmbeddedContent(capsule, absOff + headerSize, payloadLength, depth + 1, ctx, VolumeEvidence::Structure) == 0)
                warn(capsule, tr("Vendor capsule layout was not interpreted; no validated embedded firmware volume was found in its payload."));
        }
    }

    void parseFmpCapsule(FirmwareNode *capsule, uint64_t base, uint64_t length, int depth, const StreamCtx &ctx)
    {
        if (length < 8) {
            warn(capsule, tr("FMP capsule payload is shorter than its header."), true);
            return;
        }
        const Bytes head = ctx.source->read(base, std::min<uint64_t>(length, 8));
        const uint32_t version = loadU32(head.data(), Endian::Little);
        const uint16_t driverCount = loadU16(head.data() + 4, Endian::Little);
        const uint16_t payloadCount = loadU16(head.data() + 6, Endian::Little);
        if (version != 1) {
            warn(capsule, tr("FMP capsule header version is %1 (version 1 is supported).").arg(version), true);
            return;
        }
        if (driverCount > 1024 || payloadCount > 1024) {
            warn(capsule, tr("FMP capsule item counts are implausible (drivers=%1, payloads=%2).").arg(driverCount).arg(payloadCount), true);
            return;
        }
        const uint64_t totalItems = uint64_t(driverCount) + payloadCount;
        const uint64_t tableBytes = 8 + totalItems * 8; // UINT64 ItemOffsetList[]
        if (tableBytes > length || totalItems > 4096) {
            warn(capsule, tr("FMP capsule item offset table exceeds the capsule payload."), true);
            return;
        }
        const Bytes table = ctx.source->read(base, tableBytes);
        struct Item {
            uint64_t index;
            uint64_t offset;
        };
        std::vector<Item> items;
        items.reserve(static_cast<size_t>(totalItems));
        for (uint64_t i = 0; i < totalItems; ++i) {
            const uint64_t off = loadU64(table.data() + 8 + i * 8, Endian::Little);
            if (off < tableBytes || off >= length) {
                warn(capsule, tr("FMP capsule item %1 offset 0x%2 is outside the capsule payload.").arg(i).arg(off, 0, 16), true);
                continue;
            }
            if (!items.empty() && off <= items.back().offset) {
                warn(capsule, tr("FMP capsule item %1 offset 0x%2 is not strictly increasing and was skipped.").arg(i).arg(off, 0, 16), true);
                continue;
            }
            items.push_back({i, off});
        }
        for (size_t pos = 0; pos < items.size(); ++pos) {
            token_.throwIfCancelled();
            const uint64_t idx = items[pos].index;
            const uint64_t itemOff = items[pos].offset;
            const uint64_t itemLen = (pos + 1 < items.size() ? items[pos + 1].offset : length) - itemOff;
            if (idx < driverCount) {
                // Optional drivers precede the payloads and are bare PE/COFF images without an item header.
                FirmwareNode *driver = addNode(capsule, NodeType::FmpImage, ctx, base + itemOff, itemLen, 0, depth);
                if (!driver)
                    break;
                driver->name = tr("FMP embedded driver %1").arg(idx);
                driver->integrity = QStringLiteral("unverified");
                driver->attributesText = tr("Embedded UEFI driver image; %1 bytes").arg(itemLen);
                driver->detail = QStringLiteral("fmpItem=%1; embeddedDriver=yes").arg(idx);
                continue;
            }
            if (itemLen < 32) {
                warn(capsule, tr("FMP image item %1 is too short for its header.").arg(idx), true);
                continue;
            }
            const Bytes ih = ctx.source->read(base + itemOff, std::min<uint64_t>(itemLen, 48));
            const uint32_t imageHeaderVersion = loadU32(ih.data(), Endian::Little);
            const Guid imageTypeId = Guid::fromRaw(ih.data() + 4);
            const uint8_t imageIndex = ih[20];
            const uint32_t updateImageSize = loadU32(ih.data() + 24, Endian::Little);
            const uint32_t vendorCodeSize = loadU32(ih.data() + 28, Endian::Little);
            uint64_t imageHeaderSize = 32;
            if (imageHeaderVersion >= 2)
                imageHeaderSize = 40;
            if (imageHeaderVersion >= 3)
                imageHeaderSize = 48;
            if (imageHeaderVersion == 0 || imageHeaderVersion > 3) {
                warn(capsule, tr("FMP image item %1 has unsupported header version %2.").arg(idx).arg(imageHeaderVersion));
                continue;
            }
            uint64_t needed = 0;
            if (!checkedAdd(imageHeaderSize, updateImageSize, needed) || !checkedAdd(needed, vendorCodeSize, needed) || needed > itemLen) {
                warn(capsule, tr("FMP image item %1 declares sizes that exceed its item bounds.").arg(idx), true);
                continue;
            }
            FirmwareNode *image = addNode(capsule, NodeType::FmpImage, ctx, base + itemOff, needed, imageHeaderSize, depth);
            if (!image)
                break;
            image->guid = imageTypeId;
            image->name = tr("FMP firmware image %1").arg(idx - driverCount);
            image->attributes = imageIndex;
            image->attributesText = tr("Image type ID %1; index %2; image header version %3; image size %4; vendor code %5 bytes")
                                        .arg(QString::fromStdString(imageTypeId.toString()))
                                        .arg(imageIndex)
                                        .arg(imageHeaderVersion)
                                        .arg(updateImageSize)
                                        .arg(vendorCodeSize);
            image->detail = QStringLiteral("fmpItem=%1; headerVersion=%2; updateImageSize=%3; vendorCodeSize=%4")
                                .arg(idx)
                                .arg(imageHeaderVersion)
                                .arg(updateImageSize)
                                .arg(vendorCodeSize);
            parseFmpPayload(image, base + itemOff + imageHeaderSize, updateImageSize, depth + 1, ctx);
        }
    }

    // Steps over the optional signature and version headers in front of an FMP update image. The
    // signature is reported as present, never as trusted.
    void parseFmpPayload(FirmwareNode *image, uint64_t payloadAbs, uint64_t length, int depth, const StreamCtx &ctx)
    {
        constexpr uint16_t kCertificateRevision = 0x0200;
        constexpr uint16_t kCertificateTypeEfiGuid = 0x0EF1;
        constexpr uint32_t kPayloadHeaderSignature = 0x3153534D; // "MSS1"
        uint64_t rel = 0;
        if (length >= 32) {
            // UINT64 MonotonicCount followed by WIN_CERTIFICATE_UEFI_GUID.
            const Bytes auth = ctx.source->read(payloadAbs, 32);
            const uint64_t certificateLength = loadU32(auth.data() + 8, Endian::Little);
            if (loadU16(auth.data() + 12, Endian::Little) == kCertificateRevision &&
                loadU16(auth.data() + 14, Endian::Little) == kCertificateTypeEfiGuid && certificateLength >= 24 &&
                certificateLength <= length - 8) {
                rel = 8 + certificateLength;
                const QString certificateType = QString::fromStdString(Guid::fromRaw(auth.data() + 16).toString());
                image->attributesText += tr("; signature present (type %1, not verified)").arg(certificateType);
                image->detail += QStringLiteral("; authenticationHeader=%1; certificateType=%2").arg(rel).arg(certificateType);
            }
        }
        if (length - rel >= 16) {
            const Bytes h = ctx.source->read(payloadAbs + rel, 16);
            const uint32_t headerSize = loadU32(h.data() + 4, Endian::Little);
            if (loadU32(h.data(), Endian::Little) == kPayloadHeaderSignature && headerSize >= 16 && headerSize <= length - rel) {
                const uint32_t version = loadU32(h.data() + 8, Endian::Little);
                const uint32_t lowest = loadU32(h.data() + 12, Endian::Little);
                image->attributesText += tr("; firmware version 0x%1; lowest supported version 0x%2").arg(version, 0, 16).arg(lowest, 0, 16);
                image->detail += QStringLiteral("; fwVersion=0x%1; lowestSupportedVersion=0x%2").arg(version, 0, 16).arg(lowest, 0, 16);
                rel += headerSize;
            }
        }
        parseEmbeddedContent(image, payloadAbs + rel, length - rel, depth, ctx, VolumeEvidence::HeaderChecksum);
    }

    std::shared_ptr<const ByteSource> source_;
    ParseOptions options_;
    CancellationToken token_;
    ProgressFn progress_;
    std::unique_ptr<FirmwareImage> image_;
    uint64_t nodeCount_ = 0;
    uint64_t budgetTick_ = 0;
    int maxDepthSeen_ = 0;
    bool nodeLimitWarned_ = false;
};

} // namespace

const char *nodeTypeKey(NodeType type) noexcept
{
    switch (type) {
    case NodeType::Image: return "image";
    case NodeType::FirmwareVolume: return "firmware-volume";
    case NodeType::Capsule: return "capsule";
    case NodeType::FmpImage: return "fmp-image";
    case NodeType::CbfsFile: return "cbfs-file";
    case NodeType::CbfsSegment: return "cbfs-segment";
    case NodeType::FreeSpace: return "free-space";
    case NodeType::Padding: return "padding";
    case NodeType::File: return "file";
    case NodeType::Section: return "section";
    case NodeType::CompressedSection: return "compressed-section";
    case NodeType::GuidDefinedSection: return "guid-defined-section";
    case NodeType::Unknown: return "unknown";
    }
    return "unknown";
}

QString nodeTypeLabel(NodeType type)
{
    switch (type) {
    case NodeType::Image: return tr("Image");
    case NodeType::FirmwareVolume: return tr("Firmware Volume");
    case NodeType::Capsule: return tr("Capsule");
    case NodeType::FmpImage: return tr("FMP Image");
    case NodeType::CbfsFile: return tr("coreboot CBFS file");
    case NodeType::CbfsSegment: return tr("coreboot file segment");
    case NodeType::FreeSpace: return tr("Free Space");
    case NodeType::Padding: return tr("Padding");
    case NodeType::File: return tr("FFS File");
    case NodeType::Section: return tr("Section");
    case NodeType::CompressedSection: return tr("Compressed Section");
    case NodeType::GuidDefinedSection: return tr("GUID-defined Section");
    case NodeType::Unknown: return tr("Invalid / Unknown");
    }
    return tr("Unknown");
}

QString sectionTypeKey(uint8_t type)
{
    return sectionKeyInternal(type);
}

QString fileTypeKey(uint8_t type)
{
    return fileKeyInternal(type);
}

QString ucs2Text(Bytes data, qsizetype maxChars)
{
    QString text;
    for (size_t i = 0; i + 1 < data.size() && text.size() < maxChars; i += 2) {
        const char16_t unit = loadU16(data.data() + i, Endian::Little);
        if (unit == 0)
            break;
        text.append(QChar(unit));
    }
    return text.trimmed();
}

QString firmwareNodeStableKey(const FirmwareNode *node, const QString &parentKey)
{
    if (!node)
        return {};
    const QString identity = QStringLiteral("%1|%2|%3|%4|%5|%6|%7")
                                 .arg(parentKey, QString::fromLatin1(nodeTypeKey(node->type)),
                                      node->guid ? QString::fromStdString(node->guid->toString()) : QString(),
                                      QString::number(node->physicalOffset), QString::number(node->logicalOffset),
                                      QString::number(node->sourceOffset), QString::number(node->size));
    return QString::fromLatin1(QCryptographicHash::hash(identity.toUtf8(), QCryptographicHash::Sha1).toHex()).left(24);
}

QString sectionTypeLabel(uint8_t type)
{
    switch (type) {
    case kSectionCompression: return tr("Compression");
    case kSectionGuidDefined: return tr("GUID-defined");
    case kSectionDisposable: return tr("Disposable");
    case kSectionPe32: return tr("PE32 image");
    case kSectionPic: return tr("PIC");
    case kSectionTe: return tr("TE image");
    case kSectionDxeDepex: return tr("DXE dependency expression");
    case kSectionVersion: return tr("Version");
    case kSectionUserInterface: return tr("User interface name");
    case kSectionCompat16: return tr("16-bit compatibility");
    case kSectionFvImage: return tr("Firmware volume image");
    case kSectionFreeformGuid: return tr("Freeform subtype GUID");
    case kSectionRaw: return tr("Raw");
    case kSectionPeiDepex: return tr("PEI dependency expression");
    case kSectionMmDepex: return tr("MM dependency expression");
    default: return tr("Unknown section 0x%1").arg(type, 2, 16, QLatin1Char('0'));
    }
}

QString fileTypeLabel(uint8_t type)
{
    switch (type) {
    case 0x01: return tr("RAW");
    case 0x02: return tr("Freeform");
    case 0x03: return tr("Security Core");
    case 0x04: return tr("PEI Core");
    case 0x05: return tr("DXE Core");
    case 0x06: return tr("PEIM");
    case 0x07: return tr("Driver");
    case 0x08: return tr("Combined PEIM/Driver");
    case 0x09: return tr("Application");
    case 0x0A: return tr("SMM");
    case 0x0B: return tr("Firmware Volume Image");
    case 0x0C: return tr("Combined SMM/DXE");
    case 0x0D: return tr("SMM Core");
    case 0x0E: return tr("MM");
    case 0x0F: return tr("MM Core");
    case 0xF0: return tr("Padding file");
    default: return tr("Unknown file type 0x%1").arg(type, 2, 16, QLatin1Char('0'));
    }
}

std::unique_ptr<FirmwareImage> parseFirmware(std::shared_ptr<const ByteSource> source, const ParseOptions &options,
                                             const CancellationToken &token, const ProgressFn &progress)
{
    if (!source)
        throw BinaryError("parseFirmware requires a non-null byte source", 0);
    ParserImpl impl(std::move(source), options, token, progress);
    return impl.run();
}

} // namespace fs
