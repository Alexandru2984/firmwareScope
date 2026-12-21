#include "formats/EmbeddedInternal.h"

#include "core/Hash.h"
#include "formats/EmbeddedResearch.h"
#include "executables/Executable.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <cstring>
#include <zlib.h>
#include <vector>

namespace fs {

namespace detail {
namespace {

QString trEmbedded(const char *text)
{
    return QCoreApplication::translate("EmbeddedFormats", text);
}

uint32_t readBe32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

uint32_t readLe32(const uint8_t *p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

QString hexBytes(Bytes bytes, size_t maxBytes = 48)
{
    return bytesToHex(bytes.first(std::min<size_t>(bytes.size(), maxBytes)), false, false);
}

QString stringList(Bytes bytes)
{
    QString out;
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] == 0) {
            if (i + 1 >= bytes.size())
                break;
            out += QStringLiteral(" | ");
        } else if (bytes[i] >= 0x20 && bytes[i] <= 0x7E) {
            out += QChar(bytes[i]);
        } else {
            out += QLatin1Char('?');
        }
        if (out.size() > 240)
            break;
    }
    return out.trimmed();
}

bool isAllZeroOrErased(const ByteSource &source, uint64_t offset, uint64_t length, const CancellationToken &token)
{
    uint64_t done = 0;
    while (done < length) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(length - done, 1ULL << 20);
        const Bytes bytes = source.read(offset + done, take);
        for (uint8_t b : bytes) {
            if (b != 0 && b != 0xFF)
                return false;
        }
        done += take;
    }
    return true;
}

struct FdtProperty {
    QString name;
    uint32_t length = 0;
    uint64_t valueOffset = 0; // relative to FDT view start
    QVariant valueSummary;
};

struct FdtNode {
    QString name;
    QString path;
    QVector<FdtProperty> props;
    QVector<int> children;
    int parent = -1;
};

struct FdtParsed {
    bool ok = false;
    QString error;
    bool truncated = false;
    QVector<FdtNode> nodes;
    uint32_t totalsize = 0;
    bool fit = false;
};

QString fitPropString(const FdtNode &node, const QString &name)
{
    for (const FdtProperty &p : node.props) {
        if (p.name == name)
            return p.valueSummary.toString();
    }
    return {};
}

std::optional<FdtProperty> fitProp(const FdtNode &node, const QString &name)
{
    for (const FdtProperty &p : node.props) {
        if (p.name == name)
            return p;
    }
    return std::nullopt;
}

QVariant summarizeFdtValue(Bytes bytes)
{
    if (bytes.empty())
        return QString();
    bool printable = true;
    for (uint8_t b : bytes) {
        if (b == 0)
            continue;
        if (b < 0x20 || b > 0x7E) {
            printable = false;
            break;
        }
    }
    if (printable) {
        QStringList parts;
        for (const QString &part : stringList(bytes).split(QStringLiteral(" | "), Qt::SkipEmptyParts))
            parts << part;
        if (parts.size() >= 1)
            return parts.join(QStringLiteral(", "));
    }
    if (bytes.size() == 4) {
        return QStringLiteral("0x%1").arg(readBe32(bytes.data()), 8, 16, QLatin1Char('0'));
    }
    if (bytes.size() == 8 && bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0) {
        return QStringLiteral("0x%1").arg(readBe32(bytes.data() + 4), 8, 16, QLatin1Char('0'));
    }
    if (bytes.size() % 4 == 0 && bytes.size() <= 32) {
        QStringList cells;
        for (size_t i = 0; i < bytes.size(); i += 4)
            cells << QStringLiteral("0x%1").arg(readBe32(bytes.data() + i), 8, 16, QLatin1Char('0'));
        return cells.join(QLatin1Char(' '));
    }
    return QStringLiteral("hex:%1").arg(hexBytes(bytes, 32));
}

FdtParsed parseFdtTree(const ByteSource &source, uint64_t viewOffset, uint64_t viewSize, const EmbeddedLimits &limits,
                       const CancellationToken &token)
{
    FdtParsed out;
    DeviceTreeLimits dl;
    dl.maxNodes = std::max(1, limits.maxNodes);
    dl.maxDepth = std::max(1, limits.maxDepth);
    dl.maxProperties = std::max(1024, limits.maxNodes * 4);
    dl.maxTokens = std::max(8192, limits.maxNodes * 12);
    dl.maxReservations = 1024;
    dl.maxPropertyBytes = static_cast<int>(std::min<uint64_t>(limits.maxMetadataBytes > 0 ? limits.maxMetadataBytes : 16ULL * 1024 * 1024,
                                                              16ULL * 1024 * 1024));
    dl.maxMetadataBytes = std::min<uint64_t>(limits.maxMetadataBytes, 64ULL * 1024 * 1024);
    dl.maxBlobBytes = std::min<uint64_t>(limits.maxMetadataBytes > 0 ? limits.maxMetadataBytes : 64ULL * 1024 * 1024,
                                         256ULL * 1024 * 1024);
    dl.maxTopologyNodes = 0; // tree rendering does not need platform topology
    const DeviceTreeDocument doc = fs::parseDeviceTree(source, viewOffset, viewSize, dl, token);
    if (!doc.ok) {
        out.error = doc.error;
        return out;
    }
    out.totalsize = doc.totalsize;
    out.truncated = doc.truncated;
    out.fit = doc.fitDetected;
    // Preserve the historical placeholder node at index 0 so downstream FIT/tree code
    // continues to treat index 1 as the actual FDT root.
    FdtNode placeholder;
    placeholder.parent = -1;
    out.nodes.push_back(placeholder);
    if (!doc.nodes.isEmpty())
        out.nodes[0].children.append(1);
    for (int i = 0; i < doc.nodes.size(); ++i) {
        token.throwIfCancelled();
        const DtNode &dn = doc.nodes[static_cast<size_t>(i)];
        FdtNode n;
        n.name = dn.name;
        n.path = dn.path == QStringLiteral("/") ? QString() : dn.path.mid(1);
        n.parent = dn.parent < 0 ? 0 : dn.parent + 1;
        for (int c : dn.children)
            n.children.append(c + 1);
        n.props.reserve(dn.properties.size());
        for (const DtProperty &dp : dn.properties) {
            FdtProperty fp;
            fp.name = dp.name;
            fp.length = dp.length;
            fp.valueOffset = dp.valueOffset;
            if (dp.rawTruncated)
                fp.valueSummary = trEmbedded("(raw value exceeds metadata bound)");
            else
                fp.valueSummary = dp.valueSummary;
            n.props.append(std::move(fp));
        }
        out.nodes.push_back(std::move(n));
    }
    out.ok = true;
    return out;
}

int findFdtChild(const FdtParsed &fdt, int parent, const QString &name)
{
    if (parent < 0 || parent >= fdt.nodes.size())
        return -1;
    for (int c : fdt.nodes[parent].children) {
        if (fdt.nodes[c].name == name)
            return c;
    }
    return -1;
}

} // namespace

bool ParseContext::checkCancelAndBudget(const QString &where)
{
    if (!token || !limits || !result)
        return true;
    token->throwIfCancelled();
    if (stopped)
        return false;
    if (timer.elapsed() > limits->maxCpuTimeMs) {
        markTruncated(trEmbedded("Analysis time bound (%1 ms) reached%2.").arg(limits->maxCpuTimeMs).arg(where.isEmpty() ? QString() : QStringLiteral(" while ") + where));
        return false;
    }
    if ((++guard & 0x3F) == 0 && progress && *progress) {
        (*progress)(static_cast<uint64_t>(result->nodes.size()), static_cast<uint64_t>(std::max(1, limits->maxNodes)));
    }
    return true;
}

bool ParseContext::consumeMetadata(uint64_t bytes, const QString &where)
{
    if (bytes > limits->maxMetadataBytes || static_cast<uint64_t>(metadataBytes) + bytes > limits->maxMetadataBytes) {
        markTruncated(trEmbedded("Metadata budget exceeded%1.").arg(where.isEmpty() ? QString() : QStringLiteral(" while ") + where));
        return false;
    }
    metadataBytes += static_cast<int>(bytes);
    return true;
}

bool ParseContext::consumeDecompressed(uint64_t bytes, uint64_t compressedInput, const QString &where)
{
    if (bytes > limits->maxSingleDecompressedBytes || bytesDecompressed + bytes > limits->maxTotalDecompressedBytes) {
        markTruncated(trEmbedded("Decompressed output bound exceeded%1.").arg(where.isEmpty() ? QString() : QStringLiteral(" while ") + where));
        return false;
    }
    if (compressedInput > 0 && bytes > compressedInput * limits->maxDecompressionRatio + 1024) {
        markTruncated(trEmbedded("Decompression ratio bound exceeded%1.").arg(where.isEmpty() ? QString() : QStringLiteral(" while ") + where));
        return false;
    }
    bytesDecompressed += bytes;
    result->bytesDecompressed = bytesDecompressed;
    return true;
}

void ParseContext::warn(const QString &message)
{
    if (result && result->warnings.size() < 1024 && !message.isEmpty())
        result->warnings.append(message.left(1000));
}

void ParseContext::markTruncated(const QString &message)
{
    if (result)
        result->truncated = true;
    truncated = true;
    warn(message);
}

int ParseContext::addNode(int parent, EmbeddedNodeKind kind, const QString &name, const QString &path,
                          const QString &formatId, const QString &description, const QString &provenance,
                          uint64_t sourceOffset, uint64_t size, const QString &id)
{
    if (!result || !limits)
        return -1;
    if (static_cast<int>(result->nodes.size()) >= limits->maxNodes) {
        markTruncated(trEmbedded("Embedded node limit (%1) reached.").arg(limits->maxNodes));
        return -1;
    }
    EmbeddedNode node;
    node.index = static_cast<int>(result->nodes.size());
    node.parent = parent;
    node.depth = parent >= 0 && parent < static_cast<int>(result->nodes.size()) ? result->nodes[static_cast<size_t>(parent)].depth + 1 : 0;
    node.kind = kind;
    node.name = name.left(256);
    node.path = path.left(1024);
    node.formatId = formatId;
    node.description = description.left(1000);
    node.provenance = provenance.left(1000);
    node.sourceOffset = sourceOffset;
    node.size = size;
    QString nodeId = id;
    if (nodeId.isEmpty()) {
        const QString parentId = parent >= 0 ? result->nodes[static_cast<size_t>(parent)].id : QStringLiteral("root");
        nodeId = parentId + QLatin1Char('/') + embeddedNodeKindKey(kind) + QLatin1Char(':') + node.name.left(80) +
                 QLatin1Char('#') + QString::number(node.index);
    }
    node.id = nodeId;
    result->nodes.push_back(std::move(node));
    if (parent < 0)
        result->roots.append(static_cast<int>(result->nodes.size() - 1));
    if (!formatId.isEmpty())
        result->formatCounts[formatId] = result->formatCounts.value(formatId) + 1;
    return static_cast<int>(result->nodes.size() - 1);
}

QByteArray ParseContext::readSource(const ByteSource &source, uint64_t offset, uint64_t length, bool *ok)
{
    if (ok)
        *ok = false;
    if (!limits || length > limits->maxReadBytes || !source.inRange(offset, length))
        return {};
    token->throwIfCancelled();
    if (!checkCancelAndBudget())
        return {};
    if (bytesRead + length > limits->maxReadBytes * 32ULL)
        return {};
    bytesRead += length;
    if (result)
        result->bytesRead = bytesRead;
    const Bytes bytes = source.read(offset, length);
    if (ok)
        *ok = true;
    return toQByteArray(bytes);
}

std::shared_ptr<EmbeddedContentReader> ParseContext::sliceReader(const SourceView &view, uint64_t offset, uint64_t length)
{
    auto reader = std::make_shared<EmbeddedContentReader>();
    reader->size = length;
    const auto source = view.source;
    const QString provenance = view.provenance;
    const uint64_t maxReadBytes = limits->maxReadBytes;
    reader->read = [source, offset, length, provenance, maxReadBytes](uint64_t readOffset, uint64_t readLength, QString *error,
                                                                      const CancellationToken &readToken) -> QByteArray {
        if (readOffset > length || readLength > length - readOffset) {
            if (error)
                *error = trEmbedded("Read range lies outside the embedded node.");
            return {};
        }
        if (readLength > maxReadBytes) {
            if (error)
                *error = trEmbedded("Read length exceeds the configured embedded read bound.");
            return {};
        }
        try {
            readToken.throwIfCancelled();
            if (!source->inRange(offset + readOffset, readLength)) {
                if (error)
                    *error = trEmbedded("Embedded node range lies outside its backing byte source.");
                return {};
            }
            const Bytes bytes = source->read(offset + readOffset, readLength);
            (void)provenance;
            return toQByteArray(bytes);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            if (error)
                *error = QString::fromUtf8(e.what());
            return {};
        }
    };
    return reader;
}

SourceView sliceView(const SourceView &view, uint64_t offset, uint64_t length, const QString &provenance)
{
    SourceView out;
    if (offset == 0 && length == view.source->size()) {
        out = view;
        if (!provenance.isEmpty())
            out.provenance = provenance;
        return out;
    }
    out.source = std::make_shared<SliceByteSource>(view.source, offset, length, provenance.toStdString());
    out.baseOffset = view.derived ? 0 : view.baseOffset + offset;
    out.anchorOriginalOffset = view.derived ? view.anchorOriginalOffset : out.baseOffset;
    out.derived = view.derived;
    out.provenance = provenance.isEmpty() ? view.provenance : provenance;
    return out;
}

SourceView derivedView(const QByteArray &bytes, uint64_t anchorOriginalOffset, const QString &provenance)
{
    SourceView out;
    out.source = std::make_shared<VectorByteSource>(bytes, provenance.toStdString());
    out.baseOffset = 0;
    out.anchorOriginalOffset = anchorOriginalOffset;
    out.derived = true;
    out.provenance = provenance;
    return out;
}

uint64_t originalOffsetFor(const SourceView &view, uint64_t innerOffset)
{
    if (view.derived)
        return view.anchorOriginalOffset == kInvalidOffset ? kInvalidOffset : view.anchorOriginalOffset;
    return view.baseOffset + innerOffset;
}

bool probeAtIsValid(const ByteSource &source, uint64_t offset, const EmbeddedLimits &limits, const CancellationToken &token,
                    ProbeHit &hit)
{
    hit = probeFormatAt(source, offset, limits, token, true);
    return hit.valid;
}

} // namespace detail

namespace detail {
namespace {

int addContentNode(ParseContext &ctx, int parent, EmbeddedNodeKind kind, const QString &name, const QString &path,
                   const QString &formatId, const QString &description, const QString &provenance, const SourceView &view,
                   uint64_t offset, uint64_t length, const QString &id = {})
{
    const int idx = ctx.addNode(parent, kind, name, path, formatId, description, provenance, offset, length, id);
    if (idx < 0)
        return -1;
    ctx.result->nodes[static_cast<size_t>(idx)].content = ctx.sliceReader(view, offset, length);
    ctx.result->nodes[static_cast<size_t>(idx)].originalOffset = originalOffsetFor(view, offset);
    ctx.result->nodes[static_cast<size_t>(idx)].derived = view.derived;
    ctx.result->nodes[static_cast<size_t>(idx)].directSourceMapping = !view.derived;
    return idx;
}

bool parseRawEmbedded(ParseContext &ctx, const SourceView &view, int parent, int depth, bool createOpaque)
{
    // Scan for structurally validated embedded signatures and parse them; otherwise represent raw bytes.
    bool truncated = false;
    const auto candidates = scanEmbeddedCandidates(*view.source, 0, view.source->size(), *ctx.limits, *ctx.token, 64, truncated);
    if (truncated)
        ctx.markTruncated(trEmbedded("Embedded signature scan reached its bounded range."));
    if (candidates.isEmpty()) {
        if (createOpaque) {
            const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::File, trEmbedded("Raw/unrecognized payload"),
                                           QStringLiteral("raw"), QStringLiteral("container.raw"),
                                           trEmbedded("Unrecognized bytes preserved read-only as a bounded content slice."),
                                           view.provenance, view, 0, view.source->size());
            if (idx >= 0)
                ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("unrecognized"), true);
        }
        return false;
    }
    QSet<uint64_t> parsed;
    uint64_t skipUntil = 0;
    for (const FormatCandidate &c : candidates) {
        if (!ctx.checkCancelAndBudget(trEmbedded("parsing embedded candidate")))
            break;
        if (parsed.contains(c.offset))
            continue;
        if (c.offset >= view.source->size() || c.offset < skipUntil)
            continue;
        const uint64_t remaining = view.source->size() - c.offset;
        const uint64_t len = c.length > 0 && c.length <= remaining ? c.length : remaining;
        if (len == 0 || len > remaining)
            continue;
        parsed.insert(c.offset);
        if (c.length > 0)
            skipUntil = c.offset + len;
        const SourceView sub = sliceView(view, c.offset, len, trEmbedded("Embedded structure at %1").arg(formatOffset(originalOffsetFor(view, c.offset))));
        if (!parseEmbeddedView(ctx, sub, parent, depth + 1))
            continue;
    }
    return !parsed.isEmpty();
}

} // namespace

bool parseEmbeddedView(ParseContext &ctx, const SourceView &view, int parent, int depth)
{
    if (!ctx.checkCancelAndBudget(trEmbedded("parsing embedded view")))
        return false;
    if (depth > ctx.limits->maxDepth) {
        ctx.markTruncated(trEmbedded("Nested container depth bound (%1) reached.").arg(ctx.limits->maxDepth));
        return false;
    }
    if (view.source->size() == 0)
        return false;
    ProbeHit hit = probeFormatAt(*view.source, 0, *ctx.limits, *ctx.token, true);
    if (!hit.valid) {
        return parseRawEmbedded(ctx, view, parent, depth, true);
    }
    auto handleTrailing = [&](bool parsed) -> bool {
        if (!parsed)
            return false;
        const EmbeddedFormat f = hit.format;
        if (f == EmbeddedFormat::CpioNewc || f == EmbeddedFormat::CpioCrc || f == EmbeddedFormat::Ubi ||
            f == EmbeddedFormat::Ubifs || f == EmbeddedFormat::CramFs || f == EmbeddedFormat::ExtFilesystem ||
            isCompressedWrapperFormat(f))
            return true;
        if (hit.length == 0 || hit.length >= view.source->size())
            return true;
        if (hit.length > view.source->size())
            return true;
        const uint64_t rem = view.source->size() - hit.length;
        if (rem == 0 || isAllZeroOrErased(*view.source, hit.length, rem, *ctx.token))
            return true;
        const SourceView trailing = sliceView(view, hit.length, rem, trEmbedded("Trailing data after %1").arg(hit.description));
        ctx.warn(trEmbedded("Trailing non-erased data after %1 at %2 (%3 bytes); scanning as bounded nested content.")
                     .arg(hit.description, formatOffset(originalOffsetFor(view, hit.length)))
                     .arg(rem));
        parseEmbeddedView(ctx, trailing, parent, depth);
        return true;
    };
    if (isCompressedWrapperFormat(hit.format)) {
        if (hit.format == EmbeddedFormat::Bzip2 || hit.format == EmbeddedFormat::Lz4Legacy) {
            const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, hit.description, QStringLiteral("compressed"),
                                           hit.id, hit.evidence, view.provenance, view, 0, view.source->size());
            if (idx >= 0) {
                ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("compression"), hit.details.value(QStringLiteral("compression")));
                ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("Compression decoder is not linked; nested content was not decoded."));
                ctx.warn(trEmbedded("Recognized %1 at %2, but no bounded decoder is available for this compression type.").arg(hit.description, formatOffset(originalOffsetFor(view, 0))));
            }
            return handleTrailing(true);
        }
        CompressionKind kind = CompressionKind::Gzip;
        if (hit.format == EmbeddedFormat::Xz)
            kind = CompressionKind::Xz;
        else if (hit.format == EmbeddedFormat::LzmaAlone)
            kind = CompressionKind::LzmaAlone;
        else if (hit.format == EmbeddedFormat::Zstd)
            kind = CompressionKind::Zstd;
        return handleTrailing(parseCompressedWrapper(ctx, view, parent, depth, hit, kind));
    }
    if (hit.format == EmbeddedFormat::AndroidBoot)
        return handleTrailing(parseAndroidBoot(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::AndroidSparse)
        return handleTrailing(parseAndroidSparse(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::Trx)
        return handleTrailing(parseTrx(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::UImage)
        return handleTrailing(parseUImage(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::FitImage || hit.format == EmbeddedFormat::DeviceTreeBlob)
        return handleTrailing(parseFdt(ctx, view, parent, depth, hit, hit.format == EmbeddedFormat::FitImage));
    if (hit.format == EmbeddedFormat::SquashFs)
        return handleTrailing(parseSquashFs(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::CramFs)
        return handleTrailing(parseCramFs(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::CpioNewc || hit.format == EmbeddedFormat::CpioCrc)
        return handleTrailing(parseCpio(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::ExtFilesystem)
        return handleTrailing(parseExtFilesystem(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::Ubi)
        return handleTrailing(parseUbi(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::Ubifs)
        return handleTrailing(parseUbifs(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::IntelFlashDescriptor)
        return handleTrailing(parseIntelIfd(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::Cbfs)
        return handleTrailing(parseCbfsContainer(ctx, view, parent, depth, hit));
    if (hit.format == EmbeddedFormat::MbrPartitionTable || hit.format == EmbeddedFormat::GptPartitionTable)
        return handleTrailing(parsePartitionTableContainer(ctx, view, parent, depth, hit));

    // Simple recognized files: executables, ACPI, UEFI images at top/embedded level.
    EmbeddedNodeKind kind = EmbeddedNodeKind::File;
    QString formatId = hit.id;
    QString name = hit.description;
    QString path = QStringLiteral("image");
    if (hit.format == EmbeddedFormat::Pe || hit.format == EmbeddedFormat::Te || hit.format == EmbeddedFormat::Elf) {
        kind = EmbeddedNodeKind::File;
        name = hit.format == EmbeddedFormat::Elf ? trEmbedded("ELF image") : (hit.format == EmbeddedFormat::Pe ? trEmbedded("PE image") : trEmbedded("TE image"));
        path = QStringLiteral("executable");
        const QByteArray payload = ctx.readSource(*view.source, 0, std::min<uint64_t>(view.source->size(), ctx.limits->maxReadBytes));
        const ExecutableInfo exe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())), *ctx.token);
        if (exe.valid) {
            hit.details.insert(QStringLiteral("architecture"), exe.arch);
            hit.details.insert(QStringLiteral("format"), exe.format);
            hit.details.insert(QStringLiteral("bits"), exe.bits);
            hit.details.insert(QStringLiteral("entryPoint"), formatOffset(exe.entryPoint));
        }
    } else if (hit.format == EmbeddedFormat::UefiFirmwareVolume || hit.format == EmbeddedFormat::UefiRawFirmware ||
               hit.format == EmbeddedFormat::UefiCapsule) {
        kind = EmbeddedNodeKind::Container;
        name = hit.description;
        path = QStringLiteral("uefi");
    } else if (hit.format == EmbeddedFormat::AcpiRsdp || hit.format == EmbeddedFormat::AcpiTable) {
        kind = EmbeddedNodeKind::Other;
        name = hit.description;
        path = QStringLiteral("acpi");
    }
    const uint64_t length = std::min<uint64_t>(view.source->size(), hit.length > 0 ? hit.length : view.source->size());
    const int idx = addContentNode(ctx, parent, kind, name, path, formatId, hit.evidence, view.provenance, view, 0, length);
    if (idx < 0)
        return false;
    EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(idx)];
    node.attributes.insert(QStringLiteral("detectionConfidence"), confidenceKey(hit.confidence));
    for (auto it = hit.details.constBegin(); it != hit.details.constEnd(); ++it)
        node.attributes.insert(it.key(), it.value());
    if (kind == EmbeddedNodeKind::File && !formatId.isEmpty()) {
        node.executable = hit.format == EmbeddedFormat::Pe || hit.format == EmbeddedFormat::Te || hit.format == EmbeddedFormat::Elf;
        node.fileType = hit.format == EmbeddedFormat::Elf ? QStringLiteral("elf") : (hit.format == EmbeddedFormat::Pe ? QStringLiteral("pe") : QStringLiteral("te"));
    }
    return handleTrailing(true);
}

bool parseCompressedWrapper(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe,
                            CompressionKind kind)
{
    const uint64_t size = view.source->size();
    if (size > 512ULL * 1024 * 1024) {
        const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, probe.description, QStringLiteral("compressed"),
                                       probe.id, probe.evidence, view.provenance, view, 0, size);
        if (idx >= 0)
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("Compressed input exceeds the bounded stream read size and was not decoded."));
        ctx.warn(trEmbedded("Compressed input at %1 exceeds the bounded stream size.").arg(formatOffset(originalOffsetFor(view, 0))));
        return true;
    }
    bool okRead = false;
    const QByteArray input = ctx.readSource(*view.source, 0, size, &okRead);
    if (!okRead) {
        ctx.warn(trEmbedded("Could not read compressed stream at %1 within bounds.").arg(formatOffset(originalOffsetFor(view, 0))));
        return false;
    }
    const uint64_t maxOut = std::min<uint64_t>(ctx.limits->maxSingleDecompressedBytes,
                                               ctx.limits->maxTotalDecompressedBytes > ctx.bytesDecompressed
                                                   ? ctx.limits->maxTotalDecompressedBytes - ctx.bytesDecompressed
                                                   : 0);
    QByteArray decoded;
    QString err;
    if (!decompressBounded(kind, Bytes(reinterpret_cast<const uint8_t *>(input.constData()), static_cast<size_t>(input.size())),
                           decoded, maxOut, static_cast<double>(ctx.limits->maxDecompressionRatio), *ctx.token, &err)) {
        const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, probe.description, QStringLiteral("compressed"),
                                       probe.id, probe.evidence, view.provenance, view, 0, size);
        if (idx >= 0) {
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(err);
            ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("decoded"), false);
        }
        ctx.warn(trEmbedded("Compressed stream %1 at %2 could not be decoded within bounds: %3")
                     .arg(probe.id, formatOffset(originalOffsetFor(view, 0)), err));
        return true;
    }
    if (!ctx.consumeDecompressed(static_cast<uint64_t>(decoded.size()), size, trEmbedded("decoding compressed container"))) {
        return true;
    }
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, probe.description, QStringLiteral("compressed"),
                                   probe.id, probe.evidence, view.provenance, view, 0, size);
    if (idx < 0)
        return false;
    EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(idx)];
    node.attributes.insert(QStringLiteral("decoded"), true);
    node.attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
    node.attributes.insert(QStringLiteral("compression"), probe.details.value(QStringLiteral("compression")));
    const SourceView decodedView = derivedView(decoded, originalOffsetFor(view, 0),
                                               trEmbedded("Decoded %1 stream from %2 (derived bytes; not original physical bytes)")
                                                   .arg(probe.description, formatOffset(originalOffsetFor(view, 0))));
    const int childParent = idx;
    if (decoded.isEmpty()) {
        node.warnings.append(trEmbedded("Compressed stream decoded to zero bytes."));
        return true;
    }
    if (!parseEmbeddedView(ctx, decodedView, childParent, depth + 1)) {
        // Keep decoded bytes represented even if no specialized parser matched.
        const int child = addContentNode(ctx, childParent, EmbeddedNodeKind::File, trEmbedded("Decoded payload"),
                                         QStringLiteral("decoded"), QStringLiteral("container.raw"),
                                         trEmbedded("Bounded decoded bytes from %1; content not further identified.").arg(probe.description),
                                         decodedView.provenance, decodedView, 0, decoded.size());
        if (child >= 0)
            ctx.result->nodes[static_cast<size_t>(child)].derived = true;
    }
    return true;
}

bool parseTrx(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const uint64_t total = std::min<uint64_t>(probe.length, view.source->size());
    if (total < 32)
        return false;
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("TRX container"), QStringLiteral("trx"),
                                   probe.id, probe.evidence, view.provenance, view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    if (!probe.details.value(QStringLiteral("crc32Valid")).toBool())
        root.warnings.append(trEmbedded("TRX CRC-32 mismatch; structure is reported as probable/malformed."));
    const Bytes h = view.source->read(0, 32);
    const uint32_t offsets[3] = {loadU32(h.data() + 16, Endian::Little), loadU32(h.data() + 20, Endian::Little),
                                 loadU32(h.data() + 24, Endian::Little)};
    for (int i = 0; i < 3; ++i) {
        if (offsets[i] == 0 || offsets[i] >= total)
            continue;
        uint32_t end = static_cast<uint32_t>(total);
        for (int j = i + 1; j < 3; ++j) {
            if (offsets[j] > offsets[i]) {
                end = offsets[j];
                break;
            }
        }
        if (end <= offsets[i] || end > total)
            continue;
        const SourceView part = sliceView(view, offsets[i], end - offsets[i],
                                          trEmbedded("TRX partition %1 at %2").arg(i).arg(formatOffset(originalOffsetFor(view, offsets[i]))));
        const QString name = trEmbedded("TRX partition %1").arg(i);
        const int partNode = ctx.addNode(idx, EmbeddedNodeKind::Partition, name, QStringLiteral("partition%1").arg(i),
                                         QStringLiteral("container.trx-partition"), trEmbedded("TRX partition region"), part.provenance,
                                         offsets[i], end - offsets[i]);
        if (partNode >= 0) {
            ctx.result->nodes[static_cast<size_t>(partNode)].content = ctx.sliceReader(view, offsets[i], end - offsets[i]);
            ctx.result->nodes[static_cast<size_t>(partNode)].directSourceMapping = !view.derived;
            if (!parseEmbeddedView(ctx, part, partNode, depth + 1)) {
                // Parsed view already creates raw fallback under partNode; okay.
            }
        }
    }
    return true;
}

bool parseAndroidBoot(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const AndroidBootInfo info = parseAndroidBootImage(*view.source, 0, view.source->size(), *ctx.token, true, 8ULL * 1024 * 1024);
    if (!info.ok || !info.layoutValid) {
        ctx.warn(trEmbedded("Android boot image metadata could not be validated: %1").arg(info.error));
        return false;
    }
    const uint64_t total = std::min<uint64_t>(info.totalSize, view.source->size());
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("Android boot image"),
                                   QStringLiteral("android-boot"), probe.id, probe.evidence, view.provenance, view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    root.attributes.insert(QStringLiteral("headerVersion"), static_cast<int>(info.headerVersion));
    root.attributes.insert(QStringLiteral("pageSize"), static_cast<int>(info.pageSize));
    root.attributes.insert(QStringLiteral("headerSize"), static_cast<int>(info.headerSize));
    root.attributes.insert(QStringLiteral("osVersion"), info.osVersion);
    root.attributes.insert(QStringLiteral("securityPatchLevel"), info.securityPatchLevel);
    root.attributes.insert(QStringLiteral("cmdline"), info.cmdline);
    root.attributes.insert(QStringLiteral("layoutValid"), info.layoutValid);
    root.attributes.insert(QStringLiteral("truncated"), info.truncated);
    if (info.truncated) {
        root.truncated = true;
        root.warnings.append(trEmbedded("Android boot image declared components extend beyond the available bytes; out-of-bounds components are represented as metadata only."));
        ctx.warn(trEmbedded("Android boot image at %1 is truncated relative to its declared page-aligned layout.")
                     .arg(formatOffset(originalOffsetFor(view, 0))));
    }
    for (const AndroidBootComponent &c : info.components) {
        if (!c.present || c.size == 0)
            continue;
        if (!c.inBounds || c.relativeOffset > view.source->size() || c.size > view.source->size() - c.relativeOffset) {
            const int meta = ctx.addNode(idx, EmbeddedNodeKind::Partition, c.label, c.key,
                                         QStringLiteral("container.android-boot-") + c.key,
                                         trEmbedded("Android boot component %1 lies outside the available bytes").arg(c.key),
                                         view.provenance, c.relativeOffset, 0);
            if (meta >= 0) {
                ctx.result->nodes[static_cast<size_t>(meta)].truncated = true;
                ctx.result->nodes[static_cast<size_t>(meta)].attributes.insert(QStringLiteral("declaredSize"), static_cast<double>(c.size));
            }
            continue;
        }
        EmbeddedNodeKind kind = EmbeddedNodeKind::Container;
        QString name = c.label;
        QString path = c.key;
        QString formatId = QStringLiteral("container.android-boot-") + c.key;
        QString fileType;
        bool descend = true;
        if (c.key == QStringLiteral("kernel")) {
            kind = EmbeddedNodeKind::Kernel;
            name = trEmbedded("Android boot kernel");
            fileType = QStringLiteral("kernel");
        } else if (c.key == QStringLiteral("ramdisk")) {
            name = trEmbedded("Android boot ramdisk");
            fileType = QStringLiteral("ramdisk");
        } else if (c.key == QStringLiteral("second")) {
            name = trEmbedded("Android boot second stage");
        } else if (c.key == QStringLiteral("recovery_dtbo")) {
            name = trEmbedded("Android boot recovery DTBO");
        } else if (c.key == QStringLiteral("dtb")) {
            name = trEmbedded("Android boot DTB");
        } else if (c.key == QStringLiteral("signature")) {
            kind = EmbeddedNodeKind::File;
            name = trEmbedded("Android boot signature");
            fileType = QStringLiteral("signature");
            descend = false;
        }
        const int cid = addContentNode(ctx, idx, kind, name, path, formatId,
                                       trEmbedded("Android boot %1 component (%2 bytes at relative offset %3)")
                                           .arg(c.key)
                                           .arg(c.size)
                                           .arg(formatOffset(c.relativeOffset)),
                                       view.provenance, view, c.relativeOffset, c.size);
        if (cid < 0)
            break;
        EmbeddedNode &cn = ctx.result->nodes[static_cast<size_t>(cid)];
        cn.fileType = fileType;
        cn.attributes.insert(QStringLiteral("componentKey"), c.key);
        cn.attributes.insert(QStringLiteral("relativeOffset"), static_cast<double>(c.relativeOffset));
        cn.attributes.insert(QStringLiteral("sha256"), c.sha256);
        if (!descend)
            continue;
        const SourceView part = sliceView(view, c.relativeOffset, c.size,
                                          trEmbedded("Android boot %1 component at %2")
                                              .arg(c.key, formatOffset(originalOffsetFor(view, c.relativeOffset))));
        parseEmbeddedView(ctx, part, cid, depth + 1);
    }
    return true;
}

bool parseAndroidSparse(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const AndroidSparseInfo info = parseAndroidSparseImage(*view.source, 0, view.source->size(), *ctx.token, 4096);
    if (!info.ok || !info.layoutValid) {
        ctx.warn(trEmbedded("Android sparse image metadata could not be validated: %1").arg(info.error));
        return false;
    }
    const uint64_t total = std::min<uint64_t>(info.totalSize, view.source->size());
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("Android sparse image"),
                                   QStringLiteral("android-sparse"), probe.id, probe.evidence, view.provenance, view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    root.attributes.insert(QStringLiteral("blockSize"), static_cast<unsigned int>(info.blockSize));
    root.attributes.insert(QStringLiteral("totalBlocks"), static_cast<double>(info.totalBlocks));
    root.attributes.insert(QStringLiteral("totalChunks"), info.totalChunks);
    root.attributes.insert(QStringLiteral("expandedSize"), static_cast<double>(info.expandedSize));
    root.attributes.insert(QStringLiteral("imageChecksumPresent"), info.imageChecksumPresent);
    root.truncated = info.truncated;
    if (info.truncated) {
        root.warnings.append(trEmbedded("Android sparse image is truncated or exceeds the chunk parsing cap; expansion was skipped."));
        ctx.warn(trEmbedded("Android sparse image at %1 is truncated or capped; sparse expansion was skipped.")
                     .arg(formatOffset(originalOffsetFor(view, 0))));
        return true;
    }
    const uint64_t maxOut = std::min<uint64_t>(ctx.limits->maxSingleDecompressedBytes,
                                               ctx.limits->maxTotalDecompressedBytes > ctx.bytesDecompressed
                                                   ? ctx.limits->maxTotalDecompressedBytes - ctx.bytesDecompressed
                                                   : 0);
    QByteArray decoded;
    QString err;
    AndroidSparseInfo expandedInfo;
    if (!expandAndroidSparseImage(*view.source, 0, view.source->size(), maxOut,
                                  static_cast<double>(ctx.limits->maxDecompressionRatio), decoded, *ctx.token, &err, &expandedInfo)) {
        root.attributes.insert(QStringLiteral("decoded"), false);
        root.attributes.insert(QStringLiteral("imageChecksumChecked"), expandedInfo.imageChecksumChecked);
        root.attributes.insert(QStringLiteral("imageChecksumValid"), expandedInfo.imageChecksumValid);
        root.attributes.insert(QStringLiteral("chunkCrcChecked"), expandedInfo.chunkCrcChecked);
        root.attributes.insert(QStringLiteral("chunkCrcValid"), expandedInfo.chunkCrcValid);
        root.warnings.append(trEmbedded("Android sparse expansion was refused or failed within bounds: %1").arg(err.left(400)));
        ctx.markTruncated(trEmbedded("Android sparse image at %1 was not expanded: %2")
                              .arg(formatOffset(originalOffsetFor(view, 0)), err.left(300)));
        return true;
    }
    if (!ctx.consumeDecompressed(static_cast<uint64_t>(decoded.size()), view.source->size(), trEmbedded("expanding Android sparse image")))
        return true;
    root.attributes.insert(QStringLiteral("decoded"), true);
    root.attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
    root.attributes.insert(QStringLiteral("imageChecksumChecked"), expandedInfo.imageChecksumChecked);
    root.attributes.insert(QStringLiteral("imageChecksumValid"), expandedInfo.imageChecksumValid);
    root.attributes.insert(QStringLiteral("chunkCrcChecked"), expandedInfo.chunkCrcChecked);
    root.attributes.insert(QStringLiteral("chunkCrcValid"), expandedInfo.chunkCrcValid);
    const SourceView decodedView = derivedView(decoded, originalOffsetFor(view, 0),
                                               trEmbedded("Expanded Android sparse image from %1 (derived bytes; not original physical bytes)")
                                                   .arg(formatOffset(originalOffsetFor(view, 0))));
    const int dec = addContentNode(ctx, idx, EmbeddedNodeKind::Container, trEmbedded("Expanded sparse image"),
                                   QStringLiteral("expanded"), QStringLiteral("container.android-sparse-expanded"),
                                   trEmbedded("Bounded expanded Android sparse image (%1 bytes, derived bytes)").arg(decoded.size()),
                                   decodedView.provenance, decodedView, 0, decoded.size());
    if (dec < 0)
        return true;
    ctx.result->nodes[static_cast<size_t>(dec)].derived = true;
    ctx.result->nodes[static_cast<size_t>(dec)].attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
    if (decoded.isEmpty() || ctx.result->nodes[static_cast<size_t>(dec)].depth > ctx.limits->maxDepth) {
        ctx.result->nodes[static_cast<size_t>(dec)].warnings.append(trEmbedded("Expanded sparse image is empty or exceeds the nested depth bound."));
        return true;
    }
    parseEmbeddedView(ctx, decodedView, dec, depth + 1);
    return true;
}

bool parseUImage(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const uint64_t total = std::min<uint64_t>(probe.length, view.source->size());
    if (total < 65)
        return false;
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("U-Boot uImage"), QStringLiteral("uimage"),
                                   probe.id, probe.evidence, view.provenance, view, 0, total);
    if (idx < 0)
        return false;
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(it.key(), it.value());
    const bool dataCrcOk = probe.details.value(QStringLiteral("dataCrcValid"), true).toBool();
    if (!dataCrcOk) {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage payload CRC-32 mismatch; data is retained as malformed/untrusted evidence."));
        ctx.warn(trEmbedded("uImage at %1 has a payload CRC-32 mismatch; data is retained as probable/malformed evidence.")
                     .arg(formatOffset(originalOffsetFor(view, 0))));
    }
    const uint8_t type = static_cast<uint8_t>(probe.details.value(QStringLiteral("imageType")).toInt());
    const uint8_t comp = static_cast<uint8_t>(probe.details.value(QStringLiteral("compression")).toInt());
    const uint32_t payloadSize = loadU32(view.source->read(0, 64).data() + 12, Endian::Big);
    if (64ULL + payloadSize > view.source->size())
        return true;
    QString name = probe.details.value(QStringLiteral("name")).toString();
    if (name.isEmpty())
        name = trEmbedded("uImage payload");
    if (type == 4) { // multi-file
        const Bytes tbl = view.source->read(64, std::min<uint64_t>(payloadSize, 4 * 64));
        QVector<uint32_t> sizes;
        uint64_t tableBytes = 0;
        for (size_t i = 0; i + 4 <= tbl.size() && sizes.size() < 60; i += 4) {
            const uint32_t v = readBe32(tbl.data() + i);
            tableBytes += 4;
            if (v == 0)
                break;
            sizes.append(v);
        }
        if (!sizes.isEmpty() && tableBytes > 0 && tableBytes <= payloadSize) {
            uint64_t dataRel = 64 + tableBytes;
            uint64_t remaining = payloadSize - tableBytes;
            for (int i = 0; i < sizes.size(); ++i) {
                if (sizes[static_cast<size_t>(i)] == 0 || sizes[static_cast<size_t>(i)] > remaining) {
                    ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage multi-file size table entry %1 exceeds bounded payload; remaining images were not parsed.").arg(i));
                    break;
                }
                const SourceView part = sliceView(view, dataRel, sizes[static_cast<size_t>(i)],
                                                  trEmbedded("uImage multi-file component %1").arg(i));
                const int compNode = ctx.addNode(idx, EmbeddedNodeKind::Container, trEmbedded("uImage component %1").arg(i),
                                                 QStringLiteral("component%1").arg(i), QStringLiteral("container.uimage-component"),
                                                 trEmbedded("uImage multi-file component from table entry %1").arg(i), part.provenance,
                                                 dataRel, sizes[static_cast<size_t>(i)]);
                if (compNode >= 0) {
                    ctx.result->nodes[static_cast<size_t>(compNode)].content = ctx.sliceReader(view, dataRel, sizes[static_cast<size_t>(i)]);
                    ctx.result->nodes[static_cast<size_t>(compNode)].directSourceMapping = !view.derived;
                    if (!parseEmbeddedView(ctx, part, compNode, depth + 1)) {
                        // parser created a raw fallback child
                    }
                }
                dataRel += sizes[static_cast<size_t>(i)];
                remaining -= sizes[static_cast<size_t>(i)];
            }
            if (remaining > 0 && !isAllZeroOrErased(*view.source, dataRel, remaining, *ctx.token)) {
                const SourceView tail = sliceView(view, dataRel, remaining, trEmbedded("Trailing uImage payload"));
                parseEmbeddedView(ctx, tail, idx, depth + 1);
            }
            return true;
        }
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage multi-file table is invalid or empty; scanning payload for nested structures instead."));
    }
    const uint64_t dataRel = 64;
    const uint64_t dataLen = payloadSize;
    if (dataLen == 0)
        return true;
    // Some vendor uImage headers declare compression while carrying an already-compressed or
    // filesystem payload directly (e.g. SquashFS). Verify structural magic first and only then
    // decide whether to decompress.
    ProbeHit directPayload = probeFormatAt(*view.source, dataRel, *ctx.limits, *ctx.token, false);
    if (directPayload.valid && !isCompressedWrapperFormat(directPayload.format) && directPayload.format != EmbeddedFormat::RawContainer) {
        if (comp != 0)
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage header compression id %1 conflicts with payload format %2; nested payload was parsed structurally as uncompressed data.")
                                                                            .arg(comp)
                                                                            .arg(directPayload.id));
        const uint64_t innerLen = directPayload.length > 0 && directPayload.length <= dataLen ? directPayload.length : dataLen;
        const SourceView innerView = sliceView(view, dataRel, dataLen, trEmbedded("%1 payload at %2").arg(name, formatOffset(originalOffsetFor(view, dataRel))));
        if (!parseEmbeddedView(ctx, innerView, idx, depth + 1)) {
            // Raw fallback created under uImage node.
        }
        return true;
    }
    if (comp == 0) {
        const SourceView dataView = sliceView(view, dataRel, dataLen, trEmbedded("%1 payload").arg(name));
        const int payloadNode = ctx.addNode(idx, EmbeddedNodeKind::Container, name, QStringLiteral("payload"),
                                            QStringLiteral("uimage.payload"), trEmbedded("uImage uncompressed payload"), dataView.provenance,
                                            dataRel, dataLen);
        if (payloadNode >= 0) {
            ctx.result->nodes[static_cast<size_t>(payloadNode)].content = ctx.sliceReader(view, dataRel, dataLen);
            ctx.result->nodes[static_cast<size_t>(payloadNode)].directSourceMapping = !view.derived;
            if (!parseEmbeddedView(ctx, dataView, payloadNode, depth + 1)) {
                // already added raw child
            }
        }
        return true;
    }
    // Determine compression from header or payload magic.
    const Bytes head = view.source->read(dataRel, std::min<uint64_t>(dataLen, 16));
    bool haveKind = false;
    CompressionKind kind = CompressionKind::Gzip;
    if (head.size() >= 6 && head[0] == 0xFD && head[1] == 0x37 && head[2] == 0x7A && head[3] == 0x58 && head[4] == 0x5A) {
        kind = CompressionKind::Xz;
        haveKind = true;
    } else if (head.size() >= 4 && head[0] == 0x28 && head[1] == 0xB5 && head[2] == 0x2F && head[3] == 0xFD) {
        kind = CompressionKind::Zstd;
        haveKind = true;
    } else if (head.size() >= 2 && head[0] == 0x1F && head[1] == 0x8B) {
        kind = CompressionKind::Gzip;
        haveKind = true;
    } else if (head.size() >= 13 && head[0] == 0x5D && loadU32(head.data() + 1, Endian::Little) >= 4096) {
        kind = CompressionKind::LzmaAlone;
        haveKind = true;
    } else if (comp == 1) {
        kind = CompressionKind::Gzip;
        haveKind = true;
    } else if (comp == 3) {
        kind = CompressionKind::LzmaAlone;
        haveKind = true;
    } else if (comp == 6) {
        kind = CompressionKind::Zstd;
        haveKind = true;
    }
    if (!haveKind) {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage compression id %1 (%2) is not supported by linked decoders; payload retained as raw evidence.")
                                                                        .arg(comp)
                                                                        .arg(comp == 2 ? QStringLiteral("bzip2") : comp == 4 ? QStringLiteral("lzo")
                                                                                                               : comp == 5   ? QStringLiteral("lz4")
                                                                                                                             : QStringLiteral("unknown")));
        const int rawIdx = addContentNode(ctx, idx, EmbeddedNodeKind::File, trEmbedded("uImage compressed payload"), QStringLiteral("payload"),
                                          QStringLiteral("uimage.payload"), trEmbedded("Compressed uImage payload preserved read-only"), view.provenance,
                                          view, dataRel, dataLen);
        (void)rawIdx;
        return true;
    }
    bool okRead = false;
    const QByteArray compressed = ctx.readSource(*view.source, dataRel, dataLen, &okRead);
    if (!okRead) {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage payload could not be read within bounds."));
        return true;
    }
    const uint64_t maxOut = std::min<uint64_t>(ctx.limits->maxSingleDecompressedBytes,
                                               ctx.limits->maxTotalDecompressedBytes > ctx.bytesDecompressed
                                                   ? ctx.limits->maxTotalDecompressedBytes - ctx.bytesDecompressed
                                                   : 0);
    QByteArray decoded;
    QString err;
    if (!decompressBounded(kind, Bytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size())),
                           decoded, maxOut, static_cast<double>(ctx.limits->maxDecompressionRatio), *ctx.token, &err)) {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("uImage payload decompression failed: %1").arg(err));
        ctx.warn(trEmbedded("uImage payload at %1 was not decoded: %2").arg(formatOffset(originalOffsetFor(view, dataRel)), err));
        return true;
    }
    if (!ctx.consumeDecompressed(static_cast<uint64_t>(decoded.size()), dataLen, trEmbedded("decompressing uImage payload")))
        return true;
    const SourceView decodedView = derivedView(decoded, originalOffsetFor(view, dataRel),
                                               trEmbedded("Decoded uImage %1 payload from %2 (derived bytes; not original physical bytes)")
                                                   .arg(name, formatOffset(originalOffsetFor(view, dataRel))));
    EmbeddedNodeKind payloadKind = type == 2 ? EmbeddedNodeKind::Kernel : EmbeddedNodeKind::Container;
    const int decNode = addContentNode(ctx, idx, payloadKind, name, QStringLiteral("payload"), QStringLiteral("uimage.decoded-payload"),
                                       trEmbedded("Decoded uImage payload (%1 bytes)").arg(decoded.size()), decodedView.provenance,
                                       decodedView, 0, decoded.size());
    if (decNode < 0)
        return true;
    EmbeddedNode &dn = ctx.result->nodes[static_cast<size_t>(decNode)];
    dn.derived = true;
    dn.attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
    dn.attributes.insert(QStringLiteral("compressionKind"), kind == CompressionKind::Gzip ? QStringLiteral("gzip") : kind == CompressionKind::Xz      ? QStringLiteral("xz")
                                                                                                                 : kind == CompressionKind::LzmaAlone ? QStringLiteral("lzma")
                                                                                                                                                      : QStringLiteral("zstd"));
    if (type == 2) {
        dn.fileType = QStringLiteral("kernel");
        dn.kind = EmbeddedNodeKind::Kernel;
    }
    const bool nested = parseEmbeddedView(ctx, decodedView, decNode, depth + 1);
    if (!nested) {
        // parseEmbeddedView created a raw fallback under decNode; okay.
    }
    return true;
}

bool parseFdt(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe, bool fitMode)
{
    const FdtParsed fdt = parseFdtTree(*view.source, 0, view.source->size(), *ctx.limits, *ctx.token);
    if (!fdt.ok) {
        ctx.warn(trEmbedded("FDT parsing failed at %1: %2").arg(formatOffset(originalOffsetFor(view, 0)), fdt.error));
        return false;
    }
    const bool isFit = fitMode || fdt.fit;
    const uint64_t total = std::min<uint64_t>(fdt.totalsize, view.source->size());
    const int idx = addContentNode(ctx, parent, isFit ? EmbeddedNodeKind::Container : EmbeddedNodeKind::Other,
                                   isFit ? trEmbedded("FIT image tree") : trEmbedded("Device tree blob"),
                                   isFit ? QStringLiteral("fit") : QStringLiteral("fdt"),
                                   isFit ? embeddedFormatKey(EmbeddedFormat::FitImage) : embeddedFormatKey(EmbeddedFormat::DeviceTreeBlob),
                                   probe.evidence, view.provenance, view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    if (fdt.truncated) {
        ctx.markTruncated(trEmbedded("Device tree node bound reached."));
        root.truncated = true;
    }
    // parseFdtTree stores a synthetic placeholder at index 0; the actual FDT root node is its
    // first child. Resolve it explicitly instead of treating the placeholder as the root.
    int rootNode = 0;
    if (fdt.nodes.size() > 1 && fdt.nodes[0].parent < 0 && !fdt.nodes[0].children.isEmpty()) {
        const int candidate = fdt.nodes[0].children.front();
        if (candidate > 0 && candidate < fdt.nodes.size() && fdt.nodes[static_cast<size_t>(candidate)].parent == 0)
            rootNode = candidate;
    }
    if (!fdt.nodes.isEmpty()) {
        for (const FdtProperty &p : fdt.nodes[static_cast<size_t>(rootNode)].props) {
            if (p.name == QStringLiteral("model") || p.name == QStringLiteral("compatible") || p.name == QStringLiteral("serial-number"))
                root.attributes.insert(p.name, p.valueSummary);
        }
    }
    if (!isFit) {
        // Expose a bounded FDT node tree with summaries, not binary blobs.
        QVector<int> nodeIds(fdt.nodes.size(), -1);
        nodeIds[0] = idx;
        nodeIds[static_cast<size_t>(rootNode)] = idx;
        int added = 0;
        for (int i = 1; i < fdt.nodes.size() && added < 512; ++i) {
            if (i == rootNode)
                continue;
            const FdtNode &fn = fdt.nodes[static_cast<size_t>(i)];
            const int parentNode = fn.parent == rootNode ? idx : (fn.parent >= 0 && fn.parent < nodeIds.size() ? nodeIds[static_cast<size_t>(fn.parent)] : idx);
            const QString safeName = fn.name.isEmpty() ? QStringLiteral("node") : fn.name;
            const QString path = fn.path;
            const int nid = ctx.addNode(parentNode >= 0 ? parentNode : idx, EmbeddedNodeKind::Other, safeName, path,
                                        QStringLiteral("fdt.node"), trEmbedded("Device tree node %1").arg(path), view.provenance,
                                        originalOffsetFor(view, 0), 0);
            if (nid < 0)
                break;
            nodeIds[i] = nid;
            EmbeddedNode &nn = ctx.result->nodes[static_cast<size_t>(nid)];
            for (const FdtProperty &p : fn.props) {
                if (nn.attributes.size() < 48)
                    nn.attributes.insert(QStringLiteral("prop.") + p.name, p.valueSummary);
            }
            ++added;
        }
        if (fdt.nodes.size() > 513 && ctx.result)
            ctx.markTruncated(trEmbedded("FDT node rendering capped at 512 child nodes."));
        return true;
    }
    // FIT: expose image and configuration nodes; parse image bytes recursively.
    int imagesParent = findFdtChild(fdt, rootNode, QStringLiteral("images"));
    if (imagesParent < 0) {
        // Some FITs nest under /images or /configurations only; search by name.
        for (int i = 0; i < fdt.nodes.size(); ++i) {
            if (fdt.nodes[static_cast<size_t>(i)].name == QStringLiteral("images")) {
                imagesParent = i;
                break;
            }
        }
    }
    int configsParent = findFdtChild(fdt, rootNode, QStringLiteral("configurations"));
    if (configsParent >= 0) {
        for (int ci : fdt.nodes[static_cast<size_t>(configsParent)].children) {
            const FdtNode &cn = fdt.nodes[static_cast<size_t>(ci)];
            QStringList parts;
            for (const FdtProperty &p : cn.props)
                parts << QStringLiteral("%1=%2").arg(p.name, p.valueSummary.toString().left(80));
            if (root.attributes.size() < 32)
                root.attributes.insert(QStringLiteral("configuration.") + cn.name, parts.join(QStringLiteral("; ")).left(500));
        }
    }
    if (imagesParent < 0) {
        root.warnings.append(trEmbedded("FIT node has no /images child; image payloads were not resolved."));
        return true;
    }
    int imageCount = 0;
    for (int ii : fdt.nodes[static_cast<size_t>(imagesParent)].children) {
        if (!ctx.checkCancelAndBudget(trEmbedded("parsing FIT image")))
            break;
        if (imageCount++ >= 32) {
            ctx.markTruncated(trEmbedded("FIT image count capped at 32."));
            break;
        }
        const FdtNode &im = fdt.nodes[static_cast<size_t>(ii)];
        const QString type = fitPropString(im, QStringLiteral("type"));
        const QString comp = fitPropString(im, QStringLiteral("compression"));
        const QString arch = fitPropString(im, QStringLiteral("arch"));
        const QString desc = fitPropString(im, QStringLiteral("description"));
        const auto dataProp = fitProp(im, QStringLiteral("data"));
        const auto posProp = fitProp(im, QStringLiteral("data-position"));
        const auto offProp = fitProp(im, QStringLiteral("data-offset"));
        const auto sizeProp = fitProp(im, QStringLiteral("data-size"));
        uint64_t dataOffset = 0;
        uint64_t dataSize = 0;
        bool haveData = false;
        if (dataProp) {
            dataOffset = dataProp->valueOffset;
            dataSize = dataProp->length;
            haveData = dataSize > 0 && dataOffset + dataSize <= view.source->size();
        } else if (posProp && sizeProp) {
            const QString pv = posProp->valueSummary.toString();
            const QString sv = sizeProp->valueSummary.toString();
            bool okP = false, okS = false;
            const uint64_t pos = pv.startsWith(QStringLiteral("0x")) ? pv.mid(2).toULongLong(&okP, 16) : pv.toULongLong(&okP, 10);
            const uint64_t sz = sv.startsWith(QStringLiteral("0x")) ? sv.mid(2).toULongLong(&okS, 16) : sv.toULongLong(&okS, 10);
            if (okP && okS && pos <= view.source->size() && sz <= view.source->size() - pos) {
                dataOffset = pos;
                dataSize = sz;
                haveData = true;
            }
        } else if (offProp && sizeProp) {
            const QString ov = offProp->valueSummary.toString();
            const QString sv = sizeProp->valueSummary.toString();
            bool okO = false, okS = false;
            const uint64_t off = ov.startsWith(QStringLiteral("0x")) ? ov.mid(2).toULongLong(&okO, 16) : ov.toULongLong(&okO, 10);
            const uint64_t sz = sv.startsWith(QStringLiteral("0x")) ? sv.mid(2).toULongLong(&okS, 16) : sv.toULongLong(&okS, 10);
            if (okO && okS && total + off <= view.source->size() && sz <= view.source->size() - (total + off)) {
                dataOffset = total + off;
                dataSize = sz;
                haveData = true;
            }
        }
        const QString name = im.name.isEmpty() ? trEmbedded("FIT image") : im.name;
        if (!haveData) {
            const int nid = ctx.addNode(idx, EmbeddedNodeKind::Other, name, QStringLiteral("images/") + im.name.left(80),
                                        QStringLiteral("fit.image"), trEmbedded("FIT image node without embedded/in-bounds data"), view.provenance,
                                        0, 0);
            if (nid >= 0) {
                EmbeddedNode &n = ctx.result->nodes[static_cast<size_t>(nid)];
                n.attributes.insert(QStringLiteral("fitType"), type);
                n.attributes.insert(QStringLiteral("fitArch"), arch);
                n.attributes.insert(QStringLiteral("fitCompression"), comp);
                n.warnings.append(trEmbedded("FIT image data property/external data boundary was not resolved within the image."));
            }
            continue;
        }
        const SourceView imgView = sliceView(view, dataOffset, dataSize,
                                             trEmbedded("FIT image %1 at %2").arg(name, formatOffset(originalOffsetFor(view, dataOffset))));
        EmbeddedNodeKind kind = EmbeddedNodeKind::Other;
        if (type == QStringLiteral("kernel"))
            kind = EmbeddedNodeKind::Kernel;
        else if (type == QStringLiteral("ramdisk"))
            kind = EmbeddedNodeKind::Container;
        else if (type == QStringLiteral("flat_dt"))
            kind = EmbeddedNodeKind::Other;
        const int imgNode = addContentNode(ctx, idx, kind, name, QStringLiteral("images/") + im.name.left(80),
                                           QStringLiteral("fit.image"), trEmbedded("FIT image node %1").arg(name), imgView.provenance,
                                           view, dataOffset, dataSize);
        if (imgNode < 0)
            continue;
        EmbeddedNode &inode = ctx.result->nodes[static_cast<size_t>(imgNode)];
        inode.attributes.insert(QStringLiteral("fitType"), type);
        inode.attributes.insert(QStringLiteral("fitArch"), arch);
        inode.attributes.insert(QStringLiteral("fitCompression"), comp);
        inode.attributes.insert(QStringLiteral("fitDescription"), desc);
        if (comp == QStringLiteral("gzip") || comp == QStringLiteral("xz") || comp == QStringLiteral("lzma") || comp == QStringLiteral("zstd")) {
            // Payload may itself carry a recognized compressed-stream magic; decompress explicitly if not.
            ProbeHit ph = probeFormatAt(*imgView.source, 0, *ctx.limits, *ctx.token, true);
            if (!(ph.valid && isCompressedWrapperFormat(ph.format))) {
                CompressionKind ck = CompressionKind::Gzip;
                if (comp == QStringLiteral("xz"))
                    ck = CompressionKind::Xz;
                else if (comp == QStringLiteral("lzma"))
                    ck = CompressionKind::LzmaAlone;
                else if (comp == QStringLiteral("zstd"))
                    ck = CompressionKind::Zstd;
                bool okRead = false;
                const QByteArray compressed = ctx.readSource(*imgView.source, 0, imgView.source->size(), &okRead);
                QByteArray decoded;
                QString err;
                const uint64_t maxOut = std::min<uint64_t>(ctx.limits->maxSingleDecompressedBytes,
                                                           ctx.limits->maxTotalDecompressedBytes > ctx.bytesDecompressed ? ctx.limits->maxTotalDecompressedBytes - ctx.bytesDecompressed : 0);
                if (okRead && decompressBounded(ck, Bytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size())), decoded, maxOut, static_cast<double>(ctx.limits->maxDecompressionRatio), *ctx.token, &err) &&
                    ctx.consumeDecompressed(static_cast<uint64_t>(decoded.size()), imgView.source->size(), trEmbedded("decoding FIT image"))) {
                    const SourceView dv = derivedView(decoded, originalOffsetFor(view, dataOffset),
                                                      trEmbedded("Decoded FIT %1 payload (derived)").arg(name));
                    const int dec = addContentNode(ctx, imgNode, kind, trEmbedded("Decoded %1").arg(name), QStringLiteral("payload"),
                                                   QStringLiteral("fit.decoded"), trEmbedded("Decoded FIT image payload"), dv.provenance,
                                                   dv, 0, decoded.size());
                    if (dec >= 0) {
                        ctx.result->nodes[static_cast<size_t>(dec)].derived = true;
                        ctx.result->nodes[static_cast<size_t>(dec)].attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
                        parseEmbeddedView(ctx, dv, dec, depth + 1);
                    }
                } else {
                    inode.warnings.append(trEmbedded("FIT compression '%1' could not be decoded: %2").arg(comp, err));
                }
            } else {
                parseEmbeddedView(ctx, imgView, imgNode, depth + 1);
            }
        } else {
            parseEmbeddedView(ctx, imgView, imgNode, depth + 1);
        }
    }
    if (imageCount > 32)
        ctx.markTruncated(trEmbedded("FIT image rendering capped at 32 images."));
    return true;
}

QString cbfsSafePathComponent(const QString &name)
{
    QString out = name;
    out.replace(QLatin1Char('\\'), QLatin1Char('/'));
    while (out.startsWith(QLatin1Char('/')))
        out.remove(0, 1);
    out.replace(QStringLiteral(".."), QStringLiteral("__"));
    if (out.isEmpty())
        out = QStringLiteral("unnamed");
    return out.left(512);
}

bool parseIntelIfd(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const IntelDescriptorInfo info = fs::parseIntelDescriptor(*view.source, 0, view.source->size(), *ctx.token);
    if (!info.ok) {
        ctx.warn(trEmbedded("Intel flash descriptor could not be parsed: %1").arg(info.error));
        return false;
    }
    const uint64_t total = std::min<uint64_t>(view.source->size(), probe.length > 0 ? probe.length : view.source->size());
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("Intel flash descriptor image"),
                                   QStringLiteral("ifd"), QStringLiteral("flash.intel-ifd"), probe.evidence, view.provenance,
                                   view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    root.attributes.insert(QStringLiteral("flvalsig"), QStringLiteral("0x%1").arg(info.flvalsig, 8, 16, QLatin1Char('0')));
    root.attributes.insert(QStringLiteral("flcomp"), QStringLiteral("0x%1").arg(info.flcomp, 8, 16, QLatin1Char('0')));
    root.attributes.insert(QStringLiteral("signatureOffset"), QStringLiteral("0x%1").arg(info.signatureOffset, 0, 16));
    root.attributes.insert(QStringLiteral("componentBase"), QStringLiteral("0x%1").arg(info.componentBase, 0, 16));
    root.attributes.insert(QStringLiteral("regionBase"), QStringLiteral("0x%1").arg(info.regionBase, 0, 16));
    root.attributes.insert(QStringLiteral("declaredRegionCount"), info.declaredRegionCount);
    for (const QString &w : info.warnings)
        if (root.warnings.size() < 64)
            root.warnings.append(w);
    for (const IntelFlashRegion &r : info.regions) {
        if (!r.used)
            continue;
        if (r.index == 0) {
            // Region 0 is the descriptor block itself; represent it as a leaf to avoid recursion.
            const int rid = ctx.addNode(idx, EmbeddedNodeKind::Partition, trEmbedded("IFD region %1 (%2)").arg(r.name, r.key),
                                        QStringLiteral("ifd/%1").arg(r.key), QStringLiteral("flash.intel-region"),
                                        trEmbedded("Intel flash descriptor region (FLREG%1)").arg(r.index), view.provenance,
                                        r.base, r.accessibleSize);
            if (rid >= 0) {
                EmbeddedNode &rn = ctx.result->nodes[static_cast<size_t>(rid)];
                rn.originalOffset = r.presentInImage ? originalOffsetFor(view, r.base) : kInvalidOffset;
                rn.derived = view.derived;
                rn.attributes.insert(QStringLiteral("regionIndex"), r.index);
                rn.attributes.insert(QStringLiteral("regionKey"), r.key);
                rn.attributes.insert(QStringLiteral("flreg"), QStringLiteral("0x%1").arg(r.flreg, 8, 16, QLatin1Char('0')));
                rn.attributes.insert(QStringLiteral("base"), QStringLiteral("0x%1").arg(r.base, 0, 16));
                rn.attributes.insert(QStringLiteral("declaredSize"), static_cast<double>(r.rawSize));
                rn.attributes.insert(QStringLiteral("presentInImage"), r.presentInImage);
            }
            continue;
        }
        const uint64_t accessible = std::min<uint64_t>(r.accessibleSize, total > r.base ? total - r.base : 0);
        const int rid = ctx.addNode(idx, EmbeddedNodeKind::Partition, trEmbedded("IFD region %1 (%2)").arg(r.name, r.key),
                                    QStringLiteral("ifd/%1").arg(r.key), QStringLiteral("flash.intel-region"),
                                    trEmbedded("Intel flash descriptor region (FLREG%1)").arg(r.index), view.provenance,
                                    r.base, r.presentInImage ? r.accessibleSize : 0);
        if (rid < 0)
            break;
        EmbeddedNode &rn = ctx.result->nodes[static_cast<size_t>(rid)];
        rn.attributes.insert(QStringLiteral("regionIndex"), r.index);
        rn.attributes.insert(QStringLiteral("regionKey"), r.key);
        rn.attributes.insert(QStringLiteral("flreg"), QStringLiteral("0x%1").arg(r.flreg, 8, 16, QLatin1Char('0')));
        rn.attributes.insert(QStringLiteral("base"), QStringLiteral("0x%1").arg(r.base, 0, 16));
        rn.attributes.insert(QStringLiteral("declaredSize"), static_cast<double>(r.rawSize));
        rn.attributes.insert(QStringLiteral("accessibleSize"), static_cast<double>(r.accessibleSize));
        rn.attributes.insert(QStringLiteral("presentInImage"), r.presentInImage);
        rn.attributes.insert(QStringLiteral("supported"), r.supported);
        rn.attributes.insert(QStringLiteral("truncated"), r.truncated || !r.presentInImage);
        rn.warnings = r.warnings;
        if (!r.presentInImage || accessible == 0) {
            if (r.presentInImage) {
                rn.warnings.append(trEmbedded("Region has no accessible bytes inside the bounded image view."));
                rn.truncated = true;
            }
            continue;
        }
        rn.content = ctx.sliceReader(view, r.base, accessible);
        rn.originalOffset = originalOffsetFor(view, r.base);
        rn.derived = view.derived;
        rn.directSourceMapping = !view.derived;
        rn.truncated = r.truncated;
        if (r.index == 0 || isAllZeroOrErased(*view.source, r.base, accessible, *ctx.token))
            continue;
        const SourceView rv = sliceView(view, r.base, accessible,
                                        trEmbedded("Intel IFD region %1 (%2) at %3")
                                            .arg(r.index)
                                            .arg(r.key, formatOffset(originalOffsetFor(view, r.base))));
        parseEmbeddedView(ctx, rv, rid, depth + 1);
    }
    return true;
}

bool parseCbfsContainer(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const CbfsInfo info = fs::parseCbfs(*view.source, 0, view.source->size(), *ctx.limits, *ctx.token);
    if (!info.ok) {
        ctx.warn(trEmbedded("CBFS image could not be parsed: %1").arg(info.error));
        return false;
    }
    const uint64_t total = std::min<uint64_t>(view.source->size(),
                                              info.romSize > 0 && info.romSize <= view.source->size() ? info.romSize : view.source->size());
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("coreboot CBFS image"),
                                   QStringLiteral("cbfs"), QStringLiteral("flash.cbfs"), probe.evidence, view.provenance,
                                   view, 0, total);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    root.attributes.insert(QStringLiteral("version"), info.versionNumber);
    root.attributes.insert(QStringLiteral("masterHeaderOffset"), QStringLiteral("0x%1").arg(info.masterHeaderOffset, 0, 16));
    root.attributes.insert(QStringLiteral("architecture"), info.architectureName);
    root.attributes.insert(QStringLiteral("alignment"), info.alignment);
    root.attributes.insert(QStringLiteral("fileCount"), info.files.size());
    root.truncated = info.truncated;
    for (const QString &w : info.warnings)
        if (ctx.result->nodes[static_cast<size_t>(idx)].warnings.size() < 64)
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(w);
    for (const CbfsFileEntry &f : info.files) {
        if (f.emptyEntry)
            continue;
        if (f.dataOffset > view.source->size() || f.dataLength > view.source->size() - f.dataOffset) {
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("CBFS entry '%1' data lies outside the bounded view; only metadata was kept.").arg(f.name.left(120)));
            continue;
        }
        const QString safe = cbfsSafePathComponent(f.name);
        const QString path = QStringLiteral("cbfs/") + safe;
        const EmbeddedNodeKind kind = f.type == 0x01 ? EmbeddedNodeKind::Other : EmbeddedNodeKind::File;
        const int fid = addContentNode(ctx, idx, kind, f.name.left(256), path, QStringLiteral("flash.cbfs-file"),
                                       trEmbedded("CBFS file %1 (type %2, %3 bytes)").arg(f.name, f.typeName).arg(f.dataLength),
                                       view.provenance, view, f.dataOffset, f.dataLength);
        if (fid < 0)
            break;
        EmbeddedNode &fn = ctx.result->nodes[static_cast<size_t>(fid)];
        fn.fileType = f.type == 0x11 || f.type == 0x10 ? QStringLiteral("stage")
                      : f.type == 0x20                 ? QStringLiteral("cbfs-self")
                      : f.type == 0x63                 ? QStringLiteral("efi")
                      : f.type == 0x50                 ? QStringLiteral("raw")
                                                       : QString();
        fn.attributes.insert(QStringLiteral("cbfsType"), f.type);
        fn.attributes.insert(QStringLiteral("cbfsTypeName"), f.typeName);
        fn.attributes.insert(QStringLiteral("headerOffset"), QStringLiteral("0x%1").arg(f.headerOffset, 0, 16));
        fn.attributes.insert(QStringLiteral("compression"), f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName);
        fn.attributes.insert(QStringLiteral("decompressedSize"), static_cast<double>(f.decompressedSize));
        if (f.hasStageHeader) {
            fn.attributes.insert(QStringLiteral("loadAddress"), QStringLiteral("0x%1").arg(f.loadAddress, 16, 16, QLatin1Char('0')));
            fn.attributes.insert(QStringLiteral("entryOffset"), QStringLiteral("0x%1").arg(f.entryOffset, 0, 16));
            fn.attributes.insert(QStringLiteral("memoryLength"), static_cast<double>(f.memoryLength));
        }
        fn.attributes.insert(QStringLiteral("supported"), f.supported);
        for (const QString &w : f.warnings)
            if (fn.warnings.size() < 32)
                fn.warnings.append(w);
        if (f.compressionId == 0) {
            const SourceView fv = sliceView(view, f.dataOffset, f.dataLength,
                                            trEmbedded("CBFS file %1 at %2").arg(f.name, formatOffset(originalOffsetFor(view, f.dataOffset))));
            parseEmbeddedView(ctx, fv, fid, depth + 1);
        } else if (f.compressionId == 1 || f.compressionId == 3) {
            if (f.dataLength > ctx.limits->maxReadBytes) {
                fn.warnings.append(trEmbedded("Compressed CBFS file %1 exceeds the bounded read size and was not decoded.").arg(f.name));
                ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("Compressed CBFS file %1 exceeds the bounded read size and was not decoded.").arg(f.name));
                continue;
            }
            bool okRead = false;
            const QByteArray compressed = ctx.readSource(*view.source, f.dataOffset, f.dataLength, &okRead);
            QByteArray decoded;
            QString err;
            const uint64_t maxOut = std::min<uint64_t>(ctx.limits->maxSingleDecompressedBytes,
                                                       ctx.limits->maxTotalDecompressedBytes > ctx.bytesDecompressed
                                                           ? ctx.limits->maxTotalDecompressedBytes - ctx.bytesDecompressed
                                                           : 0);
            const CompressionKind ck = f.compressionId == 1 ? CompressionKind::LzmaAlone : CompressionKind::Zstd;
            if (!okRead || !decompressBounded(ck, Bytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size())),
                                              decoded, maxOut, static_cast<double>(ctx.limits->maxDecompressionRatio), *ctx.token, &err)) {
                fn.warnings.append(trEmbedded("CBFS compressed file %1 was not decoded: %2").arg(f.name, okRead ? err : trEmbedded("read bound")));
                ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("CBFS compressed file %1 was not decoded: %2").arg(f.name, okRead ? err : trEmbedded("read bound")));
                continue;
            }
            if (!ctx.consumeDecompressed(static_cast<uint64_t>(decoded.size()), f.dataLength, trEmbedded("decoding CBFS file")))
                continue;
            const SourceView dv = derivedView(decoded, originalOffsetFor(view, f.dataOffset),
                                              trEmbedded("Decoded CBFS file %1 from %2 (derived bytes; not original physical bytes)")
                                                  .arg(f.name, formatOffset(originalOffsetFor(view, f.dataOffset))));
            const int dec = addContentNode(ctx, fid, EmbeddedNodeKind::File, trEmbedded("Decoded %1").arg(f.name),
                                           path + QStringLiteral("/decoded"), QStringLiteral("flash.cbfs-decoded"),
                                           trEmbedded("Decoded CBFS payload (%1 bytes)").arg(decoded.size()), dv.provenance,
                                           dv, 0, decoded.size());
            if (dec >= 0) {
                ctx.result->nodes[static_cast<size_t>(dec)].derived = true;
                ctx.result->nodes[static_cast<size_t>(dec)].attributes.insert(QStringLiteral("decodedSize"), static_cast<double>(decoded.size()));
                parseEmbeddedView(ctx, dv, dec, depth + 1);
            }
        } else {
            fn.warnings.append(trEmbedded("CBFS compression '%1' is not supported by linked bounded decoders; payload remains raw metadata.").arg(f.compressionName));
            ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("CBFS file %1 uses unsupported compression '%2'; payload remains raw metadata.").arg(f.name, f.compressionName));
        }
    }
    return true;
}

bool parsePartitionTableContainer(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const PartitionTableInfo info = fs::parsePartitionTable(*view.source, 0, view.source->size(), *ctx.token);
    if (!info.ok) {
        ctx.warn(trEmbedded("Partition table could not be parsed: %1").arg(info.error));
        return false;
    }
    const bool gpt = info.scheme == QStringLiteral("gpt");
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container,
                                   gpt ? trEmbedded("GPT partitioned image") : trEmbedded("MBR partitioned image"),
                                   gpt ? QStringLiteral("gpt") : QStringLiteral("mbr"),
                                   gpt ? QStringLiteral("partition.gpt") : QStringLiteral("partition.mbr"),
                                   probe.evidence, view.provenance, view, 0, view.source->size());
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        root.attributes.insert(it.key(), it.value());
    root.attributes.insert(QStringLiteral("scheme"), info.scheme);
    root.attributes.insert(QStringLiteral("sectorSize"), info.sectorSize);
    root.attributes.insert(QStringLiteral("partitionCount"), info.partitions.size());
    if (gpt) {
        root.attributes.insert(QStringLiteral("diskGuid"), info.diskGuid);
        root.attributes.insert(QStringLiteral("headerCrcValid"), info.headerCrcValid);
        root.attributes.insert(QStringLiteral("entryArrayCrcValid"), info.entryArrayCrcValid);
        root.attributes.insert(QStringLiteral("entryArrayCrcChecked"), info.entryArrayCrcChecked);
        root.attributes.insert(QStringLiteral("backupHeaderChecked"), info.backupHeaderChecked);
        root.attributes.insert(QStringLiteral("backupHeaderValid"), info.backupHeaderValid);
    } else {
        root.attributes.insert(QStringLiteral("mbrDiskSignature"),
                               QStringLiteral("0x%1").arg(info.mbrDiskSignature, 8, 16, QLatin1Char('0')));
    }
    root.truncated = info.truncated;
    for (const QString &w : info.warnings)
        if (root.warnings.size() < 64)
            root.warnings.append(w);
    for (const PartitionEntry &p : info.partitions) {
        if (!p.used)
            continue;
        const QString pname = p.name.isEmpty() ? trEmbedded("Partition %1").arg(p.index + 1) : p.name;
        int pid = -1;
        const bool accessible = p.byteOffset != kInvalidOffset && p.byteOffset < view.source->size() && p.byteLength > 0;
        const uint64_t avail = accessible ? std::min<uint64_t>(p.byteLength, view.source->size() - p.byteOffset) : 0;
        if (accessible) {
            pid = addContentNode(ctx, idx, EmbeddedNodeKind::Partition, pname, QStringLiteral("partition%1").arg(p.index + 1),
                                 gpt ? QStringLiteral("partition.gpt-entry") : QStringLiteral("partition.mbr-entry"),
                                 gpt ? trEmbedded("GPT partition %1 (type %2)").arg(p.name, p.typeGuid)
                                     : trEmbedded("MBR partition %1 (type 0x%2)").arg(p.index + 1).arg(p.mbrType, 2, 16, QLatin1Char('0')),
                                 view.provenance, view, p.byteOffset, p.byteLength);
        } else {
            pid = ctx.addNode(idx, EmbeddedNodeKind::Partition, pname, QStringLiteral("partition%1").arg(p.index + 1),
                              gpt ? QStringLiteral("partition.gpt-entry") : QStringLiteral("partition.mbr-entry"),
                              trEmbedded("Partition entry lies outside the available image view"), view.provenance,
                              p.byteOffset, 0);
        }
        if (pid < 0)
            break;
        EmbeddedNode &pn = ctx.result->nodes[static_cast<size_t>(pid)];
        pn.attributes.insert(QStringLiteral("scheme"), p.scheme);
        pn.attributes.insert(QStringLiteral("startLba"), static_cast<double>(p.startLba));
        pn.attributes.insert(QStringLiteral("sectorCount"), static_cast<double>(p.sectorCount));
        pn.attributes.insert(QStringLiteral("byteOffset"), p.byteOffset == kInvalidOffset ? QString() : QStringLiteral("0x%1").arg(p.byteOffset, 0, 16));
        pn.attributes.insert(QStringLiteral("byteLength"), static_cast<double>(p.byteLength));
        pn.attributes.insert(QStringLiteral("inBounds"), p.inBounds);
        pn.attributes.insert(QStringLiteral("truncated"), p.truncated || !p.inBounds);
        if (p.scheme == QStringLiteral("gpt")) {
            pn.attributes.insert(QStringLiteral("name"), p.name);
            pn.attributes.insert(QStringLiteral("typeGuid"), p.typeGuid);
            pn.attributes.insert(QStringLiteral("uniqueGuid"), p.uniqueGuid);
            pn.attributes.insert(QStringLiteral("attributes"), QStringLiteral("0x%1").arg(p.attributes, 8, 16, QLatin1Char('0')));
        } else {
            pn.attributes.insert(QStringLiteral("mbrType"), QStringLiteral("0x%1").arg(p.mbrType, 2, 16, QLatin1Char('0')));
            pn.attributes.insert(QStringLiteral("bootable"), p.bootable);
            pn.attributes.insert(QStringLiteral("protective"), p.protective);
        }
        for (const QString &w : p.warnings)
            if (pn.warnings.size() < 32)
                pn.warnings.append(w);
        if (!accessible || avail == 0) {
            pn.warnings.append(trEmbedded("Partition bytes are not available inside this image view; only declared metadata is reported."));
            pn.truncated = true;
            pn.originalOffset = kInvalidOffset;
            continue;
        }
        pn.content = ctx.sliceReader(view, p.byteOffset, avail);
        pn.originalOffset = originalOffsetFor(view, p.byteOffset);
        pn.derived = view.derived;
        pn.directSourceMapping = !view.derived;
        pn.truncated = p.truncated || avail < p.byteLength;
        pn.size = avail;
        if (isAllZeroOrErased(*view.source, p.byteOffset, avail, *ctx.token))
            continue;
        const SourceView pv = sliceView(view, p.byteOffset, avail,
                                        trEmbedded("Partition %1 at %2").arg(p.index + 1).arg(formatOffset(originalOffsetFor(view, p.byteOffset))));
        parseEmbeddedView(ctx, pv, pid, depth + 1);
    }
    return true;
}

bool parseUbi(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    const ByteSource &src = *view.source;
    const uint64_t size = src.size();
    constexpr uint32_t kLayoutVolId = 0x7FFFEFFFu;
    constexpr uint32_t kLegacyLayoutVolId = 0x7FFFFFFFu;

    auto rawCrc = [](const uint8_t *data, size_t len) -> uint32_t {
        uLong crc = crc32(0L, Z_NULL, 0);
        crc = crc32(crc, data, static_cast<uInt>(len));
        return static_cast<uint32_t>(crc & 0xFFFFFFFFu) ^ 0xFFFFFFFFu;
    };
    auto readBe64 = [](const uint8_t *p) -> uint64_t {
        return (static_cast<uint64_t>(readBe32(p)) << 32) | static_cast<uint64_t>(readBe32(p + 4));
    };
    struct EcHeader {
        uint8_t version = 0;
        uint64_t ec = 0;
        uint32_t vidOff = 0;
        uint32_t dataOff = 0;
        uint32_t imageSeq = 0;
        bool valid = false;
    };
    auto parseEc = [&](uint64_t peb, uint64_t pebLimit) -> EcHeader {
        EcHeader out;
        if (!src.inRange(peb, 64))
            return out;
        const Bytes h = src.read(peb, 64);
        if (std::memcmp(h.data(), "UBI#", 4) != 0)
            return out;
        out.version = h[4];
        out.ec = readBe64(h.data() + 8);
        out.vidOff = readBe32(h.data() + 16);
        out.dataOff = readBe32(h.data() + 20);
        out.imageSeq = readBe32(h.data() + 24);
        const uint32_t storedCrc = readBe32(h.data() + 60);
        const uint32_t actualCrc = rawCrc(h.data(), 60);
        if (out.version != 1 || storedCrc != actualCrc || out.vidOff < 64 || out.dataOff < out.vidOff + 64 ||
            static_cast<uint64_t>(out.dataOff) > pebLimit)
            return out;
        out.valid = true;
        return out;
    };

    // Infer eraseblock size from consecutive structurally valid EC headers. Larger candidates
    // are tested first and ties retain the larger size so a single-PEB image is not misclassified.
    const uint64_t candidates[] = {4096ULL * 1024, 2048ULL * 1024, 1024ULL * 1024, 512ULL * 1024, 256ULL * 1024,
                                   128ULL * 1024, 64ULL * 1024, 32ULL * 1024, 16ULL * 1024, 8ULL * 1024};
    uint64_t pebSize = 0;
    int bestCount = 0;
    for (uint64_t cand : candidates) {
        if (cand > size)
            continue;
        int count = 0;
        for (uint64_t off = 0; off + 64 <= size && count < 4096; off += cand) {
            ctx.token->throwIfCancelled();
            if (!parseEc(off, cand).valid)
                break;
            ++count;
        }
        if (count > bestCount) {
            bestCount = count;
            pebSize = cand;
        }
    }
    if (pebSize == 0) {
        const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("UBI container"), QStringLiteral("ubi"),
                                       probe.id, probe.evidence, view.provenance, view, 0, size);
        if (idx < 0)
            return false;
        ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("pebSize"), QStringLiteral("unknown"));
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("UBI eraseblock size could not be derived safely from bounded headers."));
        return true;
    }

    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("UBI container"), QStringLiteral("ubi"),
                                   probe.id, probe.evidence, view.provenance, view, 0, size);
    if (idx < 0)
        return false;
    EmbeddedNode &root = ctx.result->nodes[static_cast<size_t>(idx)];
    root.attributes.insert(QStringLiteral("pebSize"), QString::number(pebSize));
    root.attributes.insert(QStringLiteral("pebCount"), static_cast<int>(size / pebSize));

    struct LebMap {
        uint64_t peb = 0;
        uint32_t dataOff = 0;
        uint32_t dataSize = 0;
        uint8_t volType = 0;
        uint8_t copyFlag = 0;
        uint64_t sqnum = 0;
    };
    struct VtblRecord {
        bool valid = false;
        uint32_t id = 0;
        uint32_t reservedPebs = 0;
        uint32_t alignment = 0;
        uint32_t dataPad = 0;
        uint8_t volType = 0;
        uint8_t updMarker = 0;
        uint16_t nameLen = 0;
        uint8_t flags = 0;
        QString name;
    };
    struct Volume {
        uint32_t id = 0;
        QString name;
        uint8_t volType = 0;
        uint32_t reservedPebs = 0;
        uint32_t alignment = 0;
        uint32_t dataPad = 0;
        uint8_t flags = 0;
        uint8_t updMarker = 0;
        uint64_t recordOffset = kInvalidOffset;
        bool hasLayout = false;
    };

    auto parseVtbl = [&](uint64_t dataAbs, uint32_t tableLen, QVector<VtblRecord> &out) {
        if (tableLen < 172)
            return;
        const uint32_t maxRecords = std::min<uint32_t>(128, tableLen / 172);
        for (uint32_t ri = 0; ri < maxRecords; ++ri) {
            const uint64_t ro = static_cast<uint64_t>(ri) * 172;
            if (!src.inRange(dataAbs + ro, 172))
                break;
            const QByteArray rec = toQByteArray(src.read(dataAbs + ro, 172));
            const auto *rp = reinterpret_cast<const uint8_t *>(rec.constData());
            const uint32_t storedCrc = readBe32(rp + 168);
            if (storedCrc != rawCrc(rp, 168))
                continue;
            VtblRecord r;
            r.id = ri;
            r.reservedPebs = readBe32(rp);
            r.alignment = readBe32(rp + 4);
            r.dataPad = readBe32(rp + 8);
            r.volType = rp[12];
            r.updMarker = rp[13];
            r.nameLen = static_cast<uint16_t>((uint16_t(rp[14]) << 8) | uint16_t(rp[15]));
            r.flags = rp[144];
            if (r.nameLen > 127)
                continue;
            if (r.nameLen > 0)
                r.name = QString::fromUtf8(reinterpret_cast<const char *>(rp + 16), r.nameLen).left(127);
            if (r.reservedPebs == 0 && r.nameLen == 0 && r.volType == 0)
                continue;
            if (r.alignment == 0 || r.dataPad > pebSize || r.reservedPebs > (1u << 20))
                continue;
            r.valid = true;
            out.append(r);
        }
    };

    QHash<uint32_t, QHash<uint32_t, LebMap>> mappedLebs;
    QVector<VtblRecord> layoutRecords;
    uint64_t layoutRecordPeb = 0;
    for (uint64_t peb = 0; peb + pebSize <= size; peb += pebSize) {
        if (!ctx.checkCancelAndBudget(trEmbedded("scanning UBI PEBs")))
            break;
        const EcHeader ec = parseEc(peb, pebSize);
        if (!ec.valid)
            continue;
        if (!src.inRange(peb + ec.vidOff, 64))
            continue;
        const Bytes vid = src.read(peb + ec.vidOff, 64);
        if (std::memcmp(vid.data(), "UBI!", 4) != 0 || vid[4] != 1)
            continue;
        const uint8_t volType = vid[5];
        const uint8_t copyFlag = vid[6];
        const uint32_t volId = readBe32(vid.data() + 8);
        const uint32_t lnum = readBe32(vid.data() + 12);
        const uint32_t dataSize = readBe32(vid.data() + 20);
        const uint64_t sqnum = readBe64(vid.data() + 40);
        const uint32_t storedVidCrc = readBe32(vid.data() + 60);
        if (storedVidCrc != rawCrc(vid.data(), 60))
            continue;
        if (dataSize > pebSize - ec.dataOff)
            continue;
        if (volId == kLayoutVolId || volId == kLegacyLayoutVolId) {
            const uint64_t dataAbs = peb + ec.dataOff;
            const uint32_t available = static_cast<uint32_t>(pebSize - ec.dataOff);
            const uint32_t tableLen = std::min<uint32_t>(dataSize > 0 ? dataSize : available, available);
            if (!src.inRange(dataAbs, tableLen))
                continue;
            QVector<VtblRecord> parsed;
            parseVtbl(dataAbs, tableLen, parsed);
            if (!parsed.isEmpty() && (layoutRecords.isEmpty() || parsed.size() > layoutRecords.size())) {
                layoutRecords = parsed;
                layoutRecordPeb = peb;
            }
            continue;
        }
        if (lnum >= (1u << 20))
            continue;
        LebMap m;
        m.peb = peb;
        m.dataOff = ec.dataOff;
        m.dataSize = dataSize;
        m.volType = volType;
        m.copyFlag = copyFlag;
        m.sqnum = sqnum;
        auto volIt = mappedLebs.find(volId);
        if (volIt == mappedLebs.end()) {
            QHash<uint32_t, LebMap> maps;
            maps.insert(lnum, m);
            mappedLebs.insert(volId, maps);
        } else {
            auto existing = volIt->find(lnum);
            if (existing == volIt->end() || m.sqnum >= existing->sqnum)
                volIt->insert(lnum, m);
        }
    }
    if (layoutRecords.isEmpty())
        root.warnings.append(trEmbedded("No valid UBI layout volume records were found; volume names/table are unavailable."));

    QMap<uint32_t, Volume> volumes;
    for (const VtblRecord &r : layoutRecords) {
        Volume v;
        v.id = r.id;
        v.name = r.name.isEmpty() ? trEmbedded("UBI volume %1").arg(r.id) : r.name;
        v.volType = r.volType;
        v.reservedPebs = r.reservedPebs;
        v.alignment = r.alignment;
        v.dataPad = r.dataPad;
        v.flags = r.flags;
        v.updMarker = r.updMarker;
        v.recordOffset = layoutRecordPeb;
        v.hasLayout = true;
        volumes.insert(v.id, v);
    }
    for (auto it = mappedLebs.constBegin(); it != mappedLebs.constEnd(); ++it) {
        if (volumes.contains(it.key()))
            continue;
        Volume v;
        v.id = it.key();
        v.name = trEmbedded("UBI volume %1").arg(it.key());
        volumes.insert(v.id, v);
    }

    for (auto vit = volumes.begin(); vit != volumes.end(); ++vit) {
        const Volume &v = vit.value();
        const auto mapsIt = mappedLebs.constFind(v.id);
        const QHash<uint32_t, LebMap> maps = mapsIt == mappedLebs.constEnd() ? QHash<uint32_t, LebMap>() : mapsIt.value();
        uint32_t maxLnum = 0;
        bool anyLeb = false;
        for (auto mit = maps.constBegin(); mit != maps.constEnd(); ++mit) {
            if (!anyLeb || mit.key() > maxLnum)
                maxLnum = mit.key();
            anyLeb = true;
        }
        const int vnode = ctx.addNode(idx, EmbeddedNodeKind::Filesystem, v.name, QStringLiteral("volume%1").arg(v.id),
                                      QStringLiteral("flash.ubi-volume"),
                                      trEmbedded("UBI volume record (id %1)").arg(v.id), trEmbedded("UBI volume table record"),
                                      v.recordOffset == kInvalidOffset ? 0 : v.recordOffset,
                                      anyLeb ? (static_cast<uint64_t>(maxLnum) + 1) * pebSize : 0);
        if (vnode < 0)
            continue;
        auto vnRef = [&]() -> EmbeddedNode & { return ctx.result->nodes[static_cast<size_t>(vnode)]; };
        vnRef().attributes.insert(QStringLiteral("volumeId"), static_cast<int>(v.id));
        vnRef().attributes.insert(QStringLiteral("reservedPebs"), static_cast<double>(v.reservedPebs));
        vnRef().attributes.insert(QStringLiteral("alignment"), static_cast<double>(v.alignment));
        vnRef().attributes.insert(QStringLiteral("dataPad"), static_cast<double>(v.dataPad));
        vnRef().attributes.insert(QStringLiteral("volumeType"),
                                  (v.volType == 1 || v.volType == 3) ? QStringLiteral("dynamic")
                                                                     : ((v.volType == 2 || v.volType == 4) ? QStringLiteral("static") : QString::number(v.volType)));
        vnRef().attributes.insert(QStringLiteral("volumeFlags"), static_cast<int>(v.flags));
        vnRef().attributes.insert(QStringLiteral("updateMarker"), v.updMarker != 0);
        vnRef().attributes.insert(QStringLiteral("lebCount"), static_cast<int>(maps.size()));
        if (!v.hasLayout)
            vnRef().warnings.append(trEmbedded("UBI volume data has no valid layout table record; its name and geometry are unavailable."));
        if (v.updMarker != 0)
            vnRef().warnings.append(trEmbedded("UBI volume update marker is set; the volume may be only partially written."));
        if (maps.isEmpty()) {
            vnRef().warnings.append(trEmbedded("UBI volume has no mapped logical eraseblocks; no content was decoded."));
            continue;
        }
        if (maxLnum >= (1u << 16)) {
            vnRef().warnings.append(trEmbedded("UBI volume logical eraseblock numbers exceed parser bounds; content was not decoded."));
            continue;
        }
        QVector<UbifsLebRange> ranges(static_cast<qsizetype>(maxLnum) + 1);
        const bool staticVolume = v.volType == 2 || v.volType == 4;
        for (auto mit = maps.constBegin(); mit != maps.constEnd(); ++mit) {
            const uint32_t lnum = mit.key();
            const LebMap &m = mit.value();
            uint64_t avail = pebSize > m.dataOff ? pebSize - m.dataOff : 0;
            if (avail > v.dataPad)
                avail -= v.dataPad;
            else
                avail = 0;
            if (staticVolume || m.volType == 2 || m.volType == 4) {
                if (m.dataSize > 0)
                    avail = std::min<uint64_t>(avail, m.dataSize);
            }
            const uint64_t dataAbs = m.peb + m.dataOff;
            if (avail > 0 && dataAbs <= src.size() && avail <= src.size() - dataAbs)
                ranges[static_cast<qsizetype>(lnum)] = UbifsLebRange{dataAbs, avail};
        }
        bool handled = false;
        if (!ranges.isEmpty() && ranges[0].length >= 4096 && ranges[0].offset < src.size()) {
            const ProbeHit inner = probeFormatAt(src, ranges[0].offset, *ctx.limits, *ctx.token, false);
            if (inner.valid && inner.format == EmbeddedFormat::Ubifs) {
                if (parseUbifsLebSet(ctx, view, ranges, vnode, depth + 1, inner))
                    handled = true;
            } else if (inner.valid) {
                const SourceView lv = sliceView(view, ranges[0].offset,
                                                std::min<uint64_t>(ranges[0].length, 128ULL * 1024 * 1024),
                                                trEmbedded("UBI volume %1 first LEB").arg(v.id));
                parseEmbeddedView(ctx, lv, vnode, depth + 1);
                handled = true;
            }
        }
        if (!handled) {
            vnRef().warnings.append(trEmbedded("UBI volume content is not decoded; no validated UBIFS superblock or supported nested filesystem was found at logical eraseblock 0."));
            ctx.warn(trEmbedded("UBI volume '%1' (id %2) detected; no validated UBIFS superblock or supported nested filesystem was found, so the volume remains opaque metadata.")
                         .arg(v.name)
                         .arg(v.id));
        }
    }
    return true;
}

} // namespace detail

// ---------------------------------------------------------------------------
// Public API: node/report formatting and analysis entry point
// ---------------------------------------------------------------------------

QString embeddedNodeKindKey(EmbeddedNodeKind kind)
{
    switch (kind) {
    case EmbeddedNodeKind::Container: return QStringLiteral("container");
    case EmbeddedNodeKind::Image: return QStringLiteral("image");
    case EmbeddedNodeKind::Partition: return QStringLiteral("partition");
    case EmbeddedNodeKind::Filesystem: return QStringLiteral("filesystem");
    case EmbeddedNodeKind::Directory: return QStringLiteral("directory");
    case EmbeddedNodeKind::File: return QStringLiteral("file");
    case EmbeddedNodeKind::Symlink: return QStringLiteral("symlink");
    case EmbeddedNodeKind::Hardlink: return QStringLiteral("hardlink");
    case EmbeddedNodeKind::CharDevice: return QStringLiteral("chardev");
    case EmbeddedNodeKind::BlockDevice: return QStringLiteral("blockdev");
    case EmbeddedNodeKind::Fifo: return QStringLiteral("fifo");
    case EmbeddedNodeKind::Socket: return QStringLiteral("socket");
    case EmbeddedNodeKind::Kernel: return QStringLiteral("kernel");
    case EmbeddedNodeKind::FilesystemImage: return QStringLiteral("filesystem-image");
    case EmbeddedNodeKind::Certificate: return QStringLiteral("certificate");
    case EmbeddedNodeKind::Other: return QStringLiteral("other");
    }
    return QStringLiteral("other");
}

QString embeddedNodeKindLabel(EmbeddedNodeKind kind)
{
    switch (kind) {
    case EmbeddedNodeKind::Container: return QCoreApplication::translate("EmbeddedFormats", "Container");
    case EmbeddedNodeKind::Image: return QCoreApplication::translate("EmbeddedFormats", "Image");
    case EmbeddedNodeKind::Partition: return QCoreApplication::translate("EmbeddedFormats", "Partition");
    case EmbeddedNodeKind::Filesystem: return QCoreApplication::translate("EmbeddedFormats", "Filesystem");
    case EmbeddedNodeKind::Directory: return QCoreApplication::translate("EmbeddedFormats", "Directory");
    case EmbeddedNodeKind::File: return QCoreApplication::translate("EmbeddedFormats", "File");
    case EmbeddedNodeKind::Symlink: return QCoreApplication::translate("EmbeddedFormats", "Symlink");
    case EmbeddedNodeKind::Hardlink: return QCoreApplication::translate("EmbeddedFormats", "Hardlink");
    case EmbeddedNodeKind::CharDevice: return QCoreApplication::translate("EmbeddedFormats", "Character device");
    case EmbeddedNodeKind::BlockDevice: return QCoreApplication::translate("EmbeddedFormats", "Block device");
    case EmbeddedNodeKind::Fifo: return QCoreApplication::translate("EmbeddedFormats", "FIFO");
    case EmbeddedNodeKind::Socket: return QCoreApplication::translate("EmbeddedFormats", "Socket");
    case EmbeddedNodeKind::Kernel: return QCoreApplication::translate("EmbeddedFormats", "Kernel");
    case EmbeddedNodeKind::FilesystemImage: return QCoreApplication::translate("EmbeddedFormats", "Filesystem image");
    case EmbeddedNodeKind::Certificate: return QCoreApplication::translate("EmbeddedFormats", "Certificate");
    case EmbeddedNodeKind::Other: return QCoreApplication::translate("EmbeddedFormats", "Other node");
    }
    return QString();
}

QByteArray readEmbeddedNode(const EmbeddedNode &node, uint64_t offset, uint64_t length, QString *error,
                            const CancellationToken &token, uint64_t maxBytes)
{
    if (error)
        error->clear();
    if (!node.content || !node.content->read) {
        if (error)
            *error = QCoreApplication::translate("EmbeddedFormats", "This embedded node has no lazy content reader.");
        return {};
    }
    if (length > maxBytes || offset > node.content->size || length > node.content->size - offset) {
        if (error)
            *error = QCoreApplication::translate("EmbeddedFormats", "Requested embedded read range is out of bounds or exceeds the read limit.");
        return {};
    }
    try {
        return node.content->read(offset, length, error, token);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        if (error)
            *error = QString::fromUtf8(e.what());
        return {};
    }
}

QByteArray readEmbeddedNodeAll(const EmbeddedNode &node, QString *error, const CancellationToken &token, uint64_t maxBytes)
{
    if (!node.content) {
        if (error)
            *error = QCoreApplication::translate("EmbeddedFormats", "This embedded node has no content reader.");
        return {};
    }
    if (node.content->size > maxBytes) {
        if (error)
            *error = QCoreApplication::translate("EmbeddedFormats", "Embedded node size %1 exceeds the configured read bound %2.").arg(node.content->size).arg(maxBytes);
        return {};
    }
    return readEmbeddedNode(node, 0, node.content->size, error, token, maxBytes);
}

QByteArray readEmbeddedNodePayload(const EmbeddedImageResult &image, int nodeIndex, QString *error,
                                   const CancellationToken &token, uint64_t maxBytes)
{
    if (nodeIndex < 0 || nodeIndex >= image.nodes.size()) {
        if (error)
            *error = QCoreApplication::translate("EmbeddedFormats", "Embedded node index is out of range.");
        return {};
    }
    return readEmbeddedNodeAll(image.nodes[static_cast<size_t>(nodeIndex)], error, token, maxBytes);
}

QJsonObject embeddedNodeToJson(const EmbeddedNode &node, bool includeContentPreview)
{
    QJsonObject o;
    o.insert(QStringLiteral("index"), node.index);
    o.insert(QStringLiteral("parent"), node.parent);
    o.insert(QStringLiteral("depth"), node.depth);
    o.insert(QStringLiteral("id"), node.id);
    o.insert(QStringLiteral("kind"), embeddedNodeKindKey(node.kind));
    o.insert(QStringLiteral("name"), node.name);
    o.insert(QStringLiteral("path"), node.path);
    o.insert(QStringLiteral("formatId"), node.formatId);
    o.insert(QStringLiteral("description"), node.description);
    o.insert(QStringLiteral("provenance"), node.provenance);
    o.insert(QStringLiteral("sha256"), node.sha256);
    o.insert(QStringLiteral("linkTarget"), node.linkTarget);
    o.insert(QStringLiteral("fileType"), node.fileType);
    o.insert(QStringLiteral("originalOffset"), node.originalOffset == kInvalidOffset ? QString() : formatOffset(node.originalOffset));
    o.insert(QStringLiteral("sourceOffset"), formatOffset(node.sourceOffset));
    o.insert(QStringLiteral("size"), static_cast<double>(node.size));
    o.insert(QStringLiteral("mode"), QStringLiteral("0%1").arg(node.mode, 7, 8, QLatin1Char('0')));
    o.insert(QStringLiteral("uid"), static_cast<int>(node.uid));
    o.insert(QStringLiteral("gid"), static_cast<int>(node.gid));
    o.insert(QStringLiteral("mtime"), static_cast<double>(node.mtime));
    o.insert(QStringLiteral("inode"), static_cast<double>(node.inode));
    o.insert(QStringLiteral("nlink"), static_cast<int>(node.nlink));
    o.insert(QStringLiteral("derived"), node.derived);
    o.insert(QStringLiteral("truncated"), node.truncated);
    o.insert(QStringLiteral("executable"), node.executable);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(node.warnings));
    QJsonObject attrs;
    for (auto it = node.attributes.constBegin(); it != node.attributes.constEnd(); ++it) {
        const QVariant &v = it.value();
        if (v.typeId() == QMetaType::QVariantMap)
            attrs.insert(it.key(), QJsonObject::fromVariantMap(v.toMap()));
        else if (v.typeId() == QMetaType::QStringList)
            attrs.insert(it.key(), QJsonArray::fromStringList(v.toStringList()));
        else if (v.typeId() == QMetaType::QJsonArray)
            attrs.insert(it.key(), v.toJsonArray());
        else if (v.typeId() == QMetaType::QJsonValue || v.typeId() == QMetaType::QJsonObject)
            attrs.insert(it.key(), QJsonValue::fromVariant(v));
        else if (v.canConvert<double>() && (v.typeId() == QMetaType::Int || v.typeId() == QMetaType::UInt ||
                                            v.typeId() == QMetaType::LongLong || v.typeId() == QMetaType::ULongLong ||
                                            v.typeId() == QMetaType::Double)) {
            attrs.insert(it.key(), v.toDouble());
        } else {
            attrs.insert(it.key(), QJsonValue::fromVariant(v));
        }
    }
    o.insert(QStringLiteral("attributes"), attrs);
    if (includeContentPreview && node.content && node.content->size > 0) {
        QString err;
        const QByteArray preview = readEmbeddedNode(node, 0, std::min<uint64_t>(node.content->size, 256), &err, {}, 1024);
        o.insert(QStringLiteral("previewHex"), bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(preview.constData()), static_cast<size_t>(preview.size())), false, true));
    }
    return o;
}

QJsonObject embeddedImageToJson(const EmbeddedImageResult &result, const QString &imageName, const QString &imageSha256)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), result.schema);
    root.insert(QStringLiteral("ok"), result.ok);
    root.insert(QStringLiteral("error"), result.error);
    root.insert(QStringLiteral("imageName"), imageName);
    root.insert(QStringLiteral("imageSha256"), imageSha256);
    root.insert(QStringLiteral("format"), result.formatKey);
    root.insert(QStringLiteral("formatLabel"), result.formatLabel);
    root.insert(QStringLiteral("confidence"), confidenceKey(result.confidence));
    root.insert(QStringLiteral("evidence"), result.evidence);
    root.insert(QStringLiteral("summary"), result.summary);
    root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    root.insert(QStringLiteral("truncated"), result.truncated);
    root.insert(QStringLiteral("bytesRead"), static_cast<double>(result.bytesRead));
    root.insert(QStringLiteral("bytesDecompressed"), static_cast<double>(result.bytesDecompressed));
    root.insert(QStringLiteral("fileCount"), result.fileCount);
    root.insert(QStringLiteral("filesystemCount"), result.filesystemCount);
    root.insert(QStringLiteral("executableCandidateCount"), result.executableCandidateCount);
    root.insert(QStringLiteral("nestedImageCount"), result.nestedImageCount);
    QJsonArray candidates;
    for (const FormatCandidate &c : result.detectedCandidates) {
        QJsonObject co;
        co.insert(QStringLiteral("id"), c.id);
        co.insert(QStringLiteral("description"), c.description);
        co.insert(QStringLiteral("evidence"), c.evidence);
        co.insert(QStringLiteral("confidence"), confidenceKey(c.confidence));
        co.insert(QStringLiteral("offset"), formatOffset(c.offset));
        co.insert(QStringLiteral("length"), static_cast<double>(c.length));
        candidates.append(co);
    }
    root.insert(QStringLiteral("detectedCandidates"), candidates);
    QJsonObject formats;
    for (auto it = result.formatCounts.constBegin(); it != result.formatCounts.constEnd(); ++it)
        formats.insert(it.key(), it.value());
    root.insert(QStringLiteral("formatCounts"), formats);
    QJsonArray nodes;
    for (const EmbeddedNode &n : result.nodes)
        nodes.append(embeddedNodeToJson(n));
    root.insert(QStringLiteral("nodes"), nodes);
    return root;
}

QVariantMap embeddedImageSummary(const EmbeddedImageResult &result)
{
    QVariantMap m;
    m.insert(QStringLiteral("ok"), result.ok);
    m.insert(QStringLiteral("error"), result.error);
    m.insert(QStringLiteral("format"), result.formatKey);
    m.insert(QStringLiteral("formatLabel"), result.formatLabel);
    m.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(result.confidence)));
    m.insert(QStringLiteral("evidence"), result.evidence);
    m.insert(QStringLiteral("summary"), result.summary);
    m.insert(QStringLiteral("nodeCount"), static_cast<int>(result.nodes.size()));
    m.insert(QStringLiteral("fileCount"), result.fileCount);
    m.insert(QStringLiteral("filesystemCount"), result.filesystemCount);
    m.insert(QStringLiteral("executableCandidateCount"), result.executableCandidateCount);
    m.insert(QStringLiteral("nestedImageCount"), result.nestedImageCount);
    m.insert(QStringLiteral("truncated"), result.truncated);
    m.insert(QStringLiteral("bytesRead"), static_cast<double>(result.bytesRead));
    m.insert(QStringLiteral("bytesDecompressed"), static_cast<double>(result.bytesDecompressed));
    m.insert(QStringLiteral("warnings"), result.warnings);
    QVariantMap counts;
    for (auto it = result.formatCounts.constBegin(); it != result.formatCounts.constEnd(); ++it)
        counts.insert(it.key(), it.value());
    m.insert(QStringLiteral("formatCounts"), counts);
    return m;
}

EmbeddedImageResult analyzeEmbeddedImage(std::shared_ptr<const ByteSource> source, const EmbeddedProbeOptions &options,
                                         const CancellationToken &token, const ProgressFn &progress)
{
    EmbeddedImageResult result;
    if (!source) {
        result.error = QCoreApplication::translate("EmbeddedFormats", "No byte source is available for embedded analysis.");
        return result;
    }
    result.source = source;
    const EmbeddedLimits &limits = options.limits;
    detail::ParseContext ctx;
    ctx.original = source;
    ctx.limits = &limits;
    ctx.token = &token;
    ctx.progress = progress ? &progress : nullptr;
    ctx.result = &result;
    ctx.timer.start();
    try {
        detail::ProbeHit primary = detail::probeFormatAt(*source, 0, limits, token, true);
        const detail::SourceView rootView{source, 0, 0, false, QCoreApplication::translate("EmbeddedFormats", "Original image bytes")};
        const FormatCandidate rootCandidate = [&]() {
            FormatCandidate c;
            if (primary.valid) {
                c.id = primary.id;
                c.description = primary.description;
                c.evidence = primary.evidence;
                c.confidence = primary.confidence;
                c.offset = 0;
                c.length = primary.length;
                c.details = primary.details;
            } else {
                c.id = embeddedFormatKey(EmbeddedFormat::RawContainer);
                c.description = embeddedFormatLabel(EmbeddedFormat::RawContainer);
                c.evidence = QCoreApplication::translate("EmbeddedFormats", "No structure validated at offset 0; bounded signature scan may find embedded formats.");
                c.confidence = Confidence::Heuristic;
                c.offset = 0;
                c.length = source->size();
            }
            return c;
        }();
        result.format = primary.valid ? primary.format : EmbeddedFormat::RawContainer;
        result.formatKey = rootCandidate.id;
        result.formatLabel = rootCandidate.description;
        result.evidence = rootCandidate.evidence;
        result.confidence = rootCandidate.confidence;
        result.detectedCandidates.append(rootCandidate);
        if (!primary.valid) {
            if (source->size() >= 4) {
                const Bytes head = source->read(0, std::min<uint64_t>(16, source->size()));
                const bool looksTrx = head.size() >= 4 && std::memcmp(head.data(), "HDR0", 4) == 0;
                const bool looksUImage = head.size() >= 4 && loadU32(head.data(), Endian::Big) == 0x27051956u;
                const bool looksFdt = head.size() >= 4 && loadU32(head.data(), Endian::Big) == 0xd00dfeedu;
                const bool looksCpio = head.size() >= 6 && (std::memcmp(head.data(), "070701", 6) == 0 || std::memcmp(head.data(), "070702", 6) == 0);
                const bool looksSquash = head.size() >= 4 && std::memcmp(head.data(), "hsqs", 4) == 0;
                const bool looksAndroidBoot = head.size() >= 8 && std::memcmp(head.data(), "ANDROID!", 8) == 0;
                const bool looksAndroidSparse = head.size() >= 4 && loadU32(head.data(), Endian::Little) == 0xED26FF3Au;
                if (looksTrx || looksUImage || looksFdt || looksCpio || looksSquash || looksAndroidBoot || looksAndroidSparse) {
                    ctx.warn(QCoreApplication::translate(
                        "EmbeddedFormats",
                        "Recognized signature at offset 0 was rejected by structural validation (malformed, truncated, unsupported or checksum-invalid); bytes are preserved read-only as raw content."));
                }
            }
            bool scanTrunc = false;
            const auto nested = detail::scanEmbeddedCandidates(*source, 0, std::min<uint64_t>(source->size(), 128ULL * 1024 * 1024), limits, token, 64, scanTrunc);
            for (const FormatCandidate &n : nested)
                result.detectedCandidates.append(n);
            if (scanTrunc)
                ctx.warn(QCoreApplication::translate("EmbeddedFormats", "Embedded signature scan reached its bounded 128 MiB range."));
        }
        const int rootIdx = ctx.addNode(-1, EmbeddedNodeKind::Container,
                                        QCoreApplication::translate("EmbeddedFormats", "Firmware image"),
                                        QString(), result.formatKey, rootCandidate.description, rootView.provenance, 0, source->size(),
                                        QStringLiteral("root"));
        if (rootIdx >= 0) {
            EmbeddedNode &node = result.nodes[static_cast<size_t>(rootIdx)];
            node.attributes.insert(QStringLiteral("detectedFormat"), result.formatKey);
            node.attributes.insert(QStringLiteral("detectionConfidence"), QString::fromLatin1(confidenceKey(result.confidence)));
            node.attributes.insert(QStringLiteral("detectionEvidence"), result.evidence);
            node.content = ctx.sliceReader(rootView, 0, source->size());
            node.originalOffset = 0;
            node.directSourceMapping = true;
            QJsonArray candidates;
            for (const FormatCandidate &c : result.detectedCandidates)
                candidates.append(c.offset == kInvalidOffset ? QString() : formatOffset(c.offset));
            if (!candidates.isEmpty())
                node.attributes.insert(QStringLiteral("candidateOffsets"), candidates);
            if (!parseEmbeddedView(ctx, rootView, rootIdx, 1) && result.nodes.size() <= 1) {
                ctx.addNode(rootIdx, EmbeddedNodeKind::File, QCoreApplication::translate("EmbeddedFormats", "Raw bytes"),
                            QStringLiteral("raw"), QStringLiteral("raw.binary"),
                            QCoreApplication::translate("EmbeddedFormats", "No supported container, filesystem, archive or executable was identified; bytes remain available in the Hex workspace."),
                            rootView.provenance, 0, source->size());
            }
        }
        // Post-process lazy hashes for regular file nodes within the configured hash budget.
        uint64_t hashBudget = limits.maxHashBytes;
        for (EmbeddedNode &node : result.nodes) {
            if (node.kind == EmbeddedNodeKind::Directory || node.kind == EmbeddedNodeKind::Filesystem ||
                node.kind == EmbeddedNodeKind::Container || node.kind == EmbeddedNodeKind::Other ||
                node.kind == EmbeddedNodeKind::Symlink || node.kind == EmbeddedNodeKind::Hardlink ||
                node.kind == EmbeddedNodeKind::CharDevice || node.kind == EmbeddedNodeKind::BlockDevice ||
                node.kind == EmbeddedNodeKind::Fifo || node.kind == EmbeddedNodeKind::Socket)
                continue;
            if (!node.content)
                continue;
            ++result.fileCount;
            if (node.kind == EmbeddedNodeKind::File && node.fileType == QStringLiteral("elf"))
                ++result.executableCandidateCount;
            if (node.content->size == 0) {
                node.sha256 = sha256Hex(Bytes{});
                continue;
            }
            if (node.content->size > limits.maxFileExtractBytes || node.content->size > hashBudget) {
                node.hashTruncated = true;
                continue;
            }
            QString err;
            const QByteArray data = readEmbeddedNodeAll(node, &err, token, limits.maxReadBytes);
            if (!err.isEmpty()) {
                node.warnings.append(err);
                continue;
            }
            node.sha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(data.constData()), static_cast<size_t>(data.size())));
            hashBudget -= static_cast<uint64_t>(data.size());
        }
        // Count filesystems and nested images.
        for (const EmbeddedNode &node : result.nodes) {
            if (node.kind == EmbeddedNodeKind::Filesystem)
                ++result.filesystemCount;
            if (node.formatId.startsWith(QStringLiteral("filesystem.")) || node.formatId.startsWith(QStringLiteral("archive.")))
                ++result.nestedImageCount;
        }
        result.ok = true;
        result.summary = QCoreApplication::translate("EmbeddedFormats",
                                                     "Embedded analysis: %1 (%2); %3 node(s), %4 file(s), %5 filesystem(s), %6 decompressed bytes; %7 warning(s)%8.")
                             .arg(result.formatLabel, result.evidence)
                             .arg(result.nodes.size())
                             .arg(result.fileCount)
                             .arg(result.filesystemCount)
                             .arg(result.bytesDecompressed)
                             .arg(result.warnings.size())
                             .arg(result.truncated ? QCoreApplication::translate("EmbeddedFormats", "; bounded/truncated") : QString());
        if (progress)
            progress(1, 1);
        return result;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = QCoreApplication::translate("EmbeddedFormats", "Embedded analysis failed: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
}

} // namespace fs
