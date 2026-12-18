#include "formats/EmbeddedInternal.h"

#include "core/Hash.h"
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
    if (viewSize < 40 || !source.inRange(viewOffset, 40)) {
        out.error = trEmbedded("FDT view is shorter than its header.");
        return out;
    }
    const Bytes h = source.read(viewOffset, 40);
    if (readBe32(h.data()) != 0xd00dfeedu) {
        out.error = trEmbedded("FDT magic mismatch.");
        return out;
    }
    const uint32_t totalsize = readBe32(h.data() + 4);
    const uint32_t offStruct = readBe32(h.data() + 8);
    const uint32_t offStrings = readBe32(h.data() + 12);
    const uint32_t version = readBe32(h.data() + 20);
    const uint32_t sizeStrings = readBe32(h.data() + 32);
    const uint32_t sizeStruct = readBe32(h.data() + 36);
    if (totalsize < 40 || totalsize > viewSize || totalsize > limits.maxMetadataBytes * 8 ||
        uint64_t(offStruct) + sizeStruct > totalsize || uint64_t(offStrings) + sizeStrings > totalsize) {
        out.error = trEmbedded("FDT header bounds are inconsistent.");
        return out;
    }
    out.totalsize = totalsize;
    FdtNode root;
    root.parent = -1;
    out.nodes.push_back(root);
    int current = 0;
    QStringList paths;
    paths.append(QString());
    uint32_t pos = offStruct;
    const uint64_t structEnd = uint64_t(offStruct) + sizeStruct;
    int tokens = 0;
    int propCount = 0;
    bool ended = false;
    auto fail = [&](const QString &msg) {
        out.ok = false;
        out.error = msg;
        return out;
    };
    while (pos + 4 <= structEnd && tokens++ < 50000) {
        token.throwIfCancelled();
        const Bytes tb = source.read(viewOffset + pos, 4);
        if (tb.size() < 4)
            return fail(trEmbedded("Truncated FDT token."));
        const uint32_t t = readBe32(tb.data());
        pos += 4;
        if (t == 1) { // BEGIN_NODE
            if (out.nodes.size() >= limits.maxNodes) {
                out.truncated = true;
                break;
            }
            const uint32_t maxName = static_cast<uint32_t>(std::min<uint64_t>(structEnd - pos, 256));
            const Bytes nb = source.read(viewOffset + pos, maxName);
            int nul = -1;
            for (size_t i = 0; i < nb.size(); ++i) {
                if (nb[i] == 0) {
                    nul = static_cast<int>(i);
                    break;
                }
            }
            if (nul < 0)
                return fail(trEmbedded("FDT node name is not NUL-terminated within its bound."));
            const QString name = QString::fromLatin1(reinterpret_cast<const char *>(nb.data()), nul).left(160);
            const int parent = current;
            const int idx = static_cast<int>(out.nodes.size());
            FdtNode node;
            node.name = name;
            node.parent = parent;
            const QString parentPath = paths.value(parent);
            node.path = parentPath.isEmpty() ? name : parentPath + QLatin1Char('/') + name;
            out.nodes.push_back(node);
            out.nodes[parent].children.append(idx);
            current = idx;
            paths.append(node.path);
            pos = static_cast<uint32_t>((uint64_t(pos) + static_cast<uint64_t>(nul) + 1 + 3) & ~3ULL);
            if (pos > structEnd)
                return fail(trEmbedded("FDT node name padding exceeds structure block."));
        } else if (t == 2) { // END_NODE
            if (paths.size() <= 1)
                return fail(trEmbedded("FDT END_NODE underflow."));
            paths.removeLast();
            current = out.nodes[current].parent;
            if (current < 0)
                return fail(trEmbedded("FDT END_NODE underflow."));
        } else if (t == 3) { // PROP
            if (pos + 8 > structEnd)
                return fail(trEmbedded("Truncated FDT property header."));
            const Bytes ph = source.read(viewOffset + pos, 8);
            const uint32_t plen = readBe32(ph.data());
            const uint32_t nameOff = readBe32(ph.data() + 4);
            pos += 8;
            if (plen > totalsize || uint64_t(pos) + ((uint64_t(plen) + 3) & ~3ULL) > structEnd)
                return fail(trEmbedded("FDT property length exceeds structure block."));
            if (nameOff >= sizeStrings)
                return fail(trEmbedded("FDT property name offset exceeds strings block."));
            const uint32_t nameRead = std::min<uint32_t>(sizeStrings - nameOff, 128);
            const Bytes nb = source.read(viewOffset + offStrings + nameOff, nameRead);
            int nul = -1;
            for (size_t i = 0; i < nb.size(); ++i) {
                if (nb[i] == 0) {
                    nul = static_cast<int>(i);
                    break;
                }
            }
            if (nul <= 0)
                return fail(trEmbedded("FDT property name is invalid."));
            const QString propName = QString::fromLatin1(reinterpret_cast<const char *>(nb.data()), nul);
            FdtProperty prop;
            prop.name = propName;
            prop.length = plen;
            prop.valueOffset = viewOffset + pos;
            const uint32_t summarizeLen = std::min<uint32_t>(plen, 128);
            if (summarizeLen > 0)
                prop.valueSummary = summarizeFdtValue(source.read(viewOffset + pos, summarizeLen));
            else
                prop.valueSummary = QString();
            if (!out.nodes.isEmpty())
                out.nodes[current].props.append(prop);
            ++propCount;
            pos = static_cast<uint32_t>((uint64_t(pos) + plen + 3) & ~3ULL);
            if (pos > structEnd)
                return fail(trEmbedded("FDT property padding exceeds structure block."));
        } else if (t == 4) { // NOP
            continue;
        } else if (t == 9) { // END
            ended = true;
            break;
        } else {
            return fail(trEmbedded("Unknown FDT structure token %1.").arg(t));
        }
    }
    if (!ended && !out.truncated)
        return fail(trEmbedded("FDT structure ended without END token."));
    if (out.nodes.isEmpty())
        return fail(trEmbedded("FDT contains no root node."));
    // Detect FIT via /images/<child>/type property.
    for (const FdtNode &n : out.nodes) {
        if (n.parent < 0 || n.name != QStringLiteral("images"))
            continue;
        for (int ci : n.children) {
            if (fitProp(out.nodes[ci], QStringLiteral("type")).has_value()) {
                out.fit = true;
                break;
            }
        }
        if (out.fit)
            break;
    }
    out.ok = true;
    (void)version;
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
    if (hit.format == EmbeddedFormat::Ubi || hit.format == EmbeddedFormat::Ubifs)
        return handleTrailing(parseUbi(ctx, view, parent, depth, hit));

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
            if (!parseEmbeddedView(ctx, part, partNode, depth + 1)) {
                // Parsed view already creates raw fallback under partNode; okay.
            }
        }
    }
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
    EmbeddedNode &node = ctx.result->nodes[static_cast<size_t>(idx)];
    for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
        node.attributes.insert(it.key(), it.value());
    const bool dataCrcOk = probe.details.value(QStringLiteral("dataCrcValid"), true).toBool();
    if (!dataCrcOk) {
        node.warnings.append(trEmbedded("uImage payload CRC-32 mismatch; data is retained as malformed/untrusted evidence."));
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
                    node.warnings.append(trEmbedded("uImage multi-file size table entry %1 exceeds bounded payload; remaining images were not parsed.").arg(i));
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
        node.warnings.append(trEmbedded("uImage multi-file table is invalid or empty; scanning payload for nested structures instead."));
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
            node.warnings.append(trEmbedded("uImage header compression id %1 conflicts with payload format %2; nested payload was parsed structurally as uncompressed data.")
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
        node.warnings.append(trEmbedded("uImage compression id %1 (%2) is not supported by linked decoders; payload retained as raw evidence.")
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
        node.warnings.append(trEmbedded("uImage payload could not be read within bounds."));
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
        node.warnings.append(trEmbedded("uImage payload decompression failed: %1").arg(err));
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

bool parseUbi(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe)
{
    if (probe.format == EmbeddedFormat::Ubifs) {
        const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Filesystem, trEmbedded("UBIFS node"), QStringLiteral("ubifs"),
                                       probe.id, probe.evidence, view.provenance, view, 0, std::min<uint64_t>(view.source->size(), probe.length > 0 ? probe.length : view.source->size()));
        if (idx >= 0) {
            EmbeddedNode &n = ctx.result->nodes[static_cast<size_t>(idx)];
            for (auto it = probe.details.constBegin(); it != probe.details.constEnd(); ++it)
                n.attributes.insert(it.key(), it.value());
            n.warnings.append(trEmbedded("UBIFS semantic directory/file extraction is not implemented; header/node metadata is reported as bounded structural evidence."));
        }
        ctx.warn(trEmbedded("UBIFS structure at %1 recognized, but full UBIFS extraction is not supported; no file contents are decoded.")
                     .arg(formatOffset(originalOffsetFor(view, 0))));
        return true;
    }
    // UBI container: determine PEB size by trying common candidates and validating EC headers at multiples.
    const uint64_t size = view.source->size();
    const uint64_t candidatesPeb[] = {128ULL * 1024, 256ULL * 1024, 512ULL * 1024, 1024ULL * 1024, 2048ULL * 1024, 4096ULL * 1024};
    uint64_t pebSize = 0;
    int bestCount = 0;
    for (uint64_t cand : candidatesPeb) {
        if (cand > size)
            continue;
        int validCount = 0;
        for (uint64_t off = 0; off + 64 <= size && validCount < 16; off += cand) {
            ProbeHit h = probeFormatAt(*view.source, off, *ctx.limits, *ctx.token, false);
            if (h.valid && h.format == EmbeddedFormat::Ubi)
                ++validCount;
            else
                break;
        }
        if (validCount > bestCount) {
            bestCount = validCount;
            pebSize = cand;
        }
    }
    if (pebSize == 0) {
        // Single EC header: search for next UBI# structurally to infer PEB size.
        for (uint64_t off = 512; off < std::min<uint64_t>(size, 8ULL * 1024 * 1024); off += 512) {
            if (!view.source->inRange(off, 4))
                break;
            const Bytes m = view.source->read(off, 4);
            if (std::memcmp(m.data(), "UBI#", 4) == 0) {
                ProbeHit next = probeFormatAt(*view.source, off, *ctx.limits, *ctx.token, false);
                if (next.valid && next.format == EmbeddedFormat::Ubi) {
                    pebSize = off;
                    break;
                }
            }
        }
    }
    const int idx = addContentNode(ctx, parent, EmbeddedNodeKind::Container, trEmbedded("UBI container"), QStringLiteral("ubi"),
                                   probe.id, probe.evidence, view.provenance, view, 0, size);
    if (idx < 0)
        return false;

    ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("pebSize"), pebSize == 0 ? QStringLiteral("unknown") : QString::number(pebSize));
    ctx.result->nodes[static_cast<size_t>(idx)].attributes.insert(QStringLiteral("pebCount"), pebSize == 0 ? 0 : static_cast<int>(size / pebSize));
    if (pebSize == 0) {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("UBI eraseblock size could not be derived safely from bounded headers."));
        return true;
    }
    struct VolumeInfo {
        int volId = -1;
        QString name;
        uint8_t type = 0;
        uint64_t reservedPebs = 0;
        uint64_t dataPad = 0;
        QVector<uint64_t> lebOffsets;
        QVector<uint64_t> lebDataSizes;
    };
    QHash<int, VolumeInfo> volumes;
    QVector<QPair<uint64_t, QVector<VolumeInfo>>> layoutVolumes;
    for (uint64_t peb = 0; peb + pebSize <= size; peb += pebSize) {
        if (!ctx.checkCancelAndBudget(trEmbedded("scanning UBI PEB")))
            break;
        const ProbeHit ec = probeFormatAt(*view.source, peb, *ctx.limits, *ctx.token, false);
        if (!ec.valid || ec.format != EmbeddedFormat::Ubi)
            continue;
        const uint32_t vidOff = loadU32(view.source->read(peb, 64).data() + 16, Endian::Little);
        const uint32_t dataOff = loadU32(view.source->read(peb, 64).data() + 20, Endian::Little);
        if (vidOff < 64 || dataOff <= vidOff || dataOff >= pebSize || !view.source->inRange(peb + vidOff, 64))
            continue;
        const Bytes vid = view.source->read(peb + vidOff, 64);
        if (std::memcmp(vid.data(), "UBI!", 4) != 0 || vid[4] != 1)
            continue;
        const uint8_t volType = vid[5];
        const uint32_t volId = loadU32(vid.data() + 8, Endian::Little);
        const uint32_t lnum = loadU32(vid.data() + 12, Endian::Little);
        const uint32_t dataSize = loadU32(vid.data() + 20, Endian::Little);
        const uint32_t storedCrc = loadU32(vid.data() + 60, Endian::Little);
        const uint32_t actualCrc = static_cast<uint32_t>(crc32(0L, vid.data(), 60) & 0xFFFFFFFFu);
        if (storedCrc != actualCrc || dataOff + dataSize > pebSize)
            continue;
        if (volId == 0x7FFFFFFFu) { // layout volume
            const uint64_t dataAbs = peb + dataOff;
            if (!view.source->inRange(dataAbs, dataSize) || dataSize < 172)
                continue;
            QVector<VolumeInfo> records;
            for (uint32_t ro = 0; ro + 172 <= dataSize && records.size() < 128; ro += 172) {
                const Bytes rec = view.source->read(dataAbs + ro, 172);
                const uint32_t rcrc = loadU32(rec.data() + 168, Endian::Little);
                const uint32_t rActual = static_cast<uint32_t>(crc32(0L, rec.data(), 168) & 0xFFFFFFFFu);
                if (rcrc != rActual)
                    continue;
                const uint32_t nameLen = loadU16(rec.data() + 14, Endian::Little);
                if (nameLen == 0 || nameLen > 127)
                    continue;
                VolumeInfo v;
                v.reservedPebs = loadU32(rec.data(), Endian::Little);
                v.dataPad = loadU32(rec.data() + 8, Endian::Little);
                v.type = rec[12];
                v.name = QString::fromUtf8(reinterpret_cast<const char *>(rec.data() + 16), static_cast<qsizetype>(nameLen)).left(127);
                const int rid = static_cast<int>(records.size());
                (void)rid;
                v.volId = -1; // assigned after layout order
                records.append(v);
            }
            // Volume IDs are record indices.
            for (int vi = 0; vi < records.size(); ++vi)
                records[vi].volId = vi;
            if (!records.isEmpty())
                layoutVolumes.append({peb, records});
            continue;
        }
        VolumeInfo &v = volumes[static_cast<int>(volId)];
        v.volId = static_cast<int>(volId);
        v.type = volType;
        if (v.lebOffsets.size() < 1024) {
            while (v.lebOffsets.size() <= static_cast<int>(lnum) && v.lebOffsets.size() < 1024) {
                v.lebOffsets.append(kInvalidOffset);
                v.lebDataSizes.append(0);
            }
            if (lnum < v.lebOffsets.size()) {
                v.lebOffsets[static_cast<int>(lnum)] = peb + dataOff;
                v.lebDataSizes[static_cast<int>(lnum)] = dataSize;
            }
        }
    }
    if (!layoutVolumes.isEmpty()) {
        const auto &records = layoutVolumes.first().second;
        for (const VolumeInfo &rec : records) {
            const int vid = rec.volId;
            auto it = volumes.find(vid);
            VolumeInfo merged = rec;
            if (it != volumes.end()) {
                merged.lebOffsets = it->lebOffsets;
                merged.lebDataSizes = it->lebDataSizes;
            }
            if (merged.name.isEmpty())
                merged.name = trEmbedded("UBI volume %1").arg(vid);
            const int vnode = ctx.addNode(idx, EmbeddedNodeKind::Filesystem, merged.name, QStringLiteral("volume%1").arg(vid),
                                          QStringLiteral("flash.ubi-volume"), trEmbedded("UBI volume record (id %1)").arg(vid),
                                          trEmbedded("UBI volume table record at PEB %1").arg(layoutVolumes.first().first / pebSize),
                                          layoutVolumes.first().first, merged.lebOffsets.size() * pebSize);
            if (vnode < 0)
                continue;
            EmbeddedNode &vn = ctx.result->nodes[static_cast<size_t>(vnode)];
            vn.attributes.insert(QStringLiteral("volumeId"), vid);
            vn.attributes.insert(QStringLiteral("reservedPebs"), static_cast<double>(merged.reservedPebs));
            vn.attributes.insert(QStringLiteral("dataPad"), static_cast<double>(merged.dataPad));
            vn.attributes.insert(QStringLiteral("volumeType"), merged.type == 3 ? QStringLiteral("static") : (merged.type == 2 ? QStringLiteral("dynamic") : QString::number(merged.type)));
            vn.attributes.insert(QStringLiteral("lebCount"), merged.lebOffsets.size());
            if (vid == 0x7FFFFFFF || rec.volId == 0x7FFFFFFF)
                continue;
            // If the volume's first LEB begins with a recognized nested structure (e.g. UBIFS), record it.
            if (!merged.lebOffsets.isEmpty() && merged.lebOffsets.front() != kInvalidOffset && merged.lebDataSizes.front() >= 24) {
                const uint64_t doff = merged.lebOffsets.front();
                ProbeHit inner = probeFormatAt(*view.source, doff, *ctx.limits, *ctx.token, false);
                if (inner.valid) {
                    const SourceView lv = sliceView(view, doff, merged.lebDataSizes.front(), trEmbedded("UBI volume %1 first LEB").arg(vid));
                    if (!parseEmbeddedView(ctx, lv, vnode, depth + 1)) {
                        // raw fallback already created
                    }
                } else {
                    vn.warnings.append(trEmbedded("UBI volume content is not decoded; UBI/UBIFS reconstruction and file extraction are not implemented for this volume."));
                    ctx.warn(trEmbedded("UBI volume '%1' (id %2) detected; full volume/UBIFS file extraction is not implemented.").arg(merged.name).arg(vid));
                }
            }
        }
    } else {
        ctx.result->nodes[static_cast<size_t>(idx)].warnings.append(trEmbedded("No valid UBI layout volume records were found; volume names/table are unavailable."));
    }
    for (const VolumeInfo &v : volumes) {
        if (layoutVolumes.isEmpty() || v.volId == 0x7FFFFFFF)
            continue;
        if (v.name.isEmpty()) {
            const int vnode = ctx.addNode(idx, EmbeddedNodeKind::Filesystem, trEmbedded("UBI volume %1").arg(v.volId),
                                          QStringLiteral("volume%1").arg(v.volId), QStringLiteral("flash.ubi-volume"),
                                          trEmbedded("UBI volume data without layout record"), trEmbedded("UBI VID headers"), 0,
                                          v.lebOffsets.size() * pebSize);
            if (vnode >= 0)
                ctx.result->nodes[static_cast<size_t>(vnode)].warnings.append(trEmbedded("UBI layout volume name is unavailable; extraction is not implemented."));
        }
    }
    (void)depth;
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
                if (looksTrx || looksUImage || looksFdt || looksCpio || looksSquash) {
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
