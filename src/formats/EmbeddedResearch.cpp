#include "formats/EmbeddedResearch.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QJsonArray>
#include <QJsonValue>
#include <QSet>

#include <algorithm>
#include <limits>
#include <memory>

namespace fs {
namespace {

QString trEr(const char *text)
{
    return QCoreApplication::translate("EmbeddedResearch", text);
}

QString hexOffset(uint64_t value)
{
    return value == kInvalidOffset ? QString() : QStringLiteral("0x%1").arg(value, 0, 16);
}

QString hexValue(uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 16, 16, QLatin1Char('0'));
}

QString formatLabelForKey(const QString &key)
{
    for (int i = static_cast<int>(EmbeddedFormat::Unknown); i <= static_cast<int>(EmbeddedFormat::EncryptedOrOpaque); ++i) {
        const auto f = static_cast<EmbeddedFormat>(i);
        if (embeddedFormatKey(f) == key)
            return embeddedFormatLabel(f);
    }
    return key;
}

DeviceTreeLimits dtLimitsFrom(const EmbeddedLimits &limits, uint64_t maxSemanticPayload)
{
    DeviceTreeLimits out;
    out.maxNodes = std::max(1, limits.maxNodes);
    out.maxDepth = std::max(1, limits.maxDepth);
    out.maxProperties = std::max(1024, limits.maxNodes * 4);
    out.maxTokens = std::max(8192, limits.maxNodes * 12);
    out.maxReservations = 1024;
    out.maxPropertyBytes = static_cast<int>(std::min<uint64_t>(limits.maxSingleDecompressedBytes > 0 ? limits.maxSingleDecompressedBytes : 16ULL * 1024 * 1024,
                                                               16ULL * 1024 * 1024));
    out.maxMetadataBytes = std::min<uint64_t>(limits.maxMetadataBytes, 64ULL * 1024 * 1024);
    out.maxBlobBytes = std::max<uint64_t>(4096, std::min<uint64_t>(maxSemanticPayload, 64ULL * 1024 * 1024));
    out.maxTopologyNodes = std::min(out.maxNodes, 8192);
    return out;
}

QString ghidraLanguageHint(const ExecutableInfo &info)
{
    const QString arch = info.archKey.toLower();
    const QString endian = info.endianness.toLower() == QStringLiteral("big") ? QStringLiteral("BE") : QStringLiteral("LE");
    if (arch == QStringLiteral("x86"))
        return QStringLiteral("x86:LE:32:default");
    if (arch == QStringLiteral("x64") || arch == QStringLiteral("x86_64") || arch == QStringLiteral("x86-64"))
        return QStringLiteral("x86:LE:64:default");
    if (arch == QStringLiteral("arm"))
        return QStringLiteral("ARM:%1:32:default").arg(endian);
    if (arch == QStringLiteral("thumb"))
        return QStringLiteral("ARM:%1:32:v7").arg(endian);
    if (arch == QStringLiteral("arm64") || arch == QStringLiteral("aarch64"))
        return QStringLiteral("AARCH64:%1:64:v8A").arg(endian);
    if (arch == QStringLiteral("mips")) {
        if (info.bits == 64)
            return QStringLiteral("MIPS:%1:64:default").arg(endian);
        return QStringLiteral("MIPS:%1:32:default").arg(endian);
    }
    if (arch == QStringLiteral("riscv32"))
        return QStringLiteral("RISCV:LE:32:RV32G");
    if (arch == QStringLiteral("riscv64") || arch == QStringLiteral("riscv"))
        return QStringLiteral("RISCV:LE:64:RV64G");
    if (arch == QStringLiteral("ppc") || arch == QStringLiteral("powerpc"))
        return QStringLiteral("PowerPC:%1:32:default").arg(endian);
    if (arch == QStringLiteral("ppc64") || arch == QStringLiteral("powerpc64"))
        return QStringLiteral("PowerPC:%1:64:default").arg(endian);
    return {};
}

QString ghidraCompilerHint(const QString &compilerComment)
{
    const QString lower = compilerComment.toLower();
    if (lower.contains(QStringLiteral("clang")))
        return QStringLiteral("clang");
    if (lower.contains(QStringLiteral("gcc")) || lower.contains(QStringLiteral("gnu c")))
        return QStringLiteral("gcc");
    if (lower.contains(QStringLiteral("rustc")))
        return QStringLiteral("rustc");
    if (lower.contains(QStringLiteral("msvc")) || lower.contains(QStringLiteral("microsoft")))
        return QStringLiteral("windows");
    return {};
}

QString abiLabel(uint8_t osAbi)
{
    switch (osAbi) {
    case 0: return QStringLiteral("System V");
    case 1: return QStringLiteral("HP-UX");
    case 2: return QStringLiteral("NetBSD");
    case 3: return QStringLiteral("Linux");
    case 6: return QStringLiteral("Solaris");
    case 7: return QStringLiteral("AIX");
    case 8: return QStringLiteral("IRIX");
    case 9: return QStringLiteral("FreeBSD");
    case 10: return QStringLiteral("Tru64");
    case 12: return QStringLiteral("OpenBSD");
    case 64: return QStringLiteral("ARM EABI");
    case 97: return QStringLiteral("ARM");
    case 255: return QStringLiteral("Standalone");
    default: return QStringLiteral("ELF OS/ABI %1").arg(osAbi);
    }
}

bool addWarningLimited(QStringList &list, int max, const QString &message)
{
    if (list.size() >= max || message.isEmpty())
        return false;
    list.append(message.left(1000));
    return true;
}

QByteArray readNodeAllBounded(const EmbeddedNode &node, uint64_t maxBytes, QString *error, const CancellationToken &token)
{
    return readEmbeddedNodeAll(node, error, token, maxBytes);
}

struct PayloadView {
    bool available = false;
    bool usedOriginal = false;
    bool derived = false;
    bool copied = false;
    const ByteSource *source = nullptr;
    uint64_t offset = 0;
    uint64_t availableBytes = 0;
    QByteArray copy;
    std::shared_ptr<VectorByteSource> owner;
    QString error;
};

PayloadView payloadForNode(const EmbeddedNode &node, std::shared_ptr<const ByteSource> original, uint64_t maxBytes,
                           const CancellationToken &token)
{
    PayloadView view;
    if (!node.content) {
        view.error = trEr("Embedded node has no readable content.");
        return view;
    }
    if (node.size == 0) {
        view.error = trEr("Embedded node is empty.");
        return view;
    }
    // Direct physical slices are parsed through the original immutable byte source without
    // copying the whole node into memory. Structural parsers (MBR/GPT, IFD, CBFS) validate
    // their own bounded header tables and do not require loading the entire image.
    if (!node.derived && node.directSourceMapping && node.originalOffset != kInvalidOffset && original &&
        original->inRange(node.originalOffset, node.size)) {
        view.available = true;
        view.usedOriginal = true;
        view.derived = false;
        view.source = original.get();
        view.offset = node.originalOffset;
        view.availableBytes = node.size;
        return view;
    }
    if (node.size > maxBytes) {
        view.error = trEr("Embedded node size %1 exceeds the semantic parse bound %2.").arg(node.size).arg(maxBytes);
        return view;
    }
    QString err;
    view.copy = readNodeAllBounded(node, maxBytes, &err, token);
    if (!err.isEmpty()) {
        view.error = err;
        return view;
    }
    view.owner = std::make_shared<VectorByteSource>(view.copy, QStringLiteral("embedded-node-%1").arg(node.index).toStdString());
    view.available = true;
    view.usedOriginal = false;
    view.derived = node.derived;
    view.copied = true;
    view.source = view.owner.get();
    view.offset = 0;
    view.availableBytes = static_cast<uint64_t>(view.copy.size());
    return view;
}

QJsonObject executableRecordToJson(const ExecutableResearchRecord &rec)
{
    const ExecutableInfo &e = rec.info;
    QJsonObject o;
    o.insert(QStringLiteral("index"), rec.index);
    o.insert(QStringLiteral("artifactIndex"), rec.artifactIndex);
    o.insert(QStringLiteral("artifactId"), rec.artifactId);
    o.insert(QStringLiteral("path"), rec.path);
    o.insert(QStringLiteral("provenance"), rec.provenance);
    o.insert(QStringLiteral("sha256"), rec.sha256);
    o.insert(QStringLiteral("derived"), rec.derived);
    o.insert(QStringLiteral("valid"), e.valid);
    o.insert(QStringLiteral("format"), e.format);
    o.insert(QStringLiteral("formatKey"), e.formatKey);
    o.insert(QStringLiteral("arch"), e.arch);
    o.insert(QStringLiteral("archKey"), rec.archKey);
    o.insert(QStringLiteral("architectureConfirmed"), rec.architectureConfirmed);
    o.insert(QStringLiteral("architectureEvidence"), QJsonArray::fromStringList(rec.architectureEvidence));
    o.insert(QStringLiteral("endianness"), e.endianness);
    o.insert(QStringLiteral("bits"), e.bits);
    o.insert(QStringLiteral("entryPoint"), hexValue(e.entryPoint));
    if (e.entryPointOffset != kInvalidOffset)
        o.insert(QStringLiteral("entryPointFileOffset"), hexOffset(e.entryPointOffset));
    if (e.hasImageBase)
        o.insert(QStringLiteral("imageBase"), hexValue(e.imageBase));
    o.insert(QStringLiteral("subsystem"), e.subsystem);
    o.insert(QStringLiteral("machine"), QStringLiteral("0x%1").arg(e.machine, 4, 16, QLatin1Char('0')));
    o.insert(QStringLiteral("ghidraLanguageHint"), rec.ghidraLanguageHint);
    o.insert(QStringLiteral("ghidraCompilerHint"), rec.ghidraCompilerHint);
    o.insert(QStringLiteral("ghidraHintPolicy"),
             trEr("Language/compiler values are advisory hints only; the Ghidra import workflow remains authoritative and never executes the input outside the bounded analyzer."));
    o.insert(QStringLiteral("abiLabel"), rec.abiLabel);
    o.insert(QStringLiteral("abiDeclared"), rec.abiDeclared);
    o.insert(QStringLiteral("abiVersion"), static_cast<int>(rec.abiVersion));
    o.insert(QStringLiteral("compilerComment"), rec.compilerComment);
    o.insert(QStringLiteral("buildId"), rec.buildId);
    o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(rec.needed));
    o.insert(QStringLiteral("parseStatus"), e.parseStatus);
    o.insert(QStringLiteral("recognizedMagic"), e.recognizedMagic);
    o.insert(QStringLiteral("truncated"), e.truncated);
    QJsonArray segs;
    const size_t maxSegs = std::min<size_t>(e.segments.size(), 1024);
    for (size_t i = 0; i < maxSegs; ++i) {
        const ExecutableSegment &s = e.segments[static_cast<size_t>(i)];
        segs.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("0x%1").arg(s.type, 0, 16)},
                                {QStringLiteral("flags"), QStringLiteral("0x%1").arg(s.flags, 0, 16)},
                                {QStringLiteral("offset"), hexValue(s.offset)},
                                {QStringLiteral("virtualAddress"), hexValue(s.virtualAddress)},
                                {QStringLiteral("fileSize"), static_cast<double>(s.fileSize)},
                                {QStringLiteral("memorySize"), static_cast<double>(s.memorySize)},
                                {QStringLiteral("alignment"), static_cast<double>(s.alignment)},
                                {QStringLiteral("readable"), s.readable},
                                {QStringLiteral("writable"), s.writable},
                                {QStringLiteral("executable"), s.executable}});
    }
    o.insert(QStringLiteral("segments"), segs);
    QJsonArray secs;
    const size_t maxSecs = std::min<size_t>(e.sections.size(), 4096);
    for (size_t i = 0; i < maxSecs; ++i) {
        const ExecutableSection &s = e.sections[static_cast<size_t>(i)];
        secs.append(QJsonObject{{QStringLiteral("name"), s.name},
                                {QStringLiteral("virtualAddress"), hexValue(s.virtualAddress)},
                                {QStringLiteral("virtualSize"), static_cast<double>(s.virtualSize)},
                                {QStringLiteral("rawOffset"), hexValue(s.rawOffset)},
                                {QStringLiteral("rawSize"), static_cast<double>(s.rawSize)},
                                {QStringLiteral("characteristics"), QStringLiteral("0x%1").arg(s.characteristics, 0, 16)},
                                {QStringLiteral("characteristicsText"), s.characteristicsText},
                                {QStringLiteral("executable"), s.executable},
                                {QStringLiteral("readable"), s.readable},
                                {QStringLiteral("writable"), s.writable}});
    }
    o.insert(QStringLiteral("sections"), secs);
    o.insert(QStringLiteral("importCount"), static_cast<double>(e.imports.size()));
    o.insert(QStringLiteral("exportCount"), static_cast<double>(e.exports.size()));
    o.insert(QStringLiteral("imports"), static_cast<double>(e.imports.size()));
    QJsonArray imports;
    const size_t maxImports = std::min<size_t>(e.imports.size(), 256);
    for (size_t i = 0; i < maxImports; ++i) {
        const ExecutableImport &im = e.imports[i];
        imports.append(QJsonObject{{QStringLiteral("library"), im.library},
                                   {QStringLiteral("name"), im.name},
                                   {QStringLiteral("ordinal"), static_cast<double>(im.ordinal)},
                                   {QStringLiteral("byOrdinal"), im.byOrdinal},
                                   {QStringLiteral("addressRva"), hexValue(im.addressRva)}});
    }
    o.insert(QStringLiteral("importedSymbols"), imports);
    QJsonArray exports;
    const size_t maxExports = std::min<size_t>(e.exports.size(), 256);
    for (size_t i = 0; i < maxExports; ++i) {
        const ExecutableExport &ex = e.exports[i];
        exports.append(QJsonObject{{QStringLiteral("name"), ex.name},
                                   {QStringLiteral("ordinal"), static_cast<double>(ex.ordinal)},
                                   {QStringLiteral("rva"), hexValue(ex.rva)},
                                   {QStringLiteral("forwarder"), ex.forwarder},
                                   {QStringLiteral("forwarderTarget"), ex.forwarderTarget}});
    }
    o.insert(QStringLiteral("exportedSymbols"), exports);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(rec.warnings));
    o.insert(QStringLiteral("limitations"),
             trEr("Executable metadata is inspected statically without executing or loading the image. Architecture/ABI interpretation is structural evidence only."));
    return o;
}

QString bootArtifactKindFor(const EmbeddedNode &node)
{
    switch (node.kind) {
    case EmbeddedNodeKind::Container: return QStringLiteral("container");
    case EmbeddedNodeKind::Kernel: return QStringLiteral("kernel");
    case EmbeddedNodeKind::Partition: return QStringLiteral("partition");
    case EmbeddedNodeKind::Filesystem: return QStringLiteral("filesystem");
    case EmbeddedNodeKind::FilesystemImage: return QStringLiteral("filesystem-image");
    case EmbeddedNodeKind::File: return node.executable ? QStringLiteral("executable") : QStringLiteral("file");
    case EmbeddedNodeKind::Image: return QStringLiteral("image");
    default: return embeddedNodeKindKey(node.kind);
    }
}

bool shouldCreateArtifactBootComponent(const ArtifactRecord &a, int index)
{
    if (index == 0)
        return true;
    if (a.executable)
        return true;
    const QString &k = a.kind;
    return k == QStringLiteral("partition") || k == QStringLiteral("container") || k == QStringLiteral("kernel") ||
           k == QStringLiteral("filesystem") || k == QStringLiteral("filesystem-image") ||
           a.formatKey.startsWith(QStringLiteral("container.")) || a.formatKey == QStringLiteral("firmware.fdt") ||
           a.formatKey.startsWith(QStringLiteral("flash.")) || a.formatKey.startsWith(QStringLiteral("partition."));
}

} // namespace

EmbeddedResearchResult analyzeEmbeddedResearch(std::shared_ptr<const ByteSource> source,
                                               const EmbeddedResearchOptions &options,
                                               const CancellationToken &token, const ProgressFn &progress)
{
    EmbeddedResearchResult out;
    if (!source) {
        out.error = trEr("No firmware byte source was supplied.");
        return out;
    }
    out.limitations << trEr("All observations are static and read-only; boot relationships show declared or structurally observed links, not proof of runtime boot behavior.");
    out.limitations << trEr("Derived/decompressed byte streams never replace original physical provenance; artifact entries record whether bytes are derived.");
    out.limitations << trEr("Unsupported, truncated and malformed structures are retained with explicit flags and warnings rather than guessed.");
    out.imageName = QString::fromStdString(source->name());
    out.imageSha256 = sha256Hex(*source, token);

    out.probeOptions = options.probe;
    out.embedded = analyzeEmbeddedImage(source, out.probeOptions, token, progress);
    if (!out.embedded.ok) {
        out.error = out.embedded.error.isEmpty() ? trEr("Embedded image analysis failed.") : out.embedded.error;
        return out;
    }
    out.formatKey = out.embedded.formatKey;
    out.formatLabel = out.embedded.formatLabel;
    out.summary = out.embedded.summary;
    out.truncated = out.embedded.truncated;
    out.supportMatrix = embeddedResearchSupportMatrix();

    for (const QString &w : out.embedded.warnings)
        addWarningLimited(out.warnings, 1024, w);

    const uint64_t semanticBound = std::max<uint64_t>(4096, std::min<uint64_t>(options.maxSemanticPayloadBytes,
                                                                               options.probe.limits.maxReadBytes > 0 ? options.probe.limits.maxReadBytes : options.maxSemanticPayloadBytes));
    const EmbeddedLimits &limits = options.probe.limits;

    // ------------------------------------------------------------------
    // Unified artifact records + bounded hashes
    // ------------------------------------------------------------------
    QVector<int> artifactForNode(out.embedded.nodes.size(), -1);
    QHash<QString, int> artifactByNodeId;
    QSet<int> skipSemanticRoot;
    for (const EmbeddedNode &candidate : out.embedded.nodes) {
        if (candidate.id != QStringLiteral("root"))
            continue;
        for (const EmbeddedNode &child : out.embedded.nodes) {
            if (child.parent == candidate.index && !child.formatId.isEmpty() && child.formatId == candidate.formatId) {
                skipSemanticRoot.insert(candidate.index);
                break;
            }
        }
    }
    const uint64_t hashBudget = std::min<uint64_t>(options.maxHashBytes, limits.maxHashBytes);
    uint64_t hashUsed = 0;
    int hashedArtifacts = 0;
    int addedArtifacts = 0;
    for (const EmbeddedNode &node : out.embedded.nodes) {
        token.throwIfCancelled();
        if (addedArtifacts >= options.maxArtifacts) {
            out.truncated = true;
            addWarningLimited(out.warnings, 1024, trEr("Unified artifact bound (%1) reached; remaining embedded nodes were not copied to the research artifact list.").arg(options.maxArtifacts));
            break;
        }
        ArtifactRecord a;
        a.index = addedArtifacts;
        a.embeddedNodeIndex = node.index;
        a.id = node.id.isEmpty() ? QStringLiteral("node:%1").arg(node.index) : node.id;
        if (node.parent >= 0 && node.parent < out.embedded.nodes.size())
            a.parentId = out.embedded.nodes[static_cast<size_t>(node.parent)].id;
        a.kind = bootArtifactKindFor(node);
        a.name = node.name;
        a.path = node.path;
        a.formatKey = node.formatId;
        a.formatLabel = formatLabelForKey(node.formatId);
        a.physicalOffset = (!node.derived && node.directSourceMapping && node.originalOffset != kInvalidOffset)
                               ? node.originalOffset
                               : kInvalidOffset;
        a.containerOffset = node.sourceOffset;
        a.size = node.size;
        a.derived = node.derived;
        a.truncated = node.truncated;
        a.executable = node.executable;
        a.provenance = node.provenance;
        a.confidence = node.attributes.value(QStringLiteral("detectionConfidence")).toString();
        if (a.confidence.isEmpty())
            a.confidence = node.derived ? QStringLiteral("probable") : QStringLiteral("observed");
        a.evidence = node.description;
        a.warnings = node.warnings;
        a.attributes = node.attributes;

        if (node.content && node.size > 0 && hashedArtifacts < options.maxArtifactsHashed &&
            hashUsed <= hashBudget) {
            const uint64_t remaining = hashBudget - hashUsed;
            if (node.size <= remaining && node.size <= limits.maxHashBytes) {
                QCryptographicHash hash(QCryptographicHash::Sha256);
                bool ok = true;
                uint64_t done = 0;
                while (done < node.size) {
                    token.throwIfCancelled();
                    const uint64_t take = std::min<uint64_t>(node.size - done, 1ULL << 20);
                    QString err;
                    const QByteArray chunk = node.content->read(done, take, &err, token);
                    if (!err.isEmpty() || static_cast<uint64_t>(chunk.size()) != take) {
                        ok = false;
                        a.warnings.append(trEr("Artifact hash was not completed: %1").arg(err.isEmpty() ? trEr("short read") : err));
                        break;
                    }
                    hash.addData(chunk);
                    done += take;
                }
                if (ok) {
                    a.sha256 = QString::fromLatin1(hash.result().toHex());
                    a.hashComplete = true;
                    hashUsed += node.size;
                    ++hashedArtifacts;
                } else {
                    a.hashTruncated = true;
                }
            } else {
                a.hashTruncated = true;
                if (a.warnings.size() < 32)
                    a.warnings.append(trEr("Artifact exceeds the remaining hash budget; no SHA-256 is reported."));
            }
        } else if (node.content && node.size > 0) {
            a.hashTruncated = true;
        }
        artifactForNode[static_cast<size_t>(node.index)] = a.index;
        artifactByNodeId.insert(a.id, a.index);
        out.artifacts.append(std::move(a));
        ++addedArtifacts;
    }

    // ------------------------------------------------------------------
    // Address range helper
    // ------------------------------------------------------------------
    auto addAddressRange = [&](const QString &space, const QString &kind, uint64_t start, uint64_t length,
                               const QString &label, const QString &artifactId, const QString &provenance,
                               ResearchEvidence evidence, bool supported, bool truncated,
                               const QVariantMap &attributes = {}) -> int {
        if (out.addressRanges.size() >= options.maxAddressRanges) {
            out.truncated = true;
            addWarningLimited(out.warnings, 1024, trEr("Address-range bound (%1) reached; remaining ranges were not recorded.").arg(options.maxAddressRanges));
            return -1;
        }
        AddressRangeRecord r;
        r.index = out.addressRanges.size();
        r.id = QStringLiteral("range:%1").arg(r.index);
        r.space = space;
        r.kind = kind;
        r.start = start;
        r.length = length;
        r.supported = supported;
        r.truncated = truncated;
        r.label = label;
        r.artifactId = artifactId;
        r.provenance = provenance;
        r.evidence = evidence;
        r.attributes = attributes;
        uint64_t end = 0;
        if (!checkedAdd(start, length, end)) {
            r.overflow = true;
            r.supported = false;
            r.endExclusive = 0;
            addWarningLimited(out.warnings, 1024, trEr("Address range '%1' in space '%2' overflows 64-bit checked arithmetic.").arg(label, space));
        } else {
            r.endExclusive = end;
        }
        out.addressRanges.append(std::move(r));
        return out.addressRanges.back().index;
    };

    // Original artifact byte ranges (only direct physical mappings; derived ranges use their own space).
    for (const ArtifactRecord &a : out.artifacts) {
        if (a.size == 0)
            continue;
        if (a.physicalOffset != kInvalidOffset) {
            addAddressRange(QStringLiteral("image-bytes"), QStringLiteral("artifact"), a.physicalOffset, a.size,
                            a.path.isEmpty() ? a.name : a.path, a.id, a.provenance, ResearchEvidence::Observed, true,
                            a.truncated, QVariantMap{{QStringLiteral("artifactKind"), a.kind}, {QStringLiteral("formatKey"), a.formatKey}});
        } else if (a.derived) {
            addAddressRange(QStringLiteral("derived-byte-stream"), QStringLiteral("derived-artifact"), a.containerOffset, a.size,
                            a.path.isEmpty() ? a.name : a.path, a.id, a.provenance, ResearchEvidence::Observed, true,
                            a.truncated, QVariantMap{{QStringLiteral("derived"), true}, {QStringLiteral("formatKey"), a.formatKey}});
        }
    }

    // ------------------------------------------------------------------
    // Model parsing over embedded nodes
    // ------------------------------------------------------------------
    const DeviceTreeLimits dtLimits = dtLimitsFrom(limits, semanticBound);
    QSet<int> inspectedExecutables;
    uint64_t executableReadBudget = semanticBound * 2;
    int parsedFdtNodes = 0;

    struct FitSourceRef {
        int modelIndex = -1;
        int artifactIndex = -1;
        int dtIndex = -1;
    };
    struct ModelRef {
        int modelIndex = -1;
        int artifactIndex = -1;
    };
    QVector<FitSourceRef> fitRefs;
    QVector<ModelRef> intelRefs;
    QVector<ModelRef> cbfsRefs;
    QVector<ModelRef> partitionRefs;
    QVector<ModelRef> uImageRefs;
    QVector<ModelRef> androidBootRefs;
    QVector<ModelRef> androidSparseRefs;
    QVector<ModelRef> execRefs;
    QVector<ModelRef> dtRefs;

    for (int ni = 0; ni < out.embedded.nodes.size(); ++ni) {
        token.throwIfCancelled();
        const EmbeddedNode &node = out.embedded.nodes[static_cast<size_t>(ni)];
        if (artifactForNode[static_cast<size_t>(ni)] < 0)
            continue;
        const int artifactIndex = artifactForNode[static_cast<size_t>(ni)];
        const ArtifactRecord &artifact = out.artifacts[static_cast<size_t>(artifactIndex)];
        const QString fmt = node.formatId;
        if (skipSemanticRoot.contains(ni))
            continue;

        auto noteModelError = [&](const QString &what, const QString &err) {
            if (out.warnings.size() < 1024)
                out.warnings.append(trEr("%1 at '%2' could not be fully analyzed: %3").arg(what, node.path.isEmpty() ? node.name : node.path, err));
        };

        if (fmt == QStringLiteral("flash.intel-ifd")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("Intel flash descriptor"), pv.error);
            } else {
                IntelDescriptorInfo info = parseIntelDescriptor(*pv.source, pv.offset, pv.availableBytes, token);
                if (info.ok) {
                    const int modelIndex = out.intelDescriptors.size();
                    for (const IntelFlashRegion &r : info.regions) {
                        if (!r.used)
                            continue;
                        addAddressRange(pv.usedOriginal ? QStringLiteral("physical-flash") : QStringLiteral("descriptor-relative-flash"),
                                        QStringLiteral("ifd-region"), r.base, r.rawSize,
                                        trEr("%1 (%2)").arg(r.name, r.key), artifact.id,
                                        pv.usedOriginal ? QStringLiteral("Intel flash descriptor FLREG%1 at %2").arg(r.index).arg(hexOffset(artifact.physicalOffset + info.regionBase + static_cast<uint64_t>(r.index) * 4))
                                                        : trEr("Intel flash descriptor FLREG%1 (derived/relative view)").arg(r.index),
                                        ResearchEvidence::Declared, r.supported, r.truncated || !r.presentInImage,
                                        QVariantMap{{QStringLiteral("regionIndex"), r.index},
                                                    {QStringLiteral("key"), r.key},
                                                    {QStringLiteral("presentInImage"), r.presentInImage},
                                                    {QStringLiteral("accessibleSize"), static_cast<double>(r.accessibleSize)},
                                                    {QStringLiteral("flreg"), QStringLiteral("0x%1").arg(r.flreg, 8, 16, QLatin1Char('0'))}});
                    }
                    out.intelDescriptors.append(info);
                    intelRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("Intel flash descriptor"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("flash.cbfs")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("coreboot CBFS"), pv.error);
            } else {
                CbfsInfo info = parseCbfs(*pv.source, pv.offset, pv.availableBytes, limits, token);
                if (info.ok) {
                    for (const CbfsFileEntry &f : info.files) {
                        if (f.dataLength == 0)
                            continue;
                        addAddressRange(pv.usedOriginal ? QStringLiteral("physical-flash") : QStringLiteral("cbfs-view"),
                                        QStringLiteral("cbfs-file"), f.dataOffset, f.dataLength,
                                        trEr("CBFS %1 (%2, type %3)").arg(f.name, f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName, f.typeName),
                                        artifact.id, trEr("CBFS file header at %1").arg(hexOffset(f.headerOffset)),
                                        ResearchEvidence::Observed, f.supported, f.truncated,
                                        QVariantMap{{QStringLiteral("type"), f.typeName}, {QStringLiteral("compression"), f.compressionName}, {QStringLiteral("headerOffset"), hexOffset(f.headerOffset)}});
                    }
                    const int modelIndex = out.cbfsImages.size();
                    out.cbfsImages.append(info);
                    cbfsRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("coreboot CBFS"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("partition.mbr") || fmt == QStringLiteral("partition.gpt")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("Partition table"), pv.error);
            } else {
                PartitionTableInfo info = parsePartitionTable(*pv.source, pv.offset, pv.availableBytes, token);
                if (info.ok) {
                    for (const PartitionEntry &p : info.partitions) {
                        if (!p.used || p.byteOffset == kInvalidOffset)
                            continue;
                        addAddressRange(pv.usedOriginal ? QStringLiteral("image-bytes") : QStringLiteral("partition-view"),
                                        QStringLiteral("partition"), p.byteOffset, p.byteLength,
                                        p.name.isEmpty() ? trEr("Partition %1").arg(p.index) : p.name, artifact.id,
                                        trEr("Partition table entry %1").arg(p.index), ResearchEvidence::Declared,
                                        !p.truncated, p.truncated,
                                        QVariantMap{{QStringLiteral("scheme"), p.scheme},
                                                    {QStringLiteral("startLba"), static_cast<double>(p.startLba)},
                                                    {QStringLiteral("sectorCount"), static_cast<double>(p.sectorCount)},
                                                    {QStringLiteral("inBounds"), p.inBounds},
                                                    {QStringLiteral("bootable"), p.bootable},
                                                    {QStringLiteral("typeGuid"), p.typeGuid},
                                                    {QStringLiteral("uniqueGuid"), p.uniqueGuid}});
                    }
                    const int modelIndex = out.partitionTables.size();
                    out.partitionTables.append(info);
                    partitionRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("Partition table"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("container.uimage")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("U-Boot uImage"), pv.error);
            } else {
                UImageInfo info = parseUImageLegacy(*pv.source, pv.offset, pv.availableBytes, token);
                if (info.ok) {
                    const int modelIndex = out.uImages.size();
                    out.uImages.append(info);
                    uImageRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("U-Boot uImage"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("container.android-boot")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("Android boot image"), pv.error);
            } else {
                AndroidBootInfo info = parseAndroidBootImage(*pv.source, pv.offset, pv.availableBytes, token, true);
                if (info.ok) {
                    for (const AndroidBootComponent &c : info.components) {
                        if (!c.present || c.size == 0)
                            continue;
                        const uint64_t rangeStart = pv.usedOriginal ? c.offset : (c.offset >= pv.offset ? c.offset - pv.offset : 0);
                        addAddressRange(pv.usedOriginal ? QStringLiteral("physical-flash") : QStringLiteral("android-boot-view"),
                                        QStringLiteral("android-boot-component"), rangeStart, c.size,
                                        trEr("Android boot %1 (%2)").arg(c.key, c.label), artifact.id,
                                        trEr("Android boot image header v%1 component layout").arg(info.headerVersion),
                                        ResearchEvidence::Observed, c.inBounds, !c.inBounds || info.truncated,
                                        QVariantMap{{QStringLiteral("componentKey"), c.key},
                                                    {QStringLiteral("relativeOffset"), hexOffset(c.relativeOffset)},
                                                    {QStringLiteral("sha256"), c.sha256}});
                    }
                    const int modelIndex = out.androidBootImages.size();
                    out.androidBootImages.append(info);
                    androidBootRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("Android boot image"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("container.android-sparse")) {
            PayloadView pv = payloadForNode(node, source, semanticBound, token);
            if (!pv.available) {
                noteModelError(trEr("Android sparse image"), pv.error);
            } else {
                AndroidSparseInfo info = parseAndroidSparseImage(*pv.source, pv.offset, pv.availableBytes, token, 4096);
                if (info.ok) {
                    for (const AndroidSparseChunk &c : info.chunks) {
                        if (c.outputSize == 0)
                            continue;
                        addAddressRange(QStringLiteral("expanded-sparse-image"), QStringLiteral("android-sparse-chunk"),
                                        c.outputOffset, c.outputSize,
                                        trEr("Sparse %1 chunk %2 (%3 output blocks)").arg(c.typeName).arg(c.index).arg(c.blockCount),
                                        artifact.id, trEr("Android sparse chunk table entry %1 at %2").arg(c.index).arg(hexOffset(c.headerOffset)),
                                        ResearchEvidence::Declared, true, info.truncated,
                                        QVariantMap{{QStringLiteral("chunkType"), c.typeName},
                                                    {QStringLiteral("headerOffset"), hexOffset(c.headerOffset)},
                                                    {QStringLiteral("totalSize"), static_cast<double>(c.totalSize)}});
                    }
                    const int modelIndex = out.androidSparseImages.size();
                    out.androidSparseImages.append(info);
                    androidSparseRefs.append({modelIndex, artifactIndex});
                } else {
                    noteModelError(trEr("Android sparse image"), info.error);
                }
            }
        } else if (fmt == QStringLiteral("firmware.fdt") || fmt == QStringLiteral("container.fit") ||
                   node.attributes.value(QStringLiteral("fitType")).toString() == QStringLiteral("flat_dt")) {
            const bool isFitContainer = fmt == QStringLiteral("container.fit");
            if (parsedFdtNodes >= options.maxDeviceTrees) {
                out.truncated = true;
                addWarningLimited(out.warnings, 1024, trEr("Device-tree semantic parse bound (%1) reached; remaining trees were preserved as artifacts only.").arg(options.maxDeviceTrees));
            } else {
                PayloadView pv = payloadForNode(node, source, semanticBound, token);
                if (!pv.available) {
                    noteModelError(trEr("Device tree"), pv.error);
                } else {
                    DeviceTreeDocument dt = parseDeviceTree(*pv.source, pv.offset, pv.availableBytes, dtLimits, token);
                    if (!dt.ok) {
                        noteModelError(trEr("Device tree"), dt.error);
                    } else {
                        for (const QString &w : dt.warnings)
                            addWarningLimited(out.warnings, 1024, w);
                        if (dt.truncated)
                            out.truncated = true;
                        const int dtIndex = out.deviceTrees.size();
                        out.deviceTrees.append(dt);
                        out.deviceTreeArtifacts.append(artifact.id);
                        dtRefs.append({dtIndex, artifactIndex});
                        ++parsedFdtNodes;
                        const DeviceTreeDocument &stored = out.deviceTrees.back();
                        for (const DtMemoryRange &mr : stored.memoryRanges) {
                            addAddressRange(QStringLiteral("cpu-address"), QStringLiteral("system-memory"), mr.address, mr.size,
                                            mr.label.isEmpty() ? mr.path : mr.label, artifact.id,
                                            trEr("Device-tree property reg on %1").arg(mr.path), ResearchEvidence::Declared, true, false);
                        }
                        for (const DtMemoryRange &mr : stored.reservedRanges) {
                            addAddressRange(QStringLiteral("cpu-address"), QStringLiteral("reserved-memory"), mr.address, mr.size,
                                            mr.label.isEmpty() ? mr.path : mr.label, artifact.id,
                                            trEr("Device-tree reserved-memory property reg on %1").arg(mr.path), ResearchEvidence::Declared, true, false,
                                            QVariantMap{{QStringLiteral("noMap"), mr.noMap}, {QStringLiteral("reusable"), mr.reusable}});
                        }
                        for (const DtBusRange &br : stored.busRanges) {
                            if (br.identityMapping) {
                                addAddressRange(QStringLiteral("cpu-address"), QStringLiteral("bus-window"), 0, 0,
                                                trEr("Identity-mapped bus range (%1)").arg(br.path), artifact.id,
                                                trEr("Device-tree empty ranges property declares identity mapping"), ResearchEvidence::Declared, true, false,
                                                QVariantMap{{QStringLiteral("identityMapping"), true}});
                            } else {
                                addAddressRange(QStringLiteral("cpu-address"), QStringLiteral("bus-window"), br.parentBase, br.size,
                                                trEr("Bus window (%1)").arg(br.path), artifact.id,
                                                trEr("Device-tree ranges property translates child %1 to parent %2").arg(hexValue(br.childBase), hexValue(br.parentBase)),
                                                ResearchEvidence::Declared, true, false,
                                                QVariantMap{{QStringLiteral("childBase"), hexValue(br.childBase)}});
                            }
                        }
                        if (isFitContainer || dt.fitDetected) {
                            if (out.fitImages.size() >= 32) {
                                out.truncated = true;
                                addWarningLimited(out.warnings, 1024, trEr("FIT model bound reached; additional FIT metadata was not summarized."));
                            } else {
                                const uint64_t fitAvailable = pv.usedOriginal && pv.source && pv.source->size() >= pv.offset
                                                                  ? pv.source->size() - pv.offset
                                                                  : pv.availableBytes;
                                FitInfo fit = parseFitImage(stored, std::max(pv.availableBytes, fitAvailable), pv.source, token);
                                if (fit.ok) {
                                    for (const QString &w : fit.warnings)
                                        addWarningLimited(out.warnings, 1024, w);
                                    const int fitIndex = out.fitImages.size();
                                    out.fitImages.append(fit);
                                    fitRefs.append({fitIndex, artifactIndex, dtIndex});
                                } else {
                                    noteModelError(trEr("FIT image"), fit.error);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Executable detection: explicit executable nodes or file nodes whose bounded prefix carries ELF/PE/TE magic.
        bool tryExe = node.executable || fmt == QStringLiteral("executable.elf") ||
                      fmt == QStringLiteral("executable.pe") || fmt == QStringLiteral("executable.te");
        if (!tryExe && node.content && node.size >= 4 && node.kind == EmbeddedNodeKind::File && !node.derived) {
            QString prefixErr;
            const QByteArray prefix = readEmbeddedNode(node, 0, std::min<uint64_t>(node.size, 4), &prefixErr, token, 16);
            if (prefixErr.isEmpty() && prefix.size() >= 2) {
                if (prefix.startsWith("\x7F"
                                      "ELF") ||
                    prefix.startsWith("MZ") || prefix.startsWith("VZ"))
                    tryExe = true;
            }
        }
        if (!tryExe && node.content && node.size >= 4 && node.kind == EmbeddedNodeKind::File) {
            QString prefixErr;
            const QByteArray prefix = readEmbeddedNode(node, 0, 4, &prefixErr, token, 16);
            if (prefixErr.isEmpty() && (prefix.startsWith("\x7F"
                                                          "ELF") ||
                                        prefix.startsWith("MZ") || prefix.startsWith("VZ")))
                tryExe = true;
        }
        if (tryExe && !inspectedExecutables.contains(ni) && out.executables.size() < options.maxExecutables) {
            if (node.size > semanticBound) {
                addWarningLimited(out.warnings, 1024, trEr("Executable candidate at '%1' (%2 bytes) exceeds the semantic parse bound %3; metadata was not extracted.").arg(node.path.isEmpty() ? node.name : node.path).arg(node.size).arg(semanticBound));
            } else if (node.size > executableReadBudget) {
                addWarningLimited(out.warnings, 1024, trEr("Executable read budget exhausted before '%1'; remaining candidates were not inspected.").arg(node.path.isEmpty() ? node.name : node.path));
            } else {
                PayloadView pv = payloadForNode(node, source, semanticBound, token);
                if (!pv.available) {
                    noteModelError(trEr("Executable metadata"), pv.error);
                } else {
                    Bytes payload(static_cast<const uint8_t *>(pv.source->read(pv.offset, pv.availableBytes).data()), static_cast<size_t>(pv.availableBytes));
                    ExecutableInfo info = inspectExecutable(payload, token);
                    if (info.valid || info.recognizedMagic) {
                        ExecutableResearchRecord rec;
                        rec.index = out.executables.size();
                        rec.artifactIndex = artifactIndex;
                        rec.artifactId = artifact.id;
                        rec.path = node.path.isEmpty() ? node.name : node.path;
                        rec.provenance = node.provenance;
                        rec.sha256 = artifact.sha256;
                        rec.derived = node.derived;
                        rec.info = info;
                        rec.archKey = info.archKey;
                        rec.ghidraLanguageHint = ghidraLanguageHint(info);
                        rec.ghidraCompilerHint = QStringLiteral("default");
                        rec.architectureConfirmed = info.valid && !rec.archKey.isEmpty() && rec.archKey != QStringLiteral("unknown");
                        rec.architectureEvidence << trEr("Static %1 header fields (machine=%2, bits=%3, endianness=%4)").arg(info.format).arg(info.machine).arg(info.bits).arg(info.endianness);
                        if (!rec.architectureConfirmed)
                            rec.warnings.append(trEr("Architecture was not mapped from the static header; no execution or compatibility claim is made."));
                        if (info.formatKey.startsWith(QStringLiteral("elf")) || info.format.startsWith(QStringLiteral("ELF"))) {
                            const ElfMetadata meta = parseElfMetadata(payload, token);
                            if (meta.ok) {
                                rec.abiLabel = abiLabel(info.elfOsAbi);
                                rec.abiDeclared = true;
                                rec.abiVersion = payload.size() > 8 ? payload[8] : 0; // ELF e_ident[EI_ABIVERSION]
                                rec.compilerComment = meta.compilerComment;
                                rec.buildId = meta.buildId;
                                rec.needed = meta.needed;
                                if (!meta.arch.isEmpty())
                                    rec.archKey = info.archKey;
                                if (!rec.ghidraLanguageHint.isEmpty() && !meta.arch.isEmpty())
                                    rec.architectureEvidence << trEr("ELF machine mapping (%1) and class/endianness verified").arg(meta.arch);
                                const QString compiler = ghidraCompilerHint(meta.compilerComment);
                                if (!compiler.isEmpty())
                                    rec.ghidraCompilerHint = compiler;
                            }
                        }
                        if (rec.architectureEvidence.isEmpty())
                            rec.architectureEvidence << trEr("No architecture mapping was available from the parsed header.");
                        for (const QString &w : info.warnings)
                            addWarningLimited(rec.warnings, 128, w);
                        const int modelIndex = out.executables.size();
                        out.executables.append(rec);
                        execRefs.append({modelIndex, artifactIndex});
                        inspectedExecutables.insert(ni);
                        executableReadBudget -= node.size;
                        // Add bounded executable address ranges.
                        if (rec.architectureConfirmed) {
                            int segAdded = 0;
                            for (const ExecutableSegment &seg : info.segments) {
                                if (segAdded++ >= 256)
                                    break;
                                if (seg.memorySize > 0) {
                                    addAddressRange(QStringLiteral("executable-virtual"), QStringLiteral("segment"), seg.virtualAddress, seg.memorySize,
                                                    trEr("Segment %1 of %2").arg(segAdded - 1).arg(rec.path), artifact.id,
                                                    trEr("Executable program header"), ResearchEvidence::Observed, true, false,
                                                    QVariantMap{{QStringLiteral("executableIndex"), modelIndex},
                                                                {QStringLiteral("readable"), seg.readable},
                                                                {QStringLiteral("writable"), seg.writable},
                                                                {QStringLiteral("executable"), seg.executable},
                                                                {QStringLiteral("fileSize"), static_cast<double>(seg.fileSize)}});
                                }
                                if (seg.fileSize > 0 && seg.offset <= pv.availableBytes && seg.fileSize <= pv.availableBytes - seg.offset) {
                                    addAddressRange(QStringLiteral("executable-file"), QStringLiteral("segment"), seg.offset, seg.fileSize,
                                                    trEr("Segment %1 file bytes of %2").arg(segAdded - 1).arg(rec.path), artifact.id,
                                                    trEr("Executable program header"), ResearchEvidence::Observed, true, false,
                                                    QVariantMap{{QStringLiteral("executableIndex"), modelIndex}});
                                }
                            }
                            int secAdded = 0;
                            for (const ExecutableSection &sec : info.sections) {
                                if (secAdded++ >= 512)
                                    break;
                                if (sec.rawSize == 0 || sec.rawOffset > pv.availableBytes || sec.rawSize > pv.availableBytes - sec.rawOffset)
                                    continue;
                                if (!sec.executable && !sec.readable)
                                    continue;
                                addAddressRange(QStringLiteral("executable-file"), QStringLiteral("section"), sec.rawOffset, sec.rawSize,
                                                trEr("Section %1 of %2").arg(sec.name, rec.path), artifact.id,
                                                trEr("Executable section header"), ResearchEvidence::Observed, true, false,
                                                QVariantMap{{QStringLiteral("executableIndex"), modelIndex},
                                                            {QStringLiteral("name"), sec.name},
                                                            {QStringLiteral("executable"), sec.executable},
                                                            {QStringLiteral("writable"), sec.writable},
                                                            {QStringLiteral("virtualAddress"), hexValue(sec.virtualAddress)}});
                            }
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Platform topology from device trees
    // ------------------------------------------------------------------
    for (int di = 0; di < out.deviceTrees.size(); ++di) {
        const DeviceTreeDocument &doc = out.deviceTrees[static_cast<size_t>(di)];
        const QString sourceArtifact = out.deviceTreeArtifacts.value(di);
        QVector<int> nodeMap(doc.nodes.size(), -1);
        for (const DtTopologyNode &t : doc.topologyNodes) {
            if (out.topologyNodes.size() >= 16384) {
                out.truncated = true;
                addWarningLimited(out.warnings, 1024, trEr("Platform topology node bound reached; remaining device-tree nodes were not rendered."));
                break;
            }
            PlatformTopologyNodeRecord r;
            r.index = out.topologyNodes.size();
            r.id = QStringLiteral("dt:%1:%2").arg(di).arg(t.nodeIndex);
            r.sourceArtifactId = sourceArtifact;
            r.dtNodeIndex = t.nodeIndex;
            r.path = t.path;
            r.name = t.name;
            r.kind = dtTopologyKindKey(t.kind);
            r.label = t.label;
            r.compatible = t.compatible;
            r.parent = t.parent;
            if (t.nodeIndex >= 0 && t.nodeIndex < nodeMap.size())
                nodeMap[t.nodeIndex] = r.index;
            out.topologyNodes.append(std::move(r));
        }
        for (const DtTopologyEdge &e : doc.topologyEdges) {
            if (out.topologyEdges.size() >= 32768) {
                out.truncated = true;
                addWarningLimited(out.warnings, 1024, trEr("Platform topology edge bound reached; remaining edges were not rendered."));
                break;
            }
            if (e.fromNode < 0 || e.fromNode >= nodeMap.size() || e.toNode < 0 || e.toNode >= nodeMap.size())
                continue;
            if (nodeMap[e.fromNode] < 0 || nodeMap[e.toNode] < 0)
                continue;
            PlatformTopologyEdgeRecord r;
            r.index = out.topologyEdges.size();
            r.from = nodeMap[e.fromNode];
            r.to = nodeMap[e.toNode];
            r.fromId = out.topologyNodes[static_cast<size_t>(r.from)].id;
            r.toId = out.topologyNodes[static_cast<size_t>(r.to)].id;
            r.kind = e.kind;
            r.property = e.property;
            r.sourceArtifactId = sourceArtifact;
            switch (e.evidence) {
            case DtEvidence::Declared: r.evidence = ResearchEvidence::Declared; break;
            case DtEvidence::Inferred: r.evidence = ResearchEvidence::Inferred; break;
            case DtEvidence::Unknown: r.evidence = ResearchEvidence::Unknown; break;
            }
            r.detail = e.detail;
            out.topologyEdges.append(std::move(r));
        }
    }

    // ------------------------------------------------------------------
    // Boot-chain components and relationships
    // ------------------------------------------------------------------
    auto addBootComponent = [&](const QString &id, const QString &name, const QString &kind, const QString &formatKey,
                                const QString &path, int artifactIndex, ResearchEvidence ev) -> int {
        if (out.bootComponents.size() >= 6000)
            return -1;
        BootComponent c;
        c.index = out.bootComponents.size();
        c.id = id;
        c.name = name;
        c.kind = kind;
        c.formatKey = formatKey;
        c.path = path;
        c.artifactIndex = artifactIndex;
        c.evidence = ev;
        if (artifactIndex >= 0 && artifactIndex < out.artifacts.size()) {
            const ArtifactRecord &a = out.artifacts[static_cast<size_t>(artifactIndex)];
            c.sha256 = a.sha256;
            c.present = !a.truncated;
        }
        out.bootComponents.append(std::move(c));
        return out.bootComponents.back().index;
    };
    auto addBootRelationship = [&](const QString &fromId, const QString &toId, const QString &targetName, const QString &kind,
                                   ResearchEvidence ev, bool resolved, const QString &property, const QString &explanation) {
        if (out.bootRelationships.size() >= 12000)
            return;
        BootRelationship r;
        r.index = out.bootRelationships.size();
        r.id = QStringLiteral("bootrel:%1").arg(r.index);
        r.fromId = fromId;
        r.toId = toId;
        r.targetName = targetName;
        r.kind = kind;
        r.evidence = ev;
        r.resolved = resolved;
        r.property = property;
        r.explanation = explanation;
        out.bootRelationships.append(std::move(r));
    };

    const QString rootBootId = QStringLiteral("boot:root");
    addBootComponent(rootBootId, out.imageName.isEmpty() ? trEr("Root image") : out.imageName, QStringLiteral("root"),
                     out.formatKey, QStringLiteral("/"), artifactForNode.value(0, -1), ResearchEvidence::Observed);

    QHash<int, int> artifactBootIndex;
    for (const ArtifactRecord &a : out.artifacts) {
        if (!shouldCreateArtifactBootComponent(a, a.index))
            continue;
        const QString kind = a.kind == QStringLiteral("partition")                  ? QStringLiteral("partition")
                             : a.kind == QStringLiteral("kernel")                   ? QStringLiteral("kernel")
                             : a.executable                                         ? QStringLiteral("executable")
                             : a.kind == QStringLiteral("filesystem")               ? QStringLiteral("filesystem")
                             : a.formatKey == QStringLiteral("container.fit")       ? QStringLiteral("fit-container")
                             : a.formatKey == QStringLiteral("firmware.fdt")        ? QStringLiteral("device-tree")
                             : a.formatKey == QStringLiteral("container.uimage")    ? QStringLiteral("uimage")
                             : a.formatKey == QStringLiteral("flash.intel-ifd")     ? QStringLiteral("intel-ifd")
                             : a.formatKey == QStringLiteral("flash.cbfs")          ? QStringLiteral("cbfs")
                             : a.formatKey.startsWith(QStringLiteral("partition.")) ? QStringLiteral("partition-table")
                                                                                    : QStringLiteral("container");
        const int ci = addBootComponent(QStringLiteral("artifact:%1").arg(a.id), a.name.isEmpty() ? a.path : a.name,
                                        kind, a.formatKey, a.path.isEmpty() ? QStringLiteral("/") : a.path, a.index,
                                        a.derived ? ResearchEvidence::Observed : ResearchEvidence::Observed);
        if (ci >= 0) {
            artifactBootIndex.insert(a.index, ci);
            const EmbeddedNode &node = out.embedded.nodes[static_cast<size_t>(a.index)]; // artifact index matches node index until cap
            int parentArtifact = -1;
            if (node.parent >= 0 && node.parent < artifactForNode.size())
                parentArtifact = artifactForNode[static_cast<size_t>(node.parent)];
            const QString parentId = (parentArtifact >= 0 && artifactBootIndex.contains(parentArtifact))
                                         ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(parentArtifact))].id
                                         : rootBootId;
            if (parentId != out.bootComponents[static_cast<size_t>(ci)].id && a.index != 0)
                addBootRelationship(parentId, out.bootComponents[static_cast<size_t>(ci)].id, QString(), QStringLiteral("contains"),
                                    ResearchEvidence::Observed, true, QStringLiteral("embedded-tree"),
                                    trEr("Artifact is structurally nested inside its parent container in parsed bytes."));
        }
    }
    // Enrich artifact-based executable components with architecture metadata and relate executable records.
    for (const ExecutableResearchRecord &rec : out.executables) {
        const int ci = artifactBootIndex.value(rec.artifactIndex, -1);
        if (ci >= 0) {
            BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
            c.architecture = rec.info.arch;
            c.loadAddress = hexValue(rec.info.imageBase);
            c.entryPoint = hexValue(rec.info.entryPoint);
            c.limitations << trEr("Executable architecture/entry-point values are static header metadata and do not imply execution safety or compatibility.");
        }
    }

    // Intel IFD region components.
    for (const ModelRef &ref : intelRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.intelDescriptors.size())
            continue;
        const IntelDescriptorInfo &info = out.intelDescriptors[static_cast<size_t>(ref.modelIndex)];
        const QString parentId = artifactBootIndex.contains(ref.artifactIndex)
                                     ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))].id
                                     : rootBootId;
        for (const IntelFlashRegion &r : info.regions) {
            if (!r.used)
                continue;
            const QString rid = QStringLiteral("ifd:%1:region:%2").arg(ref.artifactIndex).arg(r.index);
            const int ci = addBootComponent(rid, trEr("IFD region %1 (%2)").arg(r.name, r.key), QStringLiteral("ifd-region"),
                                            QStringLiteral("flash.intel-region"), QStringLiteral("ifd-region/%1").arg(r.key),
                                            ref.artifactIndex, r.presentInImage ? ResearchEvidence::Observed : ResearchEvidence::Declared);
            if (ci < 0)
                break;
            BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
            c.loadAddress = hexValue(r.base);
            c.present = r.presentInImage;
            if (!r.presentInImage)
                c.limitations << trEr("Declared region lies outside the available image view; contents are unavailable.");
            if (r.truncated)
                c.limitations << trEr("Declared region extends beyond the available image; only %1 accessible bytes were present.").arg(r.accessibleSize);
            addBootRelationship(parentId, rid, QString(), QStringLiteral("contains"),
                                r.presentInImage ? ResearchEvidence::Observed : ResearchEvidence::Declared, r.presentInImage,
                                QStringLiteral("FLREG%1").arg(r.index),
                                trEr("Region bounds are decoded from the declared Intel flash descriptor register."));
        }
    }

    // CBFS file components.
    for (const ModelRef &ref : cbfsRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.cbfsImages.size())
            continue;
        const CbfsInfo &info = out.cbfsImages[static_cast<size_t>(ref.modelIndex)];
        const QString parentId = artifactBootIndex.contains(ref.artifactIndex)
                                     ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))].id
                                     : rootBootId;
        for (const CbfsFileEntry &f : info.files) {
            if (f.emptyEntry)
                continue;
            const QString fid = QStringLiteral("cbfs:%1:file:%2").arg(ref.artifactIndex).arg(f.index);
            const int ci = addBootComponent(fid, f.name, QStringLiteral("cbfs-file"), QStringLiteral("flash.cbfs-file"),
                                            QStringLiteral("cbfs/%1").arg(f.name), ref.artifactIndex, ResearchEvidence::Observed);
            if (ci < 0)
                break;
            BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
            c.compression = f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName;
            if (f.hasStageHeader) {
                c.loadAddress = hexValue(f.loadAddress);
                c.entryPoint = trEr("load + 0x%1").arg(f.entryOffset, 0, 16);
            }
            c.limitations << trEr("CBFS file type: %1 (declared metadata).").arg(f.typeName);
            if (f.compressionId == 2)
                c.limitations << trEr("LZ4 compressed payload was not decoded by the linked bounded decoders.");
            addBootRelationship(parentId, fid, QString(), QStringLiteral("contains"), ResearchEvidence::Observed, true,
                                QStringLiteral("LARCHIVE"), trEr("CBFS file entry is present at the declared aligned offset within the parsed CBFS view."));
        }
    }

    // FIT image/configuration components and declared references.
    for (const FitSourceRef &ref : fitRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.fitImages.size())
            continue;
        const FitInfo &fit = out.fitImages[static_cast<size_t>(ref.modelIndex)];
        const QString parentId = artifactBootIndex.contains(ref.artifactIndex)
                                     ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))].id
                                     : rootBootId;
        QHash<QString, QString> imageBootIds;
        for (const FitImageEntry &im : fit.images) {
            const QString iid = QStringLiteral("fit:%1:image:%2").arg(ref.artifactIndex).arg(im.index);
            const int ci = addBootComponent(iid, im.name, QStringLiteral("fit-image"), QStringLiteral("container.fit-image"),
                                            im.path, ref.artifactIndex,
                                            im.dataResolved ? ResearchEvidence::Observed : ResearchEvidence::Declared);
            if (ci >= 0) {
                BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
                c.architecture = im.arch;
                c.os = im.os;
                c.compression = im.compression;
                c.loadAddress = im.loadAddress;
                c.entryPoint = im.entryPoint;
                c.limitations << trEr("FIT image type: %1 (declared metadata). Load/entry values do not establish compatibility or execution.").arg(im.type);
                if (!im.signatures.isEmpty())
                    c.limitations << trEr("Signature metadata is present but was not cryptographically verified.");
                imageBootIds.insert(im.name, iid);
                addBootRelationship(parentId, iid, QString(), QStringLiteral("contains"),
                                    im.dataResolved ? ResearchEvidence::Observed : ResearchEvidence::Declared,
                                    im.dataResolved, QStringLiteral("data"),
                                    im.dataResolved ? trEr("FIT data payload offset/size was resolved within the image bounds.")
                                                    : trEr("FIT image entry is declared but its payload bytes could not be resolved."));
            }
        }
        for (const FitConfigEntry &cfg : fit.configurations) {
            const QString cid = QStringLiteral("fit:%1:config:%2").arg(ref.artifactIndex).arg(cfg.index);
            const int ci = addBootComponent(cid, cfg.name, QStringLiteral("fit-config"), QStringLiteral("container.fit-config"),
                                            cfg.path, ref.artifactIndex, ResearchEvidence::Declared);
            if (ci < 0)
                break;
            addBootRelationship(parentId, cid, QString(), QStringLiteral("contains"), ResearchEvidence::Declared, true,
                                QStringLiteral("configurations"), trEr("FIT configuration node is declared under /configurations."));
            auto linkConfig = [&](const QString &propName, const QString &targetName, int imageIndex) {
                if (targetName.isEmpty())
                    return;
                QString targetId;
                if (imageIndex >= 0 && imageIndex < fit.images.size())
                    targetId = imageBootIds.value(fit.images[static_cast<size_t>(imageIndex)].name);
                const bool resolved = !targetId.isEmpty();
                addBootRelationship(cid, targetId, targetName, QStringLiteral("references"), ResearchEvidence::Declared,
                                    resolved, propName,
                                    resolved ? trEr("Configuration property explicitly references image '%1'; resolution is inferred from the declared name.").arg(targetName)
                                             : trEr("Configuration property references '%1', but no matching image node was found.").arg(targetName));
            };
            linkConfig(QStringLiteral("kernel"), cfg.kernel, cfg.kernelImage);
            linkConfig(QStringLiteral("fdt"), cfg.fdt, cfg.fdtImage);
            linkConfig(QStringLiteral("ramdisk"), cfg.ramdisk, cfg.ramdiskImage);
            linkConfig(QStringLiteral("loadables"), cfg.loadables, cfg.loadableImage);
        }
    }

    // U-Boot legacy components.
    for (const ModelRef &ref : uImageRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.uImages.size())
            continue;
        const UImageInfo &im = out.uImages[static_cast<size_t>(ref.modelIndex)];
        const QString uid = QStringLiteral("uimage:%1").arg(ref.artifactIndex);
        const int ci = addBootComponent(uid, im.name.isEmpty() ? trEr("uImage") : im.name, QStringLiteral("uimage"),
                                        QStringLiteral("container.uimage"), QStringLiteral("/"), ref.artifactIndex, ResearchEvidence::Observed);
        if (ci >= 0) {
            BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
            c.architecture = im.archName;
            c.os = im.osName;
            c.compression = im.compressionName;
            c.loadAddress = hexValue(im.loadAddress);
            c.entryPoint = hexValue(im.entryPoint);
            c.limitations << trEr("uImage type '%1'; header CRC %2; payload CRC %3.")
                                 .arg(im.typeName, im.headerCrcValid ? trEr("valid") : trEr("invalid"),
                                      !im.dataCrcChecked ? trEr("not present/checked") : (im.dataCrcValid ? trEr("valid") : trEr("invalid")));
            addBootRelationship(rootBootId, uid, QString(), QStringLiteral("contains"), ResearchEvidence::Observed, true,
                                QStringLiteral("uImage header"), trEr("Legacy image header and payload were observed inside the analyzed bytes."));
        }
    }

    // Android boot image components.
    for (const ModelRef &ref : androidBootRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.androidBootImages.size())
            continue;
        const AndroidBootInfo &boot = out.androidBootImages[static_cast<size_t>(ref.modelIndex)];
        const QString parentId = artifactBootIndex.contains(ref.artifactIndex)
                                     ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))].id
                                     : rootBootId;
        if (artifactBootIndex.contains(ref.artifactIndex)) {
            BootComponent &pc = out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))];
            pc.os = boot.osVersion;
            pc.limitations << trEr("Android boot header v%1; cmdline and OS version are declared header metadata, not runtime facts. Stored id bytes are not verified signatures.")
                                  .arg(boot.headerVersion);
            if (boot.truncated)
                pc.limitations << trEr("Declared boot components extend beyond available bytes; truncated parts are metadata-only.");
        }
        for (const AndroidBootComponent &c : boot.components) {
            if (!c.present || c.size == 0)
                continue;
            const QString cid = QStringLiteral("androidboot:%1:%2").arg(ref.artifactIndex).arg(c.key);
            const int ci = addBootComponent(cid, c.label, c.key == QStringLiteral("kernel") ? QStringLiteral("kernel") : c.key == QStringLiteral("ramdisk") ? QStringLiteral("ramdisk")
                                                                                                                                                            : QStringLiteral("android-boot-component"),
                                            QStringLiteral("container.android-boot-") + c.key, QStringLiteral("/") + c.key,
                                            ref.artifactIndex, c.inBounds ? ResearchEvidence::Observed : ResearchEvidence::Declared);
            if (ci < 0)
                break;
            BootComponent &bc = out.bootComponents[static_cast<size_t>(ci)];
            bc.os = boot.osVersion;
            if (c.key == QStringLiteral("kernel")) {
                bc.loadAddress = hexValue(boot.kernelAddr);
            } else if (c.key == QStringLiteral("ramdisk")) {
                bc.loadAddress = hexValue(boot.ramdiskAddr);
            } else if (c.key == QStringLiteral("second")) {
                bc.loadAddress = hexValue(boot.secondAddr);
            } else if (c.key == QStringLiteral("dtb")) {
                bc.loadAddress = hexValue(boot.dtbAddr);
            }
            bc.limitations << trEr("Android boot %1 component (%2 bytes at relative offset %3); declared layout only.").arg(c.key).arg(c.size).arg(hexOffset(c.relativeOffset));
            addBootRelationship(parentId, cid, QString(), QStringLiteral("contains"), c.inBounds ? ResearchEvidence::Observed : ResearchEvidence::Declared,
                                c.inBounds, QStringLiteral("android-boot-layout"),
                                c.inBounds ? trEr("Component range lies within available image bytes according to Android boot header layout.")
                                           : trEr("Component range is declared but lies outside available image bytes."));
        }
    }

    // Android sparse images.
    for (const ModelRef &ref : androidSparseRefs) {
        if (ref.modelIndex < 0 || ref.modelIndex >= out.androidSparseImages.size())
            continue;
        const AndroidSparseInfo &sparse = out.androidSparseImages[static_cast<size_t>(ref.modelIndex)];
        if (artifactBootIndex.contains(ref.artifactIndex)) {
            BootComponent &pc = out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))];
            pc.compression = QStringLiteral("sparse");
            pc.limitations << trEr("Android sparse image declares %1 output blocks / %2 expanded bytes across %3 chunks; expansion is bounded and derived bytes are never original physical bytes.")
                                  .arg(sparse.totalBlocks)
                                  .arg(sparse.expandedSize)
                                  .arg(sparse.chunks.size());
            addBootRelationship(rootBootId, pc.id, QString(), QStringLiteral("declares"),
                                ResearchEvidence::Declared, sparse.layoutValid, QStringLiteral("sparse-header"),
                                trEr("Sparse layout is declared by the chunk table; expanded content is only produced within bounded limits."));
        }
    }

    // Device tree components/relationships.
    for (int di = 0; di < dtRefs.size(); ++di) {
        const ModelRef &ref = dtRefs[di];
        const QString did = QStringLiteral("dt:%1").arg(ref.artifactIndex);
        const QString parentId = artifactBootIndex.contains(ref.artifactIndex)
                                     ? out.bootComponents[static_cast<size_t>(artifactBootIndex.value(ref.artifactIndex))].id
                                     : rootBootId;
        const int ci = addBootComponent(did, trEr("Device tree %1").arg(di + 1), QStringLiteral("device-tree"),
                                        QStringLiteral("firmware.fdt"), QStringLiteral("/"), ref.artifactIndex, ResearchEvidence::Observed);
        if (ci >= 0) {
            BootComponent &c = out.bootComponents[static_cast<size_t>(ci)];
            const DeviceTreeDocument &doc = out.deviceTrees[static_cast<size_t>(ref.modelIndex)];
            c.limitations << trEr("Static topology: %1 nodes, %2 references, %3 interrupts, %4 clock links; runtime behavior is not established.")
                                 .arg(doc.nodes.size())
                                 .arg(doc.references.size())
                                 .arg(doc.interrupts.size())
                                 .arg(doc.clockLinks.size());
            addBootRelationship(parentId, did, QString(), QStringLiteral("contains"), ResearchEvidence::Observed, true,
                                QStringLiteral("FDT header"), trEr("Flattened device tree blob was parsed within bounds."));
        }
    }

    if (out.bootComponents.size() >= 6000 || out.bootRelationships.size() >= 12000) {
        out.truncated = true;
        addWarningLimited(out.warnings, 1024, trEr("Boot-chain component or relationship bound reached; remaining records were omitted."));
    }

    // Overall limits metadata and warnings copied from tree.
    for (const QString &w : out.embedded.warnings)
        addWarningLimited(out.warnings, 1024, w);
    out.ok = true;
    return out;
}

QJsonObject embeddedResearchToJson(const EmbeddedResearchResult &result, bool includeArtifacts,
                                   bool includeAddressRanges, bool includeSupportMatrix)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), result.ok);
    if (!result.error.isEmpty())
        o.insert(QStringLiteral("error"), result.error);
    o.insert(QStringLiteral("schema"), result.schema);
    o.insert(QStringLiteral("formatKey"), result.formatKey);
    o.insert(QStringLiteral("formatLabel"), result.formatLabel);
    o.insert(QStringLiteral("summary"), result.summary);
    o.insert(QStringLiteral("imageName"), result.imageName);
    o.insert(QStringLiteral("imageSha256"), result.imageSha256);
    o.insert(QStringLiteral("truncated"), result.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    o.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(result.limitations));
    o.insert(QStringLiteral("evidenceClassPolicy"),
             trEr("Evidence classes: declared (literal metadata), observed (structurally present bytes/ranges), inferred (resolved declared references), unknown (unresolved). None establishes runtime boot behavior."));

    o.insert(QStringLiteral("embedded"), QJsonObject::fromVariantMap(embeddedImageSummary(result.embedded)));

    if (includeArtifacts) {
        QJsonArray artifacts;
        for (const ArtifactRecord &a : result.artifacts) {
            QJsonObject ao;
            ao.insert(QStringLiteral("index"), a.index);
            ao.insert(QStringLiteral("embeddedNodeIndex"), a.embeddedNodeIndex);
            ao.insert(QStringLiteral("id"), a.id);
            ao.insert(QStringLiteral("parentId"), a.parentId);
            ao.insert(QStringLiteral("kind"), a.kind);
            ao.insert(QStringLiteral("name"), a.name);
            ao.insert(QStringLiteral("path"), a.path);
            ao.insert(QStringLiteral("formatKey"), a.formatKey);
            ao.insert(QStringLiteral("formatLabel"), a.formatLabel);
            ao.insert(QStringLiteral("physicalOffset"), a.physicalOffset == kInvalidOffset ? QJsonValue() : QJsonValue(hexOffset(a.physicalOffset)));
            ao.insert(QStringLiteral("containerOffset"), hexOffset(a.containerOffset));
            ao.insert(QStringLiteral("size"), static_cast<double>(a.size));
            ao.insert(QStringLiteral("derived"), a.derived);
            ao.insert(QStringLiteral("truncated"), a.truncated);
            ao.insert(QStringLiteral("executable"), a.executable);
            ao.insert(QStringLiteral("provenance"), a.provenance);
            ao.insert(QStringLiteral("sha256"), a.sha256);
            ao.insert(QStringLiteral("hashComplete"), a.hashComplete);
            ao.insert(QStringLiteral("hashTruncated"), a.hashTruncated);
            ao.insert(QStringLiteral("confidence"), a.confidence);
            ao.insert(QStringLiteral("evidence"), a.evidence);
            ao.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(a.warnings));
            ao.insert(QStringLiteral("attributes"), QJsonObject::fromVariantMap(a.attributes));
            artifacts.append(ao);
        }
        o.insert(QStringLiteral("artifacts"), artifacts);
    }
    if (includeAddressRanges) {
        QJsonArray ranges;
        for (const AddressRangeRecord &r : result.addressRanges) {
            QJsonObject ro;
            ro.insert(QStringLiteral("index"), r.index);
            ro.insert(QStringLiteral("id"), r.id);
            ro.insert(QStringLiteral("space"), r.space);
            ro.insert(QStringLiteral("kind"), r.kind);
            ro.insert(QStringLiteral("start"), hexValue(r.start));
            ro.insert(QStringLiteral("length"), static_cast<double>(r.length));
            ro.insert(QStringLiteral("endExclusive"), r.overflow ? QJsonValue() : QJsonValue(hexValue(r.endExclusive)));
            ro.insert(QStringLiteral("overflow"), r.overflow);
            ro.insert(QStringLiteral("supported"), r.supported);
            ro.insert(QStringLiteral("truncated"), r.truncated);
            ro.insert(QStringLiteral("label"), r.label);
            ro.insert(QStringLiteral("artifactId"), r.artifactId);
            ro.insert(QStringLiteral("provenance"), r.provenance);
            ro.insert(QStringLiteral("evidence"), researchEvidenceKey(r.evidence));
            ro.insert(QStringLiteral("attributes"), QJsonObject::fromVariantMap(r.attributes));
            ranges.append(ro);
        }
        o.insert(QStringLiteral("addressRanges"), ranges);
    }
    QJsonArray dts;
    for (int i = 0; i < result.deviceTrees.size(); ++i) {
        QJsonObject d = deviceTreeToJson(result.deviceTrees[static_cast<size_t>(i)], true, true);
        d.insert(QStringLiteral("artifactId"), result.deviceTreeArtifacts.value(i));
        dts.append(d);
    }
    o.insert(QStringLiteral("deviceTrees"), dts);
    QJsonArray ifds;
    for (const IntelDescriptorInfo &info : result.intelDescriptors)
        ifds.append(intelDescriptorToJson(info));
    o.insert(QStringLiteral("intelDescriptors"), ifds);
    QJsonArray cbfs;
    for (const CbfsInfo &info : result.cbfsImages)
        cbfs.append(cbfsInfoToJson(info));
    o.insert(QStringLiteral("cbfsImages"), cbfs);
    QJsonArray parts;
    for (const PartitionTableInfo &info : result.partitionTables)
        parts.append(partitionTableToJson(info));
    o.insert(QStringLiteral("partitionTables"), parts);
    QJsonArray uimages;
    for (const UImageInfo &info : result.uImages)
        uimages.append(uImageInfoToJson(info));
    o.insert(QStringLiteral("uImages"), uimages);
    QJsonArray androidBoots;
    for (const AndroidBootInfo &info : result.androidBootImages)
        androidBoots.append(androidBootInfoToJson(info));
    o.insert(QStringLiteral("androidBootImages"), androidBoots);
    QJsonArray androidSparse;
    for (const AndroidSparseInfo &info : result.androidSparseImages)
        androidSparse.append(androidSparseInfoToJson(info));
    o.insert(QStringLiteral("androidSparseImages"), androidSparse);
    QJsonArray fits;
    for (const FitInfo &info : result.fitImages)
        fits.append(fitInfoToJson(info));
    o.insert(QStringLiteral("fitImages"), fits);
    QJsonArray exes;
    for (const ExecutableResearchRecord &rec : result.executables)
        exes.append(executableRecordToJson(rec));
    o.insert(QStringLiteral("executables"), exes);
    QJsonArray topoNodes;
    for (const PlatformTopologyNodeRecord &t : result.topologyNodes) {
        topoNodes.append(QJsonObject{{QStringLiteral("index"), t.index},
                                     {QStringLiteral("id"), t.id},
                                     {QStringLiteral("sourceArtifactId"), t.sourceArtifactId},
                                     {QStringLiteral("dtNodeIndex"), t.dtNodeIndex},
                                     {QStringLiteral("path"), t.path},
                                     {QStringLiteral("name"), t.name},
                                     {QStringLiteral("kind"), t.kind},
                                     {QStringLiteral("label"), t.label},
                                     {QStringLiteral("compatible"), QJsonArray::fromStringList(t.compatible)},
                                     {QStringLiteral("parent"), t.parent}});
    }
    o.insert(QStringLiteral("topologyNodes"), topoNodes);
    QJsonArray topoEdges;
    for (const PlatformTopologyEdgeRecord &e : result.topologyEdges) {
        topoEdges.append(QJsonObject{{QStringLiteral("index"), e.index},
                                     {QStringLiteral("from"), e.from},
                                     {QStringLiteral("to"), e.to},
                                     {QStringLiteral("fromId"), e.fromId},
                                     {QStringLiteral("toId"), e.toId},
                                     {QStringLiteral("kind"), e.kind},
                                     {QStringLiteral("property"), e.property},
                                     {QStringLiteral("evidence"), researchEvidenceKey(e.evidence)},
                                     {QStringLiteral("detail"), e.detail},
                                     {QStringLiteral("sourceArtifactId"), e.sourceArtifactId}});
    }
    o.insert(QStringLiteral("topologyEdges"), topoEdges);
    QJsonArray comps;
    for (const BootComponent &c : result.bootComponents) {
        comps.append(QJsonObject{{QStringLiteral("index"), c.index},
                                 {QStringLiteral("id"), c.id},
                                 {QStringLiteral("name"), c.name},
                                 {QStringLiteral("kind"), c.kind},
                                 {QStringLiteral("formatKey"), c.formatKey},
                                 {QStringLiteral("path"), c.path},
                                 {QStringLiteral("artifactIndex"), c.artifactIndex},
                                 {QStringLiteral("architecture"), c.architecture},
                                 {QStringLiteral("os"), c.os},
                                 {QStringLiteral("compression"), c.compression},
                                 {QStringLiteral("loadAddress"), c.loadAddress},
                                 {QStringLiteral("entryPoint"), c.entryPoint},
                                 {QStringLiteral("sha256"), c.sha256},
                                 {QStringLiteral("resolved"), c.resolved},
                                 {QStringLiteral("present"), c.present},
                                 {QStringLiteral("evidence"), researchEvidenceKey(c.evidence)},
                                 {QStringLiteral("limitations"), QJsonArray::fromStringList(c.limitations)}});
    }
    o.insert(QStringLiteral("bootComponents"), comps);
    QJsonArray rels;
    for (const BootRelationship &r : result.bootRelationships) {
        rels.append(QJsonObject{{QStringLiteral("index"), r.index},
                                {QStringLiteral("id"), r.id},
                                {QStringLiteral("fromId"), r.fromId},
                                {QStringLiteral("toId"), r.toId},
                                {QStringLiteral("targetName"), r.targetName},
                                {QStringLiteral("kind"), r.kind},
                                {QStringLiteral("evidence"), researchEvidenceKey(r.evidence)},
                                {QStringLiteral("resolved"), r.resolved},
                                {QStringLiteral("property"), r.property},
                                {QStringLiteral("explanation"), r.explanation}});
    }
    o.insert(QStringLiteral("bootRelationships"), rels);
    if (includeSupportMatrix)
        o.insert(QStringLiteral("supportMatrix"), embeddedResearchSupportMatrixToJson());
    return o;
}

EmbeddedResearchComparison compareEmbeddedResearch(const EmbeddedResearchResult &left,
                                                   const EmbeddedResearchResult &right,
                                                   int maxDifferences)
{
    EmbeddedResearchComparison out;
    if (!left.ok || !right.ok) {
        out.error = trEr("Both embedded research results must be successful before comparison.");
        return out;
    }
    const int maxDiffs = std::max(1, maxDifferences);
    auto append = [&](const QString &category, const QString &key, const QString &change, const QString &lv,
                      const QString &rv, const QString &detail = {}) {
        if (change == QStringLiteral("added"))
            ++out.added;
        else if (change == QStringLiteral("removed"))
            ++out.removed;
        else
            ++out.changed;
        if (out.differences.size() >= maxDiffs) {
            out.truncated = true;
            return;
        }
        out.differences.append(ResearchDifference{category, key, change, lv, rv, detail});
    };
    // Artifacts keyed by path + formatKey (fall back to id).
    QHash<QString, const ArtifactRecord *> leftArts;
    QHash<QString, const ArtifactRecord *> rightArts;
    auto artifactKey = [](const ArtifactRecord &a) {
        return (a.path.isEmpty() ? a.name : a.path) + QStringLiteral("|") + a.formatKey;
    };
    for (const ArtifactRecord &a : left.artifacts)
        leftArts.insert(artifactKey(a), &a);
    for (const ArtifactRecord &a : right.artifacts)
        rightArts.insert(artifactKey(a), &a);
    for (auto it = leftArts.constBegin(); it != leftArts.constEnd(); ++it) {
        const ArtifactRecord &la = *it.value();
        const auto rit = rightArts.constFind(it.key());
        if (rit == rightArts.constEnd()) {
            append(QStringLiteral("artifact"), it.key(), QStringLiteral("removed"),
                   QStringLiteral("size=%1").arg(la.size), QString());
            continue;
        }
        const ArtifactRecord &ra = *rit.value();
        if (la.size != ra.size || la.sha256 != ra.sha256 || la.truncated != ra.truncated) {
            QString detail = trEr("size=%1->%2").arg(la.size).arg(ra.size);
            if (la.sha256 != ra.sha256) {
                if (la.sha256.isEmpty() || ra.sha256.isEmpty())
                    detail += trEr("; SHA-256 unavailable on at least one side, equality was not established");
                else
                    detail += trEr("; content hash changed");
            }
            append(QStringLiteral("artifact"), it.key(), QStringLiteral("changed"), la.sha256, ra.sha256, detail);
        }
    }
    for (auto it = rightArts.constBegin(); it != rightArts.constEnd(); ++it) {
        if (!leftArts.contains(it.key()))
            append(QStringLiteral("artifact"), it.key(), QStringLiteral("added"), QString(), QStringLiteral("size=%1").arg(it.value()->size));
    }
    // Device-tree semantic comparison (first tree on each side; additional trees summarized below).
    if (!left.deviceTrees.isEmpty() && !right.deviceTrees.isEmpty()) {
        const DeviceTreeComparison dtc = compareDeviceTrees(left.deviceTrees.front(), right.deviceTrees.front(), maxDiffs);
        out.deviceTreeComparison = deviceTreeComparisonToJson(dtc);
        if (dtc.ok) {
            for (const DtDifference &d : dtc.differences)
                append(QStringLiteral("device-tree"), d.path + QLatin1Char('|') + d.property, d.kindKey,
                       d.leftSummary, d.rightSummary, d.detail);
            if (dtc.truncated)
                out.truncated = true;
        }
    }
    if (left.deviceTrees.size() != right.deviceTrees.size())
        append(QStringLiteral("device-tree"), QStringLiteral("treeCount"), QStringLiteral("changed"),
               QString::number(left.deviceTrees.size()), QString::number(right.deviceTrees.size()));
    if (left.intelDescriptors.size() != right.intelDescriptors.size())
        append(QStringLiteral("intel-ifd"), QStringLiteral("descriptorCount"), QStringLiteral("changed"),
               QString::number(left.intelDescriptors.size()), QString::number(right.intelDescriptors.size()));
    if (left.androidBootImages.size() != right.androidBootImages.size())
        append(QStringLiteral("android-boot"), QStringLiteral("imageCount"), QStringLiteral("changed"),
               QString::number(left.androidBootImages.size()), QString::number(right.androidBootImages.size()));
    if (left.androidSparseImages.size() != right.androidSparseImages.size())
        append(QStringLiteral("android-sparse"), QStringLiteral("imageCount"), QStringLiteral("changed"),
               QString::number(left.androidSparseImages.size()), QString::number(right.androidSparseImages.size()));
    if (left.cbfsImages.size() != right.cbfsImages.size())
        append(QStringLiteral("cbfs"), QStringLiteral("imageCount"), QStringLiteral("changed"),
               QString::number(left.cbfsImages.size()), QString::number(right.cbfsImages.size()));
    if (left.partitionTables.size() != right.partitionTables.size())
        append(QStringLiteral("partition"), QStringLiteral("tableCount"), QStringLiteral("changed"),
               QString::number(left.partitionTables.size()), QString::number(right.partitionTables.size()));
    if (left.uImages.size() != right.uImages.size())
        append(QStringLiteral("uimage"), QStringLiteral("imageCount"), QStringLiteral("changed"),
               QString::number(left.uImages.size()), QString::number(right.uImages.size()));
    if (left.fitImages.size() != right.fitImages.size())
        append(QStringLiteral("fit"), QStringLiteral("imageCount"), QStringLiteral("changed"),
               QString::number(left.fitImages.size()), QString::number(right.fitImages.size()));
    // Executable architecture summary differences keyed by path.
    QHash<QString, const ExecutableResearchRecord *> lex;
    QHash<QString, const ExecutableResearchRecord *> rex;
    for (const ExecutableResearchRecord &e : left.executables)
        lex.insert(e.path, &e);
    for (const ExecutableResearchRecord &e : right.executables)
        rex.insert(e.path, &e);
    for (auto it = lex.constBegin(); it != lex.constEnd(); ++it) {
        const auto rit = rex.constFind(it.key());
        if (rit == rex.constEnd()) {
            append(QStringLiteral("executable"), it.key(), QStringLiteral("removed"), it.value()->info.format, QString());
            continue;
        }
        if (it.value()->archKey != rit.value()->archKey || it.value()->info.bits != rit.value()->info.bits ||
            it.value()->info.endianness != rit.value()->info.endianness || it.value()->sha256 != rit.value()->sha256) {
            append(QStringLiteral("executable"), it.key(), QStringLiteral("changed"),
                   QStringLiteral("%1/%2bit/%3").arg(it.value()->archKey).arg(it.value()->info.bits).arg(it.value()->info.endianness),
                   QStringLiteral("%1/%2bit/%3").arg(rit.value()->archKey).arg(rit.value()->info.bits).arg(rit.value()->info.endianness),
                   it.value()->sha256 != rit.value()->sha256 ? trEr("content hash changed") : trEr("architecture metadata changed"));
        }
    }
    for (auto it = rex.constBegin(); it != rex.constEnd(); ++it) {
        if (!lex.contains(it.key()))
            append(QStringLiteral("executable"), it.key(), QStringLiteral("added"), QString(), it.value()->info.format);
    }
    // Address-range summary (by space/kind count and total length) and bounded exact additions/removals.
    QHash<QString, const AddressRangeRecord *> lranges;
    QHash<QString, const AddressRangeRecord *> rranges;
    auto rangeKey = [](const AddressRangeRecord &r) {
        return QStringLiteral("%1|%2|%3|%4").arg(r.space, r.kind, hexValue(r.start)).arg(r.length);
    };
    for (const AddressRangeRecord &r : left.addressRanges)
        lranges.insert(rangeKey(r), &r);
    for (const AddressRangeRecord &r : right.addressRanges)
        rranges.insert(rangeKey(r), &r);
    for (auto it = lranges.constBegin(); it != lranges.constEnd(); ++it) {
        if (!rranges.contains(it.key()))
            append(QStringLiteral("address-range"), it.key(), QStringLiteral("removed"), it.value()->label, QString());
    }
    for (auto it = rranges.constBegin(); it != rranges.constEnd(); ++it) {
        if (!lranges.contains(it.key()))
            append(QStringLiteral("address-range"), it.key(), QStringLiteral("added"), QString(), it.value()->label);
    }
    if (left.bootComponents.size() != right.bootComponents.size())
        append(QStringLiteral("boot-chain"), QStringLiteral("componentCount"), QStringLiteral("changed"),
               QString::number(left.bootComponents.size()), QString::number(right.bootComponents.size()));
    if (left.bootRelationships.size() != right.bootRelationships.size())
        append(QStringLiteral("boot-chain"), QStringLiteral("relationshipCount"), QStringLiteral("changed"),
               QString::number(left.bootRelationships.size()), QString::number(right.bootRelationships.size()));
    out.summary.insert(QStringLiteral("leftFormat"), left.formatKey);
    out.summary.insert(QStringLiteral("rightFormat"), right.formatKey);
    out.summary.insert(QStringLiteral("leftArtifacts"), left.artifacts.size());
    out.summary.insert(QStringLiteral("rightArtifacts"), right.artifacts.size());
    out.summary.insert(QStringLiteral("leftDeviceTrees"), left.deviceTrees.size());
    out.summary.insert(QStringLiteral("rightDeviceTrees"), right.deviceTrees.size());
    out.summary.insert(QStringLiteral("leftExecutables"), left.executables.size());
    out.summary.insert(QStringLiteral("rightExecutables"), right.executables.size());
    out.summary.insert(QStringLiteral("added"), out.added);
    out.summary.insert(QStringLiteral("removed"), out.removed);
    out.summary.insert(QStringLiteral("changed"), out.changed);
    if (out.truncated)
        out.warnings.append(trEr("Comparison difference list was capped at %1 entries; counts cover all compared entries.").arg(maxDiffs));
    out.ok = true;
    return out;
}

QJsonObject embeddedResearchComparisonToJson(const EmbeddedResearchComparison &comparison)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), comparison.ok);
    if (!comparison.error.isEmpty())
        o.insert(QStringLiteral("error"), comparison.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.embedded-research.compare.v1"));
    o.insert(QStringLiteral("truncated"), comparison.truncated);
    o.insert(QStringLiteral("added"), comparison.added);
    o.insert(QStringLiteral("removed"), comparison.removed);
    o.insert(QStringLiteral("changed"), comparison.changed);
    o.insert(QStringLiteral("summary"), comparison.summary);
    o.insert(QStringLiteral("deviceTreeComparison"), comparison.deviceTreeComparison);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(comparison.warnings));
    QJsonArray diffs;
    for (const ResearchDifference &d : comparison.differences) {
        diffs.append(QJsonObject{{QStringLiteral("category"), d.category},
                                 {QStringLiteral("key"), d.key},
                                 {QStringLiteral("change"), d.change},
                                 {QStringLiteral("left"), d.left},
                                 {QStringLiteral("right"), d.right},
                                 {QStringLiteral("detail"), d.detail}});
    }
    o.insert(QStringLiteral("differences"), diffs);
    o.insert(QStringLiteral("limitations"),
             trEr("Semantic comparison reports static differences only. Missing hashes or truncated metadata are not equivalent to proven equality, and no runtime behavior equivalence is claimed."));
    return o;
}

} // namespace fs
