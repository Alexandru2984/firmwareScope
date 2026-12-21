#include "acpi/Acpi.h"
#include "ai/Ai.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "development/DevelopmentBuild.h"
#include "development/DevelopmentTemplates.h"
#include "development/DevelopmentTypes.h"
#include "development/DevelopmentValidation.h"
#include "development/Edk2Descriptors.h"
#include "executables/Disassembler.h"
#include "executables/Executable.h"
#include "firmware/Depex.h"
#include "firmware/DependencyAnalysis.h"
#include "comparison/ExecutableCompare.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedResearch.h"
#include "formats/DeviceTree.h"
#include "firmware/StructureScanner.h"
#include "firmware/UefiDecompress.h"
#include "search/Search.h"
#include "lab/LabCommon.h"
#include "lab/LabCampaign.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"
#include "forensics/ChangeImpact.h"
#include "forensics/CaseWorkflow.h"
#include "forensics/CaseTemplates.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "research/BinaryResearch.h"
#include "research/FunctionCompare.h"
#include "research/SbomEvolution.h"
#include "workspace/WorkspaceTools.h"
#include "intelligence/IntelligenceTypes.h"
#include "intelligence/SecurityAnalysis.h"
#include "intelligence/UefiIntelligence.h"
#include "intelligence/FirmwareForensics.h"
#include "intelligence/FirmwareSemanticDiff.h"
#include "intelligence/IntelligenceGraph.h"

#include <QCoreApplication>
#include <QByteArray>
#include <QJsonDocument>

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <zlib.h>
#include <new>
#include <vector>

namespace {

void fuzzPutLe16(QByteArray &out, qsizetype off, quint16 v)
{
    out[off] = static_cast<char>(v & 0xFF);
    out[off + 1] = static_cast<char>((v >> 8) & 0xFF);
}

void fuzzPutLe32(QByteArray &out, qsizetype off, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void fuzzPutLe64(QByteArray &out, qsizetype off, quint64 v)
{
    for (int i = 0; i < 8; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

quint32 fuzzRawCrc(const QByteArray &data)
{
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, reinterpret_cast<const Bytef *>(data.constData()), static_cast<uInt>(data.size()));
    return static_cast<quint32>(crc & 0xFFFFFFFFu) ^ 0xFFFFFFFFu;
}

QByteArray fuzzUbifsNode(quint8 type, quint64 sqnum, const QByteArray &payload)
{
    QByteArray node(24 + payload.size(), '\0');
    fuzzPutLe32(node, 0, 0x06101831u);
    fuzzPutLe64(node, 8, sqnum);
    fuzzPutLe32(node, 16, static_cast<quint32>(node.size()));
    node[20] = static_cast<char>(type);
    std::memcpy(node.data() + 24, payload.constData(), static_cast<size_t>(payload.size()));
    fuzzPutLe32(node, 4, fuzzRawCrc(node.mid(8)));
    return node;
}

QByteArray fuzzUbifsInode(quint64 sqnum, quint32 inum, quint32 mode, quint64 size, quint32 nlink = 1)
{
    QByteArray p(136, '\0');
    fuzzPutLe32(p, 0, inum);
    fuzzPutLe32(p, 4, 0);
    fuzzPutLe64(p, 16, 1);
    fuzzPutLe64(p, 24, size);
    fuzzPutLe32(p, 68, nlink);
    fuzzPutLe32(p, 80, mode);
    return fuzzUbifsNode(0, sqnum, p);
}

QByteArray fuzzUbifsDent(quint64 sqnum, quint32 parent, const char *name, quint64 target, quint8 itype)
{
    QByteArray p(32, '\0');
    fuzzPutLe32(p, 0, parent);
    fuzzPutLe32(p, 4, (2u << 29) | 0x1234u);
    fuzzPutLe64(p, 16, target);
    p[25] = static_cast<char>(itype);
    const QByteArray n(name);
    fuzzPutLe16(p, 26, static_cast<quint16>(n.size()));
    p.append(n);
    return fuzzUbifsNode(2, sqnum, p);
}

QByteArray fuzzUbifsData(quint64 sqnum, quint32 inum, quint32 declaredSize, quint16 compr, const QByteArray &payload)
{
    QByteArray p(24, '\0');
    fuzzPutLe32(p, 0, inum);
    fuzzPutLe32(p, 4, 1u << 29);
    fuzzPutLe32(p, 16, declaredSize);
    fuzzPutLe16(p, 20, compr);
    fuzzPutLe16(p, 22, 0);
    p.append(payload);
    return fuzzUbifsNode(1, sqnum, p);
}

// Builds a bounded synthetic UBIFS image with valid CRCs from fuzz bytes so the fuzz
// harness exercises deep inode/dentry/data parsing and bounded block decoders even when
// arbitrary inputs fail the superblock CRC check.
QByteArray fuzzUbifsImage(const uint8_t *data, size_t size)
{
    const quint32 lebSize = 4096;
    const quint32 lebCount = 2;
    QByteArray image(static_cast<qsizetype>(lebSize) * lebCount, '\0');
    QByteArray sb(4072, '\0');
    sb[2] = 0;
    sb[3] = 0;
    fuzzPutLe32(sb, 8, 2048);
    fuzzPutLe32(sb, 12, lebSize);
    fuzzPutLe32(sb, 16, lebCount);
    fuzzPutLe32(sb, 20, 8);
    fuzzPutLe64(sb, 24, 65536);
    fuzzPutLe32(sb, 48, 8);
    fuzzPutLe32(sb, 56, static_cast<quint32>(4 + (size > 2 ? (data[2] & 1u) : 0)));
    fuzzPutLe16(sb, 60, static_cast<quint16>(size > 0 ? (data[0] & 3u) : 0));
    fuzzPutLe32(sb, 80, 1);
    const QByteArray sbNode = fuzzUbifsNode(6, 1, sb);
    std::memcpy(image.data(), sbNode.constData(), static_cast<size_t>(sbNode.size()));

    QByteArray leb1;
    auto place = [&](const QByteArray &node) {
        leb1.append(node);
        const qsizetype pad = ((node.size() + 7) & ~qsizetype(7)) - node.size();
        if (pad > 0)
            leb1.append(QByteArray(pad, '\0'));
    };
    place(fuzzUbifsInode(2, 1, 0040755, 512, 3));
    const size_t take = std::min<size_t>(size > 4 ? size - 4 : 0, 2600);
    const QByteArray payload(reinterpret_cast<const char *>(data) + (size > 4 ? 4 : 0), static_cast<qsizetype>(take));
    const quint16 compr = static_cast<quint16>(size > 0 ? (data[0] & 3u) : 0);
    quint64 declared = static_cast<quint64>(payload.size());
    if (compr != 0) {
        const quint32 hi = size > 2 ? data[2] : 0;
        const quint32 lo = size > 3 ? data[3] : 0;
        declared = 1u + (((hi << 8) | lo) % 4096u);
    }
    place(fuzzUbifsInode(3, 2, 0100644, declared, 1));
    if (!payload.isEmpty()) {
        place(fuzzUbifsData(4, 2, static_cast<quint32>(declared), compr, payload));
    }
    place(fuzzUbifsDent(5, 1, "f", 2, 0));
    if (leb1.size() <= static_cast<qsizetype>(lebSize))
        std::memcpy(image.data() + lebSize, leb1.constData(), static_cast<size_t>(leb1.size()));
    return image;
}

} // namespace

// libFuzzer entry point. The harness treats input strictly as untrusted bytes:
// no parsed string is executed, no files are written and all recursion, node,
// decompression and disassembly limits are bounded tightly for fuzzing speed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data || size == 0 || size > 64 * 1024)
        return 0;

    // Qt translations are not required for parser behaviour; avoid needing an application object
    // for every fuzz iteration. QCoreApplication is created lazily in case a translator is queried.
    static int argc = 1;
    static char arg0[] = "fuzz_firmware";
    static char *argv[] = {arg0, nullptr};
    static QCoreApplication *app = nullptr;
    if (!app && qEnvironmentVariableIsSet("FS_FUZZ_QT_APP")) {
        app = new QCoreApplication(argc, argv);
    }

    try {
        const QByteArray bytes(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size));
        // 1.5.0 firmware intelligence pure parsers: untrusted path normalization, stable identifiers
        // and explicit offline rule-pack JSON validation (no files are read, written or executed).
        (void)fs::normalizeFirmwarePath(QString::fromUtf8(bytes.left(1024)));
        (void)fs::stableIntelFindingId(QStringLiteral("FSI-FUZZ"), QString::fromUtf8(bytes.left(512)));
        {
            const fs::SecurityRulePack rulePack = fs::parseSecurityRulePackJson(bytes.left(16 * 1024));
            (void)rulePack.ok;
            (void)rulePack.error;
        }
        // Laboratory parsers are pure bounded metadata readers; fuzz QMP lines, serial traces
        // (with hostile guest text) and variable-store/NVRAM records without writing or executing.
        (void)fs::parseLabQmpLine(bytes.left(2048), 0, QStringLiteral("2026-12-19T00:00:00Z"));
        (void)fs::parseLabSerialTrace(bytes, 64, 128);
        (void)fs::parseLabNvramStore(bytes.left(8192), QStringLiteral("fuzz"));

        // Versioned HardwareScope exchange import/validation, typed projections and redaction.
        // Bounds (16 MiB/depth 32/60k nodes) are tighter than the fuzz input cap; no writes occur.
        const fs::ExchangeDocument exchange = fs::parseExchangeDocument(bytes);
        (void)fs::exchangeDocumentToJson(exchange);
        if (exchange.ok) {
            (void)fs::hardwareObservationFromExchange(exchange);
            (void)fs::telemetryWindowsFromExchange(exchange);
            (void)fs::incidentsFromExchange(exchange);
            (void)fs::platformSnapshotFromExchange(exchange);
            const fs::RedactionResult redacted = fs::applyRedaction(exchange.raw, fs::RedactionPolicy{});
            (void)fs::redactionPreviewToJson(fs::previewRedaction(exchange.raw, fs::RedactionPolicy{}));
            (void)fs::redactionPolicyToJson(fs::RedactionPolicy{});
            if (!redacted.document.isEmpty())
                (void)fs::parseExchangeDocument(QJsonDocument(redacted.document).toJson(QJsonDocument::Compact));
            if (exchange.documentType == QStringLiteral("virtual_laboratory_observation"))
                (void)fs::virtualExperimentExchangePayload(fs::LabExperimentResult{});
        }
        // Portable metadata-only case bundle parsing/integrity/signature verification is pure and
        // read-only; hostile bundle shapes must never trigger file writes or crashes.
        {
            QString berr;
            const fs::CaseBundleVerification bv = fs::verifyCaseBundleBytes(bytes, fs::CaseBundleVerificationOptions{}, &berr);
            (void)fs::caseBundleVerificationToJson(bv);
        }
        // 1.3.0 Development Studio descriptor parsers and profile validators are pure bounded readers;
        // no template project is created, no source is written and no build/tool execution occurs.
        {
            const QString fuzzPath = QStringLiteral("fuzz-input");
            const QString text = QString::fromUtf8(bytes.left(64 * 1024));
            const fs::Edk2InfModel inf = fs::parseEdk2InfText(text, fuzzPath, fs::CancellationToken{});
            (void)fs::edk2InfToJson(inf);
            const fs::Edk2DecModel dec = fs::parseEdk2DecText(text, fuzzPath, fs::CancellationToken{});
            (void)fs::edk2DecToJson(dec);
            const fs::Edk2DscModel dsc = fs::parseEdk2DscText(text, fuzzPath, fs::CancellationToken{});
            (void)fs::edk2DscToJson(dsc);
            const fs::Edk2FdfModel fdf = fs::parseEdk2FdfText(text, fuzzPath, fs::CancellationToken{});
            (void)fs::edk2FdfToJson(fdf);
            for (const fs::DescriptorDiagnostic &d : inf.diagnostics)
                (void)fs::descriptorDiagnosticToJson(d);
            const QJsonDocument jd = QJsonDocument::fromJson(bytes);
            if (jd.isObject()) {
                const QJsonObject o = jd.object();
                QString perr;
                const fs::DevelopmentBuildProfile bp = fs::developmentBuildProfileFromJson(o, &perr);
                (void)fs::validateDevelopmentBuildProfile(bp, &perr);
                (void)fs::developmentBuildProfileHash(bp);
                (void)fs::developmentBuildProfileToJson(bp);
                const fs::DevelopmentValidationProfile vp = fs::developmentValidationProfileFromJson(o, &perr);
                (void)fs::validateDevelopmentValidationProfile(vp, &perr);
                (void)fs::developmentValidationProfileHash(vp);
                (void)fs::developmentValidationProfileToJson(vp);
                (void)fs::developmentProjectManifestFromJson(o, &perr);
                (void)fs::validateDevelopmentProjectManifest(fs::DevelopmentProjectManifest{}, &perr);
                (void)fs::isKnownDevelopmentTrustClass(o.value(QStringLiteral("trustClass")).toString());
                (void)fs::developmentTrustClassDescription(o.value(QStringLiteral("trustClass")).toString());
            }
        }
        // Evidence manifest parsing/signature verification over hostile signature metadata.
        {
            QString merr;
            const fs::EvidenceManifest manifest = fs::evidenceManifestFromJson(bytes, &merr);
            if (manifest.schema == QString::fromLatin1(fs::kEvidenceManifestSchema)) {
                const QHash<QString, QByteArray> empty;
                (void)fs::verifyEvidenceManifest(manifest, empty);
                (void)fs::verifyEvidenceManifestSignature(manifest, bytes.left(4096));
            }
        }
        // Campaign manifest/result parsing and bounded estimation/regression analysis from hostile JSON.
        {
            const QJsonDocument jd = QJsonDocument::fromJson(bytes);
            if (jd.isObject()) {
                QString cerr;
                const fs::LabCampaignManifest cm = fs::labCampaignManifestFromJson(jd.object(), &cerr);
                (void)fs::validateLabCampaignManifest(cm, &cerr);
                (void)fs::estimateLabCampaignResources(cm, &cerr);
                const fs::LabCampaignResult cr = fs::labCampaignResultFromJson(jd.object(), &cerr);
                (void)fs::compareLabCampaignResults(cr, cr);
                if (cm.schema == QString::fromLatin1(fs::kCampaignSchema) && cr.schema == QString::fromLatin1(fs::kCampaignResultSchema))
                    (void)fs::analyzeLabCampaignRegression(cm, cr);
                (void)fs::buildFirmwareChangeImpact(jd.object(), QString(), QString(), {}, {}, {}, {});
                fs::InvestigationTemplate tpl;
                (void)fs::investigationTemplateFromJson(jd.object(), tpl);
                QJsonObject sanitized;
                (void)fs::sanitizeWorkspaceSettings(jd.object(), sanitized);
            }
        }
        auto source = std::make_shared<fs::VectorByteSource>(bytes, "fuzz-input");

        fs::ParseOptions options;
        options.maxDepth = 12;
        options.maxNodes = 4000;
        options.maxFilesPerVolume = 512;
        options.maxFirmwareVolumes = 16;
        options.maxDecompressedPerStream = 512 * 1024;
        options.maxTotalDecompressed = 1024 * 1024;
        options.maxDecompressionRatio = 64;
        fs::CancellationToken token;
        auto image = fs::parseFirmware(source, options, token);
        fs::StructureScanOptions structureOptions;
        structureOptions.maxMicrocodeScanBytes = 4096;
        structureOptions.maxMicrocodes = 8;
        structureOptions.maxAmdDirectories = 8;
        (void)fs::scanFirmwareStructures(*source, structureOptions, token);
        if (image && image->root) {
            // ACPI embedded scan is bounded by the fixture size.
            fs::scanAcpi(*source, token);

            std::vector<fs::ExecutableInfo> executables = fs::discoverFirmwareExecutables(*image, token);
            fs::EntropyResult entropy;
            if (size >= 16) {
                fs::EntropyOptions eo;
                eo.windowSize = static_cast<uint32_t>(std::min<size_t>(size, 512));
                if (eo.windowSize >= 16)
                    entropy = fs::computeEntropy(*source, eo, token);
            }
            fs::ReviewInputs review;
            review.image = image.get();
            if (entropy.ok)
                review.entropy = &entropy;
            if (executables.size() <= 64)
                review.executables = &executables;
            (void)fs::buildSecurityReview(review);

            // Dependency expression parsing over raw bytes is itself an attack surface.
            fs::parseDepex(fs::Bytes(data, std::min<size_t>(size, 4096)));
            (void)fs::analyzeFirmwareDependencies(*image, token);
            // 1.6.0 UEFI intelligence, forensics timeline/graph and semantic differential pure parsers.
            {
                fs::UefiIntelligenceOptions uo;
                uo.maxModuleHashBytes = 64 * 1024;
                uo.maxTotalHashBytes = 128 * 1024;
                uo.maxSectionHashBytes = 32 * 1024;
                uo.maxTotalSectionHashBytes = 64 * 1024;
                const fs::UefiIntelligence ui = fs::analyzeUefiIntelligence(*image, {}, {}, uo, token);
                const QJsonObject uj = ui.toJson();
                (void)fs::UefiIntelligence::fromJson(uj);
                if (ui.isUefi && !ui.modules.isEmpty()) {
                    (void)fs::readUefiModulePayload(*image, ui.modules.front().id, 64 * 1024, token);
                    (void)fs::uefiExecutableModuleIds(ui);
                }
                fs::ForensicAnnotation ann;
                ann.id = QStringLiteral("ann-fuzz");
                ann.investigationId = QStringLiteral("inv-fuzz");
                ann.targetType = QStringLiteral("firmware");
                ann.targetId = QStringLiteral("firmware:root");
                ann.classification = QStringLiteral("hypothesis");
                ann.text = QString::fromUtf8(bytes.left(256));
                ann.eventTimestamp = QString::fromUtf8(bytes.mid(0, std::min<size_t>(size, 20)));
                QVector<fs::ForensicAnnotation> anns{ann};
                fs::ForensicTimelineOptions tlo;
                tlo.maxEvents = 64;
                (void)fs::buildForensicTimeline(fs::FirmwareAnalysisSnapshot{}, anns, tlo, token).toJson();
                fs::FirmwareAnalysisSnapshot snap;
                snap.imageName = QStringLiteral("fuzz");
                snap.sha256 = QString(64, QLatin1Char('a'));
                snap.imageSize = size;
                snap.formatKey = QStringLiteral("fuzzed");
                snap.uefi = uj;
                if (!ui.modules.isEmpty()) {
                    fs::FirmwareArtifactNode a;
                    a.index = 0;
                    a.path = QStringLiteral("/fuzz");
                    a.mtime = static_cast<uint64_t>(size) * 1000ULL;
                    snap.artifacts.append(a);
                    fs::FirmwareFinding f;
                    f.id = QStringLiteral("FSI-FUZZ");
                    f.ruleId = QStringLiteral("FSI-UEFI-001");
                    f.title = QStringLiteral("fuzz finding");
                    f.severity = QStringLiteral("low");
                    f.confidence = QStringLiteral("heuristic");
                    f.affectedPath = a.path;
                    fs::FirmwareEvidenceRef ev;
                    ev.kind = QStringLiteral("file_path");
                    ev.path = a.path;
                    f.evidence.append(ev);
                    snap.findings.append(f);
                }
                fs::IntelligenceGraphOptions go;
                go.maxNodes = 64;
                go.maxEdges = 96;
                go.maxSectionsPerModule = 3;
                go.maxEvidencePerFinding = 2;
                const fs::IntelligenceGraph g = fs::buildIntelligenceGraph(snap, anns, go, token);
                (void)fs::renderIntelligenceGraphDot(g);
                (void)fs::filterIntelligenceGraph(g, QString::fromUtf8(bytes.left(32)), QString(), true, 32).toJson();
                fs::SemanticDiffOptions so;
                so.maxChangesPerCategory = 64;
                so.maxSecurityChecks = 32;
                so.maxUncertain = 32;
                (void)fs::compareFirmwareSemantics(snap, snap, so, token).toJson();
            }
            // Multi-format embedded probing/parsing with tight bounds; no extraction writes or execution.
            fs::EmbeddedProbeOptions embeddedOptions;
            embeddedOptions.limits.maxDepth = 6;
            embeddedOptions.limits.maxNodes = 512;
            embeddedOptions.limits.maxFiles = 256;
            embeddedOptions.limits.maxFilesystemEntries = 256;
            embeddedOptions.limits.maxNestedImages = 8;
            embeddedOptions.limits.maxSingleDecompressedBytes = 128 * 1024;
            embeddedOptions.limits.maxTotalDecompressedBytes = 256 * 1024;
            embeddedOptions.limits.maxDecompressionRatio = 64;
            embeddedOptions.limits.maxCpuTimeMs = 50;
            embeddedOptions.limits.maxReadBytes = 256 * 1024;
            embeddedOptions.limits.maxHashBytes = 128 * 1024;
            const fs::EmbeddedImageResult embedded = fs::analyzeEmbeddedImage(source, embeddedOptions, token);
            if (embedded.ok) {
                (void)fs::analyzeEmbeddedLinux(embedded, embeddedOptions.limits, token);
                for (const fs::EmbeddedNode &node : embedded.nodes) {
                    if (node.content && node.content->size <= 256)
                        (void)fs::readEmbeddedNodeAll(node, nullptr, token, 256);
                }
            }
            // Synthetic UBIFS image with valid CRCs so mutated fuzz bytes reach inode/dentry/data
            // parsing and bounded LZO/zlib/zstd block decoding instead of stopping at header CRC.
            {
                const QByteArray ubifsImage = fuzzUbifsImage(data, size);
                auto ubifsSource = std::make_shared<fs::VectorByteSource>(ubifsImage, "fuzz-ubifs");
                fs::EmbeddedProbeOptions ubifsOptions = embeddedOptions;
                ubifsOptions.limits.maxNodes = 64;
                ubifsOptions.limits.maxFiles = 32;
                ubifsOptions.limits.maxFileExtractBytes = 4096;
                ubifsOptions.limits.maxReadBytes = 8192;
                ubifsOptions.limits.maxHashBytes = 4096;
                ubifsOptions.limits.maxCpuTimeMs = 40;
                const fs::EmbeddedImageResult ubifsResult = fs::analyzeEmbeddedImage(ubifsSource, ubifsOptions, token);
                for (const fs::EmbeddedNode &node : ubifsResult.nodes) {
                    if (node.content && node.content->size <= 4096)
                        (void)fs::readEmbeddedNodeAll(node, nullptr, token, 4096);
                }
            }
            // 1.1.0 embedded research: bounded device-tree semantics, IFD/CBFS/partition
            // structures, FIT/uImage models and unified artifact/address-space/boot-chain analysis.
            {
                fs::DeviceTreeLimits dt;
                dt.maxNodes = 96;
                dt.maxDepth = 12;
                dt.maxProperties = 256;
                dt.maxTokens = 1024;
                dt.maxMetadataBytes = 64 * 1024;
                dt.maxBlobBytes = 8192;
                dt.maxTopologyNodes = 64;
                dt.maxPropertyBytes = 4096;
                const fs::DeviceTreeDocument tree = fs::parseDeviceTree(*source, 0, size, dt, token);
                if (tree.ok) {
                    (void)fs::deviceTreeToJson(tree, true, true);
                    (void)fs::deviceTreeSummaryToJson(tree);
                    (void)fs::compareDeviceTrees(tree, tree, 64);
                    (void)fs::parseFitImage(tree, size, source.get(), token);
                }
                (void)fs::parseIntelDescriptor(*source, 0, size, token);
                (void)fs::parseCbfs(*source, 0, size, embeddedOptions.limits, token);
                (void)fs::parsePartitionTable(*source, 0, size, token);
                (void)fs::parseUImageLegacy(*source, 0, size, token);
                {
                    const fs::AndroidBootInfo boot = fs::parseAndroidBootImage(*source, 0, size, token, true, 4096);
                    (void)fs::androidBootInfoToJson(boot);
                    const fs::AndroidSparseInfo sparse = fs::parseAndroidSparseImage(*source, 0, size, token, 64);
                    (void)fs::androidSparseInfoToJson(sparse);
                    QByteArray expanded;
                    QString expandError;
                    fs::AndroidSparseInfo expandedInfo;
                    (void)fs::expandAndroidSparseImage(*source, 0, size, 64 * 1024, 32.0, expanded, token, &expandError, &expandedInfo);
                }
                fs::EmbeddedResearchOptions ro;
                ro.probe = embeddedOptions;
                ro.probe.limits.maxCpuTimeMs = 60;
                ro.maxSemanticPayloadBytes = 64 * 1024;
                ro.maxHashBytes = 64 * 1024;
                ro.maxArtifacts = 160;
                ro.maxAddressRanges = 256;
                ro.maxDeviceTrees = 2;
                ro.maxExecutables = 8;
                ro.maxArtifactsHashed = 32;
                const fs::EmbeddedResearchResult rr = fs::analyzeEmbeddedResearch(source, ro, token);
                (void)fs::embeddedResearchToJson(rr, true, true, false);
                (void)fs::compareEmbeddedResearch(rr, rr, 64);
            }
            // Normalized executable comparison of two bounded slices.
            const fs::Bytes slice(data, std::min<size_t>(size, 2048));
            (void)fs::compareExecutablePayloads(slice, slice, token);
            // 1.2.0 binary feature/similarity/function/SBOM research over bounded hostile input.
            {
                const QByteArray sliceBytes(reinterpret_cast<const char *>(data), static_cast<qsizetype>(std::min<size_t>(size, 2048)));
                const fs::BinaryFeatureRecord bf = fs::extractBinaryFeaturesFromPayload(sliceBytes, token);
                (void)fs::binaryFeaturesToJson(bf);
                fs::BinarySimilarityResult sim = fs::compareBinaryFeatures(bf, bf, {}, token);
                (void)fs::binarySimilarityResultToJson(sim);
                (void)fs::renderBinarySimilarityMarkdown(sim);
                (void)fs::binaryFeatureDimensionTokens(bf);
                if (bf.ok) {
                    const fs::BinaryFeatureIndex index(QVector<fs::BinaryFeatureRecord>{bf});
                    fs::BinaryCandidateOptions co;
                    co.maxCandidates = 8;
                    co.maxComparisons = 8;
                    co.maxResults = 4;
                    const fs::BinaryCandidateSearchResult cs = index.search(bf.artifactSha, co, QString(), bf.path, token);
                    (void)fs::binaryCandidateSearchToJson(cs);
                }
                fs::FunctionCompareOptions fo;
                fo.maxFunctions = 8;
                fo.maxInstructionsPerFunction = 128;
                fo.maxFunctionBytes = 16 * 1024;
                const fs::FunctionInventory fi = fs::analyzeFunctions(sliceBytes, fo, token);
                (void)fs::functionInventoryToJson(fi);
                const fs::FunctionCompareResult fc = fs::compareFunctions(sliceBytes, sliceBytes, fo, token);
                (void)fs::functionCompareToJson(fc);
                (void)fs::renderFunctionCompareMarkdown(fc);
                fs::SbomDocumentCompareOptions so;
                so.maxEntries = 16;
                so.maxRelationships = 32;
                const QByteArray small = bytes.left(4096);
                const fs::SbomDocumentCompareResult sc = fs::compareSbomDocuments(small, small, so, token);
                (void)fs::sbomDocumentCompareToJson(sc);
                (void)fs::renderSbomDocumentCompareMarkdown(sc);
            }
            // Exercise both UEFI standard and Tiano compressed bitstream decoders with tight bounds.
            fs::UefiDecompressLimits uefiLimits;
            uefiLimits.maxInput = 64 * 1024;
            uefiLimits.maxOutput = 256 * 1024;
            uefiLimits.maxRatio = 64;
            uefiLimits.maxTimeMs = 25;
            (void)fs::decompressUefi(fs::Bytes(data, size), fs::UefiCompressionVersion::UefiStandard, uefiLimits, token);
            (void)fs::decompressUefi(fs::Bytes(data, size), fs::UefiCompressionVersion::Tiano, uefiLimits, token);
            // Disassemble a bounded window for each major architecture supported by Capstone.
            fs::DisasmOptions d;
            d.length = std::min<size_t>(size, 256);
            d.maxInstructions = 64;
            for (const char *arch : {"x86-16", "x86-32", "x64", "arm", "thumb", "arm64"}) {
                d.arch = QString::fromLatin1(arch);
                (void)fs::disassemble(fs::Bytes(data, size), d, token);
            }
            // Context builder must keep hostile evidence inside JSON strings.
            QList<fs::AiContextSection> sections;
            sections.append({QStringLiteral("fuzz:input"), QStringLiteral("fuzz"),
                             QString::fromUtf8(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size)).left(2048), 10});
            const auto bundle = fs::buildAssistantContext(QStringLiteral("summary"), QStringLiteral("fuzz"), QString(), sections, 256);
            (void)fs::validateEvidenceReferences(bundle.text.left(256), bundle);
        }
    } catch (const fs::Cancelled &) {
        // Cancellation is a valid bounded outcome for this harness.
    } catch (const std::bad_alloc &) {
        // Allocation failure on a hostile declared size must not crash the fuzzer; the application
        // treats such failures as recoverable worker errors.
    } catch (...) {
        // Parsers are designed not to throw on malformed input. Swallow only to keep libFuzzer
        // exploring; any assertion or sanitizer finding still terminates the process.
    }
    return 0;
}
