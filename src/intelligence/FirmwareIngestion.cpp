#include "intelligence/FirmwareIngestion.h"

#include "analysis/Analysis.h"
#include "core/FormatDetection.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedResearch.h"
#include "security/SecurityInventory.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <vector>

namespace fs {
namespace {

QString trIntelIng(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

QString classifyInventoryCategory(const EmbeddedNode &node, const QString &fileType, const QSet<int> &certNodes)
{
    const QString path = normalizeFirmwarePath(node.path);
    const QString lower = path.toLower();
    const QString type = fileType.toLower();
    if (node.kind == EmbeddedNodeKind::Symlink)
        return QStringLiteral("symlink");
    if (node.kind == EmbeddedNodeKind::Hardlink)
        return QStringLiteral("hardlink");
    if (node.kind == EmbeddedNodeKind::CharDevice || node.kind == EmbeddedNodeKind::BlockDevice)
        return QStringLiteral("device");
    if (node.kind == EmbeddedNodeKind::Fifo || node.kind == EmbeddedNodeKind::Socket)
        return QStringLiteral("other");
    if (certNodes.contains(node.index) || type.contains(QStringLiteral("cert")))
        return QStringLiteral("certificate");
    if (lower.startsWith(QStringLiteral("/etc/init.d/")) || lower.startsWith(QStringLiteral("/etc/rc")) ||
        lower.contains(QStringLiteral("/systemd/")) || lower.endsWith(QStringLiteral(".service")) ||
        lower.endsWith(QStringLiteral("/rc.local")) || lower.endsWith(QStringLiteral("/rcs")) ||
        lower.endsWith(QStringLiteral("/inittab")))
        return QStringLiteral("startup_service");
    if (type == QStringLiteral("elf-executable") || type == QStringLiteral("pe") || type == QStringLiteral("te") ||
        type == QStringLiteral("busybox") || node.executable) {
        if (lower.contains(QStringLiteral("/lib/")) || lower.endsWith(QStringLiteral(".so")) ||
            lower.contains(QStringLiteral(".so.")) || type == QStringLiteral("shared-library"))
            return QStringLiteral("library");
        if (lower.endsWith(QStringLiteral(".ko")) || type.contains(QStringLiteral("module")) ||
            lower.contains(QStringLiteral("/lib/modules/")))
            return QStringLiteral("kernel_module");
        return QStringLiteral("executable");
    }
    if (type == QStringLiteral("shared-library") || lower.contains(QStringLiteral(".so")))
        return QStringLiteral("library");
    if (type == QStringLiteral("kernel-module") || lower.endsWith(QStringLiteral(".ko")))
        return QStringLiteral("kernel_module");
    if (type == QStringLiteral("script") || lower.endsWith(QStringLiteral(".sh")))
        return QStringLiteral("script");
    if (type == QStringLiteral("config") || lower.startsWith(QStringLiteral("/etc/")) ||
        lower.endsWith(QStringLiteral(".conf")) || lower.endsWith(QStringLiteral(".cfg")) ||
        lower.endsWith(QStringLiteral(".ini")))
        return QStringLiteral("config");
    if (type.contains(QStringLiteral("archive")) || lower.endsWith(QStringLiteral(".tar")) || lower.endsWith(QStringLiteral(".gz")) ||
        lower.endsWith(QStringLiteral(".xz")) || lower.endsWith(QStringLiteral(".zip")))
        return QStringLiteral("archive");
    return QStringLiteral("regular");
}

QString artifactKindKey(EmbeddedNodeKind kind)
{
    return embeddedNodeKindKey(kind);
}

bool embeddedNodeInventoryEligible(const EmbeddedNode &node)
{
    if (node.path.trimmed().isEmpty())
        return false;
    switch (node.kind) {
    case EmbeddedNodeKind::File:
    case EmbeddedNodeKind::Symlink:
    case EmbeddedNodeKind::Hardlink:
    case EmbeddedNodeKind::CharDevice:
    case EmbeddedNodeKind::BlockDevice:
    case EmbeddedNodeKind::Fifo:
    case EmbeddedNodeKind::Socket:
    case EmbeddedNodeKind::Kernel:
        return true;
    default:
        return false;
    }
}

QByteArray pemCertificateToDer(const QByteArray &input)
{
    const QByteArray begin = "-----BEGIN CERTIFICATE-----";
    const QByteArray end = "-----END CERTIFICATE-----";
    const qsizetype b = input.indexOf(begin);
    if (b < 0)
        return {};
    const qsizetype e = input.indexOf(end, b + begin.size());
    if (e < 0)
        return {};
    QByteArray body = input.mid(b + begin.size(), e - (b + begin.size()));
    body.replace("\r", "");
    body.replace("\n", "");
    body.replace("\t", "");
    body.replace(" ", "");
    return QByteArray::fromBase64(body);
}

bool nodeLooksLikeUefi(const FormatDetection &det)
{
    return det.isUefiContainer() || det.kind == FormatKind::Capsule || det.kind == FormatKind::FmpCapsule;
}

ComponentInventoryResult mergeComponentInventories(const ComponentInventoryResult &a, const ComponentInventoryResult &b)
{
    ComponentInventoryResult out = a;
    if (!out.ok)
        out = b;
    if (!a.ok || !b.ok)
        return out;
    QHash<QString, int> byId;
    for (int i = 0; i < out.components.size(); ++i)
        byId.insert(out.components.at(i).id, i);
    for (const ComponentFinding &cb : b.components) {
        if (byId.contains(cb.id)) {
            ComponentFinding &ca = out.components[byId.value(cb.id)];
            for (const QString &e : cb.evidence) {
                if (ca.evidence.size() < 16 && !ca.evidence.contains(e))
                    ca.evidence.append(e);
            }
            for (const ComponentEvidence &e : cb.evidenceDetails) {
                if (ca.evidenceDetails.size() < 16)
                    ca.evidenceDetails.append(e);
            }
            for (const QString &p : cb.sourcePaths) {
                if (ca.sourcePaths.size() < 16 && !ca.sourcePaths.contains(p))
                    ca.sourcePaths.append(p);
            }
            for (const QString &id : cb.evidenceIds) {
                if (ca.evidenceIds.size() < 32 && !ca.evidenceIds.contains(id))
                    ca.evidenceIds.append(id);
            }
            if (!ca.version.isEmpty() && !cb.version.isEmpty() && ca.version != cb.version) {
                ca.conflictDetected = true;
                const QString note = trIntelIng("Conflicting explicit version '%1' observed in another layer; version left unresolved.").arg(cb.version.left(64));
                if (!ca.conflicts.contains(note))
                    ca.conflicts.append(note);
                ca.conflicts.append(cb.conflicts);
                ca.version.clear();
                ca.versionConfidence = QStringLiteral("conflicting");
            } else if (ca.version.isEmpty() && !cb.version.isEmpty() && ca.versionConfidence != QStringLiteral("conflicting")) {
                ca.version = cb.version;
                ca.versionConfidence = cb.versionConfidence;
            }
            if (ca.identificationState != QStringLiteral("confirmed_present") && cb.identificationState == QStringLiteral("confirmed_present")) {
                ca.identificationState = cb.identificationState;
                ca.confidence = cb.confidence;
            }
        } else {
            byId.insert(cb.id, static_cast<int>(out.components.size()));
            out.components.append(cb);
        }
    }
    out.loadedUserEntries += b.loadedUserEntries;
    out.loadedAdvisoryEntries += b.loadedAdvisoryEntries;
    out.advisoryPotentialCount += b.advisoryPotentialCount;
    out.advisoryConfirmedVersionCount += b.advisoryConfirmedVersionCount;
    for (const QString &w : b.warnings) {
        if (out.warnings.size() < 64 && !out.warnings.contains(w))
            out.warnings.append(w);
    }
    if (out.referenceDbVersion.isEmpty())
        out.referenceDbVersion = b.referenceDbVersion;
    out.advisories.clear();
    out.confirmedCount = 0;
    out.probableCount = 0;
    out.referencedCount = 0;
    out.unknownCount = 0;
    out.unknownVersionCount = 0;
    for (ComponentFinding &c : out.components) {
        c.advisoryIds.clear();
        if (c.version.isEmpty())
            ++out.unknownVersionCount;
        if (c.identificationState == QStringLiteral("confirmed_present"))
            ++out.confirmedCount;
        else if (c.identificationState == QStringLiteral("probable_identification"))
            ++out.probableCount;
        else if (c.identificationState == QStringLiteral("referenced_only"))
            ++out.referencedCount;
        else
            ++out.unknownCount;
    }
    std::sort(out.components.begin(), out.components.end(), [](const ComponentFinding &x, const ComponentFinding &y) {
        if (x.id != y.id)
            return x.id < y.id;
        return x.name < y.name;
    });
    out.summary = trIntelIng("Component inventory: %1 findings (%2 confirmed present, %3 probable identification, %4 external/reference notices, %5 unknown); unknown versions: %6; reference DB %7. Identifications and versions are evidence-based; omitted versions are unknown rather than inferred.")
                      .arg(out.components.size())
                      .arg(out.confirmedCount)
                      .arg(out.probableCount)
                      .arg(out.referencedCount)
                      .arg(out.unknownCount)
                      .arg(out.unknownVersionCount)
                      .arg(out.referenceDbVersion.left(80));
    return out;
}

FirmwareComponentRecord toComponentRecord(const ComponentFinding &c)
{
    FirmwareComponentRecord r;
    r.id = c.id;
    r.name = c.name;
    r.vendor = c.vendor;
    r.componentType = c.componentType;
    r.version = c.version;
    r.versionConfidence = c.versionConfidence;
    r.identificationState = c.identificationState;
    r.confidence = c.confidence;
    r.source = c.source;
    r.provenanceSummary = c.provenanceSummary;
    r.evidence = c.evidence;
    r.sourcePaths = c.sourcePaths;
    r.evidenceIds = c.evidenceIds;
    r.advisoryIds = c.advisoryIds;
    r.conflicts = c.conflicts;
    r.observedLicenseNotices = c.observedLicenseNotices;
    r.conflictDetected = c.conflictDetected;
    return r;
}

FirmwareAdvisoryRecord toAdvisoryRecord(const AdvisoryMatch &a)
{
    FirmwareAdvisoryRecord r;
    r.advisoryId = a.advisoryId;
    r.componentId = a.componentId;
    r.componentName = a.componentName;
    r.matchedVersion = a.matchedVersion;
    r.matchState = a.matchState;
    r.summary = a.summary;
    r.source = a.source;
    r.applicabilityNote = a.applicabilityNote;
    return r;
}

QJsonObject computeFindingSummary(const QVector<FirmwareFinding> &findings)
{
    QJsonObject bySeverity{{QStringLiteral("high"), 0}, {QStringLiteral("medium"), 0}, {QStringLiteral("low"), 0}, {QStringLiteral("info"), 0}};
    QJsonObject byConfidence{{QStringLiteral("confirmed"), 0}, {QStringLiteral("probable"), 0}, {QStringLiteral("heuristic"), 0}};
    QJsonObject byCategory;
    for (const FirmwareFinding &f : findings) {
        bySeverity[f.severity] = bySeverity.value(f.severity).toInt() + 1;
        byConfidence[f.confidence] = byConfidence.value(f.confidence).toInt() + 1;
        byCategory[f.category] = byCategory.value(f.category).toInt() + 1;
    }
    return QJsonObject{{QStringLiteral("total"), findings.size()},
                       {QStringLiteral("bySeverity"), bySeverity},
                       {QStringLiteral("byConfidence"), byConfidence},
                       {QStringLiteral("byCategory"), byCategory}};
}

void appendWarningLimited(QStringList &warnings, const QString &w, int maxItems = 128)
{
    if (warnings.size() < maxItems && !w.trimmed().isEmpty() && !warnings.contains(w))
        warnings.append(w);
}

bool looksUnsupportedArchiveHint(const ByteSource &source, QString &hint)
{
    if (source.size() >= 4) {
        const Bytes head = source.read(0, std::min<uint64_t>(4, source.size()));
        if (head.size() >= 4 && head[0] == 'P' && head[1] == 'K' &&
            ((head[2] == 3 && head[3] == 4) || (head[2] == 5 && head[3] == 6))) {
            hint = QStringLiteral("ZIP");
            return true;
        }
        if (head.size() >= 2 && head[0] == 0x1f && head[1] == 0x8b) {
            // GZIP is supported; not an unsupported hint.
            return false;
        }
    }
    if (source.size() >= 262) {
        const Bytes tar = source.read(257, 5);
        if (tar.size() == 5 && std::memcmp(tar.data(), "ustar", 5) == 0) {
            hint = QStringLiteral("TAR");
            return true;
        }
    }
    if (source.size() >= 16) {
        const Bytes prefix = source.read(0, std::min<uint64_t>(64, source.size()));
        const QByteArray p(reinterpret_cast<const char *>(prefix.data()), static_cast<qsizetype>(prefix.size()));
        static const QRegularExpression ihexRe(QStringLiteral("^:[0-9A-Fa-f]{8,}"));
        static const QRegularExpression srecRe(QStringLiteral("^S[0-9][0-9A-Fa-f]{8,}"));
        const QByteArray firstLine = p.left(p.indexOf('\n') >= 0 ? p.indexOf('\n') : p.size()).trimmed();
        if (ihexRe.match(QString::fromLatin1(firstLine.left(80))).hasMatch()) {
            hint = QStringLiteral("Intel HEX");
            return true;
        }
        if (srecRe.match(QString::fromLatin1(firstLine.left(80))).hasMatch()) {
            hint = QStringLiteral("Motorola S-record");
            return true;
        }
    }
    return false;
}

} // namespace

FirmwareIngestionResult ingestFirmwareSource(const std::shared_ptr<const ByteSource> &source, const QString &sourcePath,
                                             const QString &imageName, const QString &sha256,
                                             const FirmwareScanConfig &config, const SecurityAuditOptions &securityOptions,
                                             const SecurityRulePack &customRulePack, const CancellationToken &token,
                                             const ProgressFn &progress)
{
    FirmwareIngestionResult out;
    out.sourcePath = sourcePath;
    out.analysisTimestamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    FirmwareAnalysisSnapshot &snap = out.snapshot;
    snap.imageName = imageName.trimmed().isEmpty() ? QFileInfo(sourcePath).fileName().left(200) : imageName.trimmed().left(200);
    snap.sha256 = sha256.toLower();
    snap.imageSize = source ? source->size() : 0;
    snap.scanConfig = config;
    snap.toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    snap.limitations << trIntelIng("Static, read-only analysis only; extracted content is never executed, mounted, flashed or booted.");
    if (!source) {
        out.error = trIntelIng("No byte source is available for ingestion.");
        return out;
    }
    try {
        token.throwIfCancelled();
        auto stageProgress = [&](int lo, int hi) -> ProgressFn {
            return [progress, lo, hi](uint64_t done, uint64_t total) {
                if (!progress)
                    return;
                if (total == 0)
                    return;
                const int pct = lo + static_cast<int>((std::min<uint64_t>(done, total) * static_cast<uint64_t>(hi - lo)) / total);
                progress(static_cast<uint64_t>(std::clamp(pct, lo, hi)), 100);
            };
        };
        if (progress)
            progress(5, 100);

        // Format detection and recursive embedded probe.
        const FormatDetection detection = detectFormat(*source, token);
        FormatProbeResult probe;
        try {
            probe = probeEmbeddedFormats(*source, EmbeddedLimits{}, token);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            appendWarningLimited(snap.warnings, trIntelIng("Embedded format probe did not complete: %1").arg(QString::fromUtf8(e.what()).left(200)));
        }
        const QString probeKey = probe.primary.id;
        const bool detectedClassic = detection.kind != FormatKind::Unknown;
        snap.formatKey = probeKey.isEmpty() ? detection.id : probeKey;
        snap.formatLabel = probe.primary.description.isEmpty() ? detection.description : probe.primary.description;
        snap.formatConfidence = probeKey.isEmpty() ? QString::fromLatin1(confidenceKey(detection.confidence))
                                                   : QString::fromLatin1(confidenceKey(probe.primary.confidence));
        snap.formatEvidence = probe.primary.evidence.isEmpty() ? detection.evidence : probe.primary.evidence;
        snap.formatSupported = detectedClassic && detection.kind != FormatKind::RawFirmware;
        snap.supportStatus = snap.formatSupported ? QStringLiteral("supported") : QStringLiteral("unsupported_or_unrecognized");
        if (progress)
            progress(10, 100);

        // Entropy over the immutable source (bounded fixed windows).
        if (config.includeEntropy) {
            EntropyOptions eopts;
            try {
                const EntropyResult entropy = computeEntropy(*source, eopts, token);
                snap.entropyComputed = entropy.ok;
                snap.entropyWindowSize = entropy.windowSize;
                snap.entropyMean = entropy.meanEntropy;
                snap.entropyMin = entropy.minEntropy;
                snap.entropyMax = entropy.maxEntropy;
                snap.highEntropyWindows = entropy.highEntropyWindows;
                snap.entropyTruncated = entropy.truncated;
                if (!entropy.ok)
                    appendWarningLimited(snap.warnings, trIntelIng("Entropy analysis did not complete: %1").arg(entropy.error.left(200)));
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &e) {
                appendWarningLimited(snap.warnings, trIntelIng("Entropy analysis failed within limits: %1").arg(QString::fromUtf8(e.what()).left(200)));
            }
        }
        if (progress)
            progress(15, 100);

        // Embedded / archive / filesystem recursive inspection (bounded).
        EmbeddedProbeOptions eopts;
        eopts.limits.maxDepth = std::clamp(config.maxDepth, 1, 64);
        eopts.limits.maxNodes = std::clamp(config.maxNodes, 1, kMaxIntelligenceNodes);
        eopts.limits.maxFiles = std::clamp(config.maxFiles, 1, 100000);
        eopts.limits.maxFilesystemEntries = std::clamp(config.maxFilesystemEntries, 1, 200000);
        eopts.limits.maxSingleDecompressedBytes = config.maxSingleDecompressedBytes;
        eopts.limits.maxTotalDecompressedBytes = config.maxTotalDecompressedBytes;
        eopts.limits.maxDecompressionRatio = config.maxDecompressionRatio;
        out.embedded = analyzeEmbeddedImage(source, eopts, token, [&](uint64_t done, uint64_t total) {
            if (progress && total > 0)
                progress(static_cast<uint64_t>(std::clamp(15 + static_cast<int>((done * 25) / total), 0, 100)), 100);
        });
        if (out.embedded.truncated)
            out.partial = true;
        for (const QString &w : out.embedded.warnings)
            appendWarningLimited(snap.warnings, w);
        if (!out.embedded.ok)
            appendWarningLimited(snap.errors, out.embedded.error.isEmpty() ? trIntelIng("Recursive embedded inspection did not complete.") : out.embedded.error);
        snap.nodeCount = static_cast<uint64_t>(std::max(0, out.embedded.nodeCount()));
        snap.fileCount = static_cast<uint64_t>(std::max(0, out.embedded.fileCount));
        snap.filesystemCount = static_cast<uint64_t>(std::max(0, out.embedded.filesystemCount));
        snap.executableCount = static_cast<uint64_t>(std::max(0, out.embedded.executableCandidateCount));
        snap.nestedImageCount = static_cast<uint64_t>(std::max(0, out.embedded.nestedImageCount));
        snap.decompressedBytes = out.embedded.bytesDecompressed;
        snap.embeddedFormatKey = out.embedded.formatKey;
        snap.embeddedFormatLabel = out.embedded.formatLabel;
        // Unrecognized primary container but structured objects discovered inside bounded raw bytes.
        const bool rootRecognized = !out.embedded.formatKey.isEmpty() && out.embedded.formatKey != QStringLiteral("container.raw");
        bool structured = snap.formatSupported || rootRecognized;
        if (!structured) {
            for (const EmbeddedNode &n : out.embedded.nodes) {
                if (!n.formatId.isEmpty() && n.formatId != QStringLiteral("container.raw") &&
                    n.formatId != QStringLiteral("unknown") && n.formatId != QStringLiteral("opaque")) {
                    structured = true;
                    break;
                }
            }
        }
        if (!structured) {
            snap.formatSupported = false;
            snap.supportStatus = QStringLiteral("unsupported_or_unrecognized");
            snap.warnings.append(trIntelIng("No supported firmware, container, filesystem, archive or executable structure was validated; input is reported as unsupported/unrecognized without executing it."));
        } else if (rootRecognized || (detectedClassic && detection.kind != FormatKind::RawFirmware)) {
            snap.formatSupported = true;
            snap.supportStatus = QStringLiteral("supported");
        } else {
            snap.formatSupported = true;
            snap.supportStatus = QStringLiteral("partial");
            snap.limitations << trIntelIng("Top-level container format was not recognized; supported structures were only partially inspected inside bounded raw bytes.");
        }
        QString unsupportedHint;
        if (looksUnsupportedArchiveHint(*source, unsupportedHint)) {
            if (snap.supportStatus == QStringLiteral("supported"))
                snap.supportStatus = QStringLiteral("partial");
            snap.warnings.append(trIntelIng("Recognized %1 signature, but no validated parser/decoder is implemented for that format; bytes are treated as read-only opaque data.").arg(unsupportedHint));
        }
        snap.limitations << trIntelIng("Unsupported or partially supported formats are reported explicitly: BZip2 and legacy LZ4 payloads are recognized but not decoded; TAR, ZIP, Intel HEX and Motorola S-record are not parsed/decoded; UBI/UBIFS are metadata-focused; mount/journal recovery is never performed.");
        if (progress)
            progress(42, 100);

        // Embedded Linux/heuristic analysis.
        if (out.embedded.ok) {
            out.embeddedAnalysis = analyzeEmbeddedLinux(out.embedded, eopts.limits, token, [&](uint64_t done, uint64_t total) {
                if (progress && total > 0)
                    progress(static_cast<uint64_t>(std::clamp(42 + static_cast<int>((done * 18) / total), 0, 100)), 100);
            });
            if (out.embeddedAnalysis.truncated)
                out.partial = true;
            for (const QString &w : out.embeddedAnalysis.warnings)
                appendWarningLimited(snap.warnings, w);
            if (!out.embeddedAnalysis.ok)
                appendWarningLimited(snap.warnings, out.embeddedAnalysis.error.isEmpty() ? trIntelIng("Embedded Linux classification did not complete.") : out.embeddedAnalysis.error);
            snap.osReleasePrettyName = out.embeddedAnalysis.osReleasePrettyName;
            snap.osReleaseVersion = out.embeddedAnalysis.osReleaseVersion;
            snap.kernelVersion = out.embeddedAnalysis.kernelVersion;
            snap.busyboxVersion = out.embeddedAnalysis.busyboxVersion;
        }
        if (progress)
            progress(60, 100);

        // Convert embedded artifact nodes into bounded snapshot explorer records.
        const int embeddedNodeCount = static_cast<int>(std::min<qsizetype>(out.embedded.nodes.size(), kMaxIntelligenceNodes));
        snap.artifacts.reserve(std::min(embeddedNodeCount, kMaxIntelligenceNodes));
        for (const EmbeddedNode &n : out.embedded.nodes) {
            if (snap.artifacts.size() >= kMaxIntelligenceNodes) {
                out.partial = true;
                appendWarningLimited(snap.warnings, trIntelIng("Artifact node limit (%1) reached; additional embedded nodes were omitted from the snapshot.").arg(kMaxIntelligenceNodes));
                break;
            }
            FirmwareArtifactNode a;
            a.index = n.index;
            a.parent = n.parent;
            a.depth = n.depth;
            a.id = n.id;
            a.kind = artifactKindKey(n.kind);
            a.name = n.name.left(240);
            a.path = normalizeFirmwarePath(n.path);
            a.formatId = n.formatId;
            a.description = n.description.left(400);
            a.provenance = n.provenance.left(400);
            a.fileType = n.fileType;
            a.linkTarget = n.linkTarget.left(400);
            a.originalOffset = n.originalOffset;
            a.hasOriginalOffset = n.originalOffset != kInvalidOffset;
            a.sourceOffset = n.sourceOffset;
            a.size = n.size;
            a.derived = n.derived;
            a.directSourceMapping = n.directSourceMapping;
            a.executable = n.executable;
            a.truncated = n.truncated;
            a.hashTruncated = n.hashTruncated;
            a.mode = n.mode;
            a.uid = n.uid;
            a.gid = n.gid;
            a.mtime = n.mtime;
            a.sha256 = n.sha256;
            a.warnings = n.warnings.mid(0, 32);
            // Keep only bounded scalar/short attributes to prevent snapshot bloat.
            for (auto it = n.attributes.constBegin(); it != n.attributes.constEnd(); ++it) {
                if (a.attributes.size() >= 48)
                    break;
                const QJsonValue v = QJsonValue::fromVariant(it.value());
                if (v.isString() ? v.toString().size() <= 400 : (v.isDouble() || v.isBool()))
                    a.attributes.insert(it.key().left(80), v);
            }
            snap.artifacts.append(std::move(a));
        }

        // Certificates (embedded analysis + optional UEFI security inventory certs).
        QSet<int> certNodeSet;
        for (const EmbeddedCertificateRef &c : out.embeddedAnalysis.certificates)
            certNodeSet.insert(c.nodeIndex);
        for (const EmbeddedCertificateRef &c : out.embeddedAnalysis.certificates) {
            FirmwareCertificateRecord r;
            r.path = normalizeFirmwarePath(c.path);
            r.format = c.format;
            r.parsed = c.parsed;
            r.subject = c.subject;
            r.issuer = c.issuer;
            r.serialHex = c.serialHex;
            r.notBefore = c.notBefore;
            r.notAfter = c.notAfter;
            r.sha256 = c.sha256;
            r.provenance = c.provenance;
            r.error = c.error;
            if (c.nodeIndex >= 0 && c.nodeIndex < out.embedded.nodes.size()) {
                const EmbeddedNode &node = out.embedded.nodes.at(c.nodeIndex);
                if (node.size > 0 && node.size <= 256ULL * 1024) {
                    QString err;
                    const QByteArray raw = readEmbeddedNodeAll(node, &err, token, 256ULL * 1024);
                    if (err.isEmpty() && !raw.isEmpty()) {
                        QByteArray der = c.format == QStringLiteral("pem") ? pemCertificateToDer(raw) : raw;
                        if (!der.isEmpty()) {
                            const X509CertificateInfo xi = parseX509Certificate(der, 0, node.originalOffset == kInvalidOffset ? 0 : node.originalOffset, c.provenance);
                            if (xi.parsed) {
                                r.parsed = true;
                                r.subject = xi.subject;
                                r.issuer = xi.issuer;
                                r.serialHex = xi.serialHex;
                                r.notBefore = xi.notBefore;
                                r.notAfter = xi.notAfter;
                                r.signatureAlgorithm = xi.signatureAlgorithm;
                                r.publicKeyAlgorithm = xi.publicKeyAlgorithm;
                                if (r.sha256.isEmpty())
                                    r.sha256 = xi.sha256;
                            }
                        }
                    }
                }
            }
            if (r.sha256.isEmpty())
                r.sha256 = QString::fromLatin1(QCryptographicHash::hash(r.subject.toUtf8() + r.serialHex.toUtf8(), QCryptographicHash::Sha256).toHex());
            snap.certificates.append(std::move(r));
        }

        // Inventory entries from embedded nodes.
        snap.inventory.reserve(std::min(embeddedNodeCount, kMaxIntelligenceInventory));
        int inventoryNodeCount = 0;
        for (const EmbeddedNode &n : out.embedded.nodes) {
            if (++inventoryNodeCount > config.maxFilesystemEntries * 2)
                break;
            if (!embeddedNodeInventoryEligible(n))
                continue;
            if (snap.inventory.size() >= kMaxIntelligenceInventory) {
                out.partial = true;
                appendWarningLimited(snap.warnings, trIntelIng("Inventory entry limit (%1) reached; additional entries were omitted.").arg(kMaxIntelligenceInventory));
                break;
            }
            FirmwareInventoryEntry e;
            e.path = normalizeFirmwarePath(n.path);
            e.fileType = n.fileType;
            e.formatId = n.formatId;
            e.category = classifyInventoryCategory(n, n.fileType, certNodeSet);
            if (n.kind == EmbeddedNodeKind::File)
                e.className = QStringLiteral("file");
            else if (n.kind == EmbeddedNodeKind::Symlink)
                e.className = QStringLiteral("symlink");
            else if (n.kind == EmbeddedNodeKind::Hardlink)
                e.className = QStringLiteral("hardlink");
            else if (n.kind == EmbeddedNodeKind::CharDevice || n.kind == EmbeddedNodeKind::BlockDevice)
                e.className = QStringLiteral("device");
            else if (n.kind == EmbeddedNodeKind::Fifo || n.kind == EmbeddedNodeKind::Socket)
                e.className = QStringLiteral("socket");
            else
                e.className = QStringLiteral("file");
            e.size = n.size;
            e.sha256 = n.sha256;
            e.hashComplete = !n.sha256.isEmpty() && !n.hashTruncated;
            e.hashTruncated = n.hashTruncated || (n.sha256.isEmpty() && n.size > 0 && n.kind == EmbeddedNodeKind::File);
            e.mode = n.mode;
            e.uid = n.uid;
            e.gid = n.gid;
            e.executable = n.executable || modeIsExecutable(n.mode) || e.category == QStringLiteral("executable") ||
                           e.category == QStringLiteral("library") || e.category == QStringLiteral("kernel_module");
            e.setuid = modeIsSetuid(n.mode);
            e.setgid = modeIsSetgid(n.mode);
            e.worldWritable = modeIsWorldWritable(n.mode);
            e.linkTarget = n.linkTarget.left(400);
            e.nodeIndex = n.index;
            e.parentIndex = n.parent;
            e.provenance = n.provenance.left(400);
            e.confidence = n.attributes.value(QStringLiteral("detectionConfidence")).toString();
            if (e.confidence.isEmpty())
                e.confidence = n.derived ? QStringLiteral("probable") : QStringLiteral("observed");
            e.derived = n.derived;
            e.warnings = n.warnings.mid(0, 16);
            snap.inventory.append(std::move(e));
        }
        if (progress)
            progress(66, 100);

        // UEFI structural parse (for UEFI firmware volumes/capsules) adds tree artifacts, file
        // inventory, embedded module binaries, security-inventory certificates and components.
        std::unique_ptr<FirmwareImage> firmwareImage;
        std::vector<ExecutableInfo> uefiExecutables;
        ComponentInventoryResult uefiComponents;
        if (nodeLooksLikeUefi(detection)) {
            try {
                ParseOptions popts;
                popts.maxDepth = std::clamp(config.maxDepth, 1, 64);
                popts.maxNodes = static_cast<uint64_t>(std::clamp(config.maxNodes, 1, kMaxIntelligenceNodes));
                popts.maxDecompressedPerStream = config.maxSingleDecompressedBytes;
                popts.maxTotalDecompressed = config.maxTotalDecompressedBytes;
                popts.maxDecompressionRatio = config.maxDecompressionRatio;
                firmwareImage = parseFirmware(source, popts, token, stageProgress(67, 71));
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &e) {
                appendWarningLimited(snap.warnings, trIntelIng("UEFI structural parse did not complete: %1").arg(QString::fromUtf8(e.what()).left(200)));
            }
        }
        if (firmwareImage && firmwareImage->root) {
            if (firmwareImage->stats.firmwareVolumeCount > 0 || firmwareImage->stats.nodeCount > 1) {
                snap.formatSupported = true;
                if (snap.supportStatus == QStringLiteral("unsupported_or_unrecognized") || snap.supportStatus.isEmpty())
                    snap.supportStatus = QStringLiteral("supported");
            }
            for (const QString &w : firmwareImage->warnings)
                appendWarningLimited(snap.warnings, w);
            if (firmwareImage->stats.nodeLimitReached) {
                out.partial = true;
                appendWarningLimited(snap.warnings, trIntelIng("UEFI parser reached the configured node limit; structure is partial."));
            }
            struct WalkItem {
                const FirmwareNode *node = nullptr;
                QString parentPath;
                int parentArtifact = -1;
            };
            std::vector<WalkItem> stack;
            stack.push_back({firmwareImage->root.get(), QString(), -1});
            uint64_t fileHashBudget = 64ULL * 1024 * 1024;
            const uint64_t maxModuleHash = 4ULL * 1024 * 1024;
            while (!stack.empty()) {
                token.throwIfCancelled();
                const WalkItem item = stack.back();
                stack.pop_back();
                const FirmwareNode *node = item.node;
                if (!node)
                    continue;
                const QString nodePath = uefiTreeNodePath(node, item.parentPath);
                const int localIndex = static_cast<int>(snap.artifacts.size());
                FirmwareArtifactNode a;
                a.index = localIndex;
                a.parent = item.parentArtifact;
                a.depth = 0;
                for (int p = item.parentArtifact; p >= 0 && p < snap.artifacts.size() && a.depth < 64; p = snap.artifacts.at(p).parent)
                    ++a.depth;
                a.id = QStringLiteral("uefi:%1").arg(firmwareNodeStableKey(node, item.parentPath).left(24));
                a.kind = QStringLiteral("uefi_") + QString::fromLatin1(nodeTypeKey(node->type));
                a.name = uefiTreeNodeSegment(node);
                a.path = nodePath;
                a.formatId = node->type == NodeType::File ? QStringLiteral("uefi.file.%1").arg(fileTypeKey(static_cast<uint8_t>(node->fileType)))
                                                          : (node->type == NodeType::Section ? QStringLiteral("uefi.section.%1").arg(sectionTypeKey(static_cast<uint8_t>(node->sectionType)))
                                                                                             : QStringLiteral("uefi.") + QString::fromLatin1(nodeTypeKey(node->type)));
                a.description = (node->detail.isEmpty() ? nodeTypeLabel(node->type) : node->detail).left(400);
                a.provenance = node->provenance.left(400);
                a.fileType = node->type == NodeType::File ? fileTypeKey(static_cast<uint8_t>(node->fileType)) : nodeTypeKey(node->type);
                a.originalOffset = node->physicalOffset;
                a.hasOriginalOffset = true;
                a.sourceOffset = node->sourceOffset;
                a.size = node->size;
                a.derived = node->derived;
                a.directSourceMapping = !node->derived;
                a.executable = node->type == NodeType::Section && (node->sectionType == 0x10u || node->sectionType == 0x12u);
                a.truncated = !node->supported;
                a.warnings = node->warnings.mid(0, 24);
                if (node->guid)
                    a.attributes.insert(QStringLiteral("guid"), QString::fromStdString(node->guid->toString()));
                if (!node->moduleRole.isEmpty())
                    a.attributes.insert(QStringLiteral("moduleRole"), node->moduleRole.left(80));
                if (!node->integrity.isEmpty())
                    a.attributes.insert(QStringLiteral("integrity"), node->integrity.left(64));
                if (!node->attributesText.isEmpty())
                    a.attributes.insert(QStringLiteral("attributesText"), node->attributesText.left(200));
                a.attributes.insert(QStringLiteral("uefiNodeType"), QString::fromLatin1(nodeTypeKey(node->type)));
                a.attributes.insert(QStringLiteral("previewSupported"), false);

                // Compute bounded payload hash for FFS files (inventory identity) and binary sections.
                const uint64_t payloadSize = node->payloadSize();
                const bool canHash = node->source && node->source->inRange(node->payloadOffset(), payloadSize) && payloadSize > 0;
                if (canHash && payloadSize <= maxModuleHash && payloadSize <= fileHashBudget &&
                    (node->type == NodeType::File || node->type == NodeType::Section)) {
                    try {
                        a.sha256 = sha256HexRange(*node->source, node->payloadOffset(), payloadSize, token, {}, false);
                        fileHashBudget -= payloadSize;
                    } catch (const Cancelled &) {
                        throw;
                    } catch (...) {
                        a.warnings.append(trIntelIng("Payload hash could not be computed within bounds."));
                    }
                } else if (canHash && payloadSize > 0) {
                    a.hashTruncated = true;
                }
                if (snap.artifacts.size() < kMaxIntelligenceNodes) {
                    snap.artifacts.append(a);
                } else {
                    out.partial = true;
                    appendWarningLimited(snap.warnings, trIntelIng("Unified artifact node limit reached during UEFI tree conversion."));
                    break;
                }
                if (node->type == NodeType::File) {
                    if (snap.inventory.size() < kMaxIntelligenceInventory) {
                        FirmwareInventoryEntry e;
                        e.path = nodePath;
                        e.className = QStringLiteral("file");
                        e.category = node->moduleRole.isEmpty() ? QStringLiteral("firmware_file") : QStringLiteral("firmware_module");
                        if (node->sectionType == 0x19u && !node->children.empty())
                            e.category = QStringLiteral("firmware_file");
                        e.size = node->size;
                        e.sha256 = a.sha256;
                        e.hashComplete = !a.sha256.isEmpty();
                        e.hashTruncated = a.sha256.isEmpty() && node->size > 0;
                        e.mode = 0;
                        e.executable = !node->moduleRole.isEmpty();
                        e.fileType = fileTypeKey(static_cast<uint8_t>(node->fileType));
                        e.formatId = node->guid ? QStringLiteral("uefi.guid.") + QString::fromStdString(node->guid->toString()) : QStringLiteral("uefi.file");
                        e.nodeIndex = a.index;
                        e.parentIndex = item.parentArtifact;
                        e.provenance = node->provenance.left(400);
                        e.confidence = QStringLiteral("confirmed");
                        e.derived = node->derived;
                        e.warnings = node->warnings.mid(0, 12);
                        snap.inventory.append(std::move(e));
                    }
                    snap.fileCount += 1;
                }
                // Executable sections: binary inspection + hardening evidence.
                if (config.includeBinaryInspection && snap.binaries.size() < config.maxBinaries &&
                    node->type == NodeType::Section && canHash && payloadSize >= 4 &&
                    payloadSize <= config.maxBinaryInspectBytes) {
                    const Bytes payloadBytes = node->source->read(node->payloadOffset(), payloadSize);
                    const QByteArray payload = toQByteArray(payloadBytes);
                    if (payload.size() >= 4 &&
                        ((payload[0] == 'M' && payload[1] == 'Z') || (payload[0] == 'V' && payload[1] == 'Z') ||
                         (payload[0] == 0x7F && payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F'))) {
                        FirmwareBinaryRecord rec = inspectFirmwareBinaryPayload(a.index, nodePath, payload,
                                                                                payload.size() <= 4 * 1024 * 1024 ? sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size()))) : a.sha256,
                                                                                node->provenance, 8ULL * 1024 * 1024, token);
                        if (!rec.format.isEmpty())
                            snap.binaries.append(std::move(rec));
                    }
                }
                // Children in reverse order so traversal order matches source order.
                int childParent = static_cast<int>(snap.artifacts.size()) - 1;
                for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                    stack.push_back({it->get(), nodePath, childParent});
            }
            if (firmwareImage->detection.kind == FormatKind::Pe || firmwareImage->detection.kind == FormatKind::Te ||
                firmwareImage->detection.kind == FormatKind::Elf) {
                snap.primaryArchitecture = firmwareImage->detection.id;
            }
            try {
                uefiExecutables = discoverFirmwareExecutables(*firmwareImage, token);
                ComponentInventoryOptions copts;
                copts.userReferenceDbPath = config.componentReferenceDbPath;
                copts.maxComponents = std::clamp(config.maxComponents, 1, 256);
                copts.advisoryDbPath.clear();
                uefiComponents = analyzeComponents(*firmwareImage, nullptr, &uefiExecutables, nullptr, nullptr, copts, token, stageProgress(71, 74));
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &e) {
                appendWarningLimited(snap.warnings, trIntelIng("UEFI component inspection did not complete: %1").arg(QString::fromUtf8(e.what()).left(200)));
            }
            try {
                const SecurityInventoryResult sinv = buildSecurityInventory(*firmwareImage, AcpiScanResult{}, &uefiExecutables, nullptr, token);
                int certIdx = 0;
                for (const X509CertificateInfo &xi : sinv.certificates) {
                    if (xi.sha256.isEmpty() && certIdx >= 64)
                        break;
                    FirmwareCertificateRecord r;
                    r.path = normalizeFirmwarePath(QStringLiteral("/uefi-certificates/%1").arg(certIdx));
                    r.format = QStringLiteral("der");
                    r.parsed = xi.parsed;
                    r.subject = xi.subject;
                    r.issuer = xi.issuer;
                    r.serialHex = xi.serialHex;
                    r.notBefore = xi.notBefore;
                    r.notAfter = xi.notAfter;
                    r.signatureAlgorithm = xi.signatureAlgorithm;
                    r.publicKeyAlgorithm = xi.publicKeyAlgorithm;
                    r.sha256 = xi.sha256;
                    r.provenance = xi.provenance.left(400);
                    r.error = xi.error;
                    if (r.sha256.isEmpty())
                        r.sha256 = QString::fromLatin1(QCryptographicHash::hash(r.subject.toUtf8() + r.serialHex.toUtf8(), QCryptographicHash::Sha256).toHex());
                    snap.certificates.append(std::move(r));
                    ++certIdx;
                }
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &e) {
                appendWarningLimited(snap.warnings, trIntelIng("UEFI security inventory scan did not complete: %1").arg(QString::fromUtf8(e.what()).left(200)));
            }
        }
        if (progress)
            progress(72, 100);

        // Component inventory: embedded first (packages/files/ELF/config evidence), merged with UEFI
        // reference evidence where both exist.
        if (out.embedded.ok && out.embeddedAnalysis.ok) {
            EmbeddedComponentOptions ecomp;
            ecomp.userReferenceDbPath = config.componentReferenceDbPath;
            ecomp.maxComponents = std::clamp(config.maxComponents, 1, 256);
            ecomp.maxEvidencePerComponent = 12;
            out.componentInventory = analyzeEmbeddedComponents(out.embeddedAnalysis, ecomp, token, stageProgress(74, 79), nullptr);
            if (!out.componentInventory.ok) {
                out.error = out.componentInventory.error.isEmpty()
                                ? trIntelIng("Embedded component inventory analysis failed.")
                                : out.componentInventory.error;
                return out;
            }
        }
        if (uefiComponents.ok) {
            out.componentInventory = mergeComponentInventories(out.componentInventory, uefiComponents);
        } else if (!uefiComponents.error.isEmpty() && config.componentReferenceDbPath.trimmed().isEmpty()) {
            appendWarningLimited(snap.warnings, uefiComponents.error);
        } else if (!uefiComponents.error.isEmpty()) {
            out.error = uefiComponents.error;
            return out;
        }
        if (!out.componentInventory.ok && out.componentInventory.summary.isEmpty() &&
            config.componentReferenceDbPath.trimmed().isEmpty()) {
            out.componentInventory.ok = true;
            out.componentInventory.summary = trIntelIng("No component inventory evidence was identified in this image.");
            out.componentInventory.referenceDbVersion = QStringLiteral("2026.12.18-v1");
        }
        if (config.advisoryDbPath.trimmed().isEmpty()) {
            // remove any advisory matches that might have been carried from other layers; matching only occurs below
            out.componentInventory.advisories.clear();
            for (ComponentFinding &c : out.componentInventory.components)
                c.advisoryIds.clear();
            out.componentInventory.advisoryPotentialCount = 0;
            out.componentInventory.advisoryConfirmedVersionCount = 0;
            out.componentInventory.loadedAdvisoryEntries = 0;
        } else {
            QString aerr;
            if (!applyOfflineAdvisoriesToInventory(out.componentInventory, config.advisoryDbPath, 256, token, &aerr)) {
                out.error = aerr;
                return out;
            }
            out.componentInventory.ok = true;
        }
        for (const QString &w : out.componentInventory.warnings)
            appendWarningLimited(snap.warnings, w);
        snap.componentReferenceDbVersion = out.componentInventory.referenceDbVersion;
        snap.componentSummary = out.componentInventory.summary;
        for (const ComponentFinding &c : out.componentInventory.components)
            snap.components.append(toComponentRecord(c));
        std::sort(snap.components.begin(), snap.components.end(), [](const FirmwareComponentRecord &a, const FirmwareComponentRecord &b) {
            if (a.id != b.id)
                return a.id < b.id;
            return a.name < b.name;
        });
        for (const AdvisoryMatch &a : out.componentInventory.advisories)
            snap.advisories.append(toAdvisoryRecord(a));
        std::sort(snap.advisories.begin(), snap.advisories.end(), [](const FirmwareAdvisoryRecord &a, const FirmwareAdvisoryRecord &b) {
            if (a.advisoryId != b.advisoryId)
                return a.advisoryId < b.advisoryId;
            return a.componentId < b.componentId;
        });

        // Binary intelligence for embedded executables/libraries/modules.
        if (config.includeBinaryInspection) {
            BinaryInspectionOptions bopts;
            bopts.maxRecords = std::clamp(config.maxBinaries, 1, kMaxIntelligenceBinaries);
            bopts.maxInspectBytes = config.maxBinaryInspectBytes;
            bopts.maxTotalInspectBytes = std::max<uint64_t>(config.maxBinaryInspectBytes, 64ULL * 1024 * 1024);
            bopts.includeBinaryInspection = true;
            const BinaryInspectionResult bin = buildFirmwareBinaryIntelligence(out.embedded, out.embeddedAnalysis, bopts, token, stageProgress(79, 83));
            for (const QString &w : bin.warnings)
                appendWarningLimited(snap.warnings, w);
            for (const QString &l : bin.limitations)
                appendWarningLimited(snap.limitations, l);
            for (const FirmwareBinaryRecord &r : bin.records) {
                if (snap.binaries.size() >= config.maxBinaries)
                    break;
                snap.binaries.append(r);
            }
        }
        // Point inventory entries at binary records and add executable nodes encountered only as binaries.
        QHash<QString, const FirmwareBinaryRecord *> binaryByPath;
        for (const FirmwareBinaryRecord &r : std::as_const(snap.binaries))
            binaryByPath.insert(r.path, &r);
        for (FirmwareInventoryEntry &e : snap.inventory) {
            if (binaryByPath.contains(e.path)) {
                if (e.category == QStringLiteral("regular"))
                    e.category = QStringLiteral("executable");
                e.executable = e.executable || e.category == QStringLiteral("executable") || e.category == QStringLiteral("library") ||
                               e.category == QStringLiteral("kernel_module");
            }
        }
        // Deduplicate binaries by path/nodeIndex and sort deterministically.
        std::sort(snap.binaries.begin(), snap.binaries.end(), [](const FirmwareBinaryRecord &a, const FirmwareBinaryRecord &b) {
            if (a.path != b.path)
                return a.path < b.path;
            return a.nodeIndex < b.nodeIndex;
        });
        QVector<FirmwareBinaryRecord> dedupedBinaries;
        QSet<QString> seenBinary;
        for (const FirmwareBinaryRecord &r : std::as_const(snap.binaries)) {
            const QString key = r.path + QLatin1Char('|') + QString::number(r.nodeIndex);
            if (seenBinary.contains(key))
                continue;
            seenBinary.insert(key);
            dedupedBinaries.append(r);
        }
        snap.binaries = std::move(dedupedBinaries);
        std::sort(snap.inventory.begin(), snap.inventory.end(), [](const FirmwareInventoryEntry &a, const FirmwareInventoryEntry &b) {
            if (a.path != b.path)
                return a.path < b.path;
            return a.nodeIndex < b.nodeIndex;
        });
        std::sort(snap.certificates.begin(), snap.certificates.end(), [](const FirmwareCertificateRecord &a, const FirmwareCertificateRecord &b) {
            if (a.path != b.path)
                return a.path < b.path;
            return a.sha256 < b.sha256;
        });
        snap.certificates.erase(std::unique(snap.certificates.begin(), snap.certificates.end(), [](const FirmwareCertificateRecord &a, const FirmwareCertificateRecord &b) {
                                    return a.path == b.path && a.sha256 == b.sha256;
                                }),
                                snap.certificates.end());
        QSet<QString> archSet;
        for (const FirmwareBinaryRecord &b : std::as_const(snap.binaries)) {
            if (!b.architecture.trimmed().isEmpty())
                archSet.insert(b.architecture.trimmed());
        }
        snap.architectures = archSet.values();
        std::sort(snap.architectures.begin(), snap.architectures.end());
        snap.primaryArchitecture.clear();
        if (!snap.binaries.isEmpty() && !snap.binaries.first().architecture.isEmpty())
            snap.primaryArchitecture = snap.binaries.first().architecture;
        else if (!snap.architectures.isEmpty())
            snap.primaryArchitecture = snap.architectures.first();
        snap.executableCount = static_cast<uint64_t>(std::max<qsizetype>(static_cast<qsizetype>(snap.executableCount), snap.binaries.size()));
        snap.nodeCount = static_cast<uint64_t>(std::max<qsizetype>(static_cast<qsizetype>(snap.nodeCount), snap.artifacts.size()));
        snap.configPaths.clear();
        snap.startupServices.clear();
        for (const FirmwareInventoryEntry &e : std::as_const(snap.inventory)) {
            if (e.category == QStringLiteral("config") && snap.configPaths.size() < 4000)
                snap.configPaths.append(e.path);
            if (e.category == QStringLiteral("startup_service") && snap.startupServices.size() < 2000)
                snap.startupServices.append(e.path);
        }
        UefiIntelligence uefiIntelligence;
        bool uefiStructured = false;
        if (firmwareImage) {
            token.throwIfCancelled();
            UefiIntelligenceOptions uopts;
            uefiIntelligence = analyzeUefiIntelligence(*firmwareImage, snap.binaries, out.componentInventory.components, uopts, token,
                                                       stageProgress(82, 86));
            uefiIntelligence.imageSha256 = snap.sha256;
            uefiIntelligence.imageSize = snap.imageSize;
            uefiStructured = uefiIntelligence.isUefi || !uefiIntelligence.error.isEmpty();
            for (const QString &w : uefiIntelligence.warnings)
                appendWarningLimited(snap.warnings, w);
            for (const QString &l : uefiIntelligence.limitations)
                appendWarningLimited(snap.limitations, l);
            if (uefiIntelligence.truncated)
                out.partial = true;
            snap.uefi = uefiIntelligence.toJson();
        }
        if (progress)
            progress(86, 100);

        // Security analysis over all collected evidence.
        SecurityAuditInput sinput;
        sinput.imageName = snap.imageName;
        sinput.imageSha256 = snap.sha256;
        sinput.embedded = &out.embedded;
        sinput.embeddedAnalysis = &out.embeddedAnalysis;
        sinput.components = &out.componentInventory;
        sinput.binaries = &snap.binaries;
        sinput.certificates = &snap.certificates;
        sinput.inventory = &snap.inventory;
        if (uefiStructured)
            sinput.uefi = &uefiIntelligence;
        out.security = runFirmwareSecurityAudit(sinput, securityOptions, customRulePack, token, [&](uint64_t done, uint64_t total) {
            if (progress && total > 0)
                progress(static_cast<uint64_t>(std::clamp(86 + static_cast<int>((done * 12) / total), 0, 100)), 100);
        });
        if (!out.security.ok) {
            out.error = out.security.error.isEmpty() ? trIntelIng("Security rule evaluation failed.") : out.security.error;
            return out;
        }
        for (const QString &w : out.security.warnings)
            appendWarningLimited(snap.warnings, w);
        for (const QString &l : out.security.limitations)
            appendWarningLimited(snap.limitations, l);
        snap.rules = out.security.rules;
        snap.rulesetDigest = out.security.rulesetDigest;
        snap.rulesetVersion = out.security.rulesetVersion;
        snap.enabledRuleIds = out.security.enabledRuleIds;
        snap.findings = out.security.findings;
        snap.findingSummary = computeFindingSummary(snap.findings);
        if (snap.advisories.isEmpty()) {
            for (const FirmwareAdvisoryRecord &a : out.security.advisories)
                snap.advisories.append(a);
        }
        snap.limitations << trIntelIng("Absence of findings does not establish that a firmware image is secure, free of vulnerabilities or compliant; findings reflect only the static evidence and configured rules/datasets.");
        snap.limitations << trIntelIng("Virtual validation/QEMU laboratory evidence is separate and is not produced automatically for imported untrusted firmware; the existing isolated lab remains explicit and owner-controlled.");
        snap.limitations << trIntelIng("Component identification and SBOM completeness depend on bundled/local reference metadata and visible strings/symbols; unknown versions and dependencies are left unresolved rather than invented.");
        snap.limitations << trIntelIng("Reports separate deterministic analytical data from volatile execution metadata (host path, timestamp, duration); offline results are reproducible within the same tool version, configuration and reference/rule datasets.");
        std::sort(snap.warnings.begin(), snap.warnings.end());
        snap.warnings.erase(std::unique(snap.warnings.begin(), snap.warnings.end()), snap.warnings.end());
        if (out.partial)
            snap.supportStatus = snap.supportStatus == QStringLiteral("supported") ? QStringLiteral("partial") : snap.supportStatus;
        out.ok = true;
        if (progress)
            progress(100, 100);
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.cancelled = true;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const BinaryError &e) {
        out.ok = false;
        out.error = QString::fromUtf8(e.what());
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = QString::fromUtf8(e.what());
        return out;
    }
}

} // namespace fs
