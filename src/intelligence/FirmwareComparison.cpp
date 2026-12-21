#include "intelligence/FirmwareComparison.h"

#include "intelligence/FirmwareSemanticDiff.h"

#include <QCoreApplication>
#include <QHash>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trIntelCmp(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

QString pathKey(const QString &raw)
{
    return normalizeFirmwarePath(raw);
}

QStringList setDifference(const QStringList &a, const QStringList &b, int maxItems = 32)
{
    QSet<QString> bs(b.cbegin(), b.cend());
    QStringList out;
    for (const QString &s : a) {
        if (out.size() >= maxItems)
            break;
        if (!bs.contains(s))
            out.append(s);
    }
    return out;
}

void appendEvidence(QStringList &out, const QVector<FirmwareEvidenceRef> &refs)
{
    for (const FirmwareEvidenceRef &e : refs) {
        if (out.size() >= 8)
            break;
        const QString detail = e.detail.trimmed().isEmpty() ? e.label : e.detail;
        out.append(QStringLiteral("%1%2").arg(e.kind.isEmpty() ? QStringLiteral("evidence") : e.kind,
                                              detail.isEmpty() ? QString() : QStringLiteral(": ") + detail.left(240)));
    }
}

QString severityRank(const QString &s)
{
    if (s == QStringLiteral("high"))
        return QStringLiteral("0");
    if (s == QStringLiteral("medium"))
        return QStringLiteral("1");
    if (s == QStringLiteral("low"))
        return QStringLiteral("2");
    return QStringLiteral("3");
}

} // namespace

FirmwareComparisonResult compareFirmwareAnalysisSnapshots(const FirmwareAnalysisSnapshot &baseline,
                                                          const FirmwareAnalysisSnapshot &target,
                                                          const FirmwareComparisonOptions &options,
                                                          const CancellationToken &token)
{
    FirmwareComparisonResult out;
    out.baselineSha256 = baseline.sha256;
    out.baselineName = baseline.imageName.left(200);
    out.baselineSize = baseline.imageSize;
    out.targetSha256 = target.sha256;
    out.targetName = target.imageName.left(200);
    out.targetSize = target.imageSize;
    const QString baseCfgDigest = intelligenceJsonDigest(baseline.scanConfig.toJson());
    const QString targetCfgDigest = intelligenceJsonDigest(target.scanConfig.toJson());
    out.analysisConfigDigest = baseCfgDigest;
    if (baseCfgDigest != targetCfgDigest)
        out.warnings.append(trIntelCmp("Baseline and target analyses used different scan configurations; differences may reflect configuration rather than firmware changes."));
    if (baseline.rulesetDigest != target.rulesetDigest)
        out.warnings.append(trIntelCmp("Baseline and target analyses used different security rule sets/datasets; finding differences are not directly comparable."));
    if (baseline.sha256 == target.sha256 && !baseline.sha256.isEmpty())
        out.warnings.append(trIntelCmp("Baseline and target have identical SHA-256 content hashes."));
    const int maxEntries = std::clamp(options.maxEntries, 1, 50000);
    auto entryCap = [&](const QString &kind) {
        if (out.warnings.size() < 64)
            out.warnings.append(trIntelCmp("Comparison entry cap reached while recording %1; remaining entries were omitted.").arg(kind));
    };

    // ------------------------------------------------------------------
    // Normalized file inventory diff
    // ------------------------------------------------------------------
    QHash<QString, FirmwareInventoryEntry> oldInv, newInv;
    for (const FirmwareInventoryEntry &e : baseline.inventory)
        if (!oldInv.contains(e.path))
            oldInv.insert(e.path, e);
    for (const FirmwareInventoryEntry &e : target.inventory)
        if (!newInv.contains(e.path))
            newInv.insert(e.path, e);
    QStringList allPaths = oldInv.keys();
    for (auto it = newInv.constBegin(); it != newInv.constEnd(); ++it)
        if (!oldInv.contains(it.key()))
            allPaths.append(it.key());
    std::sort(allPaths.begin(), allPaths.end());
    auto appendConfigDiff = [&](const FirmwareFileDiffEntry &e) {
        if (e.category != QStringLiteral("config"))
            return;
        FirmwareConfigDiffEntry c;
        c.path = e.path;
        c.change = e.change == QStringLiteral("metadata_only") ? QStringLiteral("modified") : e.change;
        c.oldSha256 = e.oldSha256;
        c.newSha256 = e.newSha256;
        c.summary = e.summary;
        c.diffLines = e.textDiff;
        c.diffTruncated = false;
        if (c.change == QStringLiteral("added"))
            out.summary.configAdded += 1;
        else if (c.change == QStringLiteral("removed"))
            out.summary.configRemoved += 1;
        else
            out.summary.configModified += 1;
        out.configs.append(std::move(c));
    };
    for (const QString &path : std::as_const(allPaths)) {
        token.throwIfCancelled();
        const bool hasOld = oldInv.contains(path);
        const bool hasNew = newInv.contains(path);
        if (hasOld && !hasNew) {
            if (out.files.size() >= maxEntries) {
                entryCap(QStringLiteral("files"));
                break;
            }
            const FirmwareInventoryEntry &o = oldInv[path];
            FirmwareFileDiffEntry e;
            e.path = path;
            e.change = QStringLiteral("removed");
            e.category = o.category;
            e.oldSha256 = o.sha256;
            e.oldSize = o.size;
            e.oldExecutable = o.executable;
            e.summary = trIntelCmp("File present only in baseline (%1 bytes, category %2).").arg(o.size).arg(o.category);
            e.evidence << trIntelCmp("baseline sha256=%1; mode=%2; node=%3").arg(o.sha256.isEmpty() ? trIntelCmp("unavailable") : o.sha256, modeOctal(o.mode)).arg(o.nodeIndex);
            out.summary.filesRemoved += 1;
            appendConfigDiff(e);
            out.files.append(std::move(e));
            continue;
        }
        if (!hasOld && hasNew) {
            if (out.files.size() >= maxEntries) {
                entryCap(QStringLiteral("files"));
                break;
            }
            const FirmwareInventoryEntry &n = newInv[path];
            FirmwareFileDiffEntry e;
            e.path = path;
            e.change = QStringLiteral("added");
            e.category = n.category;
            e.newSha256 = n.sha256;
            e.newSize = n.size;
            e.newExecutable = n.executable;
            e.summary = trIntelCmp("File present only in target (%1 bytes, category %2).").arg(n.size).arg(n.category);
            e.evidence << trIntelCmp("target sha256=%1; mode=%2; node=%3").arg(n.sha256.isEmpty() ? trIntelCmp("unavailable") : n.sha256, modeOctal(n.mode)).arg(n.nodeIndex);
            out.summary.filesAdded += 1;
            appendConfigDiff(e);
            out.files.append(std::move(e));
            continue;
        }
        const FirmwareInventoryEntry &o = oldInv[path];
        const FirmwareInventoryEntry &n = newInv[path];
        const bool hashKnown = !o.sha256.isEmpty() && !n.sha256.isEmpty() && o.hashComplete && n.hashComplete;
        const bool hashEqual = hashKnown && o.sha256 == n.sha256;
        const bool hashUncertain = !hashKnown && (o.size == n.size);
        bool contentChanged = false;
        bool metadataChanged = false;
        if (hashKnown)
            contentChanged = !hashEqual;
        else if (o.size != n.size || o.className != n.className || o.fileType != n.fileType)
            contentChanged = true;
        else
            metadataChanged = true; // cannot establish byte equality without complete hashes
        const bool modeChanged = o.mode != n.mode;
        const bool ownershipChanged = o.uid != n.uid || o.gid != n.gid;
        const bool execChanged = o.executable != n.executable;
        const bool linkChanged = o.linkTarget != n.linkTarget;
        if (modeChanged || ownershipChanged || execChanged || linkChanged)
            metadataChanged = true;
        if (!contentChanged && !metadataChanged) {
            out.summary.filesUnchanged += 1;
            continue;
        }
        if (out.files.size() >= maxEntries) {
            entryCap(QStringLiteral("files"));
            break;
        }
        FirmwareFileDiffEntry e;
        e.path = path;
        e.category = n.category;
        e.oldSha256 = o.sha256;
        e.newSha256 = n.sha256;
        e.oldSize = o.size;
        e.newSize = n.size;
        e.modeChanged = modeChanged;
        e.oldMode = modeOctal(o.mode);
        e.newMode = modeOctal(n.mode);
        e.executableChanged = execChanged;
        e.oldExecutable = o.executable;
        e.newExecutable = n.executable;
        e.ownershipChanged = ownershipChanged;
        e.linkTargetChanged = linkChanged;
        e.onlyMetadataChange = !contentChanged && metadataChanged;
        if (contentChanged && hashUncertain) {
            e.change = QStringLiteral("modified");
            e.summary = trIntelCmp("Content comparison is uncertain because complete SHA-256 hashes are unavailable; metadata or size differs.");
            e.limitation = trIntelCmp("Hash was absent/truncated in at least one analysis snapshot; byte equality was not established and this entry is not claimed as a confirmed byte modification.");
            e.evidence << trIntelCmp("baseline sha256=%1; target sha256=%2; hashTruncated baseline=%3 target=%4")
                              .arg(o.sha256.isEmpty() ? trIntelCmp("unavailable") : o.sha256,
                                   n.sha256.isEmpty() ? trIntelCmp("unavailable") : n.sha256,
                                   o.hashTruncated ? QStringLiteral("yes") : QStringLiteral("no"),
                                   n.hashTruncated ? QStringLiteral("yes") : QStringLiteral("no"));
            out.summary.filesModified += 1;
        } else if (contentChanged) {
            e.change = QStringLiteral("modified");
            e.summary = trIntelCmp("File content changed: %1 bytes -> %2 bytes, SHA-256 changed.").arg(o.size).arg(n.size);
            e.evidence << trIntelCmp("baseline sha256=%1; target sha256=%2").arg(o.sha256, n.sha256);
            out.summary.filesModified += 1;
        } else {
            e.change = QStringLiteral("metadata_only");
            QStringList changes;
            if (modeChanged)
                changes << trIntelCmp("mode %1 -> %2").arg(e.oldMode, e.newMode);
            if (ownershipChanged)
                changes << trIntelCmp("ownership %1:%2 -> %3:%4").arg(o.uid).arg(o.gid).arg(n.uid).arg(n.gid);
            if (execChanged)
                changes << trIntelCmp("executable flag %1 -> %2").arg(o.executable ? QStringLiteral("true") : QStringLiteral("false"), n.executable ? QStringLiteral("true") : QStringLiteral("false"));
            if (linkChanged)
                changes << trIntelCmp("link target changed");
            e.summary = trIntelCmp("Metadata changed without content change: %1.").arg(changes.join(QStringLiteral("; ")));
            e.evidence << trIntelCmp("shared sha256=%1; metadata=%2").arg(n.sha256, changes.join(QStringLiteral("; ")));
            out.summary.filesMetadataOnly += 1;
        }
        if (modeChanged)
            out.summary.modeChanges += 1;
        if (execChanged)
            out.summary.executableBitChanges += 1;
        appendConfigDiff(e);
        out.files.append(std::move(e));
    }

    // ------------------------------------------------------------------
    // Binary metadata and hardening diff
    // ------------------------------------------------------------------
    QHash<QString, FirmwareBinaryRecord> oldBin, newBin;
    for (const FirmwareBinaryRecord &b : baseline.binaries)
        if (!oldBin.contains(b.path))
            oldBin.insert(b.path, b);
    for (const FirmwareBinaryRecord &b : target.binaries)
        if (!newBin.contains(b.path))
            newBin.insert(b.path, b);
    QStringList binPaths = oldBin.keys();
    for (auto it = newBin.constBegin(); it != newBin.constEnd(); ++it)
        if (!oldBin.contains(it.key()))
            binPaths.append(it.key());
    std::sort(binPaths.begin(), binPaths.end());
    for (const QString &path : std::as_const(binPaths)) {
        token.throwIfCancelled();
        if (out.binaries.size() >= maxEntries) {
            entryCap(QStringLiteral("binaries"));
            break;
        }
        const bool hasOld = oldBin.contains(path);
        const bool hasNew = newBin.contains(path);
        if (hasOld && !hasNew) {
            const FirmwareBinaryRecord &o = oldBin[path];
            FirmwareBinaryDiffEntry d;
            d.path = path;
            d.change = QStringLiteral("removed");
            d.oldFormat = o.format;
            d.oldArchitecture = o.architecture;
            d.oldSha256 = o.sha256;
            d.evidence << trIntelCmp("Binary only in baseline (format %1, architecture %2, bits %3).").arg(o.format, o.architecture).arg(o.bits);
            out.summary.binaryRemoved += 1;
            out.binaries.append(std::move(d));
            continue;
        }
        if (!hasOld && hasNew) {
            const FirmwareBinaryRecord &n = newBin[path];
            FirmwareBinaryDiffEntry d;
            d.path = path;
            d.change = QStringLiteral("added");
            d.newFormat = n.format;
            d.newArchitecture = n.architecture;
            d.newSha256 = n.sha256;
            d.evidence << trIntelCmp("Binary only in target (format %1, architecture %2, bits %3).").arg(n.format, n.architecture).arg(n.bits);
            out.summary.binaryAdded += 1;
            out.binaries.append(std::move(d));
            continue;
        }
        const FirmwareBinaryRecord &o = oldBin[path];
        const FirmwareBinaryRecord &n = newBin[path];
        FirmwareBinaryDiffEntry d;
        d.path = path;
        d.oldFormat = o.format;
        d.newFormat = n.format;
        d.oldArchitecture = o.architecture;
        d.newArchitecture = n.architecture;
        d.oldSha256 = o.sha256;
        d.newSha256 = n.sha256;
        if (o.format != n.format)
            d.metadataChanges << trIntelCmp("format %1 -> %2").arg(o.format, n.format);
        if (o.architecture != n.architecture)
            d.metadataChanges << trIntelCmp("architecture %1 -> %2").arg(o.architecture, n.architecture);
        if (o.bits != n.bits)
            d.metadataChanges << trIntelCmp("bits %1 -> %2").arg(o.bits).arg(n.bits);
        if (o.endianness != n.endianness)
            d.metadataChanges << trIntelCmp("endianness %1 -> %2").arg(o.endianness, n.endianness);
        if (o.entryPoint != n.entryPoint)
            d.metadataChanges << trIntelCmp("entry point 0x%1 -> 0x%2").arg(o.entryPoint, 0, 16).arg(n.entryPoint, 0, 16);
        if (o.isPie != n.isPie)
            d.metadataChanges << trIntelCmp("PIE %1 -> %2").arg(o.isPie ? QStringLiteral("true") : QStringLiteral("false"), n.isPie ? QStringLiteral("true") : QStringLiteral("false"));
        if (o.isSharedLibrary != n.isSharedLibrary)
            d.metadataChanges << trIntelCmp("shared library flag changed");
        if (o.isDynamic != n.isDynamic)
            d.metadataChanges << trIntelCmp("dynamic flag changed");
        if (o.strippedForSymbols != n.strippedForSymbols)
            d.metadataChanges << trIntelCmp("stripped-for-symbols flag changed");
        if (o.buildId != n.buildId)
            d.metadataChanges << trIntelCmp("build-id changed");
        if (o.compilerComment != n.compilerComment)
            d.metadataChanges << trIntelCmp("compiler comment changed");
        if (o.hasCertificateTable != n.hasCertificateTable)
            d.metadataChanges << trIntelCmp("certificate-table presence changed");
        const QStringList addedNeeded = setDifference(n.neededLibraries, o.neededLibraries);
        const QStringList removedNeeded = setDifference(o.neededLibraries, n.neededLibraries);
        if (!addedNeeded.isEmpty())
            d.metadataChanges << trIntelCmp("added needed libraries: %1").arg(addedNeeded.join(QStringLiteral(", ")));
        if (!removedNeeded.isEmpty())
            d.metadataChanges << trIntelCmp("removed needed libraries: %1").arg(removedNeeded.join(QStringLiteral(", ")));
        if (o.importedSymbolCount != n.importedSymbolCount)
            d.metadataChanges << trIntelCmp("imported symbol count %1 -> %2").arg(o.importedSymbolCount).arg(n.importedSymbolCount);
        if (o.exportedSymbolCount != n.exportedSymbolCount)
            d.metadataChanges << trIntelCmp("exported symbol count %1 -> %2").arg(o.exportedSymbolCount).arg(n.exportedSymbolCount);
        if (o.hasInterpreter != n.hasInterpreter || o.interpreter != n.interpreter)
            d.metadataChanges << trIntelCmp("interpreter changed");
        // Hardening status comparison.
        QHash<QString, QString> oldH, newH;
        QHash<QString, QString> labels;
        for (const FirmwareHardeningIndicator &h : o.hardening) {
            oldH.insert(h.id, h.status);
            labels.insert(h.id, h.label);
        }
        for (const FirmwareHardeningIndicator &h : n.hardening) {
            newH.insert(h.id, h.status);
            if (!labels.contains(h.id))
                labels.insert(h.id, h.label);
        }
        QStringList hkeys = oldH.keys();
        for (auto it = newH.constBegin(); it != newH.constEnd(); ++it)
            if (!oldH.contains(it.key()))
                hkeys.append(it.key());
        std::sort(hkeys.begin(), hkeys.end());
        for (const QString &key : std::as_const(hkeys)) {
            const QString ov = oldH.value(key, trIntelCmp("not reported"));
            const QString nv = newH.value(key, trIntelCmp("not reported"));
            if (ov != nv)
                d.hardeningChanges << trIntelCmp("%1: %2 -> %3").arg(labels.value(key, key), ov, nv);
        }
        const bool shaChanged = o.sha256 != n.sha256;
        if (!shaChanged && d.metadataChanges.isEmpty() && d.hardeningChanges.isEmpty())
            continue;
        d.change = QStringLiteral("modified");
        d.evidence << trIntelCmp("baseline sha256=%1; target sha256=%2; metadata/hardening changes are observations only and are not classified as a security regression without a corresponding finding difference.")
                          .arg(o.sha256.isEmpty() ? trIntelCmp("unavailable") : o.sha256,
                               n.sha256.isEmpty() ? trIntelCmp("unavailable") : n.sha256);
        out.summary.binaryModified += 1;
        out.binaries.append(std::move(d));
    }

    // ------------------------------------------------------------------
    // Component inventory diff
    // ------------------------------------------------------------------
    QHash<QString, FirmwareComponentRecord> oldComp, newComp;
    auto compKey = [](const FirmwareComponentRecord &c) {
        return c.id.trimmed().isEmpty() ? QStringLiteral("name:") + c.name.toLower() : c.id;
    };
    for (const FirmwareComponentRecord &c : baseline.components)
        oldComp.insert(compKey(c), c);
    for (const FirmwareComponentRecord &c : target.components)
        newComp.insert(compKey(c), c);
    QStringList compKeys = oldComp.keys();
    for (auto it = newComp.constBegin(); it != newComp.constEnd(); ++it)
        if (!oldComp.contains(it.key()))
            compKeys.append(it.key());
    std::sort(compKeys.begin(), compKeys.end());
    for (const QString &key : std::as_const(compKeys)) {
        token.throwIfCancelled();
        if (out.components.size() >= maxEntries) {
            entryCap(QStringLiteral("components"));
            break;
        }
        const bool hasOld = oldComp.contains(key);
        const bool hasNew = newComp.contains(key);
        FirmwareComponentDiffEntry d;
        d.componentId = key;
        if (hasOld && !hasNew) {
            const FirmwareComponentRecord &o = oldComp[key];
            d.name = o.name;
            d.change = QStringLiteral("removed");
            d.oldVersion = o.version;
            d.oldIdentificationState = o.identificationState;
            d.oldConfidence = o.confidence;
            d.details << trIntelCmp("Component evidence observed only in baseline.");
            out.summary.componentRemoved += 1;
            out.components.append(std::move(d));
            continue;
        }
        if (!hasOld && hasNew) {
            const FirmwareComponentRecord &n = newComp[key];
            d.name = n.name;
            d.change = QStringLiteral("added");
            d.newVersion = n.version;
            d.newIdentificationState = n.identificationState;
            d.newConfidence = n.confidence;
            d.details << trIntelCmp("Component evidence observed only in target.");
            out.summary.componentAdded += 1;
            out.components.append(std::move(d));
            continue;
        }
        const FirmwareComponentRecord &o = oldComp[key];
        const FirmwareComponentRecord &n = newComp[key];
        d.name = n.name;
        d.oldVersion = o.version;
        d.newVersion = n.version;
        d.oldIdentificationState = o.identificationState;
        d.newIdentificationState = n.identificationState;
        d.oldConfidence = o.confidence;
        d.newConfidence = n.confidence;
        const bool versionChanged = o.version != n.version;
        const bool stateChanged = o.identificationState != n.identificationState || o.confidence != n.confidence ||
                                  o.versionConfidence != n.versionConfidence || o.conflictDetected != n.conflictDetected;
        const bool advisoryChanged = o.advisoryIds != n.advisoryIds;
        if (versionChanged) {
            d.change = QStringLiteral("version_changed");
            d.details << trIntelCmp("Observed version string '%1' -> '%2' (version confidence %3 -> %4).")
                             .arg(o.version.isEmpty() ? trIntelCmp("unknown") : o.version,
                                  n.version.isEmpty() ? trIntelCmp("unknown") : n.version, o.versionConfidence, n.versionConfidence);
            out.summary.componentVersionChanged += 1;
        }
        if (stateChanged) {
            if (d.change.isEmpty())
                d.change = QStringLiteral("identification_changed");
            d.details << trIntelCmp("Identification state %1 -> %2; confidence %3 -> %4.").arg(o.identificationState, n.identificationState, o.confidence, n.confidence);
        }
        if (advisoryChanged) {
            if (d.change.isEmpty())
                d.change = QStringLiteral("advisory_changed");
            d.details << trIntelCmp("Offline advisory id set changed: [%1] -> [%2].").arg(o.advisoryIds.join(QStringLiteral(", ")), n.advisoryIds.join(QStringLiteral(", ")));
        }
        if (d.change.isEmpty())
            continue;
        if (stateChanged)
            out.summary.componentStateChanged += 1;
        d.details << trIntelCmp("Observed metadata/evidence difference only; no vulnerability introduction/removal is asserted.");
        out.components.append(std::move(d));
    }

    // ------------------------------------------------------------------
    // Embedded certificate diff
    // ------------------------------------------------------------------
    QHash<QString, FirmwareCertificateRecord> oldCert, newCert;
    for (const FirmwareCertificateRecord &c : baseline.certificates) {
        const QString key = pathKey(c.path);
        if (!oldCert.contains(key))
            oldCert.insert(key, c);
    }
    for (const FirmwareCertificateRecord &c : target.certificates) {
        const QString key = pathKey(c.path);
        if (!newCert.contains(key))
            newCert.insert(key, c);
    }
    QStringList certPaths = oldCert.keys();
    for (auto it = newCert.constBegin(); it != newCert.constEnd(); ++it)
        if (!oldCert.contains(it.key()))
            certPaths.append(it.key());
    std::sort(certPaths.begin(), certPaths.end());
    for (const QString &path : std::as_const(certPaths)) {
        token.throwIfCancelled();
        if (out.certificates.size() >= maxEntries) {
            entryCap(QStringLiteral("certificates"));
            break;
        }
        const bool hasOld = oldCert.contains(path);
        const bool hasNew = newCert.contains(path);
        FirmwareCertificateDiffEntry d;
        d.path = path;
        if (hasOld && !hasNew) {
            const FirmwareCertificateRecord &o = oldCert[path];
            d.change = QStringLiteral("removed");
            d.oldSha256 = o.sha256;
            d.oldSubject = o.subject;
            d.oldNotAfter = o.notAfter;
            d.details << trIntelCmp("Certificate present only in baseline (metadata only; trust/signature not verified).");
            out.summary.certificateRemoved += 1;
            out.certificates.append(std::move(d));
            continue;
        }
        if (!hasOld && hasNew) {
            const FirmwareCertificateRecord &n = newCert[path];
            d.change = QStringLiteral("added");
            d.newSha256 = n.sha256;
            d.newSubject = n.subject;
            d.newNotAfter = n.notAfter;
            d.details << trIntelCmp("Certificate present only in target (metadata only; trust/signature not verified).");
            out.summary.certificateAdded += 1;
            out.certificates.append(std::move(d));
            continue;
        }
        const FirmwareCertificateRecord &o = oldCert[path];
        const FirmwareCertificateRecord &n = newCert[path];
        if (o.sha256 == n.sha256 && o.subject == n.subject && o.notAfter == n.notAfter)
            continue;
        d.change = QStringLiteral("changed");
        d.oldSha256 = o.sha256;
        d.newSha256 = n.sha256;
        d.oldSubject = o.subject;
        d.newSubject = n.subject;
        d.oldNotAfter = o.notAfter;
        d.newNotAfter = n.notAfter;
        d.details << trIntelCmp("Certificate hash/subject/expiry metadata changed; cryptographic verification and trust establishment were not performed.");
        out.summary.certificateChanged += 1;
        out.certificates.append(std::move(d));
    }

    // ------------------------------------------------------------------
    // Startup-service path diff
    // ------------------------------------------------------------------
    auto startupHashes = [](const FirmwareAnalysisSnapshot &s) {
        QHash<QString, QString> hashes;
        for (const QString &p : s.startupServices)
            hashes.insert(pathKey(p), QString());
        for (const FirmwareInventoryEntry &e : s.inventory) {
            if (hashes.contains(e.path) || e.category == QStringLiteral("startup_service"))
                hashes.insert(e.path, e.sha256);
        }
        return hashes;
    };
    const QHash<QString, QString> oldStart = startupHashes(baseline);
    const QHash<QString, QString> newStart = startupHashes(target);
    QStringList startPaths = oldStart.keys();
    for (auto it = newStart.constBegin(); it != newStart.constEnd(); ++it)
        if (!oldStart.contains(it.key()))
            startPaths.append(it.key());
    std::sort(startPaths.begin(), startPaths.end());
    for (const QString &path : std::as_const(startPaths)) {
        token.throwIfCancelled();
        if (out.startupServices.size() >= maxEntries) {
            entryCap(QStringLiteral("startupServices"));
            break;
        }
        const bool ho = oldStart.contains(path);
        const bool hn = newStart.contains(path);
        FirmwareStartupDiffEntry d;
        d.path = path;
        if (ho && !hn) {
            d.change = QStringLiteral("removed");
            d.oldSha256 = oldStart.value(path);
            d.details << trIntelCmp("Startup service/script path observed only in baseline.");
            out.summary.startupRemoved += 1;
            out.startupServices.append(std::move(d));
        } else if (!ho && hn) {
            d.change = QStringLiteral("added");
            d.newSha256 = newStart.value(path);
            d.details << trIntelCmp("Startup service/script path observed only in target.");
            out.summary.startupAdded += 1;
            out.startupServices.append(std::move(d));
        } else {
            const QString oh = oldStart.value(path);
            const QString nh = newStart.value(path);
            if (oh == nh)
                continue;
            d.change = QStringLiteral("modified");
            d.oldSha256 = oh;
            d.newSha256 = nh;
            d.details << trIntelCmp("Startup service/script content hash changed.");
            out.summary.startupModified += 1;
            out.startupServices.append(std::move(d));
        }
    }

    // ------------------------------------------------------------------
    // Security finding set diff (stable finding ids)
    // ------------------------------------------------------------------
    auto findingDiff = [&](const FirmwareFinding &f, const QString &change) {
        FirmwareFindingDiffEntry d;
        d.change = change;
        d.findingId = f.id;
        d.ruleId = f.ruleId;
        d.title = f.title;
        d.category = f.category;
        d.severity = f.severity;
        d.confidence = f.confidence;
        d.path = f.affectedPath;
        d.explanation = f.explanation;
        appendEvidence(d.evidence, f.evidence);
        return d;
    };
    QHash<QString, FirmwareFinding> oldFind, newFind;
    for (const FirmwareFinding &f : baseline.findings)
        if (!oldFind.contains(f.id))
            oldFind.insert(f.id, f);
    for (const FirmwareFinding &f : target.findings)
        if (!newFind.contains(f.id))
            newFind.insert(f.id, f);
    const int maxFindings = std::clamp(options.maxFindings, 1, 10000);
    QVector<FirmwareFindingDiffEntry> introduced, carried, resolved;
    for (auto it = oldFind.constBegin(); it != oldFind.constEnd(); ++it) {
        if (newFind.contains(it.key())) {
            if (carried.size() < maxFindings)
                carried.append(findingDiff(newFind.value(it.key()), QStringLiteral("carried_over")));
            out.summary.findingsCarriedOver += 1;
        } else {
            if (resolved.size() < maxFindings)
                resolved.append(findingDiff(it.value(), QStringLiteral("resolved")));
            out.summary.findingsResolved += 1;
        }
    }
    for (auto it = newFind.constBegin(); it != newFind.constEnd(); ++it) {
        if (!oldFind.contains(it.key())) {
            if (introduced.size() < maxFindings)
                introduced.append(findingDiff(it.value(), QStringLiteral("introduced")));
            out.summary.findingsIntroduced += 1;
        }
    }
    auto fdCmp = [](const FirmwareFindingDiffEntry &a, const FirmwareFindingDiffEntry &b) {
        if (severityRank(a.severity) != severityRank(b.severity))
            return severityRank(a.severity) < severityRank(b.severity);
        if (a.ruleId != b.ruleId)
            return a.ruleId < b.ruleId;
        if (a.path != b.path)
            return a.path < b.path;
        return a.findingId < b.findingId;
    };
    std::sort(introduced.begin(), introduced.end(), fdCmp);
    std::sort(carried.begin(), carried.end(), fdCmp);
    std::sort(resolved.begin(), resolved.end(), fdCmp);
    for (FirmwareFindingDiffEntry &e : introduced)
        out.findings.append(std::move(e));
    for (FirmwareFindingDiffEntry &e : carried)
        out.findings.append(std::move(e));
    for (FirmwareFindingDiffEntry &e : resolved)
        out.findings.append(std::move(e));

    out.limitations << trIntelCmp("Comparison is performed over deterministic analysis snapshots; file equality relies on recorded SHA-256 hashes, and absent/truncated hashes are reported as uncertain modified entries rather than assumed equal.");
    out.limitations << trIntelCmp("Introduced findings are newly observed static findings under the same rule set/config; they are not proof of exploitability or a security regression. Carried-over findings are not proof that a product is safe.");
    out.limitations << trIntelCmp("Line-level configuration text diffs and semantic/behavioral equivalence are not inferred from snapshots; use the existing dedicated filesystem diff and Ghidra workflows on original images where needed.");
    out.limitations << trIntelCmp("Component identity/version differences and offline advisory changes are observed metadata changes only; advisory applicability remains unverified.");
    out.limitations << trIntelCmp("Certificate and startup-service entries are static metadata observations; signatures, trust chains and runtime service activation were not verified.");
    // Deterministic semantic differential analysis (UEFI modules/sections/depex, boot-stage
    // projection, executable metadata, configuration artifacts, certificates, components,
    // findings, conservative security checks and uncertain heuristic matches).
    const SemanticDiffResult semantic = compareFirmwareSemanticsForComparison(baseline, target, out, {}, token);
    out.semantic = semantic.toJson();
    for (const QString &lim : semantic.limitations) {
        if (out.limitations.size() >= 64)
            break;
        if (!out.limitations.contains(lim))
            out.limitations.append(lim);
    }
    out.ok = true;
    return out;
}

} // namespace fs
