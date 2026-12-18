#include "research/ComponentLineage.h"

#include "core/Version.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trLineage(const char *text)
{
    return QCoreApplication::translate("ComponentLineage", text);
}

QString baseName(const QString &path)
{
    const int slash = path.lastIndexOf(QLatin1Char('/'));
    return slash >= 0 ? path.mid(slash + 1) : path;
}

QString dirName(const QString &path)
{
    const int slash = path.lastIndexOf(QLatin1Char('/'));
    return slash > 0 ? path.left(slash) : QString();
}

QString familyKeyFor(const CorpusFirmwareRecord &f)
{
    const QString identity = f.manufacturer.trimmed() + QLatin1Char('|') + f.deviceFamily.trimmed() + QLatin1Char('|') + f.deviceModel.trimmed();
    if (!f.manufacturer.trimmed().isEmpty() || !f.deviceFamily.trimmed().isEmpty() || !f.deviceModel.trimmed().isEmpty())
        return identity;
    if (!f.collection.trimmed().isEmpty())
        return QStringLiteral("collection|") + f.collection.trimmed();
    return QStringLiteral("unknown-family");
}

QString componentKey(const CorpusComponentRecord &c)
{
    return c.layer + QLatin1Char('|') + c.componentId;
}

QStringList intersectSorted(const QStringList &a, const QStringList &b)
{
    QSet<QString> sb(b.cbegin(), b.cend());
    QStringList out;
    for (const QString &s : a) {
        if (sb.contains(s) && !out.contains(s))
            out.append(s);
    }
    out.sort();
    return out;
}

QJsonArray toArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

} // namespace

ComponentLineageResult analyzeComponentLineage(const CorpusIndex &corpus, const LineageOptions &options, const CancellationToken &token)
{
    ComponentLineageResult result;
    if (!corpus.isOpen()) {
        result.error = trLineage("Corpus is not open.");
        return result;
    }
    QVector<CorpusFirmwareRecord> firmwares = corpus.firmwares();
    if (firmwares.isEmpty()) {
        result.ok = true;
        result.summary = trLineage("Corpus contains no indexed firmware images.");
        result.timelineBasis = QStringLiteral("none");
        return result;
    }
    // Timeline ordering: documented release date where available, otherwise import order. This is
    // observation ordering only; it never establishes direct ancestry.
    bool anyDate = false;
    bool allDate = true;
    for (const CorpusFirmwareRecord &f : firmwares) {
        if (!f.releaseDate.trimmed().isEmpty())
            anyDate = true;
        else
            allDate = false;
    }
    result.timelineBasis = allDate   ? QStringLiteral("documented_release_date")
                           : anyDate ? QStringLiteral("mixed_release_dates_and_import_order")
                                     : QStringLiteral("import_order_observation_only");
    std::sort(firmwares.begin(), firmwares.end(), [](const CorpusFirmwareRecord &a, const CorpusFirmwareRecord &b) {
        const bool ad = !a.releaseDate.trimmed().isEmpty();
        const bool bd = !b.releaseDate.trimmed().isEmpty();
        if (ad != bd)
            return ad;
        if (ad && a.releaseDate != b.releaseDate)
            return a.releaseDate < b.releaseDate;
        if (a.importedAt != b.importedAt)
            return a.importedAt < b.importedAt;
        return a.sha256 < b.sha256;
    });
    QHash<QString, int> orderBySha;
    QHash<QString, QString> familyBySha;
    QVector<QStringList> familyOrders; // list of firmware shas per family in timeline order
    QHash<QString, QVector<QString>> familyMembers;
    for (int i = 0; i < firmwares.size(); ++i) {
        const CorpusFirmwareRecord &f = firmwares[i];
        token.throwIfCancelled();
        orderBySha.insert(f.sha256, i);
        FirmwareTimelineEntry e;
        e.sha256 = f.sha256;
        e.label = f.label;
        e.versionLabel = f.versionLabel;
        e.releaseDate = f.releaseDate;
        e.parentSha = f.parentSha;
        e.manufacturer = f.manufacturer;
        e.deviceFamily = f.deviceFamily;
        e.importedAt = f.importedAt;
        e.chronologyBasis = !f.releaseDate.trimmed().isEmpty() ? QStringLiteral("documented_release_date")
                                                               : QStringLiteral("import_order_observation_only");
        e.order = i;
        e.truncated = f.truncated;
        e.artifactCount = f.artifactCount;
        result.timeline.append(e);
        const QString fam = familyKeyFor(f);
        familyBySha.insert(f.sha256, fam);
        familyMembers[fam].append(f.sha256);
    }
    Q_UNUSED(familyOrders);

    // Load artifacts per firmware and component/package metadata.
    QHash<QString, QVector<CorpusArtifactRecord>> artifactsByFirmware;
    QHash<QString, QVector<CorpusPackageRecord>> packagesByFirmware;
    QSet<QString> hashByFirmware; // key firmware|sha256
    QVector<CorpusComponentRecord> allComponents;
    for (const CorpusFirmwareRecord &f : firmwares) {
        token.throwIfCancelled();
        artifactsByFirmware.insert(f.sha256, corpus.artifactsForFirmware(f.sha256, 50000));
        packagesByFirmware.insert(f.sha256, corpus.packagesForFirmware(f.sha256));
        for (const CorpusArtifactRecord &a : artifactsByFirmware[f.sha256])
            hashByFirmware.insert(f.sha256 + QLatin1Char('|') + a.sha256);
        for (const CorpusComponentRecord &c : corpus.componentsForFirmware(f.sha256)) {
            allComponents.append(c);
            if (result.timeline[orderBySha.value(f.sha256)].componentCount < 100000)
                result.timeline[orderBySha.value(f.sha256)].componentCount += 1;
        }
    }
    // Explicit and heuristic relations.
    QSet<QString> explicitPairKeys;
    QVector<CorpusGenealogyLink> links = corpus.genealogyLinks();
    for (const CorpusGenealogyLink &l : links) {
        if (!orderBySha.contains(l.parentSha) || !orderBySha.contains(l.childSha))
            continue;
        if (l.relation != QStringLiteral("explicit_parent"))
            continue;
        LineageRelation rel;
        rel.parentSha = l.parentSha;
        rel.childSha = l.childSha;
        rel.relation = l.relation;
        rel.confidence = l.confidence.isEmpty() ? QStringLiteral("confirmed_user_metadata") : l.confidence;
        rel.inferredAncestry = false;
        rel.evidence.append(trLineage("Explicit user-supplied parent metadata links child %1 to parent %2.").arg(l.childSha.left(16), l.parentSha.left(16)));
        rel.limitation = trLineage("Explicit user metadata is not independently verified firmware descent evidence.");
        result.relations.append(rel);
        explicitPairKeys.insert(l.parentSha + QLatin1Char('|') + l.childSha);
        ++result.explicitRelations;
    }
    // Also consider parentSha on firmware record even if the explicit table lacks it.
    for (const CorpusFirmwareRecord &f : firmwares) {
        if (f.parentSha.isEmpty() || !orderBySha.contains(f.parentSha))
            continue;
        const QString key = f.parentSha + QLatin1Char('|') + f.sha256;
        if (explicitPairKeys.contains(key))
            continue;
        LineageRelation rel;
        rel.parentSha = f.parentSha;
        rel.childSha = f.sha256;
        rel.relation = QStringLiteral("explicit_parent");
        rel.confidence = QStringLiteral("confirmed_user_metadata");
        rel.inferredAncestry = false;
        rel.evidence.append(trLineage("Firmware record declares parent SHA-256 %1 (user-provided metadata).").arg(f.parentSha.left(16)));
        rel.limitation = trLineage("Explicit user metadata is not independently verified firmware descent evidence.");
        result.relations.append(rel);
        explicitPairKeys.insert(key);
        ++result.explicitRelations;
    }
    const QHash<QString, int> shared = corpus.sharedArtifactCounts();
    QStringList sharedKeys = shared.keys();
    sharedKeys.sort();
    for (const QString &key : sharedKeys) {
        token.throwIfCancelled();
        const QStringList parts = key.split(QLatin1Char('|'));
        if (parts.size() != 2)
            continue;
        const QString a = parts[0];
        const QString b = parts[1];
        if (!orderBySha.contains(a) || !orderBySha.contains(b))
            continue;
        const int sharedCount = shared.value(key);
        const int countA = std::max(1, result.timeline[orderBySha.value(a)].artifactCount);
        const int countB = std::max(1, result.timeline[orderBySha.value(b)].artifactCount);
        const double ratio = static_cast<double>(sharedCount) / static_cast<double>(std::min(countA, countB));
        if (sharedCount < options.minSharedArtifactsForCandidate && ratio < options.minSharedArtifactRatioForCandidate)
            continue;
        LineageRelation rel;
        if (orderBySha.value(a) <= orderBySha.value(b)) {
            rel.parentSha = a;
            rel.childSha = b;
        } else {
            rel.parentSha = b;
            rel.childSha = a;
        }
        rel.relation = QStringLiteral("shared_content_candidate");
        rel.confidence = QStringLiteral("heuristic_shared_content_only");
        rel.inferredAncestry = false;
        rel.sharedArtifacts = sharedCount;
        rel.sharedArtifactRatio = ratio;
        rel.evidence.append(trLineage("Shared content-addressed artifacts: %1 (ratio %2 of the smaller firmware's indexed artifacts).")
                                .arg(sharedCount)
                                .arg(QString::number(ratio, 'f', 4)));
        int sample = 0;
        for (const CorpusArtifactRecord &ar : artifactsByFirmware.value(a)) {
            if (sample >= 6)
                break;
            if (hashByFirmware.contains(b + QLatin1Char('|') + ar.sha256)) {
                rel.evidence.append(trLineage("Shared artifact SHA-256: %1 (%2).").arg(ar.sha256.left(64), ar.kind.left(80)));
                ++sample;
            }
        }
        rel.evidence.append(trLineage("Candidate relation ordered by timeline position only; shared content is not proof of direct firmware descent or version ordering."));
        rel.limitation = trLineage("Heuristic relationship based on shared indexed content only; branching families and missing intermediate releases are not ruled out. Version labels are never used to infer ancestry.");
        result.relations.append(rel);
        ++result.heuristicRelations;
    }
    // Build component histories.
    QHash<QString, QVector<CorpusComponentRecord>> grouped;
    for (const CorpusComponentRecord &c : allComponents)
        grouped[componentKey(c)].append(c);
    const int maxComponents = std::clamp(options.maxComponents, 1, 20000);
    QStringList keys = grouped.keys();
    keys.sort();
    for (const QString &key : keys) {
        if (result.components.size() >= maxComponents) {
            result.warnings.append(trLineage("Component history bound (%1) reached; remaining components were not analyzed.").arg(maxComponents));
            break;
        }
        token.throwIfCancelled();
        QVector<CorpusComponentRecord> records = grouped.value(key);
        std::sort(records.begin(), records.end(), [&](const CorpusComponentRecord &a, const CorpusComponentRecord &b) {
            const int ao = orderBySha.value(a.firmwareSha, 0);
            const int bo = orderBySha.value(b.firmwareSha, 0);
            if (ao != bo)
                return ao < bo;
            return a.firmwareSha < b.firmwareSha;
        });
        if (records.size() > options.maxAppearancesPerComponent)
            records.resize(options.maxAppearancesPerComponent);
        LineageComponentHistory h;
        h.key = key;
        h.componentId = records.first().componentId;
        h.layer = records.first().layer;
        h.name = records.first().name;
        h.vendor = records.first().vendor;
        h.componentType = records.first().componentType;
        const int firstOrder = orderBySha.value(records.first().firmwareSha, result.timeline.size());
        const int lastOrder = orderBySha.value(records.last().firmwareSha, 0);
        h.firstSeenOrder = firstOrder;
        h.lastSeenOrder = lastOrder;
        h.firstSeenFirmware = records.first().firmwareSha;
        h.lastSeenFirmware = records.last().firmwareSha;
        h.firstObservedVersion = records.first().version;
        h.lastObservedVersion = records.last().version;
        for (const CorpusComponentRecord &c : records) {
            LineageAppearance ap;
            ap.firmwareSha = c.firmwareSha;
            ap.layer = c.layer;
            ap.componentId = c.componentId;
            ap.name = c.name;
            ap.vendor = c.vendor;
            ap.componentType = c.componentType;
            ap.version = c.version;
            ap.versionConfidence = c.versionConfidence;
            ap.identificationState = c.identificationState;
            ap.confidence = c.confidence;
            ap.evidenceIds = c.evidenceIds.mid(0, 24);
            ap.sourcePaths = c.sourcePaths.mid(0, 32);
            ap.conflicts = c.conflicts.mid(0, 16);
            ap.referencedOnly = c.identificationState == QStringLiteral("referenced_only");
            const QVector<CorpusArtifactRecord> &firmwareArtifacts = artifactsByFirmware.value(c.firmwareSha);
            for (const QString &sp : c.sourcePaths) {
                if (ap.artifactSha256s.size() >= 12)
                    break;
                const QString spTrim = sp.trimmed();
                if (spTrim.isEmpty())
                    continue;
                for (const CorpusArtifactRecord &a : firmwareArtifacts) {
                    if (a.path == spTrim || a.path.endsWith(QLatin1Char('/') + spTrim) || a.path == spTrim.mid(spTrim.indexOf(QLatin1Char('/')) + 1) ||
                        (!baseName(spTrim).isEmpty() && a.name == baseName(spTrim) && a.path.endsWith(baseName(spTrim)))) {
                        if (!ap.artifactSha256s.contains(a.sha256))
                            ap.artifactSha256s.append(a.sha256);
                        if (ap.artifactSha256s.size() >= 12)
                            break;
                    }
                }
            }
            for (const CorpusPackageRecord &p : packagesByFirmware.value(c.firmwareSha)) {
                if (p.name.compare(c.name, Qt::CaseInsensitive) != 0)
                    continue;
                const QString pv = p.version.trimmed();
                if (!pv.isEmpty() && !ap.packageVersions.contains(pv))
                    ap.packageVersions.append(pv);
                if (ap.version.isEmpty() && !pv.isEmpty())
                    ap.version = pv;
            }
            if (ap.version.isEmpty()) {
                for (const CorpusPackageRecord &p : packagesByFirmware.value(c.firmwareSha)) {
                    if (p.name.compare(c.name, Qt::CaseInsensitive) == 0 && !p.version.trimmed().isEmpty()) {
                        ap.version = p.version.trimmed();
                        break;
                    }
                }
            }
            h.conflicts.append(c.conflicts);
            h.appearances.append(ap);
        }
        h.conflicts.removeDuplicates();

        bool allReferenced = true;
        bool anyReferenced = false;
        QSet<QString> versionSet;
        QVector<QSet<QString>> hashSets;
        bool anyContent = false;
        bool onlyOneHasContent = false;
        QStringList firstPaths;
        QStringList lastPaths;
        for (const LineageAppearance &ap : h.appearances) {
            if (ap.referencedOnly)
                anyReferenced = true;
            else
                allReferenced = false;
            if (!ap.version.trimmed().isEmpty())
                versionSet.insert(ap.version.trimmed());
            if (!ap.artifactSha256s.isEmpty()) {
                QSet<QString> hs(ap.artifactSha256s.cbegin(), ap.artifactSha256s.cend());
                hashSets.append(hs);
                anyContent = true;
            } else if (anyContent) {
                onlyOneHasContent = true;
            }
            if (firstPaths.isEmpty())
                firstPaths = ap.sourcePaths;
            lastPaths = ap.sourcePaths;
        }
        if (!anyContent)
            onlyOneHasContent = true;
        if (versionSet.size() > 1)
            h.versionChanged = true;
        h.firstObservedVersion = h.appearances.first().version;
        h.lastObservedVersion = h.appearances.last().version;
        if (h.firstObservedVersion.isEmpty() && !h.appearances.first().packageVersions.isEmpty())
            h.firstObservedVersion = h.appearances.first().packageVersions.first();
        if (h.lastObservedVersion.isEmpty() && !h.appearances.last().packageVersions.isEmpty())
            h.lastObservedVersion = h.appearances.last().packageVersions.first();
        h.conflictDetected = !h.conflicts.isEmpty();
        h.contentEvidenceAvailable = anyContent && !onlyOneHasContent;
        h.observedOnlyOnce = h.appearances.size() == 1;
        h.evidence.append(trLineage("Observed in %1 indexed firmware image(s) between timeline positions %2 and %3 (%4).")
                              .arg(h.appearances.size())
                              .arg(h.firstSeenOrder)
                              .arg(h.lastSeenOrder)
                              .arg(result.timelineBasis));
        if (!firstPaths.isEmpty() && firstPaths != lastPaths)
            h.evidence.append(trLineage("Source path set changed across observations (%1 path(s) first, %2 path(s) last); path mapping is heuristic.").arg(firstPaths.size()).arg(lastPaths.size()));
        if (h.conflicts.size() > 0) {
            for (const QString &c : h.conflicts.mid(0, 6))
                h.evidence.append(trLineage("Conflicting observation recorded: %1").arg(c.left(240)));
        }
        // Family-relative presence observation (absence is never treated as proof of removal).
        const QSet<QString> familiesOfAppearance = [&]() {
            QSet<QString> s;
            for (const LineageAppearance &ap : h.appearances)
                s.insert(familyBySha.value(ap.firmwareSha));
            return s;
        }();
        for (const QString &fam : familiesOfAppearance) {
            const QVector<QString> members = familyMembers.value(fam);
            if (members.size() < 2)
                continue;
            int firstInFam = 1000000;
            int lastInFam = -1;
            for (const LineageAppearance &ap : h.appearances) {
                if (familyBySha.value(ap.firmwareSha) != fam)
                    continue;
                const int o = orderBySha.value(ap.firmwareSha, 0);
                firstInFam = std::min(firstInFam, o);
                lastInFam = std::max(lastInFam, o);
            }
            for (int i = 0; i < members.size(); ++i) {
                const QString sha = members[i];
                const int o = orderBySha.value(sha, 0);
                const bool truncated = o >= 0 && o < result.timeline.size() ? result.timeline[o].truncated : true;
                if (truncated)
                    continue;
                if (o < firstInFam) {
                    h.firstSeenAfterTimelineStart = true;
                    if (h.evidence.size() < 20)
                        h.evidence.append(trLineage("First observed after earlier indexed firmware %1 in the same device family; observed addition candidate only (absence in earlier incomplete/other images is not proof).").arg(sha.left(16)));
                }
                if (o > lastInFam) {
                    h.notObservedInLaterFirmware = true;
                    if (h.evidence.size() < 20)
                        h.evidence.append(trLineage("Not observed in later indexed firmware %1 in the same device family; removal is not proved.").arg(sha.left(16)));
                }
            }
        }

        if (allReferenced) {
            h.state = QStringLiteral("referenced_only");
            h.confidence = QStringLiteral("reference_only");
            h.limitation = trLineage("Observed only as references or strings; component presence in the firmware is not established.");
        } else if (h.appearances.size() == 1) {
            h.state = QStringLiteral("single_observation");
            h.confidence = QStringLiteral("observed");
            h.limitation = trLineage("Only one indexed firmware observation is available; no lineage change is inferred.");
            ++result.singleObservation;
        } else if (anyContent && onlyOneHasContent) {
            h.state = QStringLiteral("ambiguous_lineage");
            h.confidence = QStringLiteral("heuristic");
            h.limitation = trLineage("Artifact content evidence is incomplete across observations; preserved versus modified content cannot be established.");
            h.evidence.append(trLineage("Only one or some observations link to indexed artifact SHA-256 values; content identity across revisions is ambiguous."));
            ++result.ambiguous;
        } else if (h.contentEvidenceAvailable) {
            const QSet<QString> firstSet = hashSets.first();
            const QSet<QString> lastSet = hashSets.last();
            QStringList common;
            for (const QString &s : firstSet) {
                if (lastSet.contains(s))
                    common.append(s);
            }
            common.sort();
            const bool setsEqual = firstSet == lastSet;
            if (setsEqual) {
                h.evidence.append(trLineage("Identical artifact content SHA-256 set preserved across observations (%1 hash(es)): %2.")
                                      .arg(common.size())
                                      .arg(common.mid(0, 4).join(QStringLiteral(", "))));
                const QStringList firstBase = [&]() {
                    QStringList b;
                    for (const QString &p : firstPaths)
                        b.append(baseName(p));
                    b.sort();
                    return b;
                }();
                const QStringList lastBase = [&]() {
                    QStringList b;
                    for (const QString &p : lastPaths)
                        b.append(baseName(p));
                    b.sort();
                    return b;
                }();
                const QString firstDir = firstPaths.isEmpty() ? QString() : dirName(firstPaths.first());
                const QString lastDir = lastPaths.isEmpty() ? QString() : dirName(lastPaths.first());
                if (firstBase == lastBase && firstDir != lastDir) {
                    h.state = QStringLiteral("moved_artifact");
                    h.confidence = QStringLiteral("observed");
                    h.evidence.append(trLineage("Artifact content is unchanged but directory location differs (%1 -> %2).").arg(firstDir.left(120), lastDir.left(120)));
                    ++result.movedArtifacts;
                } else if (firstBase != lastBase && firstDir == lastDir) {
                    h.state = QStringLiteral("renamed_artifact");
                    h.confidence = QStringLiteral("observed");
                    h.evidence.append(trLineage("Artifact content is unchanged but file name differs (%1 -> %2).").arg(firstBase.join(QStringLiteral(",")).left(120), lastBase.join(QStringLiteral(",")).left(120)));
                    ++result.renamedArtifacts;
                } else if (firstPaths != lastPaths) {
                    h.state = QStringLiteral("moved_artifact");
                    h.confidence = QStringLiteral("observed");
                    h.evidence.append(trLineage("Artifact content is unchanged while source paths differ."));
                    ++result.movedArtifacts;
                } else {
                    h.state = QStringLiteral("exact_preserved_content");
                    h.confidence = QStringLiteral("observed");
                    ++result.exactPreserved;
                }
            } else if (!common.isEmpty()) {
                h.state = QStringLiteral("modified_content");
                h.confidence = QStringLiteral("observed");
                h.evidence.append(trLineage("Some artifact content hashes are shared (%1) while observation artifact sets differ; component content changed or additional artifacts were linked.").arg(common.size()));
                if (h.versionChanged)
                    h.evidence.append(trLineage("Explicit version metadata differs across observations (%1 -> %2).").arg(h.firstObservedVersion.left(80), h.lastObservedVersion.left(80)));
                ++result.modified;
            } else if (h.versionChanged) {
                h.state = QStringLiteral("rebuilt_component");
                h.confidence = QStringLiteral("observed");
                h.evidence.append(trLineage("Linked artifact content hashes are disjoint and explicit version metadata differs (%1 -> %2).")
                                      .arg(h.firstObservedVersion.left(80), h.lastObservedVersion.left(80)));
                ++result.rebuilt;
            } else {
                h.state = QStringLiteral("modified_content");
                h.confidence = QStringLiteral("observed");
                h.evidence.append(trLineage("Linked artifact content hashes are disjoint across observations while explicit version metadata did not change; content modification is observed."));
                ++result.modified;
            }
            if (h.conflictDetected) {
                h.evidence.append(trLineage("Component evidence conflicts are also present; review conflicts before relying on lineage."));
            }
        } else if (h.versionChanged) {
            h.state = QStringLiteral("ambiguous_lineage");
            h.confidence = QStringLiteral("heuristic");
            h.evidence.append(trLineage("Explicit version metadata differs (%1 -> %2) but no linked artifact content hashes are available; rebuilt/modified state is ambiguous.")
                                  .arg(h.firstObservedVersion.left(80), h.lastObservedVersion.left(80)));
            if (h.conflictDetected)
                h.evidence.append(trLineage("Component evidence conflicts are present (%1).").arg(h.conflicts.join(QStringLiteral("; ")).left(300)));
            h.limitation = trLineage("Version metadata alone does not establish direct descent, content modification or ancestry.");
            ++result.ambiguous;
        } else if (h.conflictDetected) {
            h.state = QStringLiteral("conflicting_evidence");
            h.confidence = QStringLiteral("heuristic");
            h.limitation = trLineage("Conflicting component evidence was recorded across revisions without content hash resolution.");
            ++result.ambiguous;
        } else {
            h.state = QStringLiteral("ambiguous_lineage");
            h.confidence = QStringLiteral("heuristic");
            h.evidence.append(trLineage("Multiple observations exist without linked artifact content or differing explicit version metadata; lineage state is ambiguous."));
            h.limitation = trLineage("No content or version evidence distinguishes preserved from modified components.");
            ++result.ambiguous;
        }
        if (h.firstSeenAfterTimelineStart && !allReferenced)
            ++result.addedCandidates;
        if (h.notObservedInLaterFirmware && !allReferenced)
            ++result.removedCandidates;
        if (anyReferenced && !allReferenced) {
            h.confidence = h.confidence == QStringLiteral("observed") ? QStringLiteral("observed") : h.confidence;
            h.evidence.append(trLineage("At least one observation is reference-only and is not counted as confirmed component presence."));
        }
        result.components.append(h);
        ++result.referencedOnly; // adjusted below
    }
    // Recompute referencedOnly count correctly (only histories whose state is referenced_only).
    result.referencedOnly = 0;
    for (const LineageComponentHistory &h : result.components) {
        if (h.state == QStringLiteral("referenced_only"))
            ++result.referencedOnly;
    }
    result.ok = true;
    result.limitation = trLineage("Component lineage is assembled from observed indexed metadata and content hashes. Absence in another firmware, version ordering and shared content do not prove addition, removal, direct descent or ancestry. Explicit user parent metadata is marked separately.");
    result.summary = trLineage("Timeline of %1 firmware image(s) (%2); %3 component histories: %4 exact preserved, %5 modified, %6 rebuilt, %7 renamed, %8 moved, %9 ambiguous, %10 referenced-only, %11 single-observation; %12 explicit and %13 heuristic content relations.")
                         .arg(result.timeline.size())
                         .arg(result.timelineBasis)
                         .arg(result.components.size())
                         .arg(result.exactPreserved)
                         .arg(result.modified)
                         .arg(result.rebuilt)
                         .arg(result.renamedArtifacts)
                         .arg(result.movedArtifacts)
                         .arg(result.ambiguous)
                         .arg(result.referencedOnly)
                         .arg(result.singleObservation)
                         .arg(result.explicitRelations)
                         .arg(result.heuristicRelations);
    return result;
}

QJsonObject componentLineageToJson(const ComponentLineageResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.component-lineage.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("timelineBasis"), r.timelineBasis);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("exactPreserved"), r.exactPreserved);
    o.insert(QStringLiteral("modified"), r.modified);
    o.insert(QStringLiteral("rebuilt"), r.rebuilt);
    o.insert(QStringLiteral("renamedArtifacts"), r.renamedArtifacts);
    o.insert(QStringLiteral("movedArtifacts"), r.movedArtifacts);
    o.insert(QStringLiteral("ambiguous"), r.ambiguous);
    o.insert(QStringLiteral("referencedOnly"), r.referencedOnly);
    o.insert(QStringLiteral("singleObservation"), r.singleObservation);
    o.insert(QStringLiteral("addedCandidates"), r.addedCandidates);
    o.insert(QStringLiteral("removedCandidates"), r.removedCandidates);
    o.insert(QStringLiteral("explicitRelations"), r.explicitRelations);
    o.insert(QStringLiteral("heuristicRelations"), r.heuristicRelations);
    o.insert(QStringLiteral("warnings"), toArray(r.warnings));
    QJsonArray timeline;
    for (const FirmwareTimelineEntry &e : r.timeline) {
        timeline.append(QJsonObject{
            {QStringLiteral("sha256"), e.sha256},
            {QStringLiteral("label"), e.label},
            {QStringLiteral("versionLabel"), e.versionLabel},
            {QStringLiteral("releaseDate"), e.releaseDate},
            {QStringLiteral("parentSha"), e.parentSha},
            {QStringLiteral("manufacturer"), e.manufacturer},
            {QStringLiteral("deviceFamily"), e.deviceFamily},
            {QStringLiteral("importedAt"), e.importedAt},
            {QStringLiteral("chronologyBasis"), e.chronologyBasis},
            {QStringLiteral("order"), e.order},
            {QStringLiteral("truncated"), e.truncated},
            {QStringLiteral("componentCount"), e.componentCount},
            {QStringLiteral("artifactCount"), e.artifactCount},
        });
    }
    o.insert(QStringLiteral("timeline"), timeline);
    QJsonArray components;
    for (const LineageComponentHistory &h : r.components) {
        QJsonObject ho;
        ho.insert(QStringLiteral("key"), h.key);
        ho.insert(QStringLiteral("componentId"), h.componentId);
        ho.insert(QStringLiteral("layer"), h.layer);
        ho.insert(QStringLiteral("name"), h.name);
        ho.insert(QStringLiteral("vendor"), h.vendor);
        ho.insert(QStringLiteral("componentType"), h.componentType);
        ho.insert(QStringLiteral("firstSeenOrder"), h.firstSeenOrder);
        ho.insert(QStringLiteral("lastSeenOrder"), h.lastSeenOrder);
        ho.insert(QStringLiteral("firstSeenFirmware"), h.firstSeenFirmware);
        ho.insert(QStringLiteral("lastSeenFirmware"), h.lastSeenFirmware);
        ho.insert(QStringLiteral("firstObservedVersion"), h.firstObservedVersion);
        ho.insert(QStringLiteral("lastObservedVersion"), h.lastObservedVersion);
        ho.insert(QStringLiteral("state"), h.state);
        ho.insert(QStringLiteral("confidence"), h.confidence);
        ho.insert(QStringLiteral("contentEvidenceAvailable"), h.contentEvidenceAvailable);
        ho.insert(QStringLiteral("versionChanged"), h.versionChanged);
        ho.insert(QStringLiteral("conflictDetected"), h.conflictDetected);
        ho.insert(QStringLiteral("observedOnlyOnce"), h.observedOnlyOnce);
        ho.insert(QStringLiteral("firstSeenAfterTimelineStart"), h.firstSeenAfterTimelineStart);
        ho.insert(QStringLiteral("notObservedInLaterFirmware"), h.notObservedInLaterFirmware);
        ho.insert(QStringLiteral("evidence"), toArray(h.evidence));
        ho.insert(QStringLiteral("conflicts"), toArray(h.conflicts));
        ho.insert(QStringLiteral("limitation"), h.limitation);
        QJsonArray aps;
        for (const LineageAppearance &ap : h.appearances) {
            aps.append(QJsonObject{
                {QStringLiteral("firmwareSha"), ap.firmwareSha},
                {QStringLiteral("layer"), ap.layer},
                {QStringLiteral("componentId"), ap.componentId},
                {QStringLiteral("name"), ap.name},
                {QStringLiteral("vendor"), ap.vendor},
                {QStringLiteral("componentType"), ap.componentType},
                {QStringLiteral("version"), ap.version},
                {QStringLiteral("versionConfidence"), ap.versionConfidence},
                {QStringLiteral("identificationState"), ap.identificationState},
                {QStringLiteral("confidence"), ap.confidence},
                {QStringLiteral("referencedOnly"), ap.referencedOnly},
                {QStringLiteral("evidenceIds"), toArray(ap.evidenceIds)},
                {QStringLiteral("sourcePaths"), toArray(ap.sourcePaths)},
                {QStringLiteral("conflicts"), toArray(ap.conflicts)},
                {QStringLiteral("artifactSha256s"), toArray(ap.artifactSha256s)},
                {QStringLiteral("packageVersions"), toArray(ap.packageVersions)},
            });
        }
        ho.insert(QStringLiteral("appearances"), aps);
        components.append(ho);
    }
    o.insert(QStringLiteral("components"), components);
    QJsonArray relations;
    for (const LineageRelation &rel : r.relations) {
        relations.append(QJsonObject{
            {QStringLiteral("parentSha"), rel.parentSha},
            {QStringLiteral("childSha"), rel.childSha},
            {QStringLiteral("relation"), rel.relation},
            {QStringLiteral("confidence"), rel.confidence},
            {QStringLiteral("inferredAncestry"), rel.inferredAncestry},
            {QStringLiteral("sharedArtifacts"), rel.sharedArtifacts},
            {QStringLiteral("sharedArtifactRatio"), rel.sharedArtifactRatio},
            {QStringLiteral("evidence"), toArray(rel.evidence)},
            {QStringLiteral("limitation"), rel.limitation},
        });
    }
    o.insert(QStringLiteral("relations"), relations);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

} // namespace fs
