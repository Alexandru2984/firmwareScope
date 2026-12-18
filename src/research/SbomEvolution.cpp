#include "research/SbomEvolution.h"

#include "core/Version.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trSbom(const char *text)
{
    return QCoreApplication::translate("SbomEvolution", text);
}

QJsonArray toArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

struct PackageAggregate {
    QString manager;
    QString name;
    QStringList versions;
    QStringList depends;
    QStringList sourcePaths;
    int recordCount = 0;
};

QMap<QString, PackageAggregate> aggregatePackages(const QVector<CorpusPackageRecord> &records)
{
    QMap<QString, PackageAggregate> out;
    for (const CorpusPackageRecord &p : records) {
        if (p.name.trimmed().isEmpty())
            continue;
        const QString key = p.manager + QLatin1Char('|') + p.name;
        PackageAggregate &a = out[key];
        a.manager = p.manager;
        a.name = p.name;
        if (!p.version.trimmed().isEmpty() && !a.versions.contains(p.version.trimmed()))
            a.versions.append(p.version.trimmed());
        if (!p.depends.trimmed().isEmpty() && !a.depends.contains(p.depends.trimmed()))
            a.depends.append(p.depends.trimmed());
        if (!p.sourcePath.trimmed().isEmpty() && !a.sourcePaths.contains(p.sourcePath.trimmed()))
            a.sourcePaths.append(p.sourcePath.trimmed());
        ++a.recordCount;
    }
    for (auto it = out.begin(); it != out.end(); ++it) {
        it.value().versions.sort();
        it.value().depends.sort();
        it.value().sourcePaths.sort();
    }
    return out;
}

QString sanitizeCell(const QString &text)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(240);
}

} // namespace

SbomEvolutionResult compareSbomInventories(const QVector<CorpusComponentRecord> &oldComponents,
                                           const QVector<CorpusComponentRecord> &newComponents,
                                           const QVector<CorpusPackageRecord> &oldPackages,
                                           const QVector<CorpusPackageRecord> &newPackages,
                                           const SbomEvolutionOptions &options, const CancellationToken &token)
{
    SbomEvolutionResult r;
    r.oldComponentCount = static_cast<int>(oldComponents.size());
    r.newComponentCount = static_cast<int>(newComponents.size());
    r.limitation = trSbom("SBOM evolution compares observed component/package metadata across two indexed firmware images. Version and evidence changes are metadata observations only; they do not establish vulnerability introduction/removal, license conclusions, build provenance or direct firmware descent. Package dependencies are reported only where declared in package metadata; no dependency is inferred.");
    QMap<QString, CorpusComponentRecord> oldMap;
    QMap<QString, CorpusComponentRecord> newMap;
    for (const CorpusComponentRecord &c : oldComponents)
        oldMap.insert(c.layer + QLatin1Char('|') + c.componentId, c);
    for (const CorpusComponentRecord &c : newComponents)
        newMap.insert(c.layer + QLatin1Char('|') + c.componentId, c);
    const int maxEntries = std::clamp(options.maxEntries, 1, 20000);
    QStringList keys = oldMap.keys();
    for (const QString &k : newMap.keys()) {
        if (!oldMap.contains(k))
            keys.append(k);
    }
    keys.sort();
    keys.removeDuplicates();
    auto trimVersion = [](const QString &v) { return v.trimmed().left(80); };
    auto isConfirmed = [](const CorpusComponentRecord &c) {
        return c.identificationState == QStringLiteral("confirmed_present") || c.identificationState == QStringLiteral("probable_identification");
    };
    for (const QString &key : keys) {
        token.throwIfCancelled();
        if (r.components.size() >= maxEntries) {
            r.limitation += QLatin1Char(' ') + trSbom("Component delta output reached the configured bound (%1); remaining entries were omitted.").arg(maxEntries);
            break;
        }
        const bool hasOld = oldMap.contains(key);
        const bool hasNew = newMap.contains(key);
        SbomComponentDelta d;
        d.key = key;
        if (hasOld) {
            const CorpusComponentRecord &o = oldMap.value(key);
            d.componentId = o.componentId;
            d.name = o.name;
            d.layer = o.layer;
            d.oldVersion = trimVersion(o.version);
            d.oldVersionConfidence = o.versionConfidence;
            d.oldIdentificationState = o.identificationState;
            d.oldConfidence = o.confidence;
            d.oldConflicts = o.conflicts.mid(0, 16);
            d.oldEvidenceIds = o.evidenceIds.mid(0, 24);
        }
        if (hasNew) {
            const CorpusComponentRecord &n = newMap.value(key);
            if (d.componentId.isEmpty()) {
                d.componentId = n.componentId;
                d.name = n.name;
                d.layer = n.layer;
            }
            d.newVersion = trimVersion(n.version);
            d.newVersionConfidence = n.versionConfidence;
            d.newIdentificationState = n.identificationState;
            d.newConfidence = n.confidence;
            d.newConflicts = n.conflicts.mid(0, 16);
            d.newEvidenceIds = n.evidenceIds.mid(0, 24);
        }
        if (!hasOld) {
            d.change = QStringLiteral("added");
            d.details.append(trSbom("Component first observed in the new firmware SBOM inventory."));
            d.details.append(trSbom("Observed package/component metadata change only; not a vulnerability or provenance conclusion."));
            if (d.newVersion.isEmpty() || d.newVersionConfidence == QStringLiteral("unknown"))
                r.unresolvedVersions.append(QStringLiteral("%1 (version unknown)").arg(d.componentId));
            r.addedComponents.append(d.componentId + (d.newVersion.isEmpty() ? QString() : QStringLiteral(" ") + d.newVersion));
            ++r.added;
        } else if (!hasNew) {
            d.change = QStringLiteral("removed");
            d.details.append(trSbom("Component present in the old firmware SBOM inventory is not observed in the new inventory."));
            d.details.append(trSbom("Absence is an observation over indexed metadata; it does not prove upstream removal or absence from unparsed regions."));
            r.removedComponents.append(d.componentId + (d.oldVersion.isEmpty() ? QString() : QStringLiteral(" ") + d.oldVersion));
            ++r.removed;
        } else {
            const bool oldVersionKnown = !d.oldVersion.isEmpty();
            const bool newVersionKnown = !d.newVersion.isEmpty();
            const bool oldUncertain = d.oldIdentificationState == QStringLiteral("referenced_only") || d.oldIdentificationState == QStringLiteral("unknown");
            const bool newUncertain = d.newIdentificationState == QStringLiteral("referenced_only") || d.newIdentificationState == QStringLiteral("unknown");
            const bool oldConfirmed = !oldUncertain;
            const bool newConfirmed = !newUncertain;
            const bool versionChanged = oldVersionKnown && newVersionKnown && d.oldVersion.compare(d.newVersion, Qt::CaseInsensitive) != 0;
            const bool evidenceChanged = options.includeEvidenceChanges &&
                                         (d.oldEvidenceIds != d.newEvidenceIds || d.oldConflicts != d.newConflicts ||
                                          d.oldVersionConfidence != d.newVersionConfidence);
            bool categorized = false;
            if (!d.oldConflicts.isEmpty() != !d.newConflicts.isEmpty() && !d.newConflicts.isEmpty()) {
                d.change = QStringLiteral("conflicting_evidence");
                d.details.append(trSbom("Conflicting component evidence appeared in the new inventory (%1 conflict item(s)).").arg(d.newConflicts.size()));
                ++r.conflicting;
                categorized = true;
            } else if (oldVersionKnown && !newVersionKnown) {
                d.change = QStringLiteral("version_became_unresolved");
                d.details.append(trSbom("Explicit version metadata was present in the old inventory (%1) but is unresolved in the new inventory.").arg(d.oldVersion));
                r.unresolvedVersions.append(QStringLiteral("%1 (old %2, new version unknown)").arg(d.componentId, d.oldVersion));
                ++r.nowUnresolvedVersions;
                categorized = true;
            } else if (!oldVersionKnown && newVersionKnown) {
                d.change = QStringLiteral("version_newly_resolved");
                d.details.append(trSbom("Version metadata is newly resolved in the new inventory (%1).").arg(d.newVersion));
                r.newlyResolved.append(QStringLiteral("%1 version %2").arg(d.componentId, d.newVersion));
                ++r.newlyResolvedVersions;
                categorized = true;
            } else if (versionChanged) {
                d.change = QStringLiteral("version_changed");
                d.details.append(trSbom("Observed component version metadata changed: %1 -> %2.").arg(d.oldVersion, d.newVersion));
                r.changedVersions.append(QStringLiteral("%1 %2 -> %3").arg(d.componentId, d.oldVersion, d.newVersion));
                ++r.versionChanged;
                categorized = true;
            } else if (oldConfirmed && !newConfirmed) {
                d.change = QStringLiteral("identification_became_uncertain");
                d.details.append(trSbom("Previously confirmed/probable identity became reference-only or unknown (%1 -> %2).").arg(d.oldIdentificationState, d.newIdentificationState));
                r.becameUncertainComponents.append(QStringLiteral("%1 (%2 -> %3)").arg(d.componentId, d.oldIdentificationState, d.newIdentificationState));
                ++r.becameUncertain;
                categorized = true;
            } else if (!oldConfirmed && newConfirmed) {
                d.change = QStringLiteral("identification_newly_resolved");
                d.details.append(trSbom("Component identification strengthened from %1 to %2.").arg(d.oldIdentificationState, d.newIdentificationState));
                r.newlyResolved.append(QStringLiteral("%1 identity (%2)").arg(d.componentId, d.newIdentificationState));
                ++r.newlyResolvedIdentities;
                categorized = true;
            } else if (evidenceChanged) {
                d.change = QStringLiteral("evidence_changed");
                d.details.append(trSbom("Component evidence links/conflicts/version confidence changed (old evidence %1 vs new evidence %2).").arg(d.oldEvidenceIds.size()).arg(d.newEvidenceIds.size()));
                if (d.oldConflicts != d.newConflicts)
                    d.details.append(trSbom("Conflicting observation list changed across inventories."));
                ++r.evidenceChanged;
                categorized = true;
            } else if (d.oldIdentificationState != d.newIdentificationState || d.oldConfidence != d.newConfidence) {
                d.change = QStringLiteral("identification_changed");
                d.details.append(trSbom("Component identification state/confidence changed (%1/%2 -> %3/%4).").arg(d.oldIdentificationState, d.oldConfidence, d.newIdentificationState, d.newConfidence));
                ++r.evidenceChanged;
                categorized = true;
            }
            if (!categorized) {
                d.change = QStringLiteral("unchanged");
                ++r.unchanged;
            }
            if (!d.newVersion.isEmpty() && (d.newVersionConfidence == QStringLiteral("unknown") || !d.newConflicts.isEmpty()))
                r.unresolvedVersions.append(QStringLiteral("%1 (%2)%3").arg(d.componentId, d.newVersion, d.newConflicts.isEmpty() ? QString() : QStringLiteral(" conflict")));
            if (!d.newConflicts.isEmpty())
                d.limitation = trSbom("Conflicting explicit evidence remains unresolved; no arbitrary version resolution was performed.");
        }
        if (d.change == QStringLiteral("added") && !hasOld)
            d.limitation = trSbom("Newly observed metadata entry; addition/removal claims depend on complete parsing of both images.");
        r.components.append(d);
    }
    r.unresolvedVersions.removeDuplicates();
    r.unresolvedVersions.sort();

    // Package metadata and declared dependency strings.
    const QMap<QString, PackageAggregate> oldPkgs = aggregatePackages(oldPackages);
    const QMap<QString, PackageAggregate> newPkgs = aggregatePackages(newPackages);
    QStringList pkgKeys = oldPkgs.keys();
    for (const QString &k : newPkgs.keys()) {
        if (!oldPkgs.contains(k))
            pkgKeys.append(k);
    }
    pkgKeys.sort();
    pkgKeys.removeDuplicates();
    for (const QString &key : pkgKeys) {
        token.throwIfCancelled();
        if (r.packages.size() >= maxEntries) {
            r.limitation += QLatin1Char(' ') + trSbom("Package delta output reached the configured bound (%1); remaining entries were omitted.").arg(maxEntries);
            break;
        }
        const bool hasOld = oldPkgs.contains(key);
        const bool hasNew = newPkgs.contains(key);
        const PackageAggregate oa = oldPkgs.value(key);
        const PackageAggregate na = newPkgs.value(key);
        SbomPackageDelta d;
        d.manager = hasNew ? na.manager : oa.manager;
        d.name = hasNew ? na.name : oa.name;
        d.oldVersion = hasOld ? oa.versions.join(QStringLiteral(",")) : QString();
        d.newVersion = hasNew ? na.versions.join(QStringLiteral(",")) : QString();
        d.oldDepends = hasOld ? oa.depends.join(QStringLiteral(" ; ")) : QString();
        d.newDepends = hasNew ? na.depends.join(QStringLiteral(" ; ")) : QString();
        if (!hasOld) {
            d.change = QStringLiteral("added");
            d.details.append(trSbom("Package record present only in the new firmware metadata; source path(s): %1.").arg(na.sourcePaths.join(QStringLiteral(", ")).left(400)));
            r.addedPackages.append(QStringLiteral("%1 %2 %3").arg(na.manager, na.name, na.versions.join(QStringLiteral(","))).trimmed());
            ++r.packageAdded;
        } else if (!hasNew) {
            d.change = QStringLiteral("removed");
            d.details.append(trSbom("Package record present only in the old firmware metadata; source path(s): %1.").arg(oa.sourcePaths.join(QStringLiteral(", ")).left(400)));
            r.removedPackages.append(QStringLiteral("%1 %2 %3").arg(oa.manager, oa.name, oa.versions.join(QStringLiteral(","))).trimmed());
            ++r.packageRemoved;
        } else if (d.oldVersion != d.newVersion) {
            d.change = QStringLiteral("version_changed");
            d.details.append(trSbom("Declared package version metadata changed: %1 -> %2.").arg(d.oldVersion, d.newVersion));
            r.changedPackages.append(QStringLiteral("%1 %2 %3 -> %4").arg(na.manager, na.name, d.oldVersion, d.newVersion));
            r.dependencyChanges.append(trSbom("Package %1 versions %2 -> %3").arg(d.name, d.oldVersion, d.newVersion));
            ++r.packageVersionChanged;
            if (d.oldDepends != d.newDepends)
                d.details.append(trSbom("Declared dependency metadata also changed; see package delta fields."));
        } else if (d.oldDepends != d.newDepends) {
            d.change = QStringLiteral("dependency_declaration_changed");
            d.details.append(trSbom("Declared package dependency metadata changed for the same package version (direct metadata evidence, not inferred resolution)."));
            r.dependencyChanges.append(trSbom("Package %1 declared dependency metadata changed").arg(d.name));
            ++r.dependencyDeclarationChanged;
        } else {
            d.change = QStringLiteral("unchanged");
        }
        d.details.append(trSbom("Package dependency observations come from explicit package metadata fields only; no dependency relationship is invented."));
        r.packages.append(d);
    }
    r.addedPackages.sort();
    r.removedPackages.sort();
    r.changedPackages.sort();
    r.dependencyChanges.sort();
    r.summary = trSbom("SBOM evolution: components +%1/-%2, version changed %3, newly resolved versions %4, unresolved versions %5, newly resolved identities %6, became uncertain %7, evidence changed %8, conflicting %9, unchanged %10; packages +%11/-%12, version changed %13, dependency declarations changed %14.")
                    .arg(r.added)
                    .arg(r.removed)
                    .arg(r.versionChanged)
                    .arg(r.newlyResolvedVersions)
                    .arg(r.nowUnresolvedVersions)
                    .arg(r.newlyResolvedIdentities)
                    .arg(r.becameUncertain)
                    .arg(r.evidenceChanged)
                    .arg(r.conflicting)
                    .arg(r.unchanged)
                    .arg(r.packageAdded)
                    .arg(r.packageRemoved)
                    .arg(r.packageVersionChanged)
                    .arg(r.dependencyDeclarationChanged);
    r.ok = true;
    Q_UNUSED(isConfirmed);
    return r;
}

SbomEvolutionResult compareCorpusSbomEvolution(const CorpusIndex &corpus, const QString &oldFirmwareSha, const QString &newFirmwareSha,
                                               const SbomEvolutionOptions &options, const CancellationToken &token, QString *error)
{
    SbomEvolutionResult r;
    if (!corpus.isOpen()) {
        r.error = trSbom("Corpus is not open.");
        if (error)
            *error = r.error;
        return r;
    }
    const QString oldSha = oldFirmwareSha.trimmed().toLower();
    const QString newSha = newFirmwareSha.trimmed().toLower();
    const auto oldFw = corpus.firmware(oldSha);
    const auto newFw = corpus.firmware(newSha);
    if (!oldFw || !newFw) {
        r.error = trSbom("Both firmware SHA-256 values must be registered in the corpus for SBOM evolution comparison.");
        if (error)
            *error = r.error;
        return r;
    }
    const QVector<CorpusComponentRecord> oldComponents = corpus.componentsForFirmware(oldSha);
    token.throwIfCancelled();
    const QVector<CorpusComponentRecord> newComponents = corpus.componentsForFirmware(newSha);
    token.throwIfCancelled();
    const QVector<CorpusPackageRecord> oldPackages = corpus.packagesForFirmware(oldSha);
    token.throwIfCancelled();
    const QVector<CorpusPackageRecord> newPackages = corpus.packagesForFirmware(newSha);
    SbomEvolutionResult compared = compareSbomInventories(oldComponents, newComponents, oldPackages, newPackages, options, token);
    compared.oldFirmwareSha = oldSha;
    compared.newFirmwareSha = newSha;
    compared.oldLabel = oldFw->label;
    compared.newLabel = newFw->label;
    if (compared.ok)
        compared.summary = trSbom("Firmware '%1' -> '%2': %3").arg(oldFw->label.left(120), newFw->label.left(120), compared.summary);
    return compared;
}

QJsonObject sbomEvolutionToJson(const SbomEvolutionResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.sbom-evolution.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("oldFirmwareSha"), r.oldFirmwareSha);
    o.insert(QStringLiteral("newFirmwareSha"), r.newFirmwareSha);
    o.insert(QStringLiteral("oldLabel"), r.oldLabel);
    o.insert(QStringLiteral("newLabel"), r.newLabel);
    o.insert(QStringLiteral("oldComponentCount"), r.oldComponentCount);
    o.insert(QStringLiteral("newComponentCount"), r.newComponentCount);
    o.insert(QStringLiteral("added"), r.added);
    o.insert(QStringLiteral("removed"), r.removed);
    o.insert(QStringLiteral("versionChanged"), r.versionChanged);
    o.insert(QStringLiteral("newlyResolvedVersions"), r.newlyResolvedVersions);
    o.insert(QStringLiteral("unresolvedVersions"), r.nowUnresolvedVersions);
    o.insert(QStringLiteral("newlyResolvedIdentities"), r.newlyResolvedIdentities);
    o.insert(QStringLiteral("becameUncertain"), r.becameUncertain);
    o.insert(QStringLiteral("evidenceChanged"), r.evidenceChanged);
    o.insert(QStringLiteral("conflicting"), r.conflicting);
    o.insert(QStringLiteral("unchanged"), r.unchanged);
    o.insert(QStringLiteral("packageAdded"), r.packageAdded);
    o.insert(QStringLiteral("packageRemoved"), r.packageRemoved);
    o.insert(QStringLiteral("packageVersionChanged"), r.packageVersionChanged);
    o.insert(QStringLiteral("dependencyDeclarationChanged"), r.dependencyDeclarationChanged);
    o.insert(QStringLiteral("addedComponents"), toArray(r.addedComponents));
    o.insert(QStringLiteral("removedComponents"), toArray(r.removedComponents));
    o.insert(QStringLiteral("changedVersions"), toArray(r.changedVersions));
    o.insert(QStringLiteral("unresolvedVersionList"), toArray(r.unresolvedVersions));
    o.insert(QStringLiteral("newlyResolved"), toArray(r.newlyResolved));
    o.insert(QStringLiteral("becameUncertainComponents"), toArray(r.becameUncertainComponents));
    o.insert(QStringLiteral("dependencyChanges"), toArray(r.dependencyChanges));
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("limitation"), r.limitation);
    QJsonArray comps;
    for (const SbomComponentDelta &d : r.components) {
        comps.append(QJsonObject{
            {QStringLiteral("key"), d.key},
            {QStringLiteral("componentId"), d.componentId},
            {QStringLiteral("name"), d.name},
            {QStringLiteral("layer"), d.layer},
            {QStringLiteral("change"), d.change},
            {QStringLiteral("oldVersion"), d.oldVersion},
            {QStringLiteral("newVersion"), d.newVersion},
            {QStringLiteral("oldVersionConfidence"), d.oldVersionConfidence},
            {QStringLiteral("newVersionConfidence"), d.newVersionConfidence},
            {QStringLiteral("oldIdentificationState"), d.oldIdentificationState},
            {QStringLiteral("newIdentificationState"), d.newIdentificationState},
            {QStringLiteral("oldConfidence"), d.oldConfidence},
            {QStringLiteral("newConfidence"), d.newConfidence},
            {QStringLiteral("oldConflicts"), toArray(d.oldConflicts)},
            {QStringLiteral("newConflicts"), toArray(d.newConflicts)},
            {QStringLiteral("oldEvidenceIds"), toArray(d.oldEvidenceIds)},
            {QStringLiteral("newEvidenceIds"), toArray(d.newEvidenceIds)},
            {QStringLiteral("details"), toArray(d.details)},
            {QStringLiteral("limitation"), d.limitation},
        });
    }
    o.insert(QStringLiteral("components"), comps);
    QJsonArray pkgs;
    for (const SbomPackageDelta &d : r.packages) {
        pkgs.append(QJsonObject{
            {QStringLiteral("manager"), d.manager},
            {QStringLiteral("name"), d.name},
            {QStringLiteral("change"), d.change},
            {QStringLiteral("oldVersion"), d.oldVersion},
            {QStringLiteral("newVersion"), d.newVersion},
            {QStringLiteral("oldDepends"), d.oldDepends},
            {QStringLiteral("newDepends"), d.newDepends},
            {QStringLiteral("details"), toArray(d.details)},
        });
    }
    o.insert(QStringLiteral("packages"), pkgs);
    return o;
}

bool validateSbomEvolutionDocument(const QByteArray &json, QString *error)
{
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (json.size() > 64 * 1024 * 1024)
        return fail(trSbom("Comparative SBOM document exceeds the 64 MiB validation bound."));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError)
        return fail(trSbom("Comparative SBOM JSON is malformed: %1").arg(pe.errorString()));
    if (!doc.isObject())
        return fail(trSbom("Comparative SBOM JSON root must be an object."));
    const QJsonObject o = doc.object();
    if (o.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.sbom-evolution.v1"))
        return fail(trSbom("Unsupported comparative SBOM schema."));
    if (!o.value(QStringLiteral("ok")).toBool())
        return fail(trSbom("Comparative SBOM document reports failure state."));
    if (!o.value(QStringLiteral("components")).isArray() || !o.value(QStringLiteral("packages")).isArray())
        return fail(trSbom("Comparative SBOM document requires components and packages arrays."));
    const QJsonArray comps = o.value(QStringLiteral("components")).toArray();
    if (comps.size() > 50000)
        return fail(trSbom("Comparative SBOM component array exceeds validation bound."));
    for (const QJsonValue &v : comps) {
        if (!v.isObject())
            return fail(trSbom("Comparative SBOM component entry must be an object."));
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("key")).toString().isEmpty() || c.value(QStringLiteral("change")).toString().isEmpty())
            return fail(trSbom("Comparative SBOM component entry requires key and change fields."));
    }
    for (const QJsonValue &v : o.value(QStringLiteral("packages")).toArray()) {
        if (!v.isObject() || v.toObject().value(QStringLiteral("change")).toString().isEmpty())
            return fail(trSbom("Comparative SBOM package entry requires an object with change field."));
    }
    if (!o.value(QStringLiteral("limitation")).isString())
        return fail(trSbom("Comparative SBOM document requires an explicit limitation field."));
    if (error)
        error->clear();
    return true;
}

QByteArray renderSbomEvolutionMarkdown(const SbomEvolutionResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope comparative SBOM report\n\n");
    out += QStringLiteral("- Schema: `firmwarescope.sbom-evolution.v1`\n");
    out += QStringLiteral("- Tool: FirmwareScope %1\n").arg(QString::fromLatin1(kAppVersion));
    out += QStringLiteral("- Old firmware: `%1` (%2)\n").arg(r.oldFirmwareSha.left(64), sanitizeCell(r.oldLabel));
    out += QStringLiteral("- New firmware: `%1` (%2)\n").arg(r.newFirmwareSha.left(64), sanitizeCell(r.newLabel));
    out += QStringLiteral("- Summary: %1\n\n").arg(sanitizeCell(r.summary));
    out += QStringLiteral("## Component deltas\n\n");
    out += QStringLiteral("| Component | Layer | Change | Old version | New version | Old state | New state |\n");
    out += QStringLiteral("| --- | --- | --- | --- | --- | --- | --- |\n");
    int count = 0;
    for (const SbomComponentDelta &d : r.components) {
        if (d.change == QStringLiteral("unchanged"))
            continue;
        if (++count > 500) {
            out += QStringLiteral("\n_Component delta table truncated at 500 rows; see JSON for complete bounded output._\n");
            break;
        }
        out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 |\n")
                   .arg(sanitizeCell(d.componentId), sanitizeCell(d.layer), sanitizeCell(d.change), sanitizeCell(d.oldVersion),
                        sanitizeCell(d.newVersion), sanitizeCell(d.oldIdentificationState), sanitizeCell(d.newIdentificationState));
    }
    if (count == 0)
        out += QStringLiteral("\nNo changed component metadata entries.\n");
    out += QStringLiteral("\n## Package metadata deltas\n\n");
    int pcount = 0;
    for (const SbomPackageDelta &d : r.packages) {
        if (d.change == QStringLiteral("unchanged"))
            continue;
        if (++pcount > 500)
            break;
        out += QStringLiteral("- `%1` %2 (%3): %4 -> %5%6\n")
                   .arg(sanitizeCell(d.name), sanitizeCell(d.manager), sanitizeCell(d.change), sanitizeCell(d.oldVersion), sanitizeCell(d.newVersion),
                        d.oldDepends != d.newDepends ? QStringLiteral("; declared dependency metadata changed") : QString());
    }
    if (pcount == 0)
        out += QStringLiteral("\nNo changed package metadata entries.\n");
    out += QStringLiteral("\n## Limitation\n\n%1\n").arg(sanitizeCell(r.limitation));
    return out.toUtf8();
}

} // namespace fs
