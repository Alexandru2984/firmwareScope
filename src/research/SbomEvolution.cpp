#include "research/SbomEvolution.h"

#include "component/ComponentInventory.h"
#include "core/Version.h"

#include <QCoreApplication>
#include <QCryptographicHash>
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

namespace fs {
namespace {

QString sanitizeSbomMarkdown(const QString &text)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(300);
}

QString normalizedLicenseValue(const QString &text)
{
    const QString v = text.trimmed();
    if (v.isEmpty() || v.compare(QStringLiteral("NOASSERTION"), Qt::CaseInsensitive) == 0 ||
        v.compare(QStringLiteral("NONE"), Qt::CaseInsensitive) == 0)
        return QString();
    return v.left(200);
}

QString sbomEntryKey(const QString &name, const QString &preferredId, QHash<QString, int> &used)
{
    QString base = name.trimmed().toLower();
    if (base.isEmpty())
        base = preferredId.trimmed().toLower();
    if (base.isEmpty())
        base = QStringLiteral("unnamed");
    base = base.left(200);
    const int count = used.value(base) + 1;
    used.insert(base, count);
    return count == 1 ? base : base + QLatin1Char('#') + QString::number(count);
}

struct ParsedSbom {
    SbomDocumentSummary summary;
    QMap<QString, SbomDocumentEntry> entries;
    QStringList relationships;
    QByteArray canonicalSha256;
};

QStringList jsonStringsForSbom(const QJsonValue &value, int maxItems)
{
    QStringList out;
    for (const QJsonValue &v : value.toArray()) {
        if (out.size() >= maxItems)
            break;
        if (v.isString()) {
            const QString s = v.toString().trimmed().left(300);
            if (!s.isEmpty())
                out.append(s);
        }
    }
    return out;
}

ParsedSbom parseSbomDocument(const QByteArray &bytes, QString *error)
{
    ParsedSbom parsed;
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        parsed.summary.error = trSbom("SBOM document is not valid JSON: %1").arg(pe.errorString().left(200));
        if (error)
            *error = parsed.summary.error;
        return parsed;
    }
    const QJsonObject root = doc.object();
    if (root.contains(QStringLiteral("spdxVersion"))) {
        QString verr;
        if (!validateSpdxSbom(bytes, &verr)) {
            parsed.summary.error = trSbom("SPDX SBOM validation failed: %1").arg(verr.left(300));
            if (error)
                *error = parsed.summary.error;
            return parsed;
        }
        parsed.summary.kind = root.value(QStringLiteral("spdxVersion")).toString();
        parsed.summary.documentName = root.value(QStringLiteral("name")).toString().left(300);
        parsed.summary.documentId = root.value(QStringLiteral("SPDXID")).toString().left(160);
        const QJsonObject ci = root.value(QStringLiteral("creationInfo")).toObject();
        parsed.summary.createdAt = ci.value(QStringLiteral("created")).toString().left(64);
        const QStringList creators = jsonStringsForSbom(ci.value(QStringLiteral("creators")), 16);
        for (const QString &c : creators) {
            if (c.contains(QStringLiteral("FirmwareScope"), Qt::CaseInsensitive)) {
                parsed.summary.generatedByFirmwareScope = true;
                parsed.summary.toolLabel = c.left(200);
                break;
            }
        }
        if (parsed.summary.toolLabel.isEmpty() && !creators.isEmpty())
            parsed.summary.toolLabel = creators.first().left(200);
        const bool internalGeneratorComment = root.value(QStringLiteral("comment")).toString().contains(QStringLiteral("Generated offline by FirmwareScope"), Qt::CaseInsensitive);
        if (internalGeneratorComment)
            parsed.summary.generatedByFirmwareScope = true;
        parsed.summary.inventoryBasis = parsed.summary.generatedByFirmwareScope ? QStringLiteral("tool_generated_observation") : QStringLiteral("externally_supplied_or_unknown");
        QHash<QString, int> usedKeys;
        for (const QJsonValue &v : root.value(QStringLiteral("packages")).toArray()) {
            if (!v.isObject())
                continue;
            const QJsonObject p = v.toObject();
            SbomDocumentEntry e;
            const QString spdxId = p.value(QStringLiteral("SPDXID")).toString().trimmed().left(160);
            e.name = p.value(QStringLiteral("name")).toString().trimmed().left(200);
            if (e.name.isEmpty())
                continue;
            e.key = sbomEntryKey(e.name, spdxId, usedKeys);
            e.version = p.value(QStringLiteral("versionInfo")).toString().trimmed().left(80);
            const QString licConcluded = normalizedLicenseValue(p.value(QStringLiteral("licenseConcluded")).toString());
            const QString licDeclared = normalizedLicenseValue(p.value(QStringLiteral("licenseDeclared")).toString());
            QStringList lic;
            if (!licDeclared.isEmpty())
                lic.append(QStringLiteral("declared=") + licDeclared);
            if (!licConcluded.isEmpty())
                lic.append(QStringLiteral("concluded=") + licConcluded);
            e.license = lic.join(QStringLiteral("; ")).left(300);
            QStringList meta;
            if (!spdxId.isEmpty())
                meta.append(QStringLiteral("spdxId=") + spdxId);
            const QString comment = p.value(QStringLiteral("comment")).toString().trimmed();
            if (!comment.isEmpty())
                meta.append(comment.left(1000));
            const QJsonArray refs = p.value(QStringLiteral("externalRefs")).toArray();
            for (const QJsonValue &rv : refs) {
                if (meta.size() >= 16)
                    break;
                const QJsonObject ro = rv.toObject();
                meta.append(QStringLiteral("externalRef=%1:%2:%3")
                                .arg(ro.value(QStringLiteral("referenceCategory")).toString().left(40),
                                     ro.value(QStringLiteral("referenceType")).toString().left(60),
                                     ro.value(QStringLiteral("referenceLocator")).toString().left(240)));
            }
            e.metadataSummary = meta.join(QStringLiteral(" | ")).left(1200);
            parsed.entries.insert(e.key, e);
        }
        for (const QJsonValue &v : root.value(QStringLiteral("relationships")).toArray()) {
            if (!v.isObject() || parsed.relationships.size() >= 10000)
                continue;
            const QJsonObject r = v.toObject();
            const QString line = r.value(QStringLiteral("spdxElementId")).toString().left(200) + QLatin1Char('|') +
                                 r.value(QStringLiteral("relationshipType")).toString().left(80) + QLatin1Char('|') +
                                 r.value(QStringLiteral("relatedSpdxElement")).toString().left(200);
            if (!line.contains(QStringLiteral("||")) && !parsed.relationships.contains(line))
                parsed.relationships.append(line);
        }
        parsed.relationships.sort();
        parsed.summary.packageCount = static_cast<int>(parsed.entries.size());
        parsed.summary.relationshipCount = static_cast<int>(parsed.relationships.size());
        parsed.summary.ok = true;
        parsed.canonicalSha256 = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
        return parsed;
    }
    if (root.value(QStringLiteral("bomFormat")).toString() == QStringLiteral("CycloneDX")) {
        QString verr;
        if (!validateCycloneDxSbom(bytes, &verr)) {
            parsed.summary.error = trSbom("CycloneDX SBOM validation failed: %1").arg(verr.left(300));
            if (error)
                *error = parsed.summary.error;
            return parsed;
        }
        parsed.summary.kind = QStringLiteral("cyclonedx_") + root.value(QStringLiteral("specVersion")).toString();
        const QJsonObject meta = root.value(QStringLiteral("metadata")).toObject();
        const QJsonObject rootComp = meta.value(QStringLiteral("component")).toObject();
        parsed.summary.documentName = rootComp.value(QStringLiteral("name")).toString().left(300);
        parsed.summary.documentId = rootComp.value(QStringLiteral("bom-ref")).toString().left(160);
        parsed.summary.createdAt = meta.value(QStringLiteral("timestamp")).toString().left(64);
        const QJsonArray tools = meta.value(QStringLiteral("tools")).toArray();
        for (const QJsonValue &v : tools) {
            const QJsonObject t = v.toObject();
            const QString vendor = t.value(QStringLiteral("vendor")).toString();
            const QString name = t.value(QStringLiteral("name")).toString();
            if (vendor.contains(QStringLiteral("FirmwareScope"), Qt::CaseInsensitive) || name.contains(QStringLiteral("FirmwareScope"), Qt::CaseInsensitive)) {
                parsed.summary.generatedByFirmwareScope = true;
                parsed.summary.toolLabel = (vendor + QLatin1Char(' ') + name + QLatin1Char(' ') + t.value(QStringLiteral("version")).toString()).trimmed().left(200);
                break;
            }
            if (parsed.summary.toolLabel.isEmpty())
                parsed.summary.toolLabel = (vendor + QLatin1Char(' ') + name).trimmed().left(200);
        }
        parsed.summary.inventoryBasis = parsed.summary.generatedByFirmwareScope ? QStringLiteral("tool_generated_observation") : QStringLiteral("externally_supplied_or_unknown");
        QHash<QString, int> usedKeys;
        auto addEntry = [&](const QJsonObject &obj) {
            SbomDocumentEntry e;
            e.name = obj.value(QStringLiteral("name")).toString().trimmed().left(200);
            if (e.name.isEmpty())
                return;
            const QString ref = obj.value(QStringLiteral("bom-ref")).toString().trimmed().left(160);
            e.key = sbomEntryKey(e.name, ref, usedKeys);
            e.version = obj.value(QStringLiteral("version")).toString().trimmed().left(80);
            QStringList lic;
            for (const QJsonValue &lv : obj.value(QStringLiteral("licenses")).toArray()) {
                const QJsonObject lo = lv.toObject();
                const QString name = lo.value(QStringLiteral("name")).toString(obj.value(QStringLiteral("license")).toString()).trimmed();
                if (!name.isEmpty() && name.compare(QStringLiteral("NOASSERTION"), Qt::CaseInsensitive) != 0)
                    lic.append(name.left(200));
            }
            e.license = lic.join(QStringLiteral("; ")).left(300);
            QStringList meta;
            if (!ref.isEmpty())
                meta.append(QStringLiteral("bomRef=") + ref);
            for (const QJsonValue &pv : obj.value(QStringLiteral("properties")).toArray()) {
                if (meta.size() >= 16)
                    break;
                const QJsonObject po = pv.toObject();
                meta.append(po.value(QStringLiteral("name")).toString().left(120) + QLatin1Char('=') + po.value(QStringLiteral("value")).toString().left(400));
            }
            const QString description = obj.value(QStringLiteral("description")).toString().trimmed();
            if (!description.isEmpty())
                meta.append(description.left(500));
            e.metadataSummary = meta.join(QStringLiteral(" | ")).left(1200);
            parsed.entries.insert(e.key, e);
        };
        addEntry(rootComp);
        for (const QJsonValue &v : root.value(QStringLiteral("components")).toArray()) {
            if (v.isObject())
                addEntry(v.toObject());
        }
        for (const QJsonValue &v : root.value(QStringLiteral("dependencies")).toArray()) {
            if (!v.isObject())
                continue;
            const QJsonObject d = v.toObject();
            const QString ref = d.value(QStringLiteral("ref")).toString().left(200);
            for (const QJsonValue &dv : d.value(QStringLiteral("dependsOn")).toArray()) {
                if (parsed.relationships.size() >= 10000)
                    break;
                const QString line = ref + QStringLiteral("|dependsOn|") + dv.toString().left(200);
                if (!parsed.relationships.contains(line))
                    parsed.relationships.append(line);
            }
        }
        parsed.relationships.sort();
        parsed.summary.packageCount = static_cast<int>(parsed.entries.size());
        parsed.summary.relationshipCount = static_cast<int>(parsed.relationships.size());
        parsed.summary.ok = true;
        parsed.canonicalSha256 = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
        return parsed;
    }
    parsed.summary.error = trSbom("SBOM document is neither SPDX 2.3 nor CycloneDX 1.5 JSON.");
    if (error)
        *error = parsed.summary.error;
    return parsed;
}

} // namespace

SbomDocumentCompareResult compareSbomDocuments(const QByteArray &oldDocument, const QByteArray &newDocument,
                                               const SbomDocumentCompareOptions &options, const CancellationToken &token)
{
    SbomDocumentCompareResult r;
    r.limitation = trSbom("SBOM document comparison reports metadata differences between two JSON documents only. Generated FirmwareScope inventories are observations based on bounded parser/reference evidence and are not exhaustive; externally supplied SBOMs are not assumed authoritative. License fields are copied/compared as document metadata and are not legal conclusions. Dependency/relationship differences are declared SBOM relationships and do not prove runtime loading, vulnerability or security impact.");
    if (oldDocument.size() > 32 * 1024 * 1024 || newDocument.size() > 32 * 1024 * 1024) {
        r.error = trSbom("SBOM document exceeds the 32 MiB comparison bound.");
        return r;
    }
    token.throwIfCancelled();
    QString err;
    const ParsedSbom oldDoc = parseSbomDocument(oldDocument, &err);
    if (!oldDoc.summary.ok) {
        r.error = err;
        return r;
    }
    const ParsedSbom newDoc = parseSbomDocument(newDocument, &err);
    if (!newDoc.summary.ok) {
        r.error = err;
        return r;
    }
    r.oldDocument = oldDoc.summary;
    r.newDocument = newDoc.summary;
    if (r.oldDocument.kind != r.newDocument.kind)
        r.limitation += QLatin1Char(' ') + trSbom("The two documents use different SBOM formats/versions; key and relationship comparison is best-effort metadata alignment, not an authoritative cross-format equivalence.");
    const int maxEntries = std::clamp(options.maxEntries, 1, 20000);
    const int maxSamples = std::clamp(options.maxSamples, 1, 200);
    QSet<QString> keys;
    for (auto it = oldDoc.entries.constBegin(); it != oldDoc.entries.constEnd(); ++it)
        keys.insert(it.key());
    for (auto it = newDoc.entries.constBegin(); it != newDoc.entries.constEnd(); ++it)
        keys.insert(it.key());
    QStringList sortedKeys(keys.cbegin(), keys.cend());
    sortedKeys.sort();
    for (const QString &key : sortedKeys) {
        token.throwIfCancelled();
        if (r.entries.size() >= maxEntries) {
            r.limitation += QLatin1Char(' ') + trSbom("SBOM comparison entry bound (%1) reached; remaining entries were omitted.").arg(maxEntries);
            break;
        }
        const bool hasOld = oldDoc.entries.contains(key);
        const bool hasNew = newDoc.entries.contains(key);
        SbomDocumentDelta d;
        d.key = key;
        if (hasOld) {
            const SbomDocumentEntry &o = oldDoc.entries.value(key);
            d.name = o.name;
            d.oldVersion = o.version;
            d.oldLicense = o.license;
        }
        if (hasNew) {
            const SbomDocumentEntry &n = newDoc.entries.value(key);
            if (d.name.isEmpty())
                d.name = n.name;
            d.newVersion = n.version;
            d.newLicense = n.license;
        }
        if (!hasOld) {
            d.change = QStringLiteral("added");
            d.details.append(trSbom("Package/component entry is present only in the new SBOM document."));
            if (r.addedKeys.size() < maxSamples)
                r.addedKeys.append(key);
            ++r.added;
        } else if (!hasNew) {
            d.change = QStringLiteral("removed");
            d.details.append(trSbom("Package/component entry is present only in the old SBOM document; absence does not prove removal from the firmware."));
            if (r.removedKeys.size() < maxSamples)
                r.removedKeys.append(key);
            ++r.removed;
        } else {
            const SbomDocumentEntry &o = oldDoc.entries.value(key);
            const SbomDocumentEntry &n = newDoc.entries.value(key);
            const bool oldVersionKnown = !d.oldVersion.isEmpty();
            const bool newVersionKnown = !d.newVersion.isEmpty();
            if (oldVersionKnown && !newVersionKnown) {
                d.change = QStringLiteral("version_became_unknown");
                d.details.append(trSbom("Observed version metadata %1 became unknown/omitted in the new SBOM.").arg(d.oldVersion));
                ++r.versionChanged;
            } else if (!oldVersionKnown && newVersionKnown) {
                d.change = QStringLiteral("version_newly_observed");
                d.details.append(trSbom("Observed version metadata was newly supplied in the new SBOM: %1.").arg(d.newVersion));
                ++r.versionChanged;
            } else if (oldVersionKnown && newVersionKnown && d.oldVersion.compare(d.newVersion, Qt::CaseInsensitive) != 0) {
                d.change = QStringLiteral("version_changed");
                d.details.append(trSbom("Observed SBOM version metadata changed: %1 -> %2.").arg(d.oldVersion, d.newVersion));
                ++r.versionChanged;
            } else if (d.oldLicense != d.newLicense) {
                d.change = QStringLiteral("license_changed");
                d.details.append(trSbom("Observed SBOM license metadata changed: '%1' -> '%2'. Empty values mean NOASSERTION/NONE or absent and are not a license conclusion.").arg(d.oldLicense.isEmpty() ? trSbom("not asserted") : d.oldLicense, d.newLicense.isEmpty() ? trSbom("not asserted") : d.newLicense));
                ++r.licenseMetadataChanged;
            } else if (o.metadataSummary != n.metadataSummary) {
                d.change = QStringLiteral("metadata_changed");
                d.details.append(trSbom("SBOM evidence/comment/property metadata differs for this entry."));
                d.limitation = trSbom("Metadata differences may reflect tool version, evidence formatting or provenance fields rather than a different component.");
                ++r.metadataChanged;
            } else {
                d.change = QStringLiteral("unchanged");
                ++r.unchanged;
            }
            if (d.change != QStringLiteral("unchanged") && r.changedKeys.size() < maxSamples)
                r.changedKeys.append(key + QLatin1Char(':') + d.change);
        }
        r.entries.append(d);
    }
    QSet<QString> oldRel(oldDoc.relationships.cbegin(), oldDoc.relationships.cend());
    QSet<QString> newRel(newDoc.relationships.cbegin(), newDoc.relationships.cend());
    const int maxRel = std::clamp(options.maxRelationships, 1, 50000);
    QStringList addedRel;
    for (const QString &rel : newDoc.relationships) {
        if (!oldRel.contains(rel))
            addedRel.append(rel);
    }
    QStringList removedRel;
    for (const QString &rel : oldDoc.relationships) {
        if (!newRel.contains(rel))
            removedRel.append(rel);
    }
    r.relationshipsAdded = static_cast<int>(std::min<qsizetype>(addedRel.size(), maxRel));
    r.relationshipsRemoved = static_cast<int>(std::min<qsizetype>(removedRel.size(), maxRel));
    if (addedRel.size() > maxRel || removedRel.size() > maxRel)
        r.limitation += QLatin1Char(' ') + trSbom("Relationship difference output was capped at %1 sample(s) per direction.").arg(maxRel);
    r.relationshipsAddedSamples = addedRel.mid(0, std::min(maxRel, maxSamples));
    r.relationshipsRemovedSamples = removedRel.mid(0, std::min(maxRel, maxSamples));
    r.summary = trSbom("SBOM document comparison (%1 vs %2): %3 -> %4 entries; %5 added, %6 removed, %7 version changed, %8 license metadata changed, %9 metadata/evidence changed, %10 unchanged; %11 relationship(s) added, %12 removed. Old basis: %13; new basis: %14. Differences are document metadata observations only.")
                    .arg(r.oldDocument.kind, r.newDocument.kind)
                    .arg(r.oldDocument.packageCount)
                    .arg(r.newDocument.packageCount)
                    .arg(r.added)
                    .arg(r.removed)
                    .arg(r.versionChanged)
                    .arg(r.licenseMetadataChanged)
                    .arg(r.metadataChanged)
                    .arg(r.unchanged)
                    .arg(r.relationshipsAdded)
                    .arg(r.relationshipsRemoved)
                    .arg(r.oldDocument.inventoryBasis, r.newDocument.inventoryBasis);
    r.ok = true;
    return r;
}

QJsonObject sbomDocumentCompareToJson(const SbomDocumentCompareResult &r)
{
    auto summaryJson = [](const SbomDocumentSummary &s) {
        return QJsonObject{{QStringLiteral("ok"), s.ok},
                           {QStringLiteral("error"), s.error},
                           {QStringLiteral("kind"), s.kind},
                           {QStringLiteral("documentName"), s.documentName},
                           {QStringLiteral("documentId"), s.documentId},
                           {QStringLiteral("toolLabel"), s.toolLabel},
                           {QStringLiteral("createdAt"), s.createdAt},
                           {QStringLiteral("generatedByFirmwareScope"), s.generatedByFirmwareScope},
                           {QStringLiteral("inventoryBasis"), s.inventoryBasis},
                           {QStringLiteral("packageCount"), s.packageCount},
                           {QStringLiteral("relationshipCount"), s.relationshipCount},
                           {QStringLiteral("warnings"), QJsonArray::fromStringList(s.warnings)}};
    };
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("oldDocument"), summaryJson(r.oldDocument));
    o.insert(QStringLiteral("newDocument"), summaryJson(r.newDocument));
    o.insert(QStringLiteral("added"), r.added);
    o.insert(QStringLiteral("removed"), r.removed);
    o.insert(QStringLiteral("versionChanged"), r.versionChanged);
    o.insert(QStringLiteral("licenseMetadataChanged"), r.licenseMetadataChanged);
    o.insert(QStringLiteral("metadataChanged"), r.metadataChanged);
    o.insert(QStringLiteral("unchanged"), r.unchanged);
    o.insert(QStringLiteral("relationshipsAdded"), r.relationshipsAdded);
    o.insert(QStringLiteral("relationshipsRemoved"), r.relationshipsRemoved);
    QJsonArray entries;
    for (const SbomDocumentDelta &d : r.entries) {
        entries.append(QJsonObject{{QStringLiteral("key"), d.key},
                                   {QStringLiteral("name"), d.name},
                                   {QStringLiteral("change"), d.change},
                                   {QStringLiteral("oldVersion"), d.oldVersion},
                                   {QStringLiteral("newVersion"), d.newVersion},
                                   {QStringLiteral("oldLicense"), d.oldLicense},
                                   {QStringLiteral("newLicense"), d.newLicense},
                                   {QStringLiteral("details"), QJsonArray::fromStringList(d.details)},
                                   {QStringLiteral("limitation"), d.limitation}});
    }
    o.insert(QStringLiteral("entries"), entries);
    o.insert(QStringLiteral("addedKeys"), QJsonArray::fromStringList(r.addedKeys));
    o.insert(QStringLiteral("removedKeys"), QJsonArray::fromStringList(r.removedKeys));
    o.insert(QStringLiteral("changedKeys"), QJsonArray::fromStringList(r.changedKeys));
    o.insert(QStringLiteral("relationshipsAddedSamples"), QJsonArray::fromStringList(r.relationshipsAddedSamples));
    o.insert(QStringLiteral("relationshipsRemovedSamples"), QJsonArray::fromStringList(r.relationshipsRemovedSamples));
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

QByteArray renderSbomDocumentCompareMarkdown(const SbomDocumentCompareResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope SBOM document comparison\n\n");
    out += r.summary + QStringLiteral("\n\n");
    out += QStringLiteral("## Documents\n\n");
    out += QStringLiteral("- Old: `%1` / %2 / tool: %3 / basis: %4 / packages: %5 / relationships: %6\n")
               .arg(sanitizeSbomMarkdown(r.oldDocument.kind), sanitizeSbomMarkdown(r.oldDocument.documentName), sanitizeSbomMarkdown(r.oldDocument.toolLabel), sanitizeSbomMarkdown(r.oldDocument.inventoryBasis))
               .arg(r.oldDocument.packageCount)
               .arg(r.oldDocument.relationshipCount);
    out += QStringLiteral("- New: `%1` / %2 / tool: %3 / basis: %4 / packages: %5 / relationships: %6\n\n")
               .arg(sanitizeSbomMarkdown(r.newDocument.kind), sanitizeSbomMarkdown(r.newDocument.documentName), sanitizeSbomMarkdown(r.newDocument.toolLabel), sanitizeSbomMarkdown(r.newDocument.inventoryBasis))
               .arg(r.newDocument.packageCount)
               .arg(r.newDocument.relationshipCount);
    out += QStringLiteral("## Package / component metadata deltas\n\n");
    if (r.entries.isEmpty()) {
        out += QStringLiteral("No package/component entries were present in either document.\n\n");
    } else {
        out += QStringLiteral("| Change | Name | Old version | New version | Old license metadata | New license metadata |\n| --- | --- | --- | --- | --- | --- |\n");
        for (const SbomDocumentDelta &d : r.entries.mid(0, 2000)) {
            if (d.change == QStringLiteral("unchanged"))
                continue;
            out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 |\n")
                       .arg(sanitizeSbomMarkdown(d.change), sanitizeSbomMarkdown(d.name), sanitizeSbomMarkdown(d.oldVersion), sanitizeSbomMarkdown(d.newVersion), sanitizeSbomMarkdown(d.oldLicense), sanitizeSbomMarkdown(d.newLicense));
        }
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Declared SBOM relationships\n\n");
    out += QStringLiteral("- Added: %1\n- Removed: %2\n").arg(r.relationshipsAdded).arg(r.relationshipsRemoved);
    for (const QString &s : r.relationshipsAddedSamples.mid(0, 20))
        out += QStringLiteral("- + `%1`\n").arg(sanitizeSbomMarkdown(s));
    for (const QString &s : r.relationshipsRemovedSamples.mid(0, 20))
        out += QStringLiteral("- - `%1`\n").arg(sanitizeSbomMarkdown(s));
    out += QStringLiteral("\n## Limitations\n\n") + r.limitation + QStringLiteral("\n");
    return out.toUtf8();
}

} // namespace fs
