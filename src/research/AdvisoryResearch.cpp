#include "research/AdvisoryResearch.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trAdv(const char *text)
{
    return QCoreApplication::translate("AdvisoryResearch", text);
}

QString boundedText(const QJsonValue &v, int maxLen)
{
    return v.toString().trimmed().left(maxLen);
}

QStringList boundedStrings(const QJsonValue &v, int maxItems, int maxLen)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= maxItems)
            break;
        const QString s = item.toString().trimmed().left(maxLen);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QString observationStateLabel(const QString &state)
{
    if (state == QStringLiteral("potential_version_match_unconfirmed"))
        return trAdv("Observed version matches advisory affected-version metadata; applicability unconfirmed");
    if (state == QStringLiteral("probable_version_match_unconfirmed"))
        return trAdv("Probable component identification with matching observed version; applicability unconfirmed");
    if (state == QStringLiteral("name_match_version_unknown"))
        return trAdv("Component name matches advisory reference; observed version unknown");
    if (state == QStringLiteral("reference_only_not_presence"))
        return trAdv("Reference-only observation; component presence is not established");
    return trAdv("Unconfirmed advisory research observation");
}

bool versionMatches(const AdvisoryRecord &adv, const QString &observed)
{
    const QString version = observed.trimmed();
    if (version.isEmpty())
        return false;
    for (const QString &v : adv.affectedVersions) {
        if (v.trimmed().compare(version, Qt::CaseInsensitive) == 0)
            return true;
    }
    for (const QString &prefix : adv.versionPrefixes) {
        if (!prefix.isEmpty() && version.startsWith(prefix, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

} // namespace

AdvisoryDataset loadOfflineAdvisoryDataset(const QString &path, const AdvisoryDatasetOptions &options, const CancellationToken &token)
{
    AdvisoryDataset d;
    d.path = path.left(2000);
    d.limitations.append(trAdv("Offline dataset contents are treated as untrusted data. Dataset identity, version, source and update timestamp are recorded only when explicitly supplied or derived as a file hash; no advisory or vulnerability applicability is independently verified."));
    token.throwIfCancelled();
    if (path.trimmed().isEmpty()) {
        d.error = trAdv("Advisory dataset path is empty.");
        return d;
    }
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        d.error = trAdv("Advisory dataset is missing, not a regular file or is a symbolic link: %1").arg(path.left(500));
        return d;
    }
    const uint64_t maxBytes = std::clamp<uint64_t>(options.maxFileBytes, 1024, 64ULL * 1024 * 1024);
    if (fi.size() < 0 || static_cast<uint64_t>(fi.size()) > maxBytes) {
        d.error = trAdv("Advisory dataset exceeds the %1-byte size bound.").arg(maxBytes);
        return d;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        d.error = trAdv("Cannot open advisory dataset read-only: %1").arg(f.errorString().left(300));
        return d;
    }
    const QByteArray bytes = f.read(static_cast<qint64>(maxBytes) + 1);
    if (static_cast<uint64_t>(bytes.size()) > maxBytes) {
        d.error = trAdv("Advisory dataset exceeded the configured size bound while reading.");
        return d;
    }
    const Bytes span(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size()));
    d.sha256 = sha256Hex(span);
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        d.error = trAdv("Advisory dataset is not valid JSON: %1").arg(pe.errorString().left(200));
        return d;
    }
    const QJsonObject root = doc.object();
    d.schema = root.value(QStringLiteral("schema")).toString();
    if (d.schema != QString::fromLatin1(kAdvisoryDatasetSchema)) {
        d.error = trAdv("Advisory dataset schema is not supported (expected %1).").arg(QString::fromLatin1(kAdvisoryDatasetSchema));
        return d;
    }
    const QJsonObject dataset = root.value(QStringLiteral("dataset")).toObject();
    d.datasetId = dataset.value(QStringLiteral("id")).toString(root.value(QStringLiteral("datasetId")).toString()).trimmed().left(160);
    d.datasetVersion = dataset.value(QStringLiteral("version")).toString(root.value(QStringLiteral("datasetVersion")).toString(root.value(QStringLiteral("version")).toString())).trimmed().left(120);
    d.datasetSource = dataset.value(QStringLiteral("source")).toString(root.value(QStringLiteral("source")).toString()).trimmed().left(500);
    d.datasetUpdatedAt = dataset.value(QStringLiteral("updatedAt")).toString(root.value(QStringLiteral("updatedAt")).toString()).trimmed().left(80);
    d.provenanceNote = dataset.value(QStringLiteral("provenance")).toString(root.value(QStringLiteral("provenance")).toString()).trimmed().left(400);
    if (d.datasetId.isEmpty())
        d.datasetId = QStringLiteral("sha256:") + d.sha256.left(24);
    if (d.datasetVersion.isEmpty())
        d.warnings.append(trAdv("Advisory dataset version was not explicitly supplied."));
    if (d.datasetSource.isEmpty())
        d.warnings.append(trAdv("Advisory dataset source was not explicitly supplied."));
    if (d.datasetUpdatedAt.isEmpty())
        d.warnings.append(trAdv("Advisory dataset update timestamp was not explicitly supplied."));
    const int maxEntries = std::clamp(options.maxEntries, 1, 100000);
    const QJsonArray arr = root.value(QStringLiteral("advisories")).toArray();
    int count = 0;
    for (const QJsonValue &v : arr) {
        token.throwIfCancelled();
        if (++count > maxEntries) {
            d.warnings.append(trAdv("Advisory dataset entry bound (%1) reached; remaining entries were ignored.").arg(maxEntries));
            break;
        }
        if (!v.isObject()) {
            d.warnings.append(trAdv("Skipped non-object advisory entry."));
            continue;
        }
        const QJsonObject ao = v.toObject();
        AdvisoryRecord rec;
        rec.id = boundedText(ao.value(QStringLiteral("id")), 160);
        rec.component = boundedText(ao.value(QStringLiteral("component")), 200);
        rec.componentName = boundedText(ao.value(QStringLiteral("componentName")), 200);
        rec.summary = boundedText(ao.value(QStringLiteral("summary")), 1000);
        rec.source = boundedText(ao.value(QStringLiteral("source")), 240);
        rec.applicabilityNote = boundedText(ao.value(QStringLiteral("applicabilityNote")), 500);
        rec.references = boundedStrings(ao.value(QStringLiteral("references")), 16, 500);
        rec.affectedVersions = boundedStrings(ao.value(QStringLiteral("affectedVersions")), 64, 80);
        const QString single = boundedText(ao.value(QStringLiteral("version")), 80);
        if (!single.isEmpty() && !rec.affectedVersions.contains(single))
            rec.affectedVersions.append(single);
        rec.versionPrefixes = boundedStrings(ao.value(QStringLiteral("versionPrefixes")), 32, 80);
        if (rec.id.isEmpty() || (rec.component.isEmpty() && rec.componentName.isEmpty())) {
            d.warnings.append(trAdv("Skipped advisory without id and component reference."));
            continue;
        }
        if (rec.component.isEmpty())
            rec.component = rec.componentName;
        d.advisories.append(rec);
    }
    d.ok = true;
    return d;
}

AdvisoryResearchResult matchAdvisoriesAgainstCorpus(const CorpusIndex &corpus, const AdvisoryDataset &dataset,
                                                    const AdvisoryResearchOptions &options, const CancellationToken &token)
{
    token.throwIfCancelled();
    AdvisoryResearchResult r;
    r.datasetId = dataset.datasetId;
    r.datasetVersion = dataset.datasetVersion;
    r.datasetSource = dataset.datasetSource;
    r.datasetUpdatedAt = dataset.datasetUpdatedAt;
    r.datasetSha256 = dataset.sha256;
    r.advisoryEntries = static_cast<int>(dataset.advisories.size());
    r.limitation = trAdv("Offline advisory research is a name/version metadata correlation over indexed firmware observations. A version match is not confirmed vulnerability applicability, exploitability, affected build configuration, runtime use or security impact. Absence of a match does not establish absence of risk. Only explicitly supplied advisory datasets are read; no network download or automatic update occurs.");
    if (!corpus.isOpen()) {
        r.error = trAdv("Corpus is not open.");
        return r;
    }
    if (!dataset.ok) {
        r.error = dataset.error.isEmpty() ? trAdv("Advisory dataset is unavailable.") : dataset.error;
        return r;
    }
    QVector<CorpusFirmwareRecord> firmwares = corpus.firmwares();
    if (!options.firmwareSha.trimmed().isEmpty()) {
        const QString wanted = options.firmwareSha.trimmed().toLower();
        QVector<CorpusFirmwareRecord> filtered;
        for (const CorpusFirmwareRecord &f : firmwares) {
            if (f.sha256 == wanted)
                filtered.append(f);
        }
        firmwares = filtered;
    }
    if (firmwares.isEmpty()) {
        r.error = options.firmwareSha.trimmed().isEmpty() ? trAdv("Corpus contains no indexed firmware.") : trAdv("Selected firmware SHA-256 is not registered in corpus.");
        return r;
    }
    const int maxFirmwares = std::clamp(options.maxFirmwares, 1, 512);
    const int maxObservations = std::clamp(options.maxObservations, 1, 10000);
    const int maxRefs = std::clamp(options.maxReferences, 1, 32);
    QSet<QString> emitted;
    for (int fi = 0; fi < firmwares.size() && fi < maxFirmwares; ++fi) {
        token.throwIfCancelled();
        const CorpusFirmwareRecord &fw = firmwares[fi];
        ++r.firmwaresInspected;
        const QVector<CorpusComponentRecord> components = corpus.componentsForFirmware(fw.sha256);
        const QVector<CorpusPackageRecord> packages = corpus.packagesForFirmware(fw.sha256);
        r.observedComponents += static_cast<int>(components.size());
        r.observedPackages += static_cast<int>(packages.size());
        for (const AdvisoryRecord &adv : dataset.advisories) {
            token.throwIfCancelled();
            if (r.matches.size() >= maxObservations) {
                r.truncated = true;
                break;
            }
            const QString advComponent = adv.component.trimmed().toLower();
            const QString advName = adv.componentName.trimmed().toLower();
            auto emitMatch = [&](const QString &key, AdvisoryObservation o) {
                if (emitted.contains(key))
                    return;
                emitted.insert(key);
                o.advisoryId = adv.id;
                o.summary = adv.summary;
                o.advisorySource = adv.source;
                o.references = adv.references.mid(0, maxRefs);
                o.applicabilityNote = adv.applicabilityNote;
                o.firmwareSha = fw.sha256;
                o.firmwareLabel = fw.label.left(200);
                o.matchStateLabel = observationStateLabel(o.matchState);
                o.limitation = trAdv("Name/version metadata correlation only; actual vulnerability presence, exploitability, runtime loading and build configuration are unconfirmed. Version strings are compared as declared metadata, not semantic version ranges beyond explicit exact/prefix rules.");
                r.matches.append(o);
                if (o.matchState == QStringLiteral("potential_version_match_unconfirmed"))
                    ++r.potentialVersionMatches;
                else if (o.matchState == QStringLiteral("probable_version_match_unconfirmed"))
                    ++r.probableVersionMatches;
                else if (o.matchState == QStringLiteral("name_match_version_unknown"))
                    ++r.nameOnlyMatches;
                else if (o.matchState == QStringLiteral("reference_only_not_presence"))
                    ++r.referenceOnlyObservations;
            };
            for (const CorpusComponentRecord &c : components) {
                const QString cid = c.componentId.trimmed().toLower();
                const QString cname = c.name.trimmed().toLower();
                const bool idMatch = !advComponent.isEmpty() && cid == advComponent;
                const bool nameMatch = (!advName.isEmpty() && cname == advName) || (!advComponent.isEmpty() && cname == advComponent);
                if (!idMatch && !nameMatch)
                    continue;
                AdvisoryObservation o;
                o.observedKind = QStringLiteral("component");
                o.componentId = c.componentId;
                o.componentName = c.name;
                o.layer = c.layer;
                o.observedVersion = c.version.trimmed().left(80);
                o.identificationState = c.identificationState;
                o.versionConfidence = c.versionConfidence;
                o.matchBasis = idMatch ? QStringLiteral("component_id_exact") : QStringLiteral("observed_name_exact");
                o.evidenceIds = c.evidenceIds.mid(0, 16);
                o.sourcePaths = c.sourcePaths.mid(0, 16);
                if (c.identificationState == QStringLiteral("referenced_only"))
                    o.matchState = QStringLiteral("reference_only_not_presence");
                else if (o.observedVersion.isEmpty())
                    o.matchState = QStringLiteral("name_match_version_unknown");
                else if (versionMatches(adv, o.observedVersion)) {
                    o.matchedVersion = o.observedVersion;
                    const bool confirmed = c.identificationState == QStringLiteral("confirmed_present") &&
                                           c.versionConfidence == QStringLiteral("confirmed");
                    o.matchState = confirmed ? QStringLiteral("potential_version_match_unconfirmed")
                                             : QStringLiteral("probable_version_match_unconfirmed");
                } else
                    continue;
                const QString key = QStringLiteral("c|%1|%2|%3|%4").arg(adv.id, fw.sha256, c.layer, c.componentId);
                emitMatch(key, o);
                if (r.truncated || r.matches.size() >= maxObservations)
                    break;
            }
            if (r.truncated || r.matches.size() >= maxObservations)
                break;
            for (const CorpusPackageRecord &p : packages) {
                const QString pname = p.name.trimmed().toLower();
                const QString manager = p.manager.trimmed().toLower();
                const QString qualified = manager + QLatin1Char(':') + pname;
                if (pname.isEmpty())
                    continue;
                if (pname != advComponent && pname != advName && qualified != advComponent)
                    continue;
                AdvisoryObservation o;
                o.observedKind = QStringLiteral("package");
                o.manager = p.manager;
                o.componentId = qualified;
                o.componentName = p.name;
                o.layer = QStringLiteral("embedded");
                o.observedVersion = p.version.trimmed().left(80);
                o.identificationState = QStringLiteral("observed_package_metadata");
                o.versionConfidence = p.version.trimmed().isEmpty() ? QStringLiteral("unknown") : QStringLiteral("declared_package_metadata");
                o.matchBasis = QStringLiteral("package_name_exact");
                o.sourcePaths = p.sourcePath.trimmed().isEmpty() ? QStringList{} : QStringList{p.sourcePath.left(500)};
                if (o.observedVersion.isEmpty())
                    o.matchState = QStringLiteral("name_match_version_unknown");
                else if (versionMatches(adv, o.observedVersion)) {
                    o.matchedVersion = o.observedVersion;
                    o.matchState = QStringLiteral("potential_version_match_unconfirmed");
                } else
                    continue;
                const QString key = QStringLiteral("p|%1|%2|%3|%4|%5").arg(adv.id, fw.sha256, manager, p.name, p.version);
                emitMatch(key, o);
                if (r.truncated || r.matches.size() >= maxObservations)
                    break;
            }
            if (r.truncated || r.matches.size() >= maxObservations)
                break;
        }
        if (r.truncated || r.matches.size() >= maxObservations) {
            if (r.matches.size() >= maxObservations && !r.truncated) {
                r.truncated = true;
            }
            r.warnings.append(trAdv("Advisory observation result bound reached; remaining matches were omitted."));
            break;
        }
    }
    if (firmwares.size() > maxFirmwares) {
        r.truncated = true;
        r.warnings.append(trAdv("Firmware inspection bound (%1) reached; remaining firmware records were not inspected.").arg(maxFirmwares));
    }
    std::sort(r.matches.begin(), r.matches.end(), [](const AdvisoryObservation &a, const AdvisoryObservation &b) {
        const QString ka = a.advisoryId + QLatin1Char('|') + a.firmwareSha + QLatin1Char('|') + a.componentId + QLatin1Char('|') + a.observedKind;
        const QString kb = b.advisoryId + QLatin1Char('|') + b.firmwareSha + QLatin1Char('|') + b.componentId + QLatin1Char('|') + b.observedKind;
        return ka < kb;
    });
    r.observations = static_cast<int>(r.matches.size());
    r.summary = trAdv("Offline advisory research against dataset %1 (%2, source '%3'): inspected %4 firmware, %5 component and %6 package observations; %7 advisory observation(s): %8 potential version match(es), %9 probable, %10 name-only, %11 reference-only. No vulnerability applicability or exploitability is confirmed.")
                    .arg(r.datasetId.left(60), r.datasetVersion.isEmpty() ? trAdv("version unspecified") : r.datasetVersion.left(40), r.datasetSource.isEmpty() ? trAdv("unspecified") : r.datasetSource.left(80))
                    .arg(r.firmwaresInspected)
                    .arg(r.observedComponents)
                    .arg(r.observedPackages)
                    .arg(r.observations)
                    .arg(r.potentialVersionMatches)
                    .arg(r.probableVersionMatches)
                    .arg(r.nameOnlyMatches)
                    .arg(r.referenceOnlyObservations);
    r.ok = true;
    return r;
}

QJsonObject advisoryDatasetToJson(const AdvisoryDataset &d)
{
    QJsonArray arr;
    for (const AdvisoryRecord &a : d.advisories.mid(0, 4096)) {
        arr.append(QJsonObject{{QStringLiteral("id"), a.id},
                               {QStringLiteral("component"), a.component},
                               {QStringLiteral("componentName"), a.componentName},
                               {QStringLiteral("affectedVersions"), QJsonArray::fromStringList(a.affectedVersions)},
                               {QStringLiteral("versionPrefixes"), QJsonArray::fromStringList(a.versionPrefixes)},
                               {QStringLiteral("summary"), a.summary},
                               {QStringLiteral("source"), a.source},
                               {QStringLiteral("references"), QJsonArray::fromStringList(a.references)},
                               {QStringLiteral("applicabilityNote"), a.applicabilityNote}});
    }
    return QJsonObject{{QStringLiteral("schema"), d.schema},
                       {QStringLiteral("ok"), d.ok},
                       {QStringLiteral("error"), d.error},
                       {QStringLiteral("path"), d.path},
                       {QStringLiteral("sha256"), d.sha256},
                       {QStringLiteral("datasetId"), d.datasetId},
                       {QStringLiteral("datasetVersion"), d.datasetVersion},
                       {QStringLiteral("datasetSource"), d.datasetSource},
                       {QStringLiteral("datasetUpdatedAt"), d.datasetUpdatedAt},
                       {QStringLiteral("provenanceNote"), d.provenanceNote},
                       {QStringLiteral("advisoryCount"), static_cast<int>(d.advisories.size())},
                       {QStringLiteral("advisories"), arr},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(d.warnings)},
                       {QStringLiteral("limitations"), QJsonArray::fromStringList(d.limitations)}};
}

QJsonObject advisoryResearchToJson(const AdvisoryResearchResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("datasetId"), r.datasetId);
    o.insert(QStringLiteral("datasetVersion"), r.datasetVersion);
    o.insert(QStringLiteral("datasetSource"), r.datasetSource);
    o.insert(QStringLiteral("datasetUpdatedAt"), r.datasetUpdatedAt);
    o.insert(QStringLiteral("datasetSha256"), r.datasetSha256);
    o.insert(QStringLiteral("firmwaresInspected"), r.firmwaresInspected);
    o.insert(QStringLiteral("observedComponents"), r.observedComponents);
    o.insert(QStringLiteral("observedPackages"), r.observedPackages);
    o.insert(QStringLiteral("advisoryEntries"), r.advisoryEntries);
    o.insert(QStringLiteral("observations"), r.observations);
    o.insert(QStringLiteral("potentialVersionMatches"), r.potentialVersionMatches);
    o.insert(QStringLiteral("probableVersionMatches"), r.probableVersionMatches);
    o.insert(QStringLiteral("nameOnlyMatches"), r.nameOnlyMatches);
    o.insert(QStringLiteral("referenceOnlyObservations"), r.referenceOnlyObservations);
    o.insert(QStringLiteral("truncated"), r.truncated);
    QJsonArray arr;
    for (const AdvisoryObservation &m : r.matches.mid(0, 10000)) {
        arr.append(QJsonObject{{QStringLiteral("advisoryId"), m.advisoryId},
                               {QStringLiteral("componentId"), m.componentId},
                               {QStringLiteral("componentName"), m.componentName},
                               {QStringLiteral("observedVersion"), m.observedVersion},
                               {QStringLiteral("matchedVersion"), m.matchedVersion},
                               {QStringLiteral("observedKind"), m.observedKind},
                               {QStringLiteral("manager"), m.manager},
                               {QStringLiteral("layer"), m.layer},
                               {QStringLiteral("firmwareSha"), m.firmwareSha},
                               {QStringLiteral("firmwareLabel"), m.firmwareLabel},
                               {QStringLiteral("identificationState"), m.identificationState},
                               {QStringLiteral("versionConfidence"), m.versionConfidence},
                               {QStringLiteral("matchBasis"), m.matchBasis},
                               {QStringLiteral("matchState"), m.matchState},
                               {QStringLiteral("matchStateLabel"), m.matchStateLabel},
                               {QStringLiteral("summary"), m.summary},
                               {QStringLiteral("advisorySource"), m.advisorySource},
                               {QStringLiteral("references"), QJsonArray::fromStringList(m.references)},
                               {QStringLiteral("applicabilityNote"), m.applicabilityNote},
                               {QStringLiteral("evidenceIds"), QJsonArray::fromStringList(m.evidenceIds)},
                               {QStringLiteral("sourcePaths"), QJsonArray::fromStringList(m.sourcePaths)},
                               {QStringLiteral("limitation"), m.limitation}});
    }
    o.insert(QStringLiteral("matches"), arr);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

} // namespace fs
