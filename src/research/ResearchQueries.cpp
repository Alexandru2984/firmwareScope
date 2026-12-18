#include "research/ResearchQueries.h"

#include "core/Version.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trQuery(const char *text)
{
    return QCoreApplication::translate("ResearchQueries", text);
}

QJsonArray stringsToArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

QJsonArray firmwaresToArray(const QVector<CorpusFirmwareRecord> &firmwares)
{
    QJsonArray arr;
    for (const CorpusFirmwareRecord &f : firmwares)
        arr.append(corpusFirmwareToJson(f));
    return arr;
}

CorpusQuery baseQuery(const ResearchQueryRequest &req)
{
    CorpusQuery q;
    q.firmwareSha = req.firmwareSha;
    q.manufacturer = req.manufacturer;
    q.deviceFamily = req.deviceFamily;
    q.architecture = req.architecture;
    q.formatKey = req.formatKey;
    q.versionLabel = req.versionLabel;
    q.artifactType = req.artifactType;
    q.evidenceClass = req.evidenceClass;
    q.path = req.path;
    q.limit = std::clamp(req.limit, 1, 5000);
    q.offset = std::clamp(req.offset, 0, 1000000);
    return q;
}

QJsonArray artifactsToArray(const QVector<CorpusArtifactRecord> &items)
{
    QJsonArray arr;
    for (const CorpusArtifactRecord &a : items)
        arr.append(corpusArtifactToJson(a));
    return arr;
}

QJsonArray componentsToArray(const QVector<CorpusComponentRecord> &items)
{
    QJsonArray arr;
    for (const CorpusComponentRecord &c : items)
        arr.append(corpusComponentToJson(c));
    return arr;
}

} // namespace

ResearchQueryResponse executeResearchQuery(const CorpusIndex &corpus, const ResearchQueryRequest &request,
                                           const CancellationToken &token)
{
    ResearchQueryResponse res;
    res.kind = request.kind.trimmed().toLower();
    if (res.kind.isEmpty()) {
        res.error = trQuery("Research query kind is required.");
        return res;
    }
    if (!corpus.isOpen()) {
        res.error = trQuery("Corpus is not open.");
        return res;
    }
    const QString value = request.value.trimmed();
    const QString valueLower = value.toLower();
    auto fillFirmwares = [&](const QStringList &shas) {
        QJsonArray arr;
        for (const QString &sha : shas) {
            const auto f = corpus.firmware(sha);
            if (f)
                arr.append(corpusFirmwareToJson(*f));
        }
        return arr;
    };
    if (res.kind == QStringLiteral("artifact")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("artifacts");
        if (valueLower.size() == 64 && valueLower.contains(QRegularExpression(QStringLiteral("^[0-9a-f]{64}$"))))
            q.sha256 = valueLower;
        else
            q.text = value;
        q.kind = request.artifactType == QStringLiteral("library") ? QStringLiteral("executable.") : q.kind;
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        res.ok = qr.ok;
        res.error = qr.error;
        res.result = corpusQueryResultToJson(qr);
        res.summary = trQuery("Artifact query returned %1 of %2 matching occurrence(s).").arg(qr.artifacts.size()).arg(qr.total);
        return res;
    }
    if (res.kind == QStringLiteral("firmware_with_artifact")) {
        if (valueLower.size() != 64) {
            res.error = trQuery("firmware_with_artifact requires a 64-character artifact SHA-256.");
            return res;
        }
        const QVector<CorpusArtifactRecord> occ = corpus.findExactArtifact(valueLower, nullptr);
        QStringList fwShas;
        for (const CorpusArtifactRecord &a : occ) {
            if (!fwShas.contains(a.firmwareSha))
                fwShas.append(a.firmwareSha);
        }
        fwShas.sort();
        QJsonObject o;
        o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.research-query-result.v1"));
        o.insert(QStringLiteral("kind"), res.kind);
        o.insert(QStringLiteral("artifactSha256"), valueLower);
        o.insert(QStringLiteral("firmwareCount"), static_cast<int>(fwShas.size()));
        o.insert(QStringLiteral("occurrenceCount"), static_cast<int>(occ.size()));
        o.insert(QStringLiteral("firmwares"), fillFirmwares(fwShas));
        o.insert(QStringLiteral("occurrences"), artifactsToArray(occ.mid(0, std::clamp(request.limit, 1, 5000))));
        res.result = o;
        res.ok = true;
        res.summary = trQuery("Exact artifact %1 occurs in %2 firmware image(s) (%3 occurrence(s)).").arg(valueLower.left(16)).arg(fwShas.size()).arg(occ.size());
        return res;
    }
    if (res.kind == QStringLiteral("guid")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("artifacts");
        q.guid = value;
        if (!request.approximate)
            q.text = QString();
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        res.ok = qr.ok;
        res.error = qr.error;
        res.result = corpusQueryResultToJson(qr);
        res.summary = trQuery("GUID query returned %1 of %2 artifact(s) for '%3'.").arg(qr.artifacts.size()).arg(qr.total).arg(value.left(80));
        return res;
    }
    if (res.kind == QStringLiteral("component_versions") || res.kind == QStringLiteral("component")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("components");
        if (!request.componentId.trimmed().isEmpty())
            q.componentId = request.componentId.trimmed();
        if (valueLower.size() == 64 && valueLower.contains(QRegularExpression(QStringLiteral("^[0-9a-f]{64}$"))))
            q.componentId = QString();
        if (!value.isEmpty())
            q.text = value;
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        QJsonObject versionMap;
        QMap<QString, QJsonArray> byComponent;
        for (const CorpusComponentRecord &c : qr.components)
            byComponent[c.componentId].append(corpusComponentToJson(c));
        QJsonArray versions;
        for (auto it = byComponent.constBegin(); it != byComponent.constEnd(); ++it) {
            QSet<QString> vers;
            for (const QJsonValue &v : it.value())
                vers.insert(v.toObject().value(QStringLiteral("version")).toString());
            QStringList sorted(vers.cbegin(), vers.cend());
            sorted.sort();
            versions.append(QJsonObject{{QStringLiteral("componentId"), it.key()},
                                        {QStringLiteral("versions"), stringsToArray(sorted)},
                                        {QStringLiteral("observations"), it.value()}});
        }
        QJsonObject o = corpusQueryResultToJson(qr);
        o.insert(QStringLiteral("componentVersions"), versions);
        res.result = o;
        res.ok = qr.ok;
        res.error = qr.error;
        res.summary = trQuery("Component query returned %1 of %2 observation(s) across %3 component identifier(s).").arg(qr.components.size()).arg(qr.total).arg(byComponent.size());
        return res;
    }
    if (res.kind == QStringLiteral("certificate")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("artifacts");
        q.artifactType = QStringLiteral("certificate");
        if (valueLower.contains(QRegularExpression(QStringLiteral("^[0-9a-f]{64}$"))))
            q.sha256 = valueLower;
        else if (!value.isEmpty())
            q.text = value;
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        res.ok = qr.ok;
        res.error = qr.error;
        res.result = corpusQueryResultToJson(qr);
        res.summary = trQuery("Certificate query returned %1 of %2 indexed certificate artifact(s).").arg(qr.artifacts.size()).arg(qr.total);
        return res;
    }
    if (res.kind == QStringLiteral("same_content_paths")) {
        if (valueLower.size() != 64) {
            res.error = trQuery("same_content_paths requires a 64-character artifact SHA-256.");
            return res;
        }
        const QVector<CorpusArtifactRecord> occ = corpus.findExactArtifact(valueLower, nullptr);
        QSet<QString> paths;
        for (const CorpusArtifactRecord &a : occ)
            paths.insert(a.path);
        QJsonObject o;
        o.insert(QStringLiteral("artifactSha256"), valueLower);
        o.insert(QStringLiteral("distinctPathCount"), static_cast<int>(paths.size()));
        o.insert(QStringLiteral("occurrenceCount"), static_cast<int>(occ.size()));
        o.insert(QStringLiteral("sameContentAtDifferentPaths"), paths.size() > 1);
        o.insert(QStringLiteral("occurrences"), artifactsToArray(occ));
        res.result = o;
        res.ok = true;
        res.summary = trQuery("Artifact %1 appears at %2 distinct path(s) across %3 occurrence(s).").arg(valueLower.left(16)).arg(paths.size()).arg(occ.size());
        return res;
    }
    if (res.kind == QStringLiteral("similar_executables")) {
        ExecutableSimilarityOptions o;
        o.maxResults = std::clamp(request.limit, 1, 2000);
        QString err;
        const QVector<ExecutableSimilarityResult> similar = findSimilarExecutables(corpus, valueLower, o, &err, token);
        if (!err.isEmpty()) {
            res.error = err;
            return res;
        }
        QJsonObject report = executableSimilarityReportToJson(similar);
        report.insert(QStringLiteral("targetSha256"), valueLower);
        res.result = report;
        res.ok = true;
        res.summary = trQuery("Executable similarity search found %1 evidence-backed candidate(s) for %2.").arg(similar.size()).arg(valueLower.left(16));
        return res;
    }
    if (res.kind == QStringLiteral("first_appearance")) {
        const LineageOptions opts;
        const ComponentLineageResult lineage = analyzeComponentLineage(corpus, opts, token);
        if (!lineage.ok) {
            res.error = lineage.error;
            return res;
        }
        QJsonArray matches;
        for (const LineageComponentHistory &h : lineage.components) {
            const bool hit = (value.isEmpty() || h.componentId.contains(value, Qt::CaseInsensitive) || h.name.contains(value, Qt::CaseInsensitive)) &&
                             (request.componentId.trimmed().isEmpty() || h.componentId.compare(request.componentId.trimmed(), Qt::CaseInsensitive) == 0);
            if (!hit)
                continue;
            matches.append(QJsonObject{
                {QStringLiteral("componentId"), h.componentId},
                {QStringLiteral("name"), h.name},
                {QStringLiteral("layer"), h.layer},
                {QStringLiteral("firstSeenOrder"), h.firstSeenOrder},
                {QStringLiteral("firstSeenFirmware"), h.firstSeenFirmware},
                {QStringLiteral("lastSeenOrder"), h.lastSeenOrder},
                {QStringLiteral("lastSeenFirmware"), h.lastSeenFirmware},
                {QStringLiteral("firstObservedVersion"), h.firstObservedVersion},
                {QStringLiteral("state"), h.state},
                {QStringLiteral("confidence"), h.confidence},
                {QStringLiteral("timelineBasis"), lineage.timelineBasis},
            });
        }
        QJsonObject o;
        o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.research-query-result.v1"));
        o.insert(QStringLiteral("kind"), res.kind);
        o.insert(QStringLiteral("timelineBasis"), lineage.timelineBasis);
        o.insert(QStringLiteral("components"), matches);
        res.result = o;
        res.ok = true;
        res.summary = trQuery("First-appearance query returned %1 component history record(s) over timeline basis '%2'.").arg(matches.size()).arg(lineage.timelineBasis);
        return res;
    }
    if (res.kind == QStringLiteral("unresolved_components")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("components");
        q.unresolvedOnly = true;
        if (!value.isEmpty())
            q.text = value;
        if (!request.componentId.trimmed().isEmpty())
            q.componentId = request.componentId.trimmed();
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        res.ok = qr.ok;
        res.error = qr.error;
        res.result = corpusQueryResultToJson(qr);
        res.summary = trQuery("Unresolved/reference-only component query returned %1 of %2 observation(s).").arg(qr.components.size()).arg(qr.total);
        return res;
    }
    if (res.kind == QStringLiteral("acpi_method")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("symbols");
        q.acpiMethod = value;
        q.kind = QStringLiteral("method_candidate");
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        QJsonObject o = corpusQueryResultToJson(qr);
        QStringList fwShas;
        for (const CorpusSymbolRecord &s : qr.symbols) {
            if (!fwShas.contains(s.firmwareSha))
                fwShas.append(s.firmwareSha);
        }
        fwShas.sort();
        o.insert(QStringLiteral("firmwareCount"), static_cast<int>(fwShas.size()));
        o.insert(QStringLiteral("firmwares"), fillFirmwares(fwShas));
        res.result = o;
        res.ok = qr.ok;
        res.error = qr.error;
        res.summary = trQuery("ACPI method candidate query returned %1 symbol occurrence(s) across %2 firmware image(s).").arg(qr.symbols.size()).arg(fwShas.size());
        return res;
    }
    if (res.kind == QStringLiteral("library_component")) {
        CorpusQuery q = baseQuery(request);
        q.mode = QStringLiteral("artifacts");
        q.artifactType = QStringLiteral("library");
        q.libraryName = value;
        q.text = request.path;
        const CorpusQueryResult qr = corpus.query(q, nullptr, token);
        res.ok = qr.ok;
        res.error = qr.error;
        res.result = corpusQueryResultToJson(qr);
        res.summary = trQuery("Library component query returned %1 of %2 indexed artifact(s) matching '%3'.").arg(qr.artifacts.size()).arg(qr.total).arg(value.left(80));
        return res;
    }
    res.error = trQuery("Unsupported research query kind '%1'.").arg(res.kind.left(60));
    return res;
}

QJsonObject researchQueryResponseToJson(const ResearchQueryResponse &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.research-query.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("kind"), r.kind);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("warnings"), stringsToArray(r.warnings));
    o.insert(QStringLiteral("result"), r.result);
    return o;
}

} // namespace fs
