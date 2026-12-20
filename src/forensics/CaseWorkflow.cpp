#include "forensics/CaseWorkflow.h"

#include "core/Version.h"
#include "forensics/ChangeImpact.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>

namespace fs {
namespace {

QString trCase(const char *text)
{
    return QCoreApplication::translate("CaseWorkflow", text);
}

constexpr int kMaxBundleBytes = 64 * 1024 * 1024;
constexpr int kMaxBundleSections = 32;

void setErr(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

QString nowUtc()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString nonNull(const QString &s, int maxLen)
{
    QString out = s.left(maxLen);
    if (out.isNull())
        out = QStringLiteral("");
    return out;
}

QString compactJson(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}

bool isHexSha(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

bool isToken(const QString &s, int maxLen = 128)
{
    return labPlainToken(s, maxLen);
}

bool validTimestamp(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    return re.match(s).hasMatch() && QDateTime::fromString(s, Qt::ISODateWithMs).isValid();
}

QString htmlEscape(const QString &text)
{
    QString out = text;
    out.replace(QLatin1Char('&'), QStringLiteral("&amp;"));
    out.replace(QLatin1Char('<'), QStringLiteral("&lt;"));
    out.replace(QLatin1Char('>'), QStringLiteral("&gt;"));
    out.replace(QLatin1Char('"'), QStringLiteral("&quot;"));
    out.replace(QLatin1Char('\''), QStringLiteral("&#39;"));
    return out;
}

QString mdEscape(const QString &text)
{
    QString out = text;
    out.replace(QLatin1Char('\r'), QLatin1Char(' '));
    out.replace(QLatin1Char('\n'), QLatin1Char(' '));
    out.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    out.replace(QLatin1Char('<'), QStringLiteral("&lt;"));
    out.replace(QLatin1Char('>'), QStringLiteral("&gt;"));
    out.replace(QLatin1Char('&'), QStringLiteral("&amp;"));
    return out;
}

QStringList jsonStrings(const QJsonObject &o, const QString &key)
{
    QStringList out;
    for (const QJsonValue &v : o.value(key).toArray()) {
        if (!v.isString())
            continue;
        if (out.size() >= 256)
            break;
        out.append(v.toString());
    }
    return out;
}

const QStringList &bundleSectionKeys()
{
    static const QStringList keys = {
        QStringLiteral("case"), QStringLiteral("evidence"), QStringLiteral("hypotheses"), QStringLiteral("findings"),
        QStringLiteral("evidenceLinks"), QStringLiteral("timeline"), QStringLiteral("observations"), QStringLiteral("experiments"),
        QStringLiteral("campaigns"), QStringLiteral("platformComparisons"), QStringLiteral("changeImpact"), QStringLiteral("experimentComparisons"),
        QStringLiteral("bundleVerifications"), QStringLiteral("limitations"), QStringLiteral("report")};
    return keys;
}

QString manifestKindForKey(const QString &key)
{
    if (key == QStringLiteral("case") || key == QStringLiteral("report") || key == QStringLiteral("limitations"))
        return QStringLiteral("case_metadata");
    if (key == QStringLiteral("observations"))
        return QStringLiteral("observation_summary");
    if (key == QStringLiteral("experiments") || key == QStringLiteral("campaigns") || key == QStringLiteral("experimentComparisons"))
        return QStringLiteral("experiment_result");
    return QStringLiteral("analyst_interpretation");
}

bool hasForbiddenSecretKey(const QJsonValue &v, int depth = 0)
{
    if (depth > 32)
        return true;
    if (v.isObject()) {
        const QJsonObject o = v.toObject();
        for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
            const QString k = it.key().toLower();
            if (k == QStringLiteral("privatekey") || k == QStringLiteral("private_key") || k == QStringLiteral("privatekeypem") || k == QStringLiteral("secretkey") || k == QStringLiteral("password") || k == QStringLiteral("nvramvalues"))
                return true;
            if (hasForbiddenSecretKey(it.value(), depth + 1))
                return true;
        }
    } else if (v.isArray()) {
        for (const QJsonValue &x : v.toArray())
            if (hasForbiddenSecretKey(x, depth + 1))
                return true;
    }
    return false;
}

QJsonObject makeObservationTimelineEvent(const ExchangeDocument &doc, const QString &evidenceId, QStringList &missing)
{
    const QString domain = doc.observationDomain;
    const QString ts = doc.createdAt;
    if (doc.documentType == QStringLiteral("incident_summary")) {
        const QVector<IncidentSummaryRecord> incs = incidentsFromExchange(doc);
        if (!incs.isEmpty()) {
            const IncidentSummaryRecord &r = incs.first();
            return QJsonObject{{QStringLiteral("timestamp"), r.startedAt}, {QStringLiteral("kind"), QStringLiteral("incident")}, {QStringLiteral("id"), r.id}, {QStringLiteral("title"), r.title.left(256)}, {QStringLiteral("observationDomain"), domain}, {QStringLiteral("severity"), r.severity}, {QStringLiteral("firmwareSha256"), r.firmwareSha256}, {QStringLiteral("firmwareRevision"), r.firmwareRevision}, {QStringLiteral("detail"), r.summary.left(1000)}, {QStringLiteral("evidenceId"), evidenceId}};
        }
    } else if (doc.documentType == QStringLiteral("telemetry_window")) {
        const QVector<TelemetryWindowRecord> ws = telemetryWindowsFromExchange(doc);
        if (!ws.isEmpty())
            return QJsonObject{{QStringLiteral("timestamp"), ws.first().startedAt}, {QStringLiteral("kind"), QStringLiteral("telemetry_window")}, {QStringLiteral("id"), ws.first().id}, {QStringLiteral("title"), trCase("Telemetry window %1").arg(ws.first().id.left(96))}, {QStringLiteral("observationDomain"), domain}, {QStringLiteral("sampleCount"), ws.first().sampleCount}, {QStringLiteral("coveragePercent"), ws.first().coveragePercent}, {QStringLiteral("evidenceId"), evidenceId}};
    } else if (doc.documentType == QStringLiteral("benchmark_metadata")) {
        const QVector<BenchmarkSummaryRecord> bs = benchmarksFromExchange(doc);
        if (!bs.isEmpty())
            return QJsonObject{{QStringLiteral("timestamp"), bs.first().startedAt}, {QStringLiteral("kind"), QStringLiteral("benchmark")}, {QStringLiteral("id"), bs.first().id}, {QStringLiteral("title"), bs.first().name.left(256)}, {QStringLiteral("observationDomain"), domain}, {QStringLiteral("windowCount"), bs.first().windowCount}, {QStringLiteral("evidenceId"), evidenceId}};
    } else if (doc.documentType == QStringLiteral("firmware_revision_observations")) {
        const QVector<FirmwareRevisionObservation> revs = firmwareRevisionsFromExchange(doc);
        if (!revs.isEmpty()) {
            const FirmwareRevisionObservation &r = revs.first();
            return QJsonObject{{QStringLiteral("timestamp"), r.observedAt}, {QStringLiteral("kind"), QStringLiteral("firmware_revision_observation")}, {QStringLiteral("id"), r.id}, {QStringLiteral("title"), trCase("Firmware revision observation %1").arg(r.firmwareRevision.isEmpty() ? r.versionLabel.left(96) : r.firmwareRevision.left(96))}, {QStringLiteral("observationDomain"), domain}, {QStringLiteral("firmwareSha256"), r.firmwareSha256}, {QStringLiteral("firmwareRevision"), r.firmwareRevision}, {QStringLiteral("evidenceId"), evidenceId}};
        }
    }
    Q_UNUSED(ts);
    Q_UNUSED(missing);
    return {};
}

QJsonObject assembleCaseContent(CorpusIndex &corpus, const QString &caseId, const QJsonArray &platformComparisons,
                                const QJsonObject &changeImpact, const QJsonArray &experimentComparisons,
                                const QStringList &extraLimitations, QString *error)
{
    QString err;
    const auto c = corpus.investigationCase(caseId, &err);
    if (!c) {
        setErr(error, err.isEmpty() ? trCase("Investigation case was not found.") : err);
        return {};
    }
    QJsonObject content;
    content.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.case-content.v1"));
    content.insert(QStringLiteral("case"), investigationCaseToJson(*c));
    const QVector<CaseEvidenceRecord> ev = corpus.caseEvidence(caseId, &err);
    const QVector<CaseHypothesisRecord> hyps = corpus.caseHypotheses(caseId, &err);
    const QVector<CaseFindingRecord> finds = corpus.caseFindings(caseId, &err);
    const QVector<CaseEvidenceLinkRecord> links = corpus.caseEvidenceLinks(caseId, QString(), &err);
    auto arrEv = [&]() { QJsonArray a; for (const CaseEvidenceRecord &e : ev) a.append(caseEvidenceToJson(e)); return a; };
    auto arrH = [&]() { QJsonArray a; for (const CaseHypothesisRecord &h : hyps) a.append(caseHypothesisToJson(h)); return a; };
    auto arrF = [&]() { QJsonArray a; for (const CaseFindingRecord &f : finds) a.append(caseFindingToJson(f)); return a; };
    auto arrL = [&]() { QJsonArray a; for (const CaseEvidenceLinkRecord &l : links) a.append(caseEvidenceLinkToJson(l)); return a; };
    content.insert(QStringLiteral("evidence"), arrEv());
    content.insert(QStringLiteral("hypotheses"), arrH());
    content.insert(QStringLiteral("findings"), arrF());
    content.insert(QStringLiteral("evidenceLinks"), arrL());

    // Linked observations and derived events.
    QSet<QString> observationShas;
    for (const CaseEvidenceRecord &e : ev) {
        if (isHexSha(e.sha256))
            observationShas.insert(e.sha256);
        if (e.sourceRef.startsWith(QStringLiteral("observation:"))) {
            const QString sha = e.sourceRef.mid(QStringLiteral("observation:").size()).section(QLatin1Char(':'), 0, 0);
            if (isHexSha(sha))
                observationShas.insert(sha);
        }
    }
    QJsonArray observations;
    QVector<QJsonValue> timelineList;
    int obsCount = 0;
    for (const QString &sha : observationShas) {
        if (obsCount >= 64)
            break;
        const auto rec = corpus.observation(sha, &err);
        if (!rec)
            continue;
        QByteArray docBytes = corpus.observationDocumentBytes(sha, &err);
        QJsonObject obs{
            {QStringLiteral("sha256"), rec->sha256},
            {QStringLiteral("documentId"), rec->documentId},
            {QStringLiteral("documentType"), rec->documentType},
            {QStringLiteral("observationDomain"), rec->observationDomain},
            {QStringLiteral("schema"), rec->schema},
            {QStringLiteral("synthetic"), rec->synthetic},
            {QStringLiteral("sourceId"), rec->sourceId},
            {QStringLiteral("observedAt"), rec->observedAt},
            {QStringLiteral("metadata"), rec->metadata},
        };
        if (!docBytes.isEmpty() && docBytes.size() <= 512 * 1024) {
            const ExchangeDocument doc = parseExchangeDocument(docBytes);
            if (doc.ok) {
                obs.insert(QStringLiteral("document"), doc.raw);
                obs.insert(QStringLiteral("documentCanonical"), QString::fromUtf8(docBytes));
                QStringList miss;
                const QJsonObject tEvent = makeObservationTimelineEvent(doc, QStringLiteral("observation:") + rec->sha256.left(16), miss);
                if (!tEvent.isEmpty())
                    timelineList.append(tEvent);
                if (doc.documentType == QStringLiteral("firmware_revision_observations")) {
                    for (int i = 1; i < doc.payload.value(QStringLiteral("revisions")).toArray().size() && timelineList.size() < 500; ++i) {
                        QJsonObject sub = doc.raw;
                        sub.insert(QStringLiteral("payload"), QJsonObject{{QStringLiteral("revisions"), QJsonArray{doc.payload.value(QStringLiteral("revisions")).toArray().at(i)}}});
                        const ExchangeDocument one = parseExchangeObject(sub);
                        if (one.ok) {
                            const QJsonObject ev2 = makeObservationTimelineEvent(one, QStringLiteral("observation:") + rec->sha256.left(16), miss);
                            if (!ev2.isEmpty())
                                timelineList.append(ev2);
                        }
                    }
                }
            } else {
                obs.insert(QStringLiteral("documentValidationWarning"), trCase("Stored observation document did not revalidate: %1").arg(doc.error.left(200)));
            }
        } else {
            obs.insert(QStringLiteral("documentOmitted"), true);
        }
        observations.append(obs);
        ++obsCount;
    }
    content.insert(QStringLiteral("observations"), observations);

    // Linked experiment laboratory records.
    QStringList experimentIds = jsonStrings(c->metadata, QStringLiteral("experimentIds"));
    for (const CaseEvidenceRecord &e : ev) {
        if (e.sourceRef.startsWith(QStringLiteral("lab:"))) {
            const QString id = e.sourceRef.mid(QStringLiteral("lab:").size()).section(QLatin1Char(':'), 0, 0);
            if (!id.isEmpty() && !experimentIds.contains(id) && experimentIds.size() < 64)
                experimentIds.append(id);
        }
    }
    QJsonArray experiments;
    QString lerr;
    const QVector<CorpusLabRecord> labRecs = corpus.labRecords({}, {}, 5000, 0, &lerr);
    int expRecords = 0;
    for (const CorpusLabRecord &r : labRecs) {
        if (expRecords >= 256)
            break;
        if (r.experimentId.isEmpty() || !experimentIds.contains(r.experimentId))
            continue;
        experiments.append(corpusLabRecordToJson(r));
        ++expRecords;
    }
    content.insert(QStringLiteral("experiments"), experiments);

    // Linked campaigns.
    QJsonArray campaigns;
    const QStringList campaignIds = jsonStrings(c->metadata, QStringLiteral("campaignIds"));
    for (const QString &cid : campaignIds.mid(0, 32)) {
        const auto camp = corpus.campaign(cid, &err);
        if (camp)
            campaigns.append(corpusCampaignToJson(*camp));
    }
    content.insert(QStringLiteral("campaigns"), campaigns);

    // Derived case timeline events.
    timelineList.append(QJsonObject{{QStringLiteral("timestamp"), c->createdAt}, {QStringLiteral("kind"), QStringLiteral("case_created")}, {QStringLiteral("id"), c->id}, {QStringLiteral("title"), trCase("Investigation case created")}, {QStringLiteral("observationDomain"), QStringLiteral("analyst_interpretation")}});
    for (const CaseEvidenceRecord &e : ev)
        timelineList.append(QJsonObject{{QStringLiteral("timestamp"), e.createdAt}, {QStringLiteral("kind"), QStringLiteral("evidence_added")}, {QStringLiteral("id"), e.id}, {QStringLiteral("title"), e.title}, {QStringLiteral("observationDomain"), e.domain}, {QStringLiteral("evidenceId"), e.id}, {QStringLiteral("availability"), e.availability}});
    for (const CaseHypothesisRecord &h : hyps)
        timelineList.append(QJsonObject{{QStringLiteral("timestamp"), h.createdAt}, {QStringLiteral("kind"), QStringLiteral("hypothesis_added")}, {QStringLiteral("id"), h.id}, {QStringLiteral("title"), h.title}, {QStringLiteral("observationDomain"), QStringLiteral("analyst_interpretation")}});
    for (const CaseFindingRecord &f : finds)
        timelineList.append(QJsonObject{{QStringLiteral("timestamp"), f.createdAt}, {QStringLiteral("kind"), QStringLiteral("finding_added")}, {QStringLiteral("id"), f.id}, {QStringLiteral("title"), f.title}, {QStringLiteral("observationDomain"), QStringLiteral("analyst_interpretation")}, {QStringLiteral("classification"), f.classification}});
    std::sort(timelineList.begin(), timelineList.end(), [](const QJsonValue &a, const QJsonValue &b) {
        const QJsonObject ao = a.toObject();
        const QJsonObject bo = b.toObject();
        const QString at = ao.value(QStringLiteral("timestamp")).toString();
        const QString bt = bo.value(QStringLiteral("timestamp")).toString();
        if (at != bt)
            return at < bt;
        const QString ak = ao.value(QStringLiteral("kind")).toString() + QLatin1Char(':') + ao.value(QStringLiteral("id")).toString();
        const QString bk = bo.value(QStringLiteral("kind")).toString() + QLatin1Char(':') + bo.value(QStringLiteral("id")).toString();
        return ak < bk;
    });
    QJsonArray timeline;
    for (const QJsonValue &v : timelineList) {
        if (timeline.size() >= 1024)
            break;
        timeline.append(v);
    }
    content.insert(QStringLiteral("timeline"), timeline);

    content.insert(QStringLiteral("platformComparisons"), platformComparisons);
    content.insert(QStringLiteral("changeImpact"), changeImpact);
    content.insert(QStringLiteral("experimentComparisons"), experimentComparisons);
    QJsonObject bvs = corpus.bundleVerifications(caseId, 64, &err);
    content.insert(QStringLiteral("bundleVerifications"), bvs.value(QStringLiteral("records")).toArray());
    QStringList limitations = {
        trCase("Case notes, hypotheses and findings are analyst-authored or derived interpretations and are not parser facts unless explicitly labelled."),
        trCase("Imported physical hardware observations and virtual laboratory observations remain in separated domains; temporal proximity and correlation do not prove causation."),
        trCase("Metadata-only case bundles never embed firmware bytes, raw serial logs, variable values or private keys."),
        trCase("Evidence availability reflects this corpus at export time; external/moved/deleted/superseded sources are not silently resolved."),
    };
    for (const QString &l : extraLimitations)
        if (limitations.size() < 32 && !l.isEmpty())
            limitations.append(l.left(1000));
    content.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(limitations));
    if (error)
        error->clear();
    return content;
}

QJsonObject reportFromContent(const QJsonObject &content, const QString &title, const QString &generatedAt)
{
    QJsonObject report;
    report.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.case-report.v1"));
    const QJsonObject cs = content.value(QStringLiteral("case")).toObject();
    const QString caseTitle = title.trimmed().isEmpty() ? cs.value(QStringLiteral("title")).toString() : title.trimmed();
    report.insert(QStringLiteral("title"), caseTitle.left(256));
    report.insert(QStringLiteral("generatedAt"), generatedAt);
    report.insert(QStringLiteral("caseId"), cs.value(QStringLiteral("id")).toString());
    report.insert(QStringLiteral("caseStatus"), cs.value(QStringLiteral("status")).toString());
    report.insert(QStringLiteral("scope"), QJsonObject{{QStringLiteral("caseId"), cs.value(QStringLiteral("id"))},
                                                       {QStringLiteral("status"), cs.value(QStringLiteral("status"))},
                                                       {QStringLiteral("description"), cs.value(QStringLiteral("description"))}});
    QJsonArray artifactIdentities, observationSources, provenance;
    const QJsonArray evidence = content.value(QStringLiteral("evidence")).toArray();
    for (const QJsonValue &ev : evidence) {
        const QJsonObject e = ev.toObject();
        artifactIdentities.append(QJsonObject{{QStringLiteral("evidenceId"), e.value(QStringLiteral("id"))}, {QStringLiteral("sha256"), e.value(QStringLiteral("sha256"))}, {QStringLiteral("kind"), e.value(QStringLiteral("kind"))}, {QStringLiteral("observationDomain"), e.value(QStringLiteral("observationDomain"))}, {QStringLiteral("availability"), e.value(QStringLiteral("availability"))}, {QStringLiteral("sourceRef"), e.value(QStringLiteral("sourceRef"))}});
        provenance.append(QJsonObject{{QStringLiteral("evidenceId"), e.value(QStringLiteral("id"))}, {QStringLiteral("title"), e.value(QStringLiteral("title"))}, {QStringLiteral("sourceRef"), e.value(QStringLiteral("sourceRef"))}, {QStringLiteral("resolvedInCorpus"), e.value(QStringLiteral("resolvedInCorpus"))}, {QStringLiteral("resolutionDetail"), e.value(QStringLiteral("resolutionDetail"))}});
    }
    for (const QJsonValue &ov : content.value(QStringLiteral("observations")).toArray()) {
        const QJsonObject o = ov.toObject();
        observationSources.append(QJsonObject{{QStringLiteral("sha256"), o.value(QStringLiteral("sha256"))}, {QStringLiteral("documentId"), o.value(QStringLiteral("documentId"))}, {QStringLiteral("documentType"), o.value(QStringLiteral("documentType"))}, {QStringLiteral("observationDomain"), o.value(QStringLiteral("observationDomain"))}, {QStringLiteral("synthetic"), o.value(QStringLiteral("synthetic"))}, {QStringLiteral("observedAt"), o.value(QStringLiteral("observedAt"))}, {QStringLiteral("sourceId"), o.value(QStringLiteral("sourceId"))}});
    }
    report.insert(QStringLiteral("artifactIdentities"), artifactIdentities);
    report.insert(QStringLiteral("observationSources"), observationSources);
    report.insert(QStringLiteral("provenance"), provenance);
    report.insert(QStringLiteral("platformComparisons"), content.value(QStringLiteral("platformComparisons")).toArray());
    QJsonObject ci = content.value(QStringLiteral("changeImpact")).toObject();
    QJsonArray ciDomains;
    for (const QJsonValue &dv : ci.value(QStringLiteral("domains")).toArray()) {
        const QJsonObject d = dv.toObject();
        ciDomains.append(QJsonObject{{QStringLiteral("domain"), d.value(QStringLiteral("domain"))}, {QStringLiteral("title"), d.value(QStringLiteral("title"))}, {QStringLiteral("summary"), d.value(QStringLiteral("summary"))}, {QStringLiteral("rowCount"), d.value(QStringLiteral("rowCount"))}, {QStringLiteral("structuralChangeCount"), d.value(QStringLiteral("structuralChangeCount"))}, {QStringLiteral("potentialRelevanceCount"), d.value(QStringLiteral("potentialRelevanceCount"))}, {QStringLiteral("rows"), QJsonArray::fromVariantList(d.value(QStringLiteral("rows")).toArray().toVariantList().mid(0, 64))}});
    }
    report.insert(QStringLiteral("firmwareChangeImpact"), QJsonObject{{QStringLiteral("available"), !ci.isEmpty()},
                                                                      {QStringLiteral("summary"), ci.value(QStringLiteral("summary"))},
                                                                      {QStringLiteral("domains"), ciDomains},
                                                                      {QStringLiteral("limitations"), ci.value(QStringLiteral("limitations"))}});
    QJsonArray experiments = content.value(QStringLiteral("experiments")).toArray();
    QJsonArray campaigns = content.value(QStringLiteral("campaigns")).toArray();
    QJsonArray comparisons = content.value(QStringLiteral("experimentComparisons")).toArray();
    QJsonArray expSummaries;
    QStringList expIds;
    for (const QJsonValue &v : experiments) {
        const QJsonObject o = v.toObject();
        const QString id = o.value(QStringLiteral("experimentId")).toString();
        if (!id.isEmpty() && !expIds.contains(id))
            expIds.append(id);
    }
    expSummaries = experiments;
    report.insert(QStringLiteral("virtualExperiments"), QJsonObject{{QStringLiteral("available"), !experiments.isEmpty() || !campaigns.isEmpty() || !comparisons.isEmpty()},
                                                                    {QStringLiteral("experimentIds"), QJsonArray::fromStringList(expIds)},
                                                                    {QStringLiteral("experimentRecords"), expSummaries.size()},
                                                                    {QStringLiteral("campaigns"), campaigns},
                                                                    {QStringLiteral("experimentComparisons"), comparisons},
                                                                    {QStringLiteral("note"), trCase("Virtual experiment observations are isolated guest/QMP/serial metadata and never physical hardware measurements.")}});
    report.insert(QStringLiteral("hypotheses"), content.value(QStringLiteral("hypotheses")).toArray());
    report.insert(QStringLiteral("findings"), content.value(QStringLiteral("findings")).toArray());
    QJsonArray supporting, contradicting, contextual;
    for (const QJsonValue &lv : content.value(QStringLiteral("evidenceLinks")).toArray()) {
        const QJsonObject l = lv.toObject();
        const QString rel = l.value(QStringLiteral("relation")).toString();
        if (rel == QStringLiteral("supporting"))
            supporting.append(l);
        else if (rel == QStringLiteral("contradicting"))
            contradicting.append(l);
        else
            contextual.append(l);
    }
    report.insert(QStringLiteral("supportingEvidence"), supporting);
    report.insert(QStringLiteral("contradictingEvidence"), contradicting);
    report.insert(QStringLiteral("contextualEvidence"), contextual);
    report.insert(QStringLiteral("verificationHistory"), content.value(QStringLiteral("bundleVerifications")).toArray());
    QJsonArray missing;
    for (const QJsonValue &ev : evidence) {
        const QJsonObject e = ev.toObject();
        if (e.value(QStringLiteral("availability")).toString() != QStringLiteral("available") || !e.value(QStringLiteral("resolvedInCorpus")).toBool(false)) {
            if (e.value(QStringLiteral("availability")).toString() != QStringLiteral("available") || e.value(QStringLiteral("sourceRef")).toString().startsWith(QStringLiteral("external:")) || !e.value(QStringLiteral("resolutionDetail")).toString().isEmpty()) {
                if (!e.value(QStringLiteral("resolvedInCorpus")).toBool(false) && (e.value(QStringLiteral("availability")).toString() == QStringLiteral("missing") || e.value(QStringLiteral("availability")).toString() == QStringLiteral("redacted") || e.value(QStringLiteral("availability")).toString() == QStringLiteral("unverifiable") || e.value(QStringLiteral("resolutionDetail")).toString().contains(QStringLiteral("not present"), Qt::CaseInsensitive)))
                    missing.append(QJsonObject{{QStringLiteral("evidenceId"), e.value(QStringLiteral("id"))}, {QStringLiteral("availability"), e.value(QStringLiteral("availability"))}, {QStringLiteral("detail"), e.value(QStringLiteral("resolutionDetail"))}});
            }
        }
    }
    if (ci.isEmpty())
        missing.append(QJsonObject{{QStringLiteral("area"), QStringLiteral("firmwareChangeImpact")}, {QStringLiteral("detail"), trCase("No firmware change-impact projection was supplied; importance is not inferred from absence.")}});
    if (content.value(QStringLiteral("platformComparisons")).toArray().isEmpty())
        missing.append(QJsonObject{{QStringLiteral("area"), QStringLiteral("platformComparisons")}, {QStringLiteral("detail"), trCase("No platform comparison was supplied; discrepancies are not inferred.")}});
    report.insert(QStringLiteral("missingInformation"), missing);
    QJsonArray limitations = content.value(QStringLiteral("limitations")).toArray();
    report.insert(QStringLiteral("limitations"), limitations);
    report.insert(QStringLiteral("redactionSummary"), content.value(QStringLiteral("redaction")).toObject());
    report.insert(QStringLiteral("note"), trCase("This deterministic report presents recorded evidence and analyst interpretations. Validation/integrity states, signature validity and factual correctness are distinct and not proven by report generation."));
    return report;
}

QString reportMarkdown(const QJsonObject &r)
{
    QString md;
    md += QStringLiteral("# ") + mdEscape(r.value(QStringLiteral("title")).toString(QStringLiteral("FirmwareScope investigation report"))) + QStringLiteral("\n\n");
    md += QStringLiteral("- Case: `") + mdEscape(r.value(QStringLiteral("caseId")).toString()) + QStringLiteral("`\n");
    md += QStringLiteral("- Status: ") + mdEscape(r.value(QStringLiteral("caseStatus")).toString()) + QStringLiteral("\n");
    md += QStringLiteral("- Generated: ") + mdEscape(r.value(QStringLiteral("generatedAt")).toString()) + QStringLiteral("\n");
    md += QStringLiteral("- Schema: `firmwarescope.case-report.v1`\n\n");
    const QJsonObject scope = r.value(QStringLiteral("scope")).toObject();
    if (!scope.value(QStringLiteral("description")).toString().isEmpty())
        md += mdEscape(scope.value(QStringLiteral("description")).toString()) + QStringLiteral("\n\n");
    md += QStringLiteral("## Artifact identities and evidence\n\n| Evidence id | Kind | Domain | SHA-256 | Availability | Source ref |\n| --- | --- | --- | --- | --- | --- |\n");
    for (const QJsonValue &v : r.value(QStringLiteral("artifactIdentities")).toArray()) {
        const QJsonObject e = v.toObject();
        md += QStringLiteral("| %1 | %2 | %3 | `%4` | %5 | %6 |\n").arg(mdEscape(e.value(QStringLiteral("evidenceId")).toString()), mdEscape(e.value(QStringLiteral("kind")).toString()), mdEscape(e.value(QStringLiteral("observationDomain")).toString()), mdEscape(e.value(QStringLiteral("sha256")).toString()), mdEscape(e.value(QStringLiteral("availability")).toString()), mdEscape(e.value(QStringLiteral("sourceRef")).toString()));
    }
    md += QStringLiteral("\n## Observation sources and provenance\n\n| Document | Type | Domain | Synthetic | Observed at | Source |\n| --- | --- | --- | --- | --- | --- |\n");
    for (const QJsonValue &v : r.value(QStringLiteral("observationSources")).toArray()) {
        const QJsonObject o = v.toObject();
        md += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 |\n").arg(mdEscape(o.value(QStringLiteral("documentId")).toString()), mdEscape(o.value(QStringLiteral("documentType")).toString()), mdEscape(o.value(QStringLiteral("observationDomain")).toString()), o.value(QStringLiteral("synthetic")).toBool() ? QStringLiteral("yes") : QStringLiteral("no"), mdEscape(o.value(QStringLiteral("observedAt")).toString()), mdEscape(o.value(QStringLiteral("sourceId")).toString()));
    }
    md += QStringLiteral("\n## Platform comparisons\n\n");
    const QJsonArray pcs = r.value(QStringLiteral("platformComparisons")).toArray();
    if (pcs.isEmpty()) {
        md += trCase("No platform comparison was supplied.") + QStringLiteral("\n\n");
    } else {
        for (const QJsonValue &pv : pcs) {
            const QJsonObject p = pv.toObject();
            const QJsonObject summary = p.value(QStringLiteral("summary")).toObject();
            md += QStringLiteral("### Comparison `%1` vs `%2`\n\n").arg(mdEscape(p.value(QStringLiteral("left")).toObject().value(QStringLiteral("snapshotId")).toString()), mdEscape(p.value(QStringLiteral("right")).toObject().value(QStringLiteral("snapshotId")).toString()));
            md += QStringLiteral("- Domain relation: ") + mdEscape(summary.value(QStringLiteral("domainRelation")).toString()) + QStringLiteral("\n");
            md += QStringLiteral("- Identity status/scope: ") + mdEscape(summary.value(QStringLiteral("identityStatus")).toString()) + QStringLiteral(" / ") + mdEscape(summary.value(QStringLiteral("identityScope")).toString()) + QStringLiteral("\n");
            const QJsonObject counts = summary.value(QStringLiteral("counts")).toObject();
            md += QStringLiteral("- Row counts: ");
            QStringList parts;
            for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
                parts.append(it.key() + QLatin1Char('=') + QString::number(it.value().toInt()));
            md += mdEscape(parts.join(QStringLiteral(", "))) + QStringLiteral("\n\n");
            md += QStringLiteral("| Field | Status | Left | Right | Rule | Explanation |\n| --- | --- | --- | --- | --- | --- |\n");
            const QJsonArray mdRows = p.value(QStringLiteral("rows")).toArray();
            for (int mi = 0; mi < mdRows.size() && mi < 128; ++mi) {
                const QJsonObject row = mdRows.at(mi).toObject();
                md += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 |\n").arg(mdEscape(row.value(QStringLiteral("field")).toString()), mdEscape(row.value(QStringLiteral("status")).toString()), mdEscape(QString::fromUtf8(QJsonDocument(QJsonArray{row.value(QStringLiteral("leftValue"))}).toJson(QJsonDocument::Compact)).left(120)), mdEscape(QString::fromUtf8(QJsonDocument(QJsonArray{row.value(QStringLiteral("rightValue"))}).toJson(QJsonDocument::Compact)).left(120)), mdEscape(row.value(QStringLiteral("normalizationRule")).toString()), mdEscape(row.value(QStringLiteral("explanation")).toString()));
            }
            md += QLatin1Char('\n');
        }
    }
    md += QStringLiteral("## Firmware change-impact projection\n\n");
    const QJsonObject ci = r.value(QStringLiteral("firmwareChangeImpact")).toObject();
    if (!ci.value(QStringLiteral("available")).toBool(false)) {
        md += trCase("No firmware change-impact projection was supplied.") + QStringLiteral("\n\n");
    } else {
        for (const QJsonValue &dv : ci.value(QStringLiteral("domains")).toArray()) {
            const QJsonObject d = dv.toObject();
            md += QStringLiteral("### %1 (`%2`)\n\n%3\n\n").arg(mdEscape(d.value(QStringLiteral("title")).toString()), mdEscape(d.value(QStringLiteral("domain")).toString()), mdEscape(d.value(QStringLiteral("summary")).toString()));
            const QJsonArray rows = d.value(QStringLiteral("rows")).toArray();
            if (!rows.isEmpty()) {
                md += QStringLiteral("| Label | Class | Confidence | Potential relevance | Detail |\n| --- | --- | --- | --- | --- |\n");
                for (const QJsonValue &rv : rows) {
                    const QJsonObject row = rv.toObject();
                    md += QStringLiteral("| %1 | %2 | %3 | %4 | %5 |\n").arg(mdEscape(row.value(QStringLiteral("label")).toString()), mdEscape(row.value(QStringLiteral("changeClass")).toString()), mdEscape(row.value(QStringLiteral("confidence")).toString()), row.value(QStringLiteral("potentialFunctionalRelevance")).toBool() ? QStringLiteral("yes (requires investigation)") : QStringLiteral("no"), mdEscape(row.value(QStringLiteral("detail")).toString()));
                }
                md += QLatin1Char('\n');
            }
        }
    }
    md += QStringLiteral("## Virtual experiment observations\n\n");
    const QJsonObject vex = r.value(QStringLiteral("virtualExperiments")).toObject();
    md += mdEscape(vex.value(QStringLiteral("note")).toString()) + QStringLiteral("\n\n");
    md += QStringLiteral("- Experiment ids: ") + mdEscape(vex.value(QStringLiteral("experimentIds")).toVariant().toStringList().join(QStringLiteral(", "))) + QStringLiteral("\n");
    md += QStringLiteral("- Campaigns recorded: %1; experiment comparisons: %2\n\n").arg(vex.value(QStringLiteral("campaigns")).toArray().size()).arg(vex.value(QStringLiteral("experimentComparisons")).toArray().size());
    md += QStringLiteral("## Hypotheses\n\n");
    for (const QJsonValue &hv : r.value(QStringLiteral("hypotheses")).toArray()) {
        const QJsonObject h = hv.toObject();
        md += QStringLiteral("- **%1** (`%2`, status %3): %4\n").arg(mdEscape(h.value(QStringLiteral("title")).toString()), mdEscape(h.value(QStringLiteral("id")).toString()), mdEscape(h.value(QStringLiteral("status")).toString()), mdEscape(h.value(QStringLiteral("statement")).toString()));
    }
    md += QStringLiteral("\n## Findings (analyst-authored or derived)\n\n");
    for (const QJsonValue &fv : r.value(QStringLiteral("findings")).toArray()) {
        const QJsonObject f = fv.toObject();
        md += QStringLiteral("- **%1** (`%2`, classification %3): %4\n").arg(mdEscape(f.value(QStringLiteral("title")).toString()), mdEscape(f.value(QStringLiteral("id")).toString()), mdEscape(f.value(QStringLiteral("classification")).toString()), mdEscape(f.value(QStringLiteral("statement")).toString()));
    }
    for (const auto &pair : {qMakePair(QStringLiteral("supportingEvidence"), QStringLiteral("Supporting evidence")),
                             qMakePair(QStringLiteral("contradictingEvidence"), QStringLiteral("Contradicting evidence")),
                             qMakePair(QStringLiteral("contextualEvidence"), QStringLiteral("Contextual evidence"))}) {
        md += QStringLiteral("\n## %1\n\n").arg(pair.second);
        const QJsonArray links = r.value(pair.first).toArray();
        if (links.isEmpty())
            md += trCase("None recorded.") + QStringLiteral("\n");
        for (const QJsonValue &lv : links) {
            const QJsonObject l = lv.toObject();
            md += QStringLiteral("- %1 %2 → %3 (%4): %5\n").arg(mdEscape(l.value(QStringLiteral("subjectKind")).toString()), mdEscape(l.value(QStringLiteral("subjectId")).toString()), mdEscape(l.value(QStringLiteral("evidenceId")).toString()), mdEscape(l.value(QStringLiteral("relation")).toString()), mdEscape(l.value(QStringLiteral("note")).toString()));
        }
    }
    md += QStringLiteral("\n## Verification history\n\n");
    const QJsonArray vh = r.value(QStringLiteral("verificationHistory")).toArray();
    if (vh.isEmpty())
        md += trCase("No earlier bundle verification record is stored in this case.") + QStringLiteral("\n");
    for (const QJsonValue &vv : vh) {
        const QJsonObject v = vv.toObject();
        md += QStringLiteral("- %1: integrity=%2 signature=%3 signer=%4 bundle=`%5`\n").arg(mdEscape(v.value(QStringLiteral("id")).toString()), mdEscape(v.value(QStringLiteral("integrityStatus")).toString()), mdEscape(v.value(QStringLiteral("signatureStatus")).toString()), mdEscape(v.value(QStringLiteral("signerStatus")).toString()), mdEscape(v.value(QStringLiteral("bundleSha256")).toString()));
    }
    md += QStringLiteral("\n## Missing information\n\n");
    for (const QJsonValue &mv : r.value(QStringLiteral("missingInformation")).toArray()) {
        const QJsonObject m = mv.toObject();
        md += QStringLiteral("- ") + mdEscape(m.value(QStringLiteral("area")).toString(m.value(QStringLiteral("evidenceId")).toString())) + QStringLiteral(": ") + mdEscape(m.value(QStringLiteral("detail")).toString()) + QStringLiteral("\n");
    }
    md += QStringLiteral("\n## Limitations\n\n");
    for (const QJsonValue &lv : r.value(QStringLiteral("limitations")).toArray())
        md += QStringLiteral("- ") + mdEscape(lv.toString()) + QStringLiteral("\n");
    md += QStringLiteral("\n") + mdEscape(r.value(QStringLiteral("note")).toString()) + QStringLiteral("\n");
    return md;
}

QString reportHtml(const QJsonObject &r)
{
    QString h;
    h += QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>FirmwareScope investigation report</title>"
                        "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111;background:#fff}table{border-collapse:collapse;width:100%;margin:12px 0}"
                        "th,td{border:1px solid #ccc;padding:4px 7px;font-size:12px;text-align:left;vertical-align:top}th{background:#eef2f6}code{font-family:monospace}"
                        ".warn{color:#8a4b00}</style></head><body>");
    h += QStringLiteral("<h1>") + htmlEscape(r.value(QStringLiteral("title")).toString(QStringLiteral("FirmwareScope investigation report"))) + QStringLiteral("</h1>");
    h += QStringLiteral("<p><b>Case:</b> <code>") + htmlEscape(r.value(QStringLiteral("caseId")).toString()) + QStringLiteral("</code> · <b>Status:</b> ") + htmlEscape(r.value(QStringLiteral("caseStatus")).toString()) + QStringLiteral(" · <b>Generated:</b> ") + htmlEscape(r.value(QStringLiteral("generatedAt")).toString()) + QStringLiteral("</p>");
    const QString desc = r.value(QStringLiteral("scope")).toObject().value(QStringLiteral("description")).toString();
    if (!desc.isEmpty())
        h += QStringLiteral("<p>") + htmlEscape(desc) + QStringLiteral("</p>");
    h += QStringLiteral("<h2>Artifact identities and evidence</h2><table><tr><th>Evidence id</th><th>Kind</th><th>Domain</th><th>SHA-256</th><th>Availability</th><th>Source ref</th></tr>");
    for (const QJsonValue &v : r.value(QStringLiteral("artifactIdentities")).toArray()) {
        const QJsonObject e = v.toObject();
        h += QStringLiteral("<tr><td>") + htmlEscape(e.value(QStringLiteral("evidenceId")).toString()) + QStringLiteral("</td><td>") + htmlEscape(e.value(QStringLiteral("kind")).toString()) + QStringLiteral("</td><td>") + htmlEscape(e.value(QStringLiteral("observationDomain")).toString()) + QStringLiteral("</td><td><code>") + htmlEscape(e.value(QStringLiteral("sha256")).toString()) + QStringLiteral("</code></td><td>") + htmlEscape(e.value(QStringLiteral("availability")).toString()) + QStringLiteral("</td><td>") + htmlEscape(e.value(QStringLiteral("sourceRef")).toString()) + QStringLiteral("</td></tr>");
    }
    h += QStringLiteral("</table><h2>Observation sources</h2><table><tr><th>Document</th><th>Type</th><th>Domain</th><th>Synthetic</th><th>Observed at</th><th>Source</th></tr>");
    for (const QJsonValue &v : r.value(QStringLiteral("observationSources")).toArray()) {
        const QJsonObject o = v.toObject();
        h += QStringLiteral("<tr><td>") + htmlEscape(o.value(QStringLiteral("documentId")).toString()) + QStringLiteral("</td><td>") + htmlEscape(o.value(QStringLiteral("documentType")).toString()) + QStringLiteral("</td><td>") + htmlEscape(o.value(QStringLiteral("observationDomain")).toString()) + QStringLiteral("</td><td>") + (o.value(QStringLiteral("synthetic")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")) + QStringLiteral("</td><td>") + htmlEscape(o.value(QStringLiteral("observedAt")).toString()) + QStringLiteral("</td><td>") + htmlEscape(o.value(QStringLiteral("sourceId")).toString()) + QStringLiteral("</td></tr>");
    }
    h += QStringLiteral("</table><h2>Platform comparisons</h2>");
    const QJsonArray pcs = r.value(QStringLiteral("platformComparisons")).toArray();
    if (pcs.isEmpty())
        h += QStringLiteral("<p>No platform comparison was supplied.</p>");
    for (const QJsonValue &pv : pcs) {
        const QJsonObject p = pv.toObject();
        const QJsonObject summary = p.value(QStringLiteral("summary")).toObject();
        h += QStringLiteral("<h3>") + htmlEscape(p.value(QStringLiteral("left")).toObject().value(QStringLiteral("snapshotId")).toString()) + QStringLiteral(" vs ") + htmlEscape(p.value(QStringLiteral("right")).toObject().value(QStringLiteral("snapshotId")).toString()) + QStringLiteral("</h3>");
        h += QStringLiteral("<p>Domain relation: ") + htmlEscape(summary.value(QStringLiteral("domainRelation")).toString()) + QStringLiteral(" · Identity: ") + htmlEscape(summary.value(QStringLiteral("identityStatus")).toString()) + QStringLiteral(" (") + htmlEscape(summary.value(QStringLiteral("identityScope")).toString()) + QStringLiteral(")</p>");
        h += QStringLiteral("<table><tr><th>Field</th><th>Status</th><th>Left</th><th>Right</th><th>Normalization</th><th>Explanation</th></tr>");
        const QJsonArray htmlRows = p.value(QStringLiteral("rows")).toArray();
        for (int hi = 0; hi < htmlRows.size() && hi < 256; ++hi) {
            const QJsonObject row = htmlRows.at(hi).toObject();
            const auto compact = [](const QJsonValue &v) {
                return QString::fromUtf8(QJsonDocument(QJsonArray{v}).toJson(QJsonDocument::Compact)).left(200);
            };
            h += QStringLiteral("<tr><td>") + htmlEscape(row.value(QStringLiteral("field")).toString()) + QStringLiteral("</td><td>") + htmlEscape(row.value(QStringLiteral("status")).toString()) + QStringLiteral("</td><td><code>") + htmlEscape(compact(row.value(QStringLiteral("leftValue")))) + QStringLiteral("</code></td><td><code>") + htmlEscape(compact(row.value(QStringLiteral("rightValue")))) + QStringLiteral("</code></td><td>") + htmlEscape(row.value(QStringLiteral("normalizationRule")).toString()) + QStringLiteral("</td><td>") + htmlEscape(row.value(QStringLiteral("explanation")).toString()) + QStringLiteral("</td></tr>");
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("<h2>Firmware change-impact projection</h2>");
    const QJsonObject ci = r.value(QStringLiteral("firmwareChangeImpact")).toObject();
    if (!ci.value(QStringLiteral("available")).toBool(false)) {
        h += QStringLiteral("<p>No firmware change-impact projection was supplied.</p>");
    } else {
        for (const QJsonValue &dv : ci.value(QStringLiteral("domains")).toArray()) {
            const QJsonObject d = dv.toObject();
            h += QStringLiteral("<h3>") + htmlEscape(d.value(QStringLiteral("title")).toString()) + QStringLiteral("</h3><p>") + htmlEscape(d.value(QStringLiteral("summary")).toString()) + QStringLiteral("</p>");
            const QJsonArray rows = d.value(QStringLiteral("rows")).toArray();
            if (!rows.isEmpty()) {
                h += QStringLiteral("<table><tr><th>Label</th><th>Class</th><th>Confidence</th><th>Potential relevance</th><th>Detail</th></tr>");
                for (const QJsonValue &rv : rows) {
                    const QJsonObject row = rv.toObject();
                    h += QStringLiteral("<tr><td>") + htmlEscape(row.value(QStringLiteral("label")).toString()) + QStringLiteral("</td><td>") + htmlEscape(row.value(QStringLiteral("changeClass")).toString()) + QStringLiteral("</td><td>") + htmlEscape(row.value(QStringLiteral("confidence")).toString()) + QStringLiteral("</td><td>") + (row.value(QStringLiteral("potentialFunctionalRelevance")).toBool() ? QStringLiteral("yes (requires investigation)") : QStringLiteral("no")) + QStringLiteral("</td><td>") + htmlEscape(row.value(QStringLiteral("detail")).toString()) + QStringLiteral("</td></tr>");
                }
                h += QStringLiteral("</table>");
            }
        }
    }
    auto renderList = [&](const QString &key, const QString &heading, const QString &titleKey, const QString &bodyKey) {
        h += QStringLiteral("<h2>") + htmlEscape(heading) + QStringLiteral("</h2><ul>");
        const QJsonArray arr = r.value(key).toArray();
        if (arr.isEmpty())
            h += QStringLiteral("<li>None recorded.</li>");
        for (const QJsonValue &v : arr) {
            const QJsonObject o = v.toObject();
            h += QStringLiteral("<li><b>") + htmlEscape(o.value(titleKey).toString()) + QStringLiteral("</b>: ") + htmlEscape(o.value(bodyKey).toString()) + QStringLiteral("</li>");
        }
        h += QStringLiteral("</ul>");
    };
    renderList(QStringLiteral("hypotheses"), QStringLiteral("Hypotheses"), QStringLiteral("title"), QStringLiteral("statement"));
    renderList(QStringLiteral("findings"), QStringLiteral("Findings (analyst-authored or derived)"), QStringLiteral("title"), QStringLiteral("statement"));
    for (const auto &pair : {qMakePair(QStringLiteral("supportingEvidence"), QStringLiteral("Supporting evidence")),
                             qMakePair(QStringLiteral("contradictingEvidence"), QStringLiteral("Contradicting evidence")),
                             qMakePair(QStringLiteral("contextualEvidence"), QStringLiteral("Contextual evidence"))}) {
        h += QStringLiteral("<h2>") + htmlEscape(pair.second) + QStringLiteral("</h2><ul>");
        const QJsonArray links = r.value(pair.first).toArray();
        if (links.isEmpty())
            h += QStringLiteral("<li>None recorded.</li>");
        for (const QJsonValue &lv : links) {
            const QJsonObject l = lv.toObject();
            h += QStringLiteral("<li>") + htmlEscape(l.value(QStringLiteral("subjectKind")).toString()) + QStringLiteral(" <code>") + htmlEscape(l.value(QStringLiteral("subjectId")).toString()) + QStringLiteral("</code> → <code>") + htmlEscape(l.value(QStringLiteral("evidenceId")).toString()) + QStringLiteral("</code> (") + htmlEscape(l.value(QStringLiteral("relation")).toString()) + QStringLiteral("): ") + htmlEscape(l.value(QStringLiteral("note")).toString()) + QStringLiteral("</li>");
        }
        h += QStringLiteral("</ul>");
    }
    h += QStringLiteral("<h2>Verification history</h2><ul>");
    const QJsonArray vh = r.value(QStringLiteral("verificationHistory")).toArray();
    if (vh.isEmpty())
        h += QStringLiteral("<li>No earlier bundle verification record is stored in this case.</li>");
    for (const QJsonValue &vv : vh) {
        const QJsonObject v = vv.toObject();
        h += QStringLiteral("<li>") + htmlEscape(v.value(QStringLiteral("id")).toString()) + QStringLiteral(": integrity=") + htmlEscape(v.value(QStringLiteral("integrityStatus")).toString()) + QStringLiteral(" signature=") + htmlEscape(v.value(QStringLiteral("signatureStatus")).toString()) + QStringLiteral(" signer=") + htmlEscape(v.value(QStringLiteral("signerStatus")).toString()) + QStringLiteral("</li>");
    }
    h += QStringLiteral("</ul><h2>Missing information</h2><ul>");
    for (const QJsonValue &mv : r.value(QStringLiteral("missingInformation")).toArray()) {
        const QJsonObject m = mv.toObject();
        h += QStringLiteral("<li>") + htmlEscape(m.value(QStringLiteral("area")).toString(m.value(QStringLiteral("evidenceId")).toString())) + QStringLiteral(": ") + htmlEscape(m.value(QStringLiteral("detail")).toString()) + QStringLiteral("</li>");
    }
    h += QStringLiteral("</ul><h2>Limitations</h2><ul>");
    for (const QJsonValue &lv : r.value(QStringLiteral("limitations")).toArray())
        h += QStringLiteral("<li>") + htmlEscape(lv.toString()) + QStringLiteral("</li>");
    h += QStringLiteral("</ul><p class=\"warn\">") + htmlEscape(r.value(QStringLiteral("note")).toString()) + QStringLiteral("</p></body></html>\n");
    return h;
}

bool validateBundleStructure(const QJsonObject &root, CaseBundleVerification &out, QJsonObject &manifestObj, QString *error)
{
    if (root.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kInvestigationBundleSchema)) {
        setErr(error, trCase("Unsupported portable case bundle schema."));
        out.error = *error;
        return false;
    }
    if (root.value(QStringLiteral("bundleFormatVersion")).toInt(0) != kCaseBundleFormatVersion) {
        setErr(error, trCase("Unsupported case bundle format version."));
        out.error = *error;
        return false;
    }
    if (!root.value(QStringLiteral("metadataOnly")).toBool(false) || root.value(QStringLiteral("containsFirmwareBytes")).toBool(true)) {
        setErr(error, trCase("Case bundle must be metadata-only with containsFirmwareBytes=false."));
        out.error = *error;
        return false;
    }
    if (root.value(QStringLiteral("containsPrivateKeys")).toBool(false) || root.value(QStringLiteral("containsRawSerialLogs")).toBool(false)) {
        setErr(error, trCase("Case bundle declares forbidden private-key or raw-serial content."));
        out.error = *error;
        return false;
    }
    if (hasForbiddenSecretKey(root)) {
        setErr(error, trCase("Case bundle contains a forbidden private/secret key field."));
        out.error = *error;
        return false;
    }
    const QJsonValue mv = root.value(QStringLiteral("manifest"));
    if (!mv.isObject()) {
        setErr(error, trCase("Case bundle manifest object is missing."));
        out.error = *error;
        return false;
    }
    manifestObj = mv.toObject();
    if (manifestObj.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kEvidenceManifestSchema)) {
        setErr(error, trCase("Case bundle manifest has unsupported schema."));
        out.error = *error;
        return false;
    }
    const QJsonValue caseV = root.value(QStringLiteral("case"));
    if (!caseV.isObject() || caseV.toObject().value(QStringLiteral("id")).toString().isEmpty()) {
        setErr(error, trCase("Case bundle does not contain a valid case record."));
        out.error = *error;
        return false;
    }
    out.bundleSchema = root.value(QStringLiteral("schema")).toString();
    out.bundleFormatVersion = root.value(QStringLiteral("bundleFormatVersion")).toInt();
    out.bundleId = root.value(QStringLiteral("bundleId")).toString();
    out.caseId = caseV.toObject().value(QStringLiteral("id")).toString();
    out.title = root.value(QStringLiteral("title")).toString();
    out.exportedAt = root.value(QStringLiteral("exportedAt")).toString();
    out.metadataOnly = true;
    out.containsFirmwareBytes = false;
    out.bundleSha256 = qualitySha256Hex(canonicalJson(root));
    out.redactionSummary = root.value(QStringLiteral("redaction")).toObject();
    out.redacted = out.redactionSummary.value(QStringLiteral("applied")).toBool(false);
    out.evidenceCount = root.value(QStringLiteral("evidence")).toArray().size();
    out.hypothesisCount = root.value(QStringLiteral("hypotheses")).toArray().size();
    out.findingCount = root.value(QStringLiteral("findings")).toArray().size();
    out.observationCount = root.value(QStringLiteral("observations")).toArray().size();
    out.experimentCount = root.value(QStringLiteral("experiments")).toArray().size();
    out.campaignCount = root.value(QStringLiteral("campaigns")).toArray().size();
    out.reportSummary = root.value(QStringLiteral("report")).toObject().value(QStringLiteral("summary")).toObject();
    return true;
}

} // namespace

// The verification/export code is implemented in the next section.

QJsonObject buildCaseReportJson(const QJsonObject &caseContent, const QString &title, const QString &generatedAt)
{
    return reportFromContent(caseContent, title, generatedAt);
}

QString renderCaseReportMarkdown(const QJsonObject &caseContent)
{
    return reportMarkdown(reportFromContent(caseContent, {}, QStringLiteral("1970-01-01T00:00:00.000Z")));
}

QByteArray renderCaseReportHtml(const QJsonObject &caseContent)
{
    return reportHtml(reportFromContent(caseContent, {}, QStringLiteral("1970-01-01T00:00:00.000Z"))).toUtf8();
}

CaseReportResult generateCaseReport(CorpusIndex &corpus, const QString &caseId, const CaseReportOptions &options)
{
    CaseReportResult out;
    QString err;
    QJsonObject content = assembleCaseContent(corpus, caseId, options.platformComparisons, options.changeImpact,
                                              options.experimentComparisons, options.extraLimitations, &err);
    if (content.isEmpty()) {
        out.error = err.isEmpty() ? trCase("Investigation case was not found.") : err;
        return out;
    }
    const QString generated = options.generatedAt.isEmpty() || !validTimestamp(options.generatedAt) ? nowUtc() : options.generatedAt;
    out.report = reportFromContent(content, options.title, generated);
    out.title = out.report.value(QStringLiteral("title")).toString();
    out.markdown = reportMarkdown(out.report);
    out.html = reportHtml(out.report).toUtf8();
    out.ok = true;
    return out;
}

QJsonObject buildCaseFullJson(CorpusIndex &corpus, const QString &caseId, QString *error)
{
    QString err;
    const QJsonObject content = assembleCaseContent(corpus, caseId, {}, {}, {}, {}, &err);
    if (content.isEmpty()) {
        const QString msg = err.isEmpty() ? trCase("Investigation case was not found.") : err;
        setErr(error, msg);
        return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.case.full.v1")}, {QStringLiteral("ok"), false}, {QStringLiteral("error"), msg}};
    }
    QJsonObject full = content;
    full.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.case.full.v1"));
    full.insert(QStringLiteral("ok"), true);
    if (error)
        error->clear();
    return full;
}

QJsonObject buildCaseEvidenceTimeline(CorpusIndex &corpus, const QString &caseId, QString *error)
{
    QString err;
    QJsonObject content = assembleCaseContent(corpus, caseId, {}, {}, {}, {}, &err);
    if (content.isEmpty()) {
        setErr(error, err.isEmpty() ? trCase("Investigation case was not found.") : err);
        return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.case.timeline.v1")}, {QStringLiteral("ok"), false}, {QStringLiteral("error"), trCase("Investigation case was not found.")}};
    }
    if (error)
        error->clear();
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.case.timeline.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("caseId"), caseId}, {QStringLiteral("eventCount"), content.value(QStringLiteral("timeline")).toArray().size()}, {QStringLiteral("events"), content.value(QStringLiteral("timeline"))}};
}

QJsonObject caseBundleVerificationToJson(const CaseBundleVerification &v)
{
    return QJsonObject{
        {QStringLiteral("schema"), v.schema},
        {QStringLiteral("ok"), v.ok},
        {QStringLiteral("error"), v.error},
        {QStringLiteral("bundleSchema"), v.bundleSchema},
        {QStringLiteral("bundleFormatVersion"), v.bundleFormatVersion},
        {QStringLiteral("bundleId"), v.bundleId},
        {QStringLiteral("caseId"), v.caseId},
        {QStringLiteral("title"), v.title},
        {QStringLiteral("exportedAt"), v.exportedAt},
        {QStringLiteral("bundleSha256"), v.bundleSha256},
        {QStringLiteral("manifestSha256"), v.manifestSha256},
        {QStringLiteral("metadataOnly"), v.metadataOnly},
        {QStringLiteral("containsFirmwareBytes"), v.containsFirmwareBytes},
        {QStringLiteral("redacted"), v.redacted},
        {QStringLiteral("sectionCount"), v.sectionCount},
        {QStringLiteral("sectionKeys"), QJsonArray::fromStringList(v.sectionKeys)},
        {QStringLiteral("evidenceCount"), v.evidenceCount},
        {QStringLiteral("hypothesisCount"), v.hypothesisCount},
        {QStringLiteral("findingCount"), v.findingCount},
        {QStringLiteral("observationCount"), v.observationCount},
        {QStringLiteral("experimentCount"), v.experimentCount},
        {QStringLiteral("campaignCount"), v.campaignCount},
        {QStringLiteral("reportSummary"), v.reportSummary},
        {QStringLiteral("redactionSummary"), v.redactionSummary},
        {QStringLiteral("verification"), evidenceVerificationToJson(v.verification)},
        {QStringLiteral("warnings"), v.warnings},
        {QStringLiteral("limitations"), v.limitations},
    };
}

bool loadCaseBundleFile(const QString &path, QByteArray &bytes, QString *error)
{
    return labReadRegularFile(path, kMaxBundleBytes, bytes, error);
}

bool saveCaseBundleFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    if (bytes.isEmpty() || bytes.size() > kMaxBundleBytes) {
        setErr(error, trCase("Case bundle is empty or exceeds its size bound."));
        return false;
    }
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

bool exportCaseBundle(CorpusIndex &corpus, const QString &caseId, const CaseBundleExportOptions &options,
                      QByteArray &bundleBytes, CaseBundleVerification &outVerification, QString *error)
{
    QString err;
    QJsonObject content = assembleCaseContent(corpus, caseId, options.platformComparisons, options.changeImpact,
                                              options.experimentComparisons, options.extraLimitations, &err);
    if (content.isEmpty()) {
        setErr(error, err.isEmpty() ? trCase("Investigation case was not found.") : err);
        return false;
    }
    const QString exportedAt = options.exportedAt.isEmpty() || !validTimestamp(options.exportedAt) ? nowUtc() : options.exportedAt;
    QJsonObject redactionSummary;
    QVector<QByteArray> observationCanonicalBeforeRedaction;
    if (options.applyRedaction) {
        for (const QJsonValue &ov : content.value(QStringLiteral("observations")).toArray()) {
            const QJsonObject obs = ov.toObject();
            QByteArray canon;
            if (obs.value(QStringLiteral("document")).isObject())
                canon = canonicalExchangeJson(QJsonDocument(obs.value(QStringLiteral("document")).toObject()).toJson(QJsonDocument::Compact));
            observationCanonicalBeforeRedaction.append(canon);
        }
        RedactionResult rr = applyRedaction(content, options.redactionPolicy);
        content = rr.document;
        content.remove(QStringLiteral("redaction"));
        redactionSummary = rr.summary;
    } else {
        redactionSummary = QJsonObject{{QStringLiteral("applied"), false}, {QStringLiteral("policy"), redactionPolicyToJson(options.redactionPolicy)}, {QStringLiteral("note"), QStringLiteral("Redaction was not applied to this export. Review metadata before sharing.")}};
    }
    // When redaction modifies an embedded metadata-only observation document, its canonical content
    // digest changes. Keep evidence references consistent with the redacted document digest rather
    // than leaving a stale identity that would fail resolution after import.
    QHash<QString, QString> redactedDigestMap;
    QJsonArray contentObservations = content.value(QStringLiteral("observations")).toArray();
    bool observationsAdjusted = false;
    if (options.applyRedaction) {
        for (int i = 0; i < contentObservations.size(); ++i) {
            QJsonObject obs = contentObservations.at(i).toObject();
            if (!obs.value(QStringLiteral("document")).isObject())
                continue;
            const QByteArray canon = canonicalExchangeJson(QJsonDocument(obs.value(QStringLiteral("document")).toObject()).toJson(QJsonDocument::Compact));
            if (canon.isEmpty()) {
                setErr(error, trCase("Cannot canonicalize observation document."));
                return false;
            }
            if (i < observationCanonicalBeforeRedaction.size() && observationCanonicalBeforeRedaction.at(i) == canon)
                continue; // embedded document content unchanged by redaction; preserve original identity
            const QString newSha = qualitySha256Hex(canon);
            const QString oldSha = obs.value(QStringLiteral("sha256")).toString();
            obs.insert(QStringLiteral("documentCanonical"), QString::fromUtf8(canon));
            if (!oldSha.isEmpty() && oldSha != newSha) {
                redactedDigestMap.insert(oldSha, newSha);
                obs.insert(QStringLiteral("sha256"), newSha);
                obs.insert(QStringLiteral("redactedContentDigest"), newSha);
                obs.insert(QStringLiteral("digestAdjustedForRedaction"), true);
            }
            contentObservations[i] = obs;
            observationsAdjusted = true;
        }
    }
    if (observationsAdjusted)
        content.insert(QStringLiteral("observations"), contentObservations);
    if (!redactedDigestMap.isEmpty()) {
        QJsonArray contentEvidence = content.value(QStringLiteral("evidence")).toArray();
        for (int i = 0; i < contentEvidence.size(); ++i) {
            QJsonObject e = contentEvidence.at(i).toObject();
            const QString oldSha = e.value(QStringLiteral("sha256")).toString();
            if (redactedDigestMap.contains(oldSha)) {
                const QString newSha = redactedDigestMap.value(oldSha);
                e.insert(QStringLiteral("sha256"), newSha);
                QString ref = e.value(QStringLiteral("sourceRef")).toString();
                if (ref.startsWith(QStringLiteral("observation:")))
                    e.insert(QStringLiteral("sourceRef"), QStringLiteral("observation:") + newSha);
                e.insert(QStringLiteral("redactedContentDigestAdjusted"), true);
                contentEvidence[i] = e;
            }
        }
        content.insert(QStringLiteral("evidence"), contentEvidence);
        QJsonObject cobj = content.value(QStringLiteral("case")).toObject();
        QJsonObject cmeta = cobj.value(QStringLiteral("metadata")).toObject();
        if (cmeta.contains(QStringLiteral("observationSha256List"))) {
            QJsonArray mapped;
            for (const QJsonValue &v : cmeta.value(QStringLiteral("observationSha256List")).toArray())
                mapped.append(redactedDigestMap.value(v.toString(), v.toString()));
            cmeta.insert(QStringLiteral("observationSha256List"), mapped);
            cobj.insert(QStringLiteral("metadata"), cmeta);
            content.insert(QStringLiteral("case"), cobj);
        }
        if (redactionSummary.value(QStringLiteral("applied")).toBool(false))
            redactionSummary.insert(QStringLiteral("adjustedObservationDigests"), redactedDigestMap.size());
    }
    const QString title = options.title.trimmed().isEmpty() ? content.value(QStringLiteral("case")).toObject().value(QStringLiteral("title")).toString() : options.title.trimmed();
    QJsonArray contentLimitations = content.value(QStringLiteral("limitations")).toArray();
    for (const QString &lim : {QStringLiteral("A valid manifest/signature proves integrity or key possession for the exported metadata only; it does not prove factual correctness, source authenticity or completeness of omitted observations."),
                               QStringLiteral("Portable bundles are metadata-only and never contain firmware bytes, raw serial logs, NVRAM values or private keys.")}) {
        if (!contentLimitations.contains(QJsonValue(lim)) && contentLimitations.size() < 32)
            contentLimitations.append(lim);
    }
    content.insert(QStringLiteral("limitations"), contentLimitations);
    QJsonObject report = reportFromContent(content, title, exportedAt);
    report.insert(QStringLiteral("markdown"), reportMarkdown(report));
    const QJsonObject reportWrapper{{QStringLiteral("schema"), QStringLiteral("firmwarescope.case-report.v1")},
                                    {QStringLiteral("title"), report.value(QStringLiteral("title"))},
                                    {QStringLiteral("generatedAt"), exportedAt},
                                    {QStringLiteral("summary"), QJsonObject{{QStringLiteral("findingCount"), report.value(QStringLiteral("findings")).toArray().size()},
                                                                            {QStringLiteral("hypothesisCount"), report.value(QStringLiteral("hypotheses")).toArray().size()},
                                                                            {QStringLiteral("platformComparisonCount"), report.value(QStringLiteral("platformComparisons")).toArray().size()},
                                                                            {QStringLiteral("missingInformationCount"), report.value(QStringLiteral("missingInformation")).toArray().size()}}},
                                    {QStringLiteral("report"), report},
                                    {QStringLiteral("markdown"), report.value(QStringLiteral("markdown"))}};
    content.insert(QStringLiteral("report"), reportWrapper);
    if (!content.contains(QStringLiteral("limitations")))
        content.insert(QStringLiteral("limitations"), QJsonArray{});

    QVector<EvidenceItemInput> items;
    QStringList sectionKeys;
    for (const QString &key : bundleSectionKeys()) {
        if (!content.contains(key))
            continue;
        EvidenceItemInput in;
        in.id = QStringLiteral("section:") + key;
        in.kind = manifestKindForKey(key);
        in.domain = QStringLiteral("analyst_interpretation");
        in.logicalPath = QStringLiteral("sections/%1.json").arg(key);
        in.mediaType = QStringLiteral("application/json");
        const QByteArray canon = canonicalJson(QJsonValue(content.value(key)));
        if (canon.isEmpty()) {
            setErr(error, trCase("Cannot canonicalize case bundle section '%1'.").arg(key));
            return false;
        }
        in.bytes = canon;
        items.append(in);
        sectionKeys.append(key);
    }
    EvidenceManifest manifest = buildEvidenceManifest(items, caseId + QStringLiteral("/") + title.left(120),
                                                      QStringLiteral("manifest:") + caseId.left(96), exportedAt,
                                                      QJsonObject{{QStringLiteral("caseId"), caseId}, {QStringLiteral("title"), title}}, &err);
    if (!manifest.ok) {
        setErr(error, err.isEmpty() ? trCase("Cannot build case bundle manifest.") : err);
        return false;
    }
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QString::fromLatin1(kInvestigationBundleSchema));
    root.insert(QStringLiteral("bundleFormatVersion"), kCaseBundleFormatVersion);
    const QString bundleId = options.bundleId.trimmed().isEmpty()
                                 ? QStringLiteral("bundle-") + labSafeName(caseId, 64) + QLatin1Char('-') + manifest.manifestSha256.left(12)
                                 : options.bundleId.trimmed().left(128);
    root.insert(QStringLiteral("bundleId"), bundleId);
    root.insert(QStringLiteral("exportedAt"), exportedAt);
    root.insert(QStringLiteral("exportedBy"), options.exportedBy.trimmed().isEmpty() ? QStringLiteral("FirmwareScope") : options.exportedBy.trimmed().left(128));
    root.insert(QStringLiteral("generatedBy"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}});
    root.insert(QStringLiteral("metadataOnly"), true);
    root.insert(QStringLiteral("containsFirmwareBytes"), false);
    root.insert(QStringLiteral("containsRawSerialLogs"), false);
    root.insert(QStringLiteral("containsPrivateKeys"), false);
    root.insert(QStringLiteral("caseId"), caseId);
    root.insert(QStringLiteral("title"), title.left(256));
    for (const QString &key : sectionKeys)
        root.insert(key, content.value(key));
    root.insert(QStringLiteral("manifest"), evidenceManifestToJson(manifest));
    root.insert(QStringLiteral("manifestSha256"), manifest.manifestSha256);
    root.insert(QStringLiteral("redaction"), redactionSummary);
    if (!options.signingPrivateKeyPem.trimmed().isEmpty()) {
        const QByteArray signatureBytes = signEvidenceManifest(manifest, options.signingPrivateKeyPem,
                                                               options.signerId.isEmpty() ? QStringLiteral("case-analyst") : options.signerId,
                                                               options.signedAt.isEmpty() ? exportedAt : options.signedAt, &err);
        if (signatureBytes.isEmpty()) {
            setErr(error, err.isEmpty() ? trCase("Case bundle signing failed.") : err);
            return false;
        }
        const QJsonDocument sigDoc = QJsonDocument::fromJson(signatureBytes);
        if (!sigDoc.isObject()) {
            setErr(error, trCase("Cannot serialize case bundle signature."));
            return false;
        }
        root.insert(QStringLiteral("signature"), sigDoc.object());
    }
    bundleBytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    CaseBundleVerificationOptions vopt;
    if (root.contains(QStringLiteral("signature"))) {
        const QString pubSha = root.value(QStringLiteral("signature")).toObject().value(QStringLiteral("publicKeySha256")).toString();
        if (!pubSha.isEmpty())
            vopt.knownPublicKeySha256.append(pubSha);
    }
    outVerification = verifyCaseBundleBytes(bundleBytes, vopt, &err);
    if (!outVerification.ok || !outVerification.verification.integrityVerified) {
        setErr(error, err.isEmpty() ? trCase("Generated case bundle failed verification.") : err);
        return false;
    }
    if (root.contains(QStringLiteral("signature")) && !outVerification.verification.signatureValid) {
        setErr(error, trCase("Generated case bundle signature did not verify."));
        return false;
    }
    if (error)
        error->clear();
    return true;
}

CaseBundleVerification verifyCaseBundleBytes(const QByteArray &bundleBytes, const CaseBundleVerificationOptions &options, QString *error)
{
    CaseBundleVerification out;
    out.schema = QStringLiteral("firmwarescope.case-bundle-verification.v1");
    out.ok = false;
    if (bundleBytes.isEmpty() || bundleBytes.size() > kMaxBundleBytes) {
        out.error = trCase("Case bundle is empty or exceeds its 64 MiB bound.");
        out.verification.integrityStatus = QStringLiteral("unsupported");
        out.verification.signatureStatus = QStringLiteral("absent");
        out.verification.signerStatus = QStringLiteral("absent");
        setErr(error, out.error);
        return out;
    }
    QJsonParseError pe;
    const QJsonDocument jd = QJsonDocument::fromJson(bundleBytes, &pe);
    if (pe.error != QJsonParseError::NoError || !jd.isObject()) {
        out.error = trCase("Case bundle is not valid JSON: %1").arg(pe.errorString());
        out.verification.integrityStatus = QStringLiteral("failed");
        out.verification.integrityFailed = true;
        out.verification.signatureStatus = QStringLiteral("absent");
        out.verification.signerStatus = QStringLiteral("absent");
        setErr(error, out.error);
        return out;
    }
    const QJsonObject root = jd.object();
    QJsonObject manifestObj;
    if (!validateBundleStructure(root, out, manifestObj, &out.error)) {
        out.verification.ok = false;
        out.verification.error = out.error;
        out.verification.integrityStatus = QStringLiteral("failed");
        out.verification.integrityFailed = true;
        out.verification.signatureStatus = QStringLiteral("absent");
        out.verification.signerStatus = QStringLiteral("absent");
        setErr(error, out.error);
        return out;
    }
    QString err;
    const EvidenceManifest manifest = evidenceManifestFromObject(manifestObj, &err);
    if (!manifest.ok) {
        out.error = err.isEmpty() ? trCase("Case bundle manifest is invalid.") : err;
        out.verification.integrityStatus = QStringLiteral("failed");
        out.verification.integrityFailed = true;
        setErr(error, out.error);
        return out;
    }
    out.manifestSha256 = manifest.manifestSha256;
    if (root.value(QStringLiteral("manifestSha256")).toString() != manifest.manifestSha256) {
        out.verification.integrityStatus = QStringLiteral("failed");
        out.verification.integrityFailed = true;
        out.verification.errors.append(trCase("Bundle manifestSha256 field does not match manifest digest."));
        out.error = trCase("Bundle manifest digest mismatch.");
        setErr(error, out.error);
        return out;
    }
    if (manifest.entries.isEmpty() || manifest.entries.size() > kMaxBundleSections) {
        out.verification.integrityStatus = QStringLiteral("failed");
        out.verification.integrityFailed = true;
        out.verification.errors.append(trCase("Bundle manifest has an invalid section count."));
        out.error = trCase("Bundle manifest has an invalid section count.");
        setErr(error, out.error);
        return out;
    }
    QHash<QString, QByteArray> contents;
    QSet<QString> allowedKeys;
    for (const QString &k : bundleSectionKeys())
        allowedKeys.insert(k);
    QJsonArray warnings;
    for (const EvidenceManifestEntry &e : manifest.entries) {
        if (!e.id.startsWith(QStringLiteral("section:"))) {
            out.error = trCase("Bundle manifest entry id '%1' does not use the section namespace.").arg(e.id.left(80));
            out.verification.integrityStatus = QStringLiteral("failed");
            out.verification.integrityFailed = true;
            setErr(error, out.error);
            return out;
        }
        const QString key = e.id.mid(QStringLiteral("section:").size());
        if (!allowedKeys.contains(key) || e.logicalPath != QStringLiteral("sections/%1.json").arg(key)) {
            out.error = trCase("Bundle manifest entry maps to an unsupported or unsafe section key.");
            out.verification.integrityStatus = QStringLiteral("failed");
            out.verification.integrityFailed = true;
            setErr(error, out.error);
            return out;
        }
        if (!root.contains(key)) {
            out.verification.integrityStatus = QStringLiteral("failed");
            out.verification.integrityFailed = true;
            out.verification.errors.append(trCase("Bundle section '%1' is missing.").arg(key));
            continue;
        }
        const QByteArray canon = canonicalJson(root.value(key));
        contents.insert(e.id, canon);
        out.sectionKeys.append(key);
    }
    out.sectionCount = out.sectionKeys.size();
    bool hasCase = false, hasReport = false;
    for (const EvidenceManifestEntry &e : manifest.entries) {
        if (e.id == QStringLiteral("section:case"))
            hasCase = true;
        if (e.id == QStringLiteral("section:report"))
            hasReport = true;
    }
    out.verification = verifyEvidenceManifest(manifest, contents);
    if (!hasCase) {
        out.verification.errors.append(trCase("Bundle manifest lacks the required case section."));
        out.verification.integrityFailed = true;
        out.verification.integrityVerified = false;
        out.verification.integrityStatus = QStringLiteral("failed");
    }
    if (!hasReport)
        warnings.append(trCase("Bundle manifest has no report section; report convenience data is absent."));
    if (!out.verification.integrityVerified) {
        out.error = out.verification.error.isEmpty() ? trCase("Bundle integrity verification failed.") : out.verification.error;
        out.verification.ok = false;
        out.warnings = warnings;
        setErr(error, out.error);
        return out;
    }
    // Verify optional signature over the manifest canonical bytes.
    QByteArray signatureBytes;
    if (root.contains(QStringLiteral("signature"))) {
        if (!root.value(QStringLiteral("signature")).isObject()) {
            out.error = trCase("Bundle signature field must be an object.");
            out.verification.signatureStatus = QStringLiteral("invalid");
            out.verification.signaturePresent = true;
            out.verification.signatureInvalid = true;
            out.verification.signerStatus = QStringLiteral("unknown");
            setErr(error, out.error);
            return out;
        }
        signatureBytes = QJsonDocument(root.value(QStringLiteral("signature")).toObject()).toJson(QJsonDocument::Compact);
        const QJsonObject sv = verifyEvidenceManifestSignature(manifest, signatureBytes,
                                                               options.trustedPublicKeySha256, options.knownPublicKeySha256, &out.verification, &err);
        out.verification.signaturePresent = sv.value(QStringLiteral("signaturePresent")).toBool();
        out.verification.signatureValid = sv.value(QStringLiteral("signatureValid")).toBool();
        out.verification.signatureInvalid = sv.value(QStringLiteral("signatureInvalid")).toBool();
        out.verification.signerKnown = sv.value(QStringLiteral("signerKnown")).toBool();
        out.verification.signerTrusted = sv.value(QStringLiteral("signerTrusted")).toBool();
        out.verification.signatureStatus = sv.value(QStringLiteral("signatureStatus")).toString();
        out.verification.signerStatus = sv.value(QStringLiteral("signerStatus")).toString();
        out.verification.verificationUnsupported = sv.value(QStringLiteral("verificationUnsupported")).toBool();
    }
    if (out.verification.signaturePresent && out.verification.signatureInvalid) {
        out.error = trCase("Bundle cryptographic signature verification failed.");
        out.warnings = warnings;
        setErr(error, out.error);
        return out;
    }
    if (options.requireSignature && !out.verification.signaturePresent) {
        out.error = trCase("Bundle signature is required but absent.");
        out.warnings = warnings;
        setErr(error, out.error);
        return out;
    }
    if (options.requireTrustedSigner && !out.verification.signerTrusted) {
        out.error = trCase("Bundle signer is not explicitly trusted by the supplied trust anchors.");
        out.warnings = warnings;
        setErr(error, out.error);
        return out;
    }
    out.warnings = warnings;
    out.limitations = QJsonArray{
        QStringLiteral("Integrity verified means manifest section digests match the serialized bundle; it does not prove factual correctness or source authenticity."),
        QStringLiteral("Signature valid means possession of the signing key for the manifest bytes; signer trust requires an explicitly supplied trusted public-key digest."),
        QStringLiteral("Physical/virtual observation domains remain explicit inside bundle sections and are never conflated by verification."),
    };
    out.ok = true;
    out.error.clear();
    if (error)
        error->clear();
    return out;
}

bool importCaseBundle(CorpusIndex &corpus, const QByteArray &bundleBytes, const CaseBundleVerificationOptions &options,
                      QJsonObject *importedOut, QString *error)
{
    CaseBundleVerification verification = verifyCaseBundleBytes(bundleBytes, options, error);
    if (!verification.ok || !verification.verification.integrityVerified) {
        if (error && error->isEmpty())
            *error = trCase("Cannot import an unverified case bundle.");
        return false;
    }
    const QJsonDocument jd = QJsonDocument::fromJson(bundleBytes);
    if (!jd.isObject()) {
        setErr(error, trCase("Case bundle is not a JSON object."));
        return false;
    }
    return corpus.importCaseBundleTransaction(jd.object(), caseBundleVerificationToJson(verification), verification.bundleSha256, importedOut, error);
}

bool CorpusIndex::importCaseBundleTransaction(const QJsonObject &bundle, const QJsonObject &verification, const QString &bundleSha256,
                                              QJsonObject *importedOut, QString *error)
{
    if (!open_) {
        setErr(error, trCase("Corpus is not open."));
        return false;
    }
    if (!bundle.value(QStringLiteral("metadataOnly")).toBool(false) || bundle.value(QStringLiteral("containsFirmwareBytes")).toBool(true) || hasForbiddenSecretKey(bundle)) {
        setErr(error, trCase("Refusing to import a non-metadata-only or secret-bearing case bundle."));
        return false;
    }
    if (!isHexSha(bundleSha256)) {
        setErr(error, trCase("Case bundle digest is missing or invalid."));
        return false;
    }
    const QJsonObject caseObj = bundle.value(QStringLiteral("case")).toObject();
    const QString caseId = caseObj.value(QStringLiteral("id")).toString();
    const QString title = caseObj.value(QStringLiteral("title")).toString();
    const QString description = caseObj.value(QStringLiteral("description")).toString();
    const QString status = caseObj.value(QStringLiteral("status")).toString();
    static const QSet<QString> caseStatuses = {QStringLiteral("open"), QStringLiteral("active"), QStringLiteral("on_hold"),
                                               QStringLiteral("resolved"), QStringLiteral("closed"), QStringLiteral("archived")};
    if (!isToken(caseId, 128) || title.trimmed().isEmpty() || title.size() > 256 || !caseStatuses.contains(status)) {
        setErr(error, trCase("Case bundle contains an invalid case record."));
        return false;
    }
    if (investigationCase(caseId, nullptr).has_value()) {
        setErr(error, trCase("Case bundle target case id already exists in this corpus."));
        return false;
    }
    const QJsonArray evidenceArr = bundle.value(QStringLiteral("evidence")).toArray();
    const QJsonArray hypothesesArr = bundle.value(QStringLiteral("hypotheses")).toArray();
    const QJsonArray findingsArr = bundle.value(QStringLiteral("findings")).toArray();
    const QJsonArray linksArr = bundle.value(QStringLiteral("evidenceLinks")).toArray();
    const QJsonArray observationsArr = bundle.value(QStringLiteral("observations")).toArray();
    if (evidenceArr.size() > 1024 || hypothesesArr.size() > 512 || findingsArr.size() > 512 || linksArr.size() > 2048 || observationsArr.size() > 64) {
        setErr(error, trCase("Case bundle collection size exceeds import limits."));
        return false;
    }
    // Pre-validate observation documents before starting the transaction.
    QVector<ExchangeDocument> obsDocs;
    for (const QJsonValue &ov : observationsArr) {
        const QJsonObject o = ov.toObject();
        ExchangeDocument doc;
        const QJsonValue canonicalValue = o.value(QStringLiteral("documentCanonical"));
        if (canonicalValue.isString()) {
            const QByteArray canonicalBytes = canonicalValue.toString().toUtf8();
            doc = parseExchangeDocument(canonicalBytes);
            if (doc.ok && doc.canonicalExchangeBytes != canonicalBytes) {
                setErr(error, trCase("Case bundle observation document does not match its canonical representation."));
                return false;
            }
            if (doc.ok && o.value(QStringLiteral("document")).isObject()) {
                QString canonErr;
                const QByteArray objectCanonical = canonicalExchangeJson(QJsonDocument(o.value(QStringLiteral("document")).toObject()).toJson(QJsonDocument::Compact), &canonErr);
                if (!canonErr.isEmpty() || objectCanonical != doc.canonicalExchangeBytes) {
                    setErr(error, trCase("Case bundle observation document does not match its canonical representation."));
                    return false;
                }
            }
        } else if (o.contains(QStringLiteral("documentCanonical"))) {
            setErr(error, trCase("Case bundle observation document is not an object."));
            return false;
        } else if (o.value(QStringLiteral("document")).isObject()) {
            doc = parseExchangeObject(o.value(QStringLiteral("document")).toObject());
        } else {
            continue;
        }
        if (!doc.ok) {
            setErr(error, trCase("Case bundle observation document failed validation: %1").arg(doc.error.left(200)));
            return false;
        }
        obsDocs.append(doc);
    }
    if (!db_.transaction()) {
        setErr(error, trCase("Cannot start case bundle import transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    const auto fail = [&](const QString &message) {
        db_.rollback();
        setErr(error, message);
        return false;
    };
    const auto existsStmt = [&](const QString &sql, const QVariant &bind) {
        QSqlQuery q(db_);
        q.prepare(sql);
        q.addBindValue(bind);
        return q.exec() && q.next();
    };
    int importedObservations = 0;
    for (const ExchangeDocument &doc : obsDocs) {
        const QString digest = doc.canonicalSha256;
        if (!isHexSha(digest))
            return fail(trCase("Observation document digest is invalid."));
        if (existsStmt(QStringLiteral("SELECT 1 FROM hardware_observations WHERE sha256 = ?"), digest))
            continue;
        if (!doc.priorQtCanonicalSha256.isEmpty() && doc.priorQtCanonicalSha256 != digest &&
            existsStmt(QStringLiteral("SELECT 1 FROM hardware_observations WHERE sha256 = ?"), doc.priorQtCanonicalSha256))
            continue;
        QString manufacturer, productName, boardProduct, firmwareSha, observedAt;
        if (doc.documentType == QStringLiteral("platform_inventory")) {
            manufacturer = doc.payload.value(QStringLiteral("identity")).toObject().value(QStringLiteral("manufacturer")).toString();
            productName = doc.payload.value(QStringLiteral("identity")).toObject().value(QStringLiteral("productName")).toString();
            boardProduct = doc.payload.value(QStringLiteral("identity")).toObject().value(QStringLiteral("boardProduct")).toString();
            observedAt = doc.payload.value(QStringLiteral("observedAt")).toString();
        }
        if (doc.documentType == QStringLiteral("firmware_identity") || doc.documentType == QStringLiteral("incident_summary"))
            firmwareSha = doc.payload.value(QStringLiteral("firmwareSha256")).toString();
        if (observedAt.isEmpty() || !validTimestamp(observedAt))
            observedAt = doc.createdAt;
        const QByteArray canon = doc.canonicalExchangeBytes;
        if (canon.isEmpty())
            return fail(trCase("Cannot canonicalize observation document."));
        QSqlQuery oq(db_);
        oq.prepare(QStringLiteral("INSERT INTO hardware_observations(sha256, document_id, document_type, observation_domain, schema_name, synthetic, source_id, "
                                  "manufacturer, product_name, board_product, firmware_sha, observed_at, imported_at, document_json, metadata_json) "
                                  "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
        oq.addBindValue(digest);
        oq.addBindValue(nonNull(doc.documentId, 128));
        oq.addBindValue(nonNull(doc.documentType, 64));
        oq.addBindValue(nonNull(doc.observationDomain, 96));
        oq.addBindValue(nonNull(doc.schema, 128));
        oq.addBindValue(doc.synthetic ? 1 : 0);
        oq.addBindValue(nonNull(doc.provenance.sourceId, 160));
        oq.addBindValue(nonNull(manufacturer, 256));
        oq.addBindValue(nonNull(productName, 256));
        oq.addBindValue(nonNull(boardProduct, 256));
        oq.addBindValue(nonNull(isHexSha(firmwareSha) ? firmwareSha : QStringLiteral(""), 64));
        oq.addBindValue(nonNull(observedAt, 64));
        oq.addBindValue(nowUtc());
        oq.addBindValue(QString::fromUtf8(canon));
        oq.addBindValue(compactJson(QJsonObject{{QStringLiteral("importedFromVerifiedCaseBundle"), true}, {QStringLiteral("synthetic"), doc.synthetic}}));
        if (!oq.exec())
            return fail(trCase("Cannot import observation from case bundle: %1").arg(oq.lastError().text()));
        ++importedObservations;
    }
    QSqlQuery cq(db_);
    cq.prepare(QStringLiteral("INSERT INTO investigation_cases(id, title, description, status, created_at, modified_at, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?)"));
    cq.addBindValue(caseId);
    cq.addBindValue(nonNull(title, 256));
    cq.addBindValue(nonNull(description, 16384));
    cq.addBindValue(status);
    cq.addBindValue(nonNull(caseObj.value(QStringLiteral("createdAt")).toString(), 64));
    cq.addBindValue(nonNull(caseObj.value(QStringLiteral("modifiedAt")).toString(), 64));
    cq.addBindValue(compactJson(caseObj.value(QStringLiteral("metadata")).toObject()));
    if (!cq.exec())
        return fail(trCase("Cannot insert imported investigation case: %1").arg(cq.lastError().text()));
    QSet<QString> evidenceIds, hypothesisIds, findingIds;
    int importedEvidence = 0, importedHypotheses = 0, importedFindings = 0, importedLinks = 0;
    for (const QJsonValue &ev : evidenceArr) {
        const QJsonObject e = ev.toObject();
        const QString id = e.value(QStringLiteral("id")).toString();
        if (!isToken(id, 128) || !isToken(e.value(QStringLiteral("caseId")).toString(), 128) || e.value(QStringLiteral("caseId")).toString() != caseId)
            return fail(trCase("Case bundle contains invalid evidence identity/case reference."));
        if (evidenceIds.contains(id))
            return fail(trCase("Case bundle contains duplicate evidence id."));
        evidenceIds.insert(id);
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO case_evidence(id, case_id, kind, domain, title, description, sha256, source_ref, availability, metadata_json, created_at) "
                                 "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
        q.addBindValue(id);
        q.addBindValue(caseId);
        q.addBindValue(nonNull(e.value(QStringLiteral("kind")).toString(), 64));
        q.addBindValue(nonNull(e.value(QStringLiteral("observationDomain")).toString(), 96));
        q.addBindValue(nonNull(e.value(QStringLiteral("title")).toString(), 256));
        q.addBindValue(nonNull(e.value(QStringLiteral("description")).toString(), 8192));
        q.addBindValue(nonNull(e.value(QStringLiteral("sha256")).toString(), 64));
        q.addBindValue(nonNull(e.value(QStringLiteral("sourceRef")).toString(), 256));
        q.addBindValue(nonNull(e.value(QStringLiteral("availability")).toString(), 32));
        q.addBindValue(compactJson(e.value(QStringLiteral("metadata")).toObject()));
        q.addBindValue(nonNull(e.value(QStringLiteral("createdAt")).toString(), 64));
        if (!q.exec())
            return fail(trCase("Cannot import case evidence: %1").arg(q.lastError().text()));
        ++importedEvidence;
    }
    for (const QJsonValue &hv : hypothesesArr) {
        const QJsonObject h = hv.toObject();
        const QString id = h.value(QStringLiteral("id")).toString();
        if (!isToken(id, 128) || h.value(QStringLiteral("caseId")).toString() != caseId || hypothesisIds.contains(id))
            return fail(trCase("Case bundle contains invalid or duplicate hypothesis."));
        hypothesisIds.insert(id);
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO case_hypotheses(id, case_id, title, statement, status, created_at, updated_at, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?)"));
        q.addBindValue(id);
        q.addBindValue(caseId);
        q.addBindValue(nonNull(h.value(QStringLiteral("title")).toString(), 256));
        q.addBindValue(nonNull(h.value(QStringLiteral("statement")).toString(), 8192));
        q.addBindValue(nonNull(h.value(QStringLiteral("status")).toString(), 32));
        q.addBindValue(nonNull(h.value(QStringLiteral("createdAt")).toString(), 64));
        q.addBindValue(nonNull(h.value(QStringLiteral("updatedAt")).toString(), 64));
        q.addBindValue(compactJson(h.value(QStringLiteral("metadata")).toObject()));
        if (!q.exec())
            return fail(trCase("Cannot import hypothesis: %1").arg(q.lastError().text()));
        ++importedHypotheses;
    }
    for (const QJsonValue &fv : findingsArr) {
        const QJsonObject f = fv.toObject();
        const QString id = f.value(QStringLiteral("id")).toString();
        const QString hid = f.value(QStringLiteral("hypothesisId")).toString();
        if (!isToken(id, 128) || f.value(QStringLiteral("caseId")).toString() != caseId || findingIds.contains(id) || (!hid.isEmpty() && !hypothesisIds.contains(hid)))
            return fail(trCase("Case bundle contains invalid finding or hypothesis reference."));
        findingIds.insert(id);
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO case_findings(id, case_id, hypothesis_id, title, statement, classification, created_at, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?)"));
        q.addBindValue(id);
        q.addBindValue(caseId);
        q.addBindValue(hid);
        q.addBindValue(nonNull(f.value(QStringLiteral("title")).toString(), 256));
        q.addBindValue(nonNull(f.value(QStringLiteral("statement")).toString(), 8192));
        q.addBindValue(nonNull(f.value(QStringLiteral("classification")).toString(), 64));
        q.addBindValue(nonNull(f.value(QStringLiteral("createdAt")).toString(), 64));
        q.addBindValue(compactJson(f.value(QStringLiteral("metadata")).toObject()));
        if (!q.exec())
            return fail(trCase("Cannot import finding: %1").arg(q.lastError().text()));
        ++importedFindings;
    }
    for (const QJsonValue &lv : linksArr) {
        const QJsonObject l = lv.toObject();
        const QString kind = l.value(QStringLiteral("subjectKind")).toString();
        const QString subjectId = l.value(QStringLiteral("subjectId")).toString();
        const QString evidenceId = l.value(QStringLiteral("evidenceId")).toString();
        const QString relation = l.value(QStringLiteral("relation")).toString();
        static const QSet<QString> relations = {QStringLiteral("supporting"), QStringLiteral("contradicting"), QStringLiteral("contextual")};
        const bool subjectOk = (kind == QStringLiteral("hypothesis") && hypothesisIds.contains(subjectId)) || (kind == QStringLiteral("finding") && findingIds.contains(subjectId));
        if (!subjectOk || !evidenceIds.contains(evidenceId) || !relations.contains(relation))
            return fail(trCase("Case bundle contains a broken or invalid evidence link."));
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO case_evidence_links(subject_kind, subject_id, evidence_id, relation, note, created_at) VALUES(?, ?, ?, ?, ?, ?) "
                                 "ON CONFLICT(subject_kind, subject_id, evidence_id, relation) DO UPDATE SET note = excluded.note"));
        q.addBindValue(kind);
        q.addBindValue(subjectId);
        q.addBindValue(evidenceId);
        q.addBindValue(relation);
        q.addBindValue(nonNull(l.value(QStringLiteral("note")).toString(), 2048));
        q.addBindValue(nonNull(l.value(QStringLiteral("createdAt")).toString(), 64));
        if (!q.exec())
            return fail(trCase("Cannot import case evidence link: %1").arg(q.lastError().text()));
        ++importedLinks;
    }
    const QJsonObject ver = verification.value(QStringLiteral("verification")).toObject();
    QSqlQuery vq(db_);
    vq.prepare(QStringLiteral("INSERT OR REPLACE INTO bundle_verifications(id, case_id, bundle_sha256, schema_name, integrity_status, signature_status, "
                              "signer_status, verified_at, verification_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    vq.addBindValue(nonNull(QStringLiteral("verify-") + bundleSha256, 16));
    vq.addBindValue(caseId);
    vq.addBindValue(bundleSha256);
    vq.addBindValue(nonNull(verification.value(QStringLiteral("bundleSchema")).toString(), 128));
    vq.addBindValue(nonNull(ver.value(QStringLiteral("integrityStatus")).toString(), 32));
    vq.addBindValue(nonNull(ver.value(QStringLiteral("signatureStatus")).toString(), 32));
    vq.addBindValue(nonNull(ver.value(QStringLiteral("signerStatus")).toString(), 32));
    vq.addBindValue(nowUtc());
    vq.addBindValue(compactJson(verification));
    if (!vq.exec())
        return fail(trCase("Cannot store imported bundle verification record: %1").arg(vq.lastError().text()));
    if (!db_.commit()) {
        const QString msg = db_.lastError().text();
        db_.rollback();
        setErr(error, msg);
        return false;
    }
    if (importedOut) {
        *importedOut = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.case-bundle-import.v1")},
                                   {QStringLiteral("ok"), true},
                                   {QStringLiteral("caseId"), caseId},
                                   {QStringLiteral("evidenceImported"), importedEvidence},
                                   {QStringLiteral("hypothesesImported"), importedHypotheses},
                                   {QStringLiteral("findingsImported"), importedFindings},
                                   {QStringLiteral("linksImported"), importedLinks},
                                   {QStringLiteral("observationsImported"), importedObservations},
                                   {QStringLiteral("bundleVerificationRecorded"), true},
                                   {QStringLiteral("bundleSha256"), bundleSha256}};
    }
    setErr(error, QString());
    return true;
}

} // namespace fs
