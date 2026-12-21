#include "intelligence/FirmwareForensics.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTimeZone>

#include <algorithm>

namespace fs {
namespace {

QString trFore(const char *text)
{
    return QCoreApplication::translate("FirmwareForensics", text);
}

QStringList jsonStringList(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 2048)
            break;
        if (item.isString())
            out.append(item.toString());
    }
    return out;
}

QJsonArray stringListJson(const QStringList &list)
{
    QJsonArray arr;
    for (const QString &s : list)
        arr.append(s);
    return arr;
}

QString isoWithZ(const QDateTime &dt);

QString reportTimestamp(const ForensicReportOptions &options)
{
    if (!options.timestamp.trimmed().isEmpty())
        return options.timestamp.trimmed().left(80);
    const QString epochEnv = qEnvironmentVariable("SOURCE_DATE_EPOCH");
    if (!epochEnv.isEmpty()) {
        bool ok = false;
        const qint64 epoch = epochEnv.toLongLong(&ok);
        if (ok && epoch > 0)
            return isoWithZ(QDateTime::fromSecsSinceEpoch(epoch, QTimeZone::utc()));
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString htmlEsc(const QString &text)
{
    QString out;
    out.reserve(text.size() + 32);
    for (const QChar c : text) {
        switch (c.unicode()) {
        case '&': out += QStringLiteral("&amp;"); break;
        case '<': out += QStringLiteral("&lt;"); break;
        case '>': out += QStringLiteral("&gt;"); break;
        case '"': out += QStringLiteral("&quot;"); break;
        case '\'': out += QStringLiteral("&#39;"); break;
        default:
            if (c.unicode() < 0x20 && c != '\n' && c != '\t' && c != '\r')
                out += QLatin1Char(' ');
            else
                out += c;
        }
    }
    return out;
}

QString htmlText(const QString &text)
{
    return htmlEsc(text).replace(QLatin1Char('\n'), QStringLiteral("<br>"));
}

QString htmlList(const QStringList &items)
{
    if (items.isEmpty())
        return QString();
    QString out = QStringLiteral("<ul>");
    for (const QString &item : items)
        out += QStringLiteral("<li>") + htmlText(item) + QStringLiteral("</li>");
    out += QStringLiteral("</ul>");
    return out;
}

QString isoWithZ(const QDateTime &dt)
{
    if (!dt.isValid())
        return {};
    QString s = dt.toUTC().toString(Qt::ISODate);
    if (s.endsWith(QStringLiteral("+00:00")))
        s.chop(6);
    if (!s.endsWith(QLatin1Char('Z')))
        s += QLatin1Char('Z');
    return s;
}

QString isoFromEpoch(uint64_t seconds)
{
    if (seconds == 0 || seconds > 253402300799ULL)
        return {};
    return isoWithZ(QDateTime::fromSecsSinceEpoch(static_cast<qint64>(seconds), QTimeZone::utc()));
}

QString parseX509TimestampToIso(const QString &raw)
{
    const QString s = raw.trimmed().toUpper();
    if (s.size() == 13 && s.endsWith(QLatin1Char('Z'))) {
        bool ok = false;
        const int yy = s.left(2).toInt(&ok);
        if (!ok)
            return {};
        const int year = yy >= 50 ? 1900 + yy : 2000 + yy;
        const QDate date(year, s.mid(2, 2).toInt(), s.mid(4, 2).toInt());
        const QTime time(s.mid(6, 2).toInt(), s.mid(8, 2).toInt(), s.mid(10, 2).toInt());
        if (!date.isValid() || !time.isValid())
            return {};
        return isoWithZ(QDateTime(date, time, QTimeZone::utc()));
    }
    if (s.size() == 15 && s.endsWith(QLatin1Char('Z'))) {
        const QDate date(s.left(4).toInt(), s.mid(4, 2).toInt(), s.mid(6, 2).toInt());
        const QTime time(s.mid(8, 2).toInt(), s.mid(10, 2).toInt(), s.mid(12, 2).toInt());
        if (!date.isValid() || !time.isValid())
            return {};
        return isoWithZ(QDateTime(date, time, QTimeZone::utc()));
    }
    const QDateTime iso = QDateTime::fromString(raw.trimmed(), Qt::ISODate);
    if (iso.isValid())
        return isoWithZ(iso);
    return {};
}

QString timelineEventId(const QString &source, const QString &timestamp, const QString &targetId, const QString &text)
{
    const QByteArray material = QStringLiteral("fs-timeline|%1|%2|%3|%4").arg(source, timestamp, targetId, text).toUtf8();
    return QStringLiteral("tl-") + QString::fromLatin1(QCryptographicHash::hash(material, QCryptographicHash::Sha256).toHex()).left(20);
}

QJsonObject sanitizedGhidraRunForReport(const ForensicGhidraRun &run)
{
    QJsonObject o = run.toJson();
    // Host workspace paths, local project directories, wall-clock creation time and duration are
    // volatile execution metadata; keep analytical tool provenance and hashes only.
    for (const QString &key : {QStringLiteral("projectDir"), QStringLiteral("projectName"), QStringLiteral("createdAt"),
                               QStringLiteral("durationMs")})
        o.remove(key);
    return o;
}

QString renderJsonRows(const QString &title, const QJsonArray &items, int maxRows, const QStringList &fields)
{
    if (items.isEmpty())
        return QString();
    QString h = QStringLiteral("<h3>") + htmlText(title) + QStringLiteral("</h3><table><tr>");
    for (const QString &f : fields)
        h += QStringLiteral("<th>") + htmlText(f) + QStringLiteral("</th>");
    h += QStringLiteral("</tr>");
    const int limit = std::min<int>(static_cast<int>(items.size()), std::max(1, maxRows));
    for (int i = 0; i < limit; ++i) {
        const QJsonObject row = items.at(i).toObject();
        h += QStringLiteral("<tr>");
        for (const QString &f : fields)
            h += QStringLiteral("<td>") + htmlText(row.value(f).toVariant().toString().left(500)) + QStringLiteral("</td>");
        h += QStringLiteral("</tr>");
    }
    h += QStringLiteral("</table>");
    if (items.size() > limit)
        h += QStringLiteral("<p>%1 additional row(s) omitted from HTML view.</p>").arg(items.size() - limit);
    return h;
}

} // namespace

QJsonObject ForensicEvidenceIdentity::toJson() const
{
    return QJsonObject{{QStringLiteral("cacheKey"), cacheKey},
                       {QStringLiteral("sha256"), sha256},
                       {QStringLiteral("snapshotDigest"), snapshotDigest},
                       {QStringLiteral("label"), label},
                       {QStringLiteral("role"), role},
                       {QStringLiteral("sourceFilename"), sourceFilename},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("addedAt"), addedAt},
                       {QStringLiteral("metadata"), metadata}};
}

ForensicEvidenceIdentity ForensicEvidenceIdentity::fromJson(const QJsonObject &o)
{
    ForensicEvidenceIdentity e;
    e.cacheKey = o.value(QStringLiteral("cacheKey")).toString();
    e.sha256 = o.value(QStringLiteral("sha256")).toString();
    e.snapshotDigest = o.value(QStringLiteral("snapshotDigest")).toString();
    e.label = o.value(QStringLiteral("label")).toString();
    e.role = o.value(QStringLiteral("role")).toString();
    e.sourceFilename = o.value(QStringLiteral("sourceFilename")).toString();
    e.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    e.addedAt = o.value(QStringLiteral("addedAt")).toString();
    e.metadata = o.value(QStringLiteral("metadata")).toObject();
    return e;
}

QJsonObject ForensicInvestigation::toJson() const
{
    QJsonArray ev;
    for (const ForensicEvidenceIdentity &e : evidence)
        ev.append(e.toJson());
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("title"), title},
                       {QStringLiteral("description"), description},
                       {QStringLiteral("createdAt"), createdAt},
                       {QStringLiteral("updatedAt"), updatedAt},
                       {QStringLiteral("metadata"), metadata},
                       {QStringLiteral("evidence"), ev}};
}

ForensicInvestigation ForensicInvestigation::fromJson(const QJsonObject &o)
{
    ForensicInvestigation inv;
    inv.id = o.value(QStringLiteral("id")).toString();
    inv.title = o.value(QStringLiteral("title")).toString();
    inv.description = o.value(QStringLiteral("description")).toString();
    inv.createdAt = o.value(QStringLiteral("createdAt")).toString();
    inv.updatedAt = o.value(QStringLiteral("updatedAt")).toString();
    inv.metadata = o.value(QStringLiteral("metadata")).toObject();
    for (const QJsonValue &v : o.value(QStringLiteral("evidence")).toArray())
        inv.evidence.append(ForensicEvidenceIdentity::fromJson(v.toObject()));
    return inv;
}

QJsonObject ForensicAnnotation::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("investigationId"), investigationId},
                       {QStringLiteral("targetType"), targetType},
                       {QStringLiteral("targetId"), targetId},
                       {QStringLiteral("targetPath"), targetPath},
                       {QStringLiteral("author"), author},
                       {QStringLiteral("classification"), classification},
                       {QStringLiteral("text"), text},
                       {QStringLiteral("tags"), stringListJson(tags)},
                       {QStringLiteral("eventTimestamp"), eventTimestamp},
                       {QStringLiteral("createdAt"), createdAt},
                       {QStringLiteral("updatedAt"), updatedAt},
                       {QStringLiteral("metadata"), metadata}};
}

ForensicAnnotation ForensicAnnotation::fromJson(const QJsonObject &o)
{
    ForensicAnnotation a;
    a.id = o.value(QStringLiteral("id")).toString();
    a.investigationId = o.value(QStringLiteral("investigationId")).toString();
    a.targetType = o.value(QStringLiteral("targetType")).toString();
    a.targetId = o.value(QStringLiteral("targetId")).toString();
    a.targetPath = o.value(QStringLiteral("targetPath")).toString();
    a.author = o.value(QStringLiteral("author")).toString();
    a.classification = o.value(QStringLiteral("classification")).toString();
    if (a.classification.isEmpty())
        a.classification = QStringLiteral("note");
    a.text = o.value(QStringLiteral("text")).toString();
    a.tags = jsonStringList(o.value(QStringLiteral("tags")));
    a.eventTimestamp = o.value(QStringLiteral("eventTimestamp")).toString();
    a.createdAt = o.value(QStringLiteral("createdAt")).toString();
    a.updatedAt = o.value(QStringLiteral("updatedAt")).toString();
    a.metadata = o.value(QStringLiteral("metadata")).toObject();
    return a;
}

QJsonObject ForensicGhidraRun::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("analysisKey"), analysisKey},
                       {QStringLiteral("snapshotDigest"), snapshotDigest},
                       {QStringLiteral("imageSha256"), imageSha256},
                       {QStringLiteral("moduleId"), moduleId},
                       {QStringLiteral("modulePath"), modulePath},
                       {QStringLiteral("moduleGuid"), moduleGuid},
                       {QStringLiteral("payloadSha256"), payloadSha256},
                       {QStringLiteral("architecture"), architecture},
                       {QStringLiteral("format"), format},
                       {QStringLiteral("ghidraVersion"), ghidraVersion},
                       {QStringLiteral("javaVersion"), javaVersion},
                       {QStringLiteral("languageId"), languageId},
                       {QStringLiteral("compilerSpec"), compilerSpec},
                       {QStringLiteral("state"), state},
                       {QStringLiteral("error"), error},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("projectName"), projectName},
                       {QStringLiteral("projectDir"), projectDir},
                       {QStringLiteral("durationMs"), static_cast<double>(durationMs)},
                       {QStringLiteral("sourceHashVerified"), sourceHashVerified},
                       {QStringLiteral("architectureMatch"), architectureMatch},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("cacheHit"), cacheHit},
                       {QStringLiteral("warnings"), stringListJson(warnings)},
                       {QStringLiteral("errors"), stringListJson(errors)},
                       {QStringLiteral("limitations"), stringListJson(limitations)},
                       {QStringLiteral("resultJson"), resultJson},
                       {QStringLiteral("createdAt"), createdAt}};
}

ForensicGhidraRun ForensicGhidraRun::fromJson(const QJsonObject &o)
{
    ForensicGhidraRun r;
    r.id = o.value(QStringLiteral("id")).toString();
    r.analysisKey = o.value(QStringLiteral("analysisKey")).toString();
    r.snapshotDigest = o.value(QStringLiteral("snapshotDigest")).toString();
    r.imageSha256 = o.value(QStringLiteral("imageSha256")).toString();
    r.moduleId = o.value(QStringLiteral("moduleId")).toString();
    r.modulePath = o.value(QStringLiteral("modulePath")).toString();
    r.moduleGuid = o.value(QStringLiteral("moduleGuid")).toString();
    r.payloadSha256 = o.value(QStringLiteral("payloadSha256")).toString();
    r.architecture = o.value(QStringLiteral("architecture")).toString();
    r.format = o.value(QStringLiteral("format")).toString();
    r.ghidraVersion = o.value(QStringLiteral("ghidraVersion")).toString();
    r.javaVersion = o.value(QStringLiteral("javaVersion")).toString();
    r.languageId = o.value(QStringLiteral("languageId")).toString();
    r.compilerSpec = o.value(QStringLiteral("compilerSpec")).toString();
    r.state = o.value(QStringLiteral("state")).toString();
    r.error = o.value(QStringLiteral("error")).toString();
    r.provenance = o.value(QStringLiteral("provenance")).toString();
    r.projectName = o.value(QStringLiteral("projectName")).toString();
    r.projectDir = o.value(QStringLiteral("projectDir")).toString();
    r.durationMs = static_cast<qint64>(std::max(0.0, o.value(QStringLiteral("durationMs")).toDouble()));
    r.sourceHashVerified = o.value(QStringLiteral("sourceHashVerified")).toBool();
    r.architectureMatch = o.value(QStringLiteral("architectureMatch")).toBool(true);
    r.truncated = o.value(QStringLiteral("truncated")).toBool();
    r.cacheHit = o.value(QStringLiteral("cacheHit")).toBool();
    r.warnings = jsonStringList(o.value(QStringLiteral("warnings")));
    r.errors = jsonStringList(o.value(QStringLiteral("errors")));
    r.limitations = jsonStringList(o.value(QStringLiteral("limitations")));
    r.resultJson = o.value(QStringLiteral("resultJson")).toObject();
    r.createdAt = o.value(QStringLiteral("createdAt")).toString();
    return r;
}

QJsonObject ForensicTimelineEvent::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("timestamp"), timestamp},
                       {QStringLiteral("timestampSource"), timestampSource},
                       {QStringLiteral("origin"), origin},
                       {QStringLiteral("targetType"), targetType},
                       {QStringLiteral("targetId"), targetId},
                       {QStringLiteral("targetPath"), targetPath},
                       {QStringLiteral("description"), description},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("limitation"), limitation},
                       {QStringLiteral("metadata"), metadata}};
}

ForensicTimelineEvent ForensicTimelineEvent::fromJson(const QJsonObject &o)
{
    ForensicTimelineEvent e;
    e.id = o.value(QStringLiteral("id")).toString();
    e.timestamp = o.value(QStringLiteral("timestamp")).toString();
    e.timestampSource = o.value(QStringLiteral("timestampSource")).toString();
    e.origin = o.value(QStringLiteral("origin")).toString();
    e.targetType = o.value(QStringLiteral("targetType")).toString();
    e.targetId = o.value(QStringLiteral("targetId")).toString();
    e.targetPath = o.value(QStringLiteral("targetPath")).toString();
    e.description = o.value(QStringLiteral("description")).toString();
    e.confidence = o.value(QStringLiteral("confidence")).toString();
    e.provenance = o.value(QStringLiteral("provenance")).toString();
    e.limitation = o.value(QStringLiteral("limitation")).toString();
    e.metadata = o.value(QStringLiteral("metadata")).toObject();
    return e;
}

QJsonObject ForensicTimelineResult::toJson() const
{
    QJsonArray meta, analyst;
    for (const ForensicTimelineEvent &e : metadataEvents)
        meta.append(e.toJson());
    for (const ForensicTimelineEvent &e : analystEvents)
        analyst.append(e.toJson());
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("metadataEvents"), meta},
                       {QStringLiteral("analystEvents"), analyst},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("warnings"), stringListJson(warnings)},
                       {QStringLiteral("limitations"), stringListJson(limitations)}};
}

QStringList forensicTimelineTimestampSources()
{
    return {QStringLiteral("filesystem_mtime_metadata"), QStringLiteral("pe_coff_timestamp"),
            QStringLiteral("certificate_not_before"), QStringLiteral("certificate_not_after"),
            QStringLiteral("analyst_supplied")};
}

ForensicTimelineResult buildForensicTimeline(const FirmwareAnalysisSnapshot &snapshot,
                                             const QVector<ForensicAnnotation> &annotations,
                                             const ForensicTimelineOptions &options, const CancellationToken &token)
{
    ForensicTimelineResult out;
    out.limitations << trFore("Timeline events are derived only from parsed metadata values or explicit analyst-supplied dates; no timestamps are invented and absent metadata produces no events.");
    out.limitations << trFore("Embedded filesystem timestamps are mutable metadata and do not establish firmware release chronology, provenance or authenticity.");
    out.limitations << trFore("PE COFF TimeDateStamp values are build-tool metadata that may be zero, deterministic or producer-defined; they are not trusted release dates.");
    out.limitations << trFore("Certificate validity periods are parsed structural X.509 metadata; certificate presence or validity dates do not establish signature validity, trust, authenticity or firmware release dates.");
    out.limitations << trFore("Analyst-supplied dates remain mutable interpretations and are reported separately from immutable scan metadata.");
    const int maxEvents = std::clamp(options.maxEvents <= 0 ? 512 : options.maxEvents, 1, 4096);
    auto add = [&](QVector<ForensicTimelineEvent> &dest, ForensicTimelineEvent ev) {
        if (dest.size() >= maxEvents) {
            out.truncated = true;
            return;
        }
        dest.append(std::move(ev));
    };
    try {
        token.throwIfCancelled();
        for (const FirmwareArtifactNode &a : snapshot.artifacts) {
            token.throwIfCancelled();
            if (a.mtime == 0 || a.path.isEmpty() || a.path == QStringLiteral("/"))
                continue;
            const QString iso = isoFromEpoch(a.mtime);
            if (iso.isEmpty()) {
                if (out.warnings.size() < 64)
                    out.warnings.append(trFore("Artifact '%1' has an out-of-range filesystem mtime value and was not added to the timeline.").arg(a.path.left(160)));
                continue;
            }
            ForensicTimelineEvent ev;
            ev.timestamp = iso;
            ev.timestampSource = QStringLiteral("filesystem_mtime_metadata");
            ev.origin = QStringLiteral("immutable_scan_metadata");
            ev.targetType = QStringLiteral("artifact");
            ev.targetId = a.path.left(512);
            ev.targetPath = a.path.left(512);
            ev.description = trFore("Embedded filesystem/node metadata mtime for '%1' (mode %2; size %3 bytes).").arg(a.path.left(200), modeOctal(a.mode)).arg(a.size);
            ev.confidence = QStringLiteral("declared_metadata");
            ev.provenance = a.provenance.left(400);
            ev.limitation = trFore("Mutable filesystem metadata parsed from the image; not proof of firmware release chronology or authenticity.");
            ev.metadata = QJsonObject{{QStringLiteral("nodeIndex"), a.index}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("kind"), a.kind}};
            ev.id = timelineEventId(ev.timestampSource, ev.timestamp, ev.targetId, ev.description);
            add(out.metadataEvents, std::move(ev));
        }
        for (const FirmwareBinaryRecord &b : snapshot.binaries) {
            token.throwIfCancelled();
            if (b.peTimestamp == 0 || b.path.isEmpty())
                continue;
            const QString iso = isoFromEpoch(b.peTimestamp);
            if (iso.isEmpty()) {
                if (out.warnings.size() < 64)
                    out.warnings.append(trFore("Binary '%1' has an invalid PE COFF timestamp and was not added to the timeline.").arg(b.path.left(160)));
                continue;
            }
            ForensicTimelineEvent ev;
            ev.timestamp = iso;
            ev.timestampSource = QStringLiteral("pe_coff_timestamp");
            ev.origin = QStringLiteral("immutable_scan_metadata");
            ev.targetType = QStringLiteral("executable");
            ev.targetId = b.path.left(512);
            ev.targetPath = b.path.left(512);
            ev.description = trFore("PE COFF TimeDateStamp metadata for executable '%1' (%2, %3).").arg(b.path.left(200), b.format.left(40), b.architecture.left(40));
            ev.confidence = QStringLiteral("declared_metadata");
            ev.provenance = b.provenance.left(400);
            ev.limitation = trFore("Build-tool timestamp metadata; may be zero/deterministic/arbitrary and is not a trusted release date.");
            ev.metadata = QJsonObject{{QStringLiteral("sha256"), b.sha256}, {QStringLiteral("format"), b.formatKey}, {QStringLiteral("nodeIndex"), b.nodeIndex}};
            ev.id = timelineEventId(ev.timestampSource, ev.timestamp, ev.targetId, ev.description);
            add(out.metadataEvents, std::move(ev));
        }
        for (const FirmwareCertificateRecord &c : snapshot.certificates) {
            token.throwIfCancelled();
            auto addCert = [&](const QString &raw, const QString &source) {
                const QString iso = parseX509TimestampToIso(raw);
                if (iso.isEmpty())
                    return;
                ForensicTimelineEvent ev;
                ev.timestamp = iso;
                ev.timestampSource = source;
                ev.origin = QStringLiteral("immutable_scan_metadata");
                ev.targetType = QStringLiteral("certificate");
                ev.targetId = (c.path + QLatin1Char('#') + c.sha256.left(16)).left(512);
                ev.targetPath = c.path.left(512);
                ev.description = trFore("Certificate %1 metadata for '%2' (subject %3; signature algorithm %4).")
                                     .arg(source == QStringLiteral("certificate_not_before") ? trFore("notBefore") : trFore("notAfter"), c.path.left(200), c.subject.left(160), c.signatureAlgorithm.left(80));
                ev.confidence = QStringLiteral("parsed_metadata");
                ev.provenance = c.provenance.left(400);
                ev.limitation = trFore("Parsed X.509 validity metadata only; signature validity, trust chain and release chronology were not verified.");
                ev.metadata = QJsonObject{{QStringLiteral("sha256"), c.sha256}, {QStringLiteral("subject"), c.subject.left(240)}, {QStringLiteral("issuer"), c.issuer.left(240)}, {QStringLiteral("signatureAlgorithm"), c.signatureAlgorithm.left(120)}, {QStringLiteral("parsed"), c.parsed}};
                ev.id = timelineEventId(ev.timestampSource, ev.timestamp, ev.targetId, ev.description);
                add(out.metadataEvents, std::move(ev));
            };
            addCert(c.notBefore, QStringLiteral("certificate_not_before"));
            addCert(c.notAfter, QStringLiteral("certificate_not_after"));
        }
        for (const ForensicAnnotation &a : annotations) {
            token.throwIfCancelled();
            if (a.eventTimestamp.trimmed().isEmpty())
                continue;
            const QString iso = parseX509TimestampToIso(a.eventTimestamp);
            if (iso.isEmpty()) {
                if (out.warnings.size() < 64)
                    out.warnings.append(trFore("Analyst annotation '%1' has an unparsable analyst-supplied date; it is omitted from the timeline rather than guessed.").arg(a.id.left(80)));
                continue;
            }
            ForensicTimelineEvent ev;
            ev.timestamp = iso;
            ev.timestampSource = QStringLiteral("analyst_supplied");
            ev.origin = QStringLiteral("analyst_annotation");
            ev.targetType = a.targetType;
            ev.targetId = a.targetId.left(512);
            ev.targetPath = a.targetPath.left(512);
            ev.description = trFore("Analyst %1 (%2) date note: %3").arg(a.author.left(80).isEmpty() ? trFore("unspecified") : a.author.left(80), a.classification.left(40), a.text.left(240));
            ev.confidence = QStringLiteral("analyst_supplied");
            ev.provenance = trFore("Mutable analyst annotation %1").arg(a.id.left(80));
            ev.limitation = trFore("Analyst-supplied date/interpretation; not verified scan evidence and not proof of firmware release or event chronology.");
            ev.metadata = QJsonObject{{QStringLiteral("annotationId"), a.id}, {QStringLiteral("tags"), stringListJson(a.tags)}};
            ev.id = timelineEventId(ev.timestampSource, ev.timestamp, ev.targetId, ev.description);
            add(out.analystEvents, std::move(ev));
        }
        auto sorter = [](const ForensicTimelineEvent &a, const ForensicTimelineEvent &b) {
            if (a.timestamp != b.timestamp)
                return a.timestamp < b.timestamp;
            if (a.timestampSource != b.timestampSource)
                return a.timestampSource < b.timestampSource;
            return a.id < b.id;
        };
        std::sort(out.metadataEvents.begin(), out.metadataEvents.end(), sorter);
        std::sort(out.analystEvents.begin(), out.analystEvents.end(), sorter);
        if (out.metadataEvents.isEmpty())
            out.limitations << trFore("No parsed filesystem, PE timestamp or certificate validity metadata timestamps were present; no chronological events were invented.");
        if (out.truncated)
            out.warnings.append(trFore("Timeline event limit reached; remaining metadata/analyst events were omitted."));
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        out.ok = false;
        out.warnings.append(trFore("Timeline construction failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200)));
        return out;
    }
}

ForensicReportRequest buildForensicReportRequest(const ForensicInvestigation &investigation,
                                                 const QVector<FirmwareAnalysisResult> &analyses,
                                                 const QVector<ForensicAnnotation> &annotations,
                                                 const QVector<ForensicGhidraRun> &ghidraRuns,
                                                 const QVector<FirmwareComparisonResult> &comparisons,
                                                 const QVector<QJsonObject> &semanticDiffs)
{
    ForensicReportRequest req;
    req.investigation = investigation;
    req.analyses = analyses;
    req.annotations = annotations;
    req.ghidraRuns = ghidraRuns;
    req.comparisons = comparisons;
    req.semanticDiffs = semanticDiffs;
    // Caller-populated graphs are supplied separately where needed; keep deterministic default empty.
    return req;
}

QJsonObject buildForensicReportJson(const ForensicReportRequest &request, const ForensicReportOptions &options, QString *error)
{
    if (error)
        error->clear();
    QJsonObject analytical;
    analytical.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.forensics.analytical.v1"));

    QVector<FirmwareAnalysisResult> sortedAnalyses = request.analyses;
    std::sort(sortedAnalyses.begin(), sortedAnalyses.end(), [](const FirmwareAnalysisResult &a, const FirmwareAnalysisResult &b) {
        if (a.snapshot.sha256 != b.snapshot.sha256)
            return a.snapshot.sha256 < b.snapshot.sha256;
        return a.cacheKey < b.cacheKey;
    });
    QJsonArray evidenceArr;
    QJsonArray metadataTimeline;
    ForensicTimelineOptions tlOpts;
    const bool includeAllEvidence = request.investigation.evidence.isEmpty();
    for (const FirmwareAnalysisResult &r : sortedAnalyses) {
        bool linked = includeAllEvidence;
        ForensicEvidenceIdentity id;
        for (const ForensicEvidenceIdentity &e : request.investigation.evidence) {
            if ((!e.cacheKey.isEmpty() && e.cacheKey == r.cacheKey) ||
                (e.cacheKey.isEmpty() && !e.sha256.isEmpty() && e.sha256 == r.snapshot.sha256)) {
                linked = true;
                id = e;
                break;
            }
        }
        if (!linked)
            continue;
        if (id.cacheKey.isEmpty())
            id.cacheKey = r.cacheKey;
        if (id.sha256.isEmpty())
            id.sha256 = r.snapshot.sha256;
        if (id.snapshotDigest.isEmpty())
            id.snapshotDigest = r.snapshot.analyticalDigest();
        if (id.label.isEmpty())
            id.label = r.snapshot.imageName;
        if (id.size == 0)
            id.size = r.snapshot.imageSize;
        QJsonObject entry;
        entry.insert(QStringLiteral("identity"), id.toJson());
        entry.insert(QStringLiteral("snapshot"), r.snapshot.toAnalyticalJson());
        entry.insert(QStringLiteral("snapshotDigest"), r.snapshot.analyticalDigest());
        evidenceArr.append(entry);
        const ForensicTimelineResult tl = buildForensicTimeline(r.snapshot, {}, tlOpts, CancellationToken{});
        for (const ForensicTimelineEvent &ev : tl.metadataEvents) {
            if (metadataTimeline.size() < tlOpts.maxEvents)
                metadataTimeline.append(ev.toJson());
        }
    }
    analytical.insert(QStringLiteral("evidence"), evidenceArr);
    analytical.insert(QStringLiteral("timeline"), metadataTimeline);

    QJsonArray ghidraArr;
    QVector<ForensicGhidraRun> sortedRuns = request.ghidraRuns;
    std::sort(sortedRuns.begin(), sortedRuns.end(), [](const ForensicGhidraRun &a, const ForensicGhidraRun &b) {
        if (a.imageSha256 != b.imageSha256)
            return a.imageSha256 < b.imageSha256;
        if (a.modulePath != b.modulePath)
            return a.modulePath < b.modulePath;
        return a.id < b.id;
    });
    for (const ForensicGhidraRun &run : sortedRuns)
        ghidraArr.append(sanitizedGhidraRunForReport(run));

    QJsonArray compArr;
    QVector<FirmwareComparisonResult> sortedComparisons = request.comparisons;
    std::sort(sortedComparisons.begin(), sortedComparisons.end(), [](const FirmwareComparisonResult &a, const FirmwareComparisonResult &b) {
        if (a.baselineSha256 != b.baselineSha256)
            return a.baselineSha256 < b.baselineSha256;
        return a.targetSha256 < b.targetSha256;
    });
    for (const FirmwareComparisonResult &c : sortedComparisons)
        compArr.append(c.toAnalyticalJson());

    QJsonArray semArr;
    QVector<QJsonObject> sortedSemantic = request.semanticDiffs;
    std::sort(sortedSemantic.begin(), sortedSemantic.end(), [](const QJsonObject &a, const QJsonObject &b) {
        const QByteArray ba = QJsonDocument(a).toJson(QJsonDocument::Compact);
        const QByteArray bb = QJsonDocument(b).toJson(QJsonDocument::Compact);
        return ba < bb;
    });
    for (const QJsonObject &o : sortedSemantic)
        semArr.append(o);

    QJsonArray graphArr;
    for (const QJsonObject &o : request.graphs)
        graphArr.append(o);

    analytical.insert(QStringLiteral("derivedIntelligence"),
                      QJsonObject{{QStringLiteral("ghidraRuns"), ghidraArr},
                                  {QStringLiteral("comparisons"), compArr},
                                  {QStringLiteral("semanticDiffs"), semArr},
                                  {QStringLiteral("graphs"), graphArr}});
    analytical.insert(QStringLiteral("limitations"),
                      QJsonArray{QStringLiteral("Forensic analytical data is static evidence plus explicitly attributed derived tool output; no evidence file, module or script is executed or modified by report generation."),
                                 QStringLiteral("Ghidra function names, inferred functions and decompiler output are external tool interpretations, not confirmed facts; missing/incompatible tools leave analyses explicitly unavailable or unsupported."),
                                 QStringLiteral("Certificate presence/validity metadata and absence of observed signature metadata do not establish trust, signature validity, Secure Boot state or compromise."),
                                 QStringLiteral("Mutable analyst annotations and analyst-supplied dates are excluded from analyticalDigest and shown separately.")});
    const QString analyticalDigest = intelligenceJsonDigest(analytical);

    QJsonObject mutableAnnotations;
    QJsonObject invInfo;
    invInfo.insert(QStringLiteral("id"), request.investigation.id);
    invInfo.insert(QStringLiteral("title"), request.investigation.title);
    invInfo.insert(QStringLiteral("description"), request.investigation.description);
    invInfo.insert(QStringLiteral("createdAt"), request.investigation.createdAt);
    invInfo.insert(QStringLiteral("updatedAt"), request.investigation.updatedAt);
    invInfo.insert(QStringLiteral("metadata"), request.investigation.metadata);
    mutableAnnotations.insert(QStringLiteral("investigation"), invInfo);
    QVector<ForensicAnnotation> sortedAnnotations = request.annotations;
    std::sort(sortedAnnotations.begin(), sortedAnnotations.end(), [](const ForensicAnnotation &a, const ForensicAnnotation &b) {
        if (a.createdAt != b.createdAt)
            return a.createdAt < b.createdAt;
        return a.id < b.id;
    });
    QJsonArray annArr;
    for (const ForensicAnnotation &a : sortedAnnotations)
        annArr.append(a.toJson());
    mutableAnnotations.insert(QStringLiteral("annotations"), annArr);
    const ForensicTimelineResult annotationTimeline = buildForensicTimeline(FirmwareAnalysisSnapshot{}, sortedAnnotations, tlOpts, CancellationToken{});
    QJsonArray analystTimeline;
    for (const ForensicTimelineEvent &e : annotationTimeline.analystEvents)
        analystTimeline.append(e.toJson());
    mutableAnnotations.insert(QStringLiteral("analystTimelineEvents"), analystTimeline);
    mutableAnnotations.insert(QStringLiteral("note"), trFore("Mutable investigator workspace data; excluded from analyticalDigest and never modifies immutable scan evidence."));

    QJsonObject execution;
    execution.insert(QStringLiteral("reportTimestamp"), reportTimestamp(options));
    execution.insert(QStringLiteral("toolVersion"), options.toolVersion);
    QJsonArray sourcePaths;
    for (const FirmwareAnalysisResult &r : sortedAnalyses) {
        sourcePaths.append(QJsonObject{{QStringLiteral("cacheKey"), r.cacheKey},
                                       {QStringLiteral("sourcePath"), r.sourcePath},
                                       {QStringLiteral("analysisTimestamp"), r.analysisTimestamp},
                                       {QStringLiteral("cacheHit"), r.cacheHit}});
    }
    execution.insert(QStringLiteral("analysisExecutions"), sourcePaths);
    execution.insert(QStringLiteral("volatileNotice"),
                     trFore("Volatile execution metadata; deterministic analytical content is under 'analytical' and protected by analyticalDigest; mutable annotations are under 'mutableAnnotations'."));

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.forensics.report.v1"));
    root.insert(QStringLiteral("reportVersion"), QString::fromLatin1(kIntelligenceReportVersion));
    root.insert(QStringLiteral("analytical"), analytical);
    root.insert(QStringLiteral("analyticalDigest"), analyticalDigest);
    root.insert(QStringLiteral("mutableAnnotations"), mutableAnnotations);
    root.insert(QStringLiteral("execution"), execution);
    return root;
}

QByteArray renderForensicReportJson(const ForensicReportRequest &request, const ForensicReportOptions &options, QString *error)
{
    return QJsonDocument(buildForensicReportJson(request, options, error)).toJson(QJsonDocument::Indented);
}

QByteArray renderForensicReportHtml(const ForensicReportRequest &request, const ForensicReportOptions &options, QString *error)
{
    const QJsonObject report = buildForensicReportJson(request, options, error);
    const QJsonObject analytical = report.value(QStringLiteral("analytical")).toObject();
    const QJsonObject mutableAnnotations = report.value(QStringLiteral("mutableAnnotations")).toObject();
    const QJsonObject execution = report.value(QStringLiteral("execution")).toObject();
    const int maxRows = std::clamp(options.maxHtmlRows, 1, 5000);
    QString h;
    h += QStringLiteral("<h1>FirmwareScope Forensic Investigation Report</h1>");
    h += QStringLiteral("<div class=\"banner\"><strong>Static evidence only.</strong> No firmware, module, script or Ghidra project was executed or modified by report generation. Analyst annotations are mutable interpretations shown separately from immutable scan evidence. Absence of findings, certificate presence or signature metadata never establishes security, trust or absence of compromise.</div>");
    h += QStringLiteral("<section><h2>Investigation (mutable metadata)</h2><table>");
    const QJsonObject inv = mutableAnnotations.value(QStringLiteral("investigation")).toObject();
    h += QStringLiteral("<tr><th>ID</th><td class=\"mono\">%1</td></tr>").arg(htmlText(inv.value(QStringLiteral("id")).toString()));
    h += QStringLiteral("<tr><th>Title</th><td>%1</td></tr>").arg(htmlText(inv.value(QStringLiteral("title")).toString()));
    h += QStringLiteral("<tr><th>Description</th><td>%1</td></tr>").arg(htmlText(inv.value(QStringLiteral("description")).toString()));
    h += QStringLiteral("<tr><th>Created / updated</th><td>%1 / %2</td></tr>").arg(htmlText(inv.value(QStringLiteral("createdAt")).toString()), htmlText(inv.value(QStringLiteral("updatedAt")).toString()));
    h += QStringLiteral("</table></section>");

    h += QStringLiteral("<section><h2>Volatile execution metadata</h2><table>");
    h += QStringLiteral("<tr><th>Report timestamp</th><td>%1</td></tr>").arg(htmlText(execution.value(QStringLiteral("reportTimestamp")).toString()));
    h += QStringLiteral("<tr><th>Tool version</th><td>%1</td></tr>").arg(htmlText(execution.value(QStringLiteral("toolVersion")).toString()));
    h += QStringLiteral("<tr><th>Analytical digest</th><td class=\"mono\">%1</td></tr>").arg(htmlText(report.value(QStringLiteral("analyticalDigest")).toString()));
    h += QStringLiteral("</table></section>");

    h += QStringLiteral("<section><h2>Immutable evidence identities</h2>");
    const QJsonArray evidence = analytical.value(QStringLiteral("evidence")).toArray();
    if (evidence.isEmpty()) {
        h += QStringLiteral("<p>No linked immutable evidence analyses are present in this investigation.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>Label</th><th>SHA-256</th><th>Cache key</th><th>Snapshot digest</th><th>Format / architecture</th><th>Structure</th></tr>");
        for (int i = 0; i < evidence.size() && i < maxRows; ++i) {
            const QJsonObject e = evidence.at(i).toObject();
            const QJsonObject id = e.value(QStringLiteral("identity")).toObject();
            const QJsonObject snap = e.value(QStringLiteral("snapshot")).toObject();
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td class=\"mono\">%3</td><td class=\"mono\">%4</td><td>%5 / %6</td><td>%7 nodes · %8 files · %9 modules? · %10 findings</td></tr>")
                     .arg(htmlText(id.value(QStringLiteral("label")).toString()), htmlText(id.value(QStringLiteral("sha256")).toString()),
                          htmlText(id.value(QStringLiteral("cacheKey")).toString()), htmlText(id.value(QStringLiteral("snapshotDigest")).toString()),
                          htmlText(snap.value(QStringLiteral("formatKey")).toString()), htmlText(snap.value(QStringLiteral("primaryArchitecture")).toString()))
                     .arg(snap.value(QStringLiteral("nodeCount")).toDouble())
                     .arg(snap.value(QStringLiteral("fileCount")).toDouble())
                     .arg(snap.value(QStringLiteral("components")).toArray().size())
                     .arg(snap.value(QStringLiteral("findings")).toArray().size());
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    // UEFI structure/module maps, findings, certificates and timeline per evidence.
    for (int ei = 0; ei < evidence.size() && ei < maxRows; ++ei) {
        const QJsonObject entry = evidence.at(ei).toObject();
        const QJsonObject snap = entry.value(QStringLiteral("snapshot")).toObject();
        const QJsonObject uefi = snap.value(QStringLiteral("uefi")).toObject();
        h += QStringLiteral("<section><h2>Evidence: %1</h2>").arg(htmlText(snap.value(QStringLiteral("imageName")).toString()));
        if (!uefi.isEmpty()) {
            h += QStringLiteral("<p>%1</p>").arg(htmlText(uefi.value(QStringLiteral("summary")).toString()));
            const QJsonArray modules = uefi.value(QStringLiteral("modules")).toArray();
            if (!modules.isEmpty()) {
                h += QStringLiteral("<h3>UEFI module map (%1)</h3><table><tr><th>GUID</th><th>Name</th><th>Role / file type</th><th>Architecture</th><th>Offset / size</th><th>SHA-256</th><th>Depex / signature metadata</th></tr>").arg(modules.size());
                const int lim = std::min<int>(static_cast<int>(modules.size()), maxRows);
                for (int mi = 0; mi < lim; ++mi) {
                    const QJsonObject m = modules.at(mi).toObject();
                    h += QStringLiteral("<tr><td class=\"mono\">%1</td><td>%2</td><td>%3 / %4</td><td>%5</td><td class=\"mono\">%6 / %7</td><td class=\"mono\">%8</td><td>%9</td></tr>")
                             .arg(htmlText(m.value(QStringLiteral("guid")).toString()), htmlText(m.value(QStringLiteral("name")).toString()),
                                  htmlText(m.value(QStringLiteral("role")).toString()), htmlText(m.value(QStringLiteral("fileTypeKey")).toString()),
                                  htmlText(m.value(QStringLiteral("architectures")).toVariant().toString().left(120)),
                                  htmlText(m.value(QStringLiteral("physicalOffset")).toString()))
                             .arg(m.value(QStringLiteral("size")).toDouble())
                             .arg(htmlText(m.value(QStringLiteral("sha256")).toString()),
                                  htmlText(QStringLiteral("depex=%1; security=%2").arg(m.value(QStringLiteral("depexPresent")).toBool() ? QStringLiteral("present") : QStringLiteral("none"), m.value(QStringLiteral("securityState")).toString())));
                }
                h += QStringLiteral("</table>");
            }
        }
        const QJsonArray findings = snap.value(QStringLiteral("findings")).toArray();
        h += QStringLiteral("<h3>Findings (%1)</h3>").arg(findings.size());
        if (findings.isEmpty()) {
            h += QStringLiteral("<p>No static findings were produced by the configured rules. This does not establish that the firmware image is secure.</p>");
        } else {
            h += QStringLiteral("<table><tr><th>ID / Rule</th><th>Severity / Confidence</th><th>Category</th><th>Title / path</th><th>Explanation / limitations</th></tr>");
            const int lim = std::min<int>(static_cast<int>(findings.size()), maxRows);
            for (int fi = 0; fi < lim; ++fi) {
                const QJsonObject f = findings.at(fi).toObject();
                h += QStringLiteral("<tr><td class=\"mono\">%1<br>%2</td><td>%3 / %4</td><td>%5</td><td>%6<br><span class=\"mono\">%7</span></td><td>%8<br><em>Limitations:</em> %9</td></tr>")
                         .arg(htmlText(f.value(QStringLiteral("id")).toString()), htmlText(f.value(QStringLiteral("ruleId")).toString()),
                              htmlText(f.value(QStringLiteral("severity")).toString()), htmlText(f.value(QStringLiteral("confidence")).toString()),
                              htmlText(f.value(QStringLiteral("category")).toString()), htmlText(f.value(QStringLiteral("title")).toString()),
                              htmlText(f.value(QStringLiteral("affectedPath")).toString()), htmlText(f.value(QStringLiteral("explanation")).toString()),
                              htmlText(f.value(QStringLiteral("limitations")).toVariant().toString().left(500)));
            }
            h += QStringLiteral("</table>");
        }
        h += QStringLiteral("</section>");
    }

    // Metadata timeline.
    h += QStringLiteral("<section><h2>Firmware timeline (parsed metadata only)</h2>");
    const QJsonArray mtl = analytical.value(QStringLiteral("timeline")).toArray();
    if (mtl.isEmpty()) {
        h += QStringLiteral("<p>No verified/parsed timestamp metadata was present. No chronological events were invented.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>Timestamp (UTC)</th><th>Source</th><th>Confidence</th><th>Target</th><th>Description / limitation</th></tr>");
        const int lim = std::min<int>(static_cast<int>(mtl.size()), maxRows);
        for (int i = 0; i < lim; ++i) {
            const QJsonObject ev = mtl.at(i).toObject();
            h += QStringLiteral("<tr><td class=\"mono\">%1</td><td>%2</td><td>%3</td><td class=\"mono\">%4</td><td>%5<br><em>%6</em></td></tr>")
                     .arg(htmlText(ev.value(QStringLiteral("timestamp")).toString()), htmlText(ev.value(QStringLiteral("timestampSource")).toString()),
                          htmlText(ev.value(QStringLiteral("confidence")).toString()), htmlText(ev.value(QStringLiteral("targetId")).toString()),
                          htmlText(ev.value(QStringLiteral("description")).toString()), htmlText(ev.value(QStringLiteral("limitation")).toString()));
        }
        h += QStringLiteral("</table>");
    }
    h += htmlList(jsonStringList(analytical.value(QStringLiteral("limitations"))));
    h += QStringLiteral("</section>");

    // Derived intelligence: Ghidra, semantic diffs.
    const QJsonObject derived = analytical.value(QStringLiteral("derivedIntelligence")).toObject();
    const QJsonArray ghidra = derived.value(QStringLiteral("ghidraRuns")).toArray();
    h += QStringLiteral("<section><h2>Ghidra analysis provenance (tool interpretation, not confirmed facts)</h2>");
    if (ghidra.isEmpty()) {
        h += QStringLiteral("<p>No Ghidra runs are attached to this investigation. Ghidra integration is optional; unavailable or incompatible installations are reported without fabricating analysis results.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>State</th><th>Module / payload</th><th>Tool / Java / language</th><th>Architecture match / source hash</th><th>Structured result summary</th><th>Limitations</th></tr>");
        const int lim = std::min<int>(static_cast<int>(ghidra.size()), maxRows);
        for (int i = 0; i < lim; ++i) {
            const QJsonObject r = ghidra.at(i).toObject();
            const QJsonObject res = r.value(QStringLiteral("resultJson")).toObject();
            QString summary = trFore("Ghidra project/tool output; inferred names and pseudocode are tool interpretations.");
            if (!res.isEmpty()) {
                summary = trFore("functions=%1; symbols=%2; sections=%3; programSha256=%4; language=%5")
                              .arg(res.value(QStringLiteral("functions")).toArray().size())
                              .arg(res.value(QStringLiteral("symbols")).toArray().size())
                              .arg(res.value(QStringLiteral("sections")).toArray().size())
                              .arg(res.value(QStringLiteral("programSha256")).toString().left(64), res.value(QStringLiteral("languageId")).toString());
            }
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2<br>%3</td><td>%4<br>%5 / %6</td><td>%7 / %8</td><td>%9</td><td>%10</td></tr>")
                     .arg(htmlText(r.value(QStringLiteral("state")).toString()), htmlText(r.value(QStringLiteral("modulePath")).toString()),
                          htmlText(r.value(QStringLiteral("payloadSha256")).toString()),
                          htmlText(r.value(QStringLiteral("ghidraVersion")).toString()), htmlText(r.value(QStringLiteral("javaVersion")).toString()),
                          htmlText(r.value(QStringLiteral("languageId")).toString()),
                          r.value(QStringLiteral("architectureMatch")).toBool() ? trFore("matched/expected") : trFore("mismatch warning"),
                          r.value(QStringLiteral("sourceHashVerified")).toBool() ? trFore("verified by tool") : trFore("not verified"),
                          htmlText(summary), htmlText(r.value(QStringLiteral("limitations")).toVariant().toString().left(360)));
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    const QJsonArray semantic = derived.value(QStringLiteral("semanticDiffs")).toArray();
    h += QStringLiteral("<section><h2>Semantic differential analyses</h2>");
    if (semantic.isEmpty()) {
        h += QStringLiteral("<p>No semantic differential analysis is attached.</p>");
    } else {
        for (int si = 0; si < semantic.size() && si < maxRows; ++si) {
            const QJsonObject d = semantic.at(si).toObject();
            const QJsonObject sum = d.value(QStringLiteral("summary")).toObject();
            h += QStringLiteral("<h3>%1 → %2</h3><p class=\"mono\">Schema %3 · digest %4</p>")
                     .arg(htmlText(d.value(QStringLiteral("baselineSha256")).toString()), htmlText(d.value(QStringLiteral("targetSha256")).toString()),
                          htmlText(d.value(QStringLiteral("schema")).toString()), htmlText(d.value(QStringLiteral("analyticalDigest")).toString()));
            h += QStringLiteral("<p>Modules +%1 -%2 changed %3 · findings introduced %4 resolved %5 · potential security regression checks %6 · uncertain matches %7</p>")
                     .arg(sum.value(QStringLiteral("modulesAdded")).toInt())
                     .arg(sum.value(QStringLiteral("modulesRemoved")).toInt())
                     .arg(sum.value(QStringLiteral("modulesModified")).toInt())
                     .arg(sum.value(QStringLiteral("findingsIntroduced")).toInt())
                     .arg(sum.value(QStringLiteral("findingsResolved")).toInt())
                     .arg(sum.value(QStringLiteral("securityChecks")).toInt())
                     .arg(sum.value(QStringLiteral("uncertainMatches")).toInt());
            h += renderJsonRows(trFore("Potential security regression checks (conservative, not proof of compromise)"),
                                d.value(QStringLiteral("securityChecks")).toArray(), maxRows,
                                {QStringLiteral("ruleId"), QStringLiteral("severity"), QStringLiteral("confidence"), QStringLiteral("title"),
                                 QStringLiteral("affectedModuleId"), QStringLiteral("affectedPath"), QStringLiteral("limitations")});
            h += renderJsonRows(trFore("Module semantic changes"), d.value(QStringLiteral("moduleChanges")).toArray(), maxRows,
                                {QStringLiteral("moduleId"), QStringLiteral("name"), QStringLiteral("change"), QStringLiteral("classification"),
                                 QStringLiteral("confidence"), QStringLiteral("limitations")});
            h += renderJsonRows(trFore("Uncertain matches"), d.value(QStringLiteral("uncertainMatches")).toArray(), maxRows,
                                {QStringLiteral("kind"), QStringLiteral("description"), QStringLiteral("confidence"), QStringLiteral("limitations")});
        }
    }
    h += QStringLiteral("</section>");

    // Mutable annotations section.
    h += QStringLiteral("<section><h2>Analyst annotations (mutable interpretations; not immutable evidence)</h2>");
    const QJsonArray annotations = mutableAnnotations.value(QStringLiteral("annotations")).toArray();
    if (annotations.isEmpty()) {
        h += QStringLiteral("<p>No analyst annotations recorded.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>Target</th><th>Classification / author</th><th>Text / tags</th><th>Created / updated / analyst date</th></tr>");
        const int lim = std::min<int>(static_cast<int>(annotations.size()), maxRows);
        for (int i = 0; i < lim; ++i) {
            const QJsonObject a = annotations.at(i).toObject();
            h += QStringLiteral("<tr><td class=\"mono\">%1 %2</td><td>%3 / %4</td><td>%5<br><em>tags:</em> %6</td><td class=\"mono\">%7 / %8 / %9</td></tr>")
                     .arg(htmlText(a.value(QStringLiteral("targetType")).toString()), htmlText(a.value(QStringLiteral("targetId")).toString()),
                          htmlText(a.value(QStringLiteral("classification")).toString()), htmlText(a.value(QStringLiteral("author")).toString()),
                          htmlText(a.value(QStringLiteral("text")).toString()), htmlText(a.value(QStringLiteral("tags")).toVariant().toString()),
                          htmlText(a.value(QStringLiteral("createdAt")).toString()), htmlText(a.value(QStringLiteral("updatedAt")).toString()),
                          htmlText(a.value(QStringLiteral("eventTimestamp")).toString()));
        }
        h += QStringLiteral("</table>");
    }
    const QJsonArray analystTimeline = mutableAnnotations.value(QStringLiteral("analystTimelineEvents")).toArray();
    if (!analystTimeline.isEmpty()) {
        h += QStringLiteral("<h3>Analyst-supplied timeline dates</h3><table><tr><th>Date</th><th>Target</th><th>Text</th></tr>");
        for (int i = 0; i < analystTimeline.size() && i < maxRows; ++i) {
            const QJsonObject ev = analystTimeline.at(i).toObject();
            h += QStringLiteral("<tr><td class=\"mono\">%1</td><td class=\"mono\">%2</td><td>%3</td></tr>")
                     .arg(htmlText(ev.value(QStringLiteral("timestamp")).toString()), htmlText(ev.value(QStringLiteral("targetId")).toString()),
                          htmlText(ev.value(QStringLiteral("description")).toString()));
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<footer>Generated offline by FirmwareScope %1. Static evidence and explicitly labeled tool interpretations only; annotations are mutable analyst input. Verify findings and tool output independently.</footer>").arg(htmlText(options.toolVersion));
    const QString css = QStringLiteral(
        "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f1318;color:#d8e0ea;margin:0;padding:24px;line-height:1.45}"
        "main{max-width:1240px;margin:0 auto}h1,h2,h3{color:#f2f6fb}h1{border-bottom:2px solid #3b82f6;padding-bottom:8px}"
        "h2{margin-top:28px;border-bottom:1px solid #2a3441;padding-bottom:4px}section{margin:18px 0}"
        "table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px}th,td{border:1px solid #2a3441;padding:5px 7px;text-align:left;vertical-align:top}"
        "th{background:#18202a;color:#9fb3c8}.mono{font-family:ui-monospace,monospace;font-size:11px;word-break:break-word}"
        ".banner{background:#2a1f12;border:1px solid #9a6a2f;padding:10px;margin:12px 0}footer{margin-top:28px;border-top:1px solid #2a3441;padding-top:10px;color:#9fb3c8;font-size:12px}");
    const QString html = QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>") + htmlText(QStringLiteral("FirmwareScope Forensic Report — %1").arg(request.investigation.title.left(120))) + QStringLiteral("</title><style>") + css + QStringLiteral("</style></head><body><main>") + h + QStringLiteral("</main></body></html>");
    return html.toUtf8();
}

} // namespace fs
