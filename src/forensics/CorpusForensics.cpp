#include "research/CorpusIndex.h"

#include "core/Version.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>

namespace fs {
namespace {

QString trCorpusF(const char *text)
{
    return QCoreApplication::translate("CorpusIndex", text);
}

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

bool isHexSha(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

bool isSafeToken(const QString &s, int maxLen = 128)
{
    return labPlainToken(s, maxLen);
}

QString likeEscape(const QString &text)
{
    QString out = text.left(256);
    out.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    out.replace(QLatin1Char('%'), QStringLiteral("\\%"));
    out.replace(QLatin1Char('_'), QStringLiteral("\\_"));
    return QLatin1Char('%') + out + QLatin1Char('%');
}

bool parseMeta(const QVariant &v, QJsonObject &out, int maxBytes = 1024 * 1024)
{
    const QString text = v.toString();
    if (text.toUtf8().size() > maxBytes)
        return false;
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(text.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject())
        return false;
    out = d.object();
    return true;
}

QString compactJson(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}

bool validTimestamp(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    return re.match(s).hasMatch() && QDateTime::fromString(s, Qt::ISODateWithMs).isValid();
}

bool caseExists(const QSqlDatabase &db, const QString &id)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT 1 FROM investigation_cases WHERE id = ?"));
    q.addBindValue(id);
    return q.exec() && q.next();
}

bool touchCase(const QSqlDatabase &db, const QString &caseId, QString *error)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE investigation_cases SET modified_at = ? WHERE id = ?"));
    q.addBindValue(nowUtc());
    q.addBindValue(caseId);
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot update case modification timestamp: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

bool subjectBelongsToCase(const QSqlDatabase &db, const QString &subjectKind, const QString &subjectId, const QString &expectedCase)
{
    QString table, column;
    if (subjectKind == QStringLiteral("hypothesis")) {
        table = QStringLiteral("case_hypotheses");
        column = QStringLiteral("id");
    } else if (subjectKind == QStringLiteral("finding")) {
        table = QStringLiteral("case_findings");
        column = QStringLiteral("id");
    } else {
        return false;
    }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT case_id FROM %1 WHERE %2 = ?").arg(table, column));
    q.addBindValue(subjectId);
    if (!q.exec() || !q.next())
        return false;
    return q.value(0).toString() == expectedCase;
}

} // namespace

bool CorpusIndex::importObservationBytes(const QByteArray &exchangeBytes, bool *inserted, QString *error, const CancellationToken &token)
{
    if (inserted)
        *inserted = false;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    const ExchangeDocument doc = parseExchangeDocument(exchangeBytes, token);
    if (!doc.ok) {
        setErr(error, doc.error.isEmpty() ? trCorpusF("Exchange document validation failed.") : doc.error);
        return false;
    }
    // Dedupe key is the canonical Exchange v1 JSON digest. Historical rc.1/rc.2 rows used
    // the previous Qt canonical JSON profile; check that alias too so re-importing a
    // previously stored document is still recognized without rewriting historical rows.
    const QString digest = doc.canonicalSha256;
    if (!isHexSha(digest)) {
        setErr(error, trCorpusF("Exchange document digest is unavailable."));
        return false;
    }
    QStringList existingDigests{digest};
    if (!doc.priorQtCanonicalSha256.isEmpty() && doc.priorQtCanonicalSha256 != digest)
        existingDigests.append(doc.priorQtCanonicalSha256);
    for (const QString &candidate : existingDigests) {
        QSqlQuery check(db_);
        check.prepare(QStringLiteral("SELECT 1 FROM hardware_observations WHERE sha256 = ?"));
        check.addBindValue(candidate);
        if (!check.exec()) {
            setErr(error, trCorpusF("Cannot check existing observation: %1").arg(check.lastError().text()));
            return false;
        }
        if (check.next()) {
            if (error)
                error->clear();
            return true; // duplicate import: existing record retained, inserted=false
        }
    }
    QString manufacturer, productName, boardProduct, firmwareSha, observedAt;
    QJsonObject metadata;
    if (doc.documentType == QStringLiteral("platform_inventory")) {
        const HardwareObservation obs = hardwareObservationFromExchange(doc);
        manufacturer = obs.identity.value(QStringLiteral("manufacturer")).toString();
        productName = obs.identity.value(QStringLiteral("productName")).toString();
        boardProduct = obs.identity.value(QStringLiteral("boardProduct")).toString();
        firmwareSha = obs.payload.value(QStringLiteral("firmwareSha256")).toString();
        observedAt = obs.observedAt;
        metadata = QJsonObject{{QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("producer"), doc.producerName}}},
                               {QStringLiteral("synthetic"), doc.synthetic},
                               {QStringLiteral("missingFields"), doc.payload.value(QStringLiteral("missingFields"))},
                               {QStringLiteral("redactedFields"), doc.payload.value(QStringLiteral("redactedFields"))},
                               {QStringLiteral("redaction"), doc.payload.value(QStringLiteral("redaction"))}};
    } else if (doc.documentType == QStringLiteral("virtual_laboratory_observation")) {
        const PlatformSnapshot snap = platformSnapshotFromExchange(doc);
        manufacturer = snap.manufacturer;
        productName = snap.productName;
        firmwareSha = snap.firmwareSha256;
        observedAt = doc.createdAt;
        metadata = QJsonObject{{QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}},
                               {QStringLiteral("synthetic"), doc.synthetic},
                               {QStringLiteral("experimentId"), doc.payload.value(QStringLiteral("experimentId"))}};
    } else if (doc.documentType == QStringLiteral("firmware_identity")) {
        manufacturer = doc.payload.value(QStringLiteral("manufacturer")).toString();
        productName = doc.payload.value(QStringLiteral("productName")).toString();
        boardProduct = doc.payload.value(QStringLiteral("boardProduct")).toString();
        firmwareSha = doc.payload.value(QStringLiteral("firmwareSha256")).toString();
        observedAt = doc.createdAt;
        metadata = QJsonObject{{QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}, {QStringLiteral("synthetic"), doc.synthetic}};
    } else if (doc.documentType == QStringLiteral("firmware_revision_observations")) {
        const QVector<FirmwareRevisionObservation> revs = firmwareRevisionsFromExchange(doc);
        if (!revs.isEmpty()) {
            firmwareSha = revs.first().firmwareSha256;
            observedAt = revs.first().observedAt;
        }
        metadata = QJsonObject{{QStringLiteral("revisionCount"), revs.size()}, {QStringLiteral("synthetic"), doc.synthetic}, {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}};
    } else if (doc.documentType == QStringLiteral("telemetry_window")) {
        const QVector<TelemetryWindowRecord> tw = telemetryWindowsFromExchange(doc);
        if (!tw.isEmpty()) {
            observedAt = tw.first().startedAt;
            metadata = QJsonObject{{QStringLiteral("sampleCount"), tw.first().sampleCount}, {QStringLiteral("coveragePercent"), tw.first().coveragePercent}, {QStringLiteral("metricsCount"), tw.first().metrics.size()}, {QStringLiteral("synthetic"), doc.synthetic}, {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}};
        }
    } else if (doc.documentType == QStringLiteral("incident_summary")) {
        const QVector<IncidentSummaryRecord> inc = incidentsFromExchange(doc);
        if (!inc.isEmpty()) {
            firmwareSha = inc.first().firmwareSha256;
            observedAt = inc.first().startedAt;
            metadata = QJsonObject{{QStringLiteral("severity"), inc.first().severity}, {QStringLiteral("title"), inc.first().title}, {QStringLiteral("synthetic"), doc.synthetic}, {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(inc.first().evidenceRefs)}, {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}};
        }
    } else if (doc.documentType == QStringLiteral("benchmark_metadata")) {
        const QVector<BenchmarkSummaryRecord> bm = benchmarksFromExchange(doc);
        if (!bm.isEmpty()) {
            observedAt = bm.first().startedAt;
            metadata = QJsonObject{{QStringLiteral("toolName"), bm.first().toolName}, {QStringLiteral("toolVersion"), bm.first().toolVersion}, {QStringLiteral("windowCount"), bm.first().windowCount}, {QStringLiteral("sampleCount"), bm.first().sampleCount}, {QStringLiteral("synthetic"), doc.synthetic}, {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}};
        }
    } else {
        observedAt = doc.createdAt;
        metadata = QJsonObject{{QStringLiteral("synthetic"), doc.synthetic},
                               {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}}}};
    }
    if (observedAt.isEmpty() || !validTimestamp(observedAt))
        observedAt = doc.createdAt;
    const QByteArray canonicalStored = doc.canonicalExchangeBytes;
    if (canonicalStored.isEmpty()) {
        setErr(error, trCorpusF("Cannot canonicalize observation document for storage."));
        return false;
    }
    if (!db_.transaction()) {
        setErr(error, trCorpusF("Cannot start observation import transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO hardware_observations(sha256, document_id, document_type, observation_domain, schema_name, synthetic, source_id, "
                             "manufacturer, product_name, board_product, firmware_sha, observed_at, imported_at, document_json, metadata_json) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(digest);
    q.addBindValue(nonNull(doc.documentId, 128));
    q.addBindValue(nonNull(doc.documentType, 64));
    q.addBindValue(nonNull(doc.observationDomain, 96));
    q.addBindValue(nonNull(doc.schema, 128));
    q.addBindValue(doc.synthetic ? 1 : 0);
    q.addBindValue(nonNull(doc.provenance.sourceId, 160));
    q.addBindValue(nonNull(manufacturer, 256));
    q.addBindValue(nonNull(productName, 256));
    q.addBindValue(nonNull(boardProduct, 256));
    q.addBindValue(isHexSha(firmwareSha) ? firmwareSha : QStringLiteral(""));
    q.addBindValue(nonNull(observedAt, 64));
    q.addBindValue(nowUtc());
    q.addBindValue(QString::fromUtf8(canonicalStored));
    q.addBindValue(compactJson(metadata));
    if (!q.exec()) {
        const QString dbErr = q.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot import observation record: %1").arg(dbErr));
        return false;
    }
    if (!db_.commit()) {
        const QString dbErr = db_.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot commit observation import: %1").arg(dbErr));
        return false;
    }
    if (inserted)
        *inserted = true;
    if (error)
        error->clear();
    return true;
}

QVector<CorpusObservationRecord> CorpusIndex::observations(const QString &documentType, const QString &domain, const QString &text,
                                                           int limit, int offset, QString *error) const
{
    QVector<CorpusObservationRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 200 : limit, 1, 5000);
    const int off = std::clamp(offset, 0, 1000000);
    QString sql = QStringLiteral("SELECT sha256, document_id, document_type, observation_domain, schema_name, synthetic, source_id, manufacturer, product_name, "
                                 "board_product, firmware_sha, observed_at, imported_at, metadata_json FROM hardware_observations");
    QStringList where;
    QVariantList binds;
    if (!documentType.trimmed().isEmpty()) {
        where.append(QStringLiteral("document_type = ?"));
        binds.append(documentType.trimmed().left(64));
    }
    if (!domain.trimmed().isEmpty()) {
        where.append(QStringLiteral("observation_domain = ?"));
        binds.append(domain.trimmed().left(96));
    }
    if (!text.trimmed().isEmpty()) {
        const QString pat = likeEscape(text.trimmed());
        where.append(QStringLiteral("(document_id LIKE ? ESCAPE '\\' OR document_type LIKE ? ESCAPE '\\' OR source_id LIKE ? ESCAPE '\\' OR manufacturer LIKE ? ESCAPE '\\' OR product_name LIKE ? ESCAPE '\\' OR board_product LIKE ? ESCAPE '\\' OR metadata_json LIKE ? ESCAPE '\\')"));
        for (int i = 0; i < 7; ++i)
            binds.append(pat);
    }
    if (!where.isEmpty())
        sql += QStringLiteral(" WHERE ") + where.join(QStringLiteral(" AND "));
    sql += QStringLiteral(" ORDER BY imported_at DESC, sha256 LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    q.prepare(sql);
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setErr(error, trCorpusF("Observation query failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CorpusObservationRecord r;
        r.sha256 = q.value(0).toString();
        r.documentId = q.value(1).toString();
        r.documentType = q.value(2).toString();
        r.observationDomain = q.value(3).toString();
        r.schema = q.value(4).toString();
        r.synthetic = q.value(5).toInt() != 0;
        r.sourceId = q.value(6).toString();
        r.manufacturer = q.value(7).toString();
        r.productName = q.value(8).toString();
        r.boardProduct = q.value(9).toString();
        r.firmwareSha = q.value(10).toString();
        r.observedAt = q.value(11).toString();
        r.importedAt = q.value(12).toString();
        parseMeta(q.value(13), r.metadata, 512 * 1024);
        out.append(r);
    }
    return out;
}

std::optional<CorpusObservationRecord> CorpusIndex::observation(const QString &sha256, QString *error) const
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return std::nullopt;
    }
    const QString sha = sha256.trimmed().toLower();
    if (!isHexSha(sha)) {
        setErr(error, trCorpusF("Observation digest must be 64 lowercase hex characters."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT sha256, document_id, document_type, observation_domain, schema_name, synthetic, source_id, manufacturer, product_name, "
                             "board_product, firmware_sha, observed_at, imported_at, metadata_json FROM hardware_observations WHERE sha256 = ?"));
    q.addBindValue(sha);
    if (!q.exec()) {
        setErr(error, trCorpusF("Observation lookup failed: %1").arg(q.lastError().text()));
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    CorpusObservationRecord r;
    r.sha256 = q.value(0).toString();
    r.documentId = q.value(1).toString();
    r.documentType = q.value(2).toString();
    r.observationDomain = q.value(3).toString();
    r.schema = q.value(4).toString();
    r.synthetic = q.value(5).toInt() != 0;
    r.sourceId = q.value(6).toString();
    r.manufacturer = q.value(7).toString();
    r.productName = q.value(8).toString();
    r.boardProduct = q.value(9).toString();
    r.firmwareSha = q.value(10).toString();
    r.observedAt = q.value(11).toString();
    r.importedAt = q.value(12).toString();
    parseMeta(q.value(13), r.metadata, 512 * 1024);
    return r;
}

QByteArray CorpusIndex::observationDocumentBytes(const QString &sha256, QString *error) const
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return {};
    }
    const QString sha = sha256.trimmed().toLower();
    if (!isHexSha(sha)) {
        setErr(error, trCorpusF("Observation digest must be 64 lowercase hex characters."));
        return {};
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT document_json FROM hardware_observations WHERE sha256 = ?"));
    q.addBindValue(sha);
    if (!q.exec()) {
        setErr(error, trCorpusF("Observation document lookup failed: %1").arg(q.lastError().text()));
        return {};
    }
    if (!q.next()) {
        setErr(error, trCorpusF("Observation record was not found."));
        return {};
    }
    setErr(error, QString());
    return q.value(0).toString().toUtf8();
}

bool CorpusIndex::deleteObservation(const QString &sha256, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    const QString sha = sha256.trimmed().toLower();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM hardware_observations WHERE sha256 = ?"));
    q.addBindValue(sha);
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot delete observation record: %1").arg(q.lastError().text()));
        return false;
    }
    if (q.numRowsAffected() <= 0) {
        setErr(error, trCorpusF("Observation record was not found."));
        return false;
    }
    setErr(error, QString());
    return true;
}

bool CorpusIndex::upsertCampaign(const CorpusCampaignRecord &record, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    if (!isSafeToken(record.id, 128) || record.schema.size() > 128 || record.name.trimmed().isEmpty() || record.name.size() > 256 || !isSafeToken(record.state, 32) || record.manifest.isEmpty()) {
        setErr(error, trCorpusF("Campaign id/schema/name/state/manifest is missing or exceeds bounds."));
        return false;
    }
    const QByteArray manifestBytes = QJsonDocument(record.manifest).toJson(QJsonDocument::Compact);
    const QByteArray resultBytes = QJsonDocument(record.result).toJson(QJsonDocument::Compact);
    const QByteArray metaBytes = QJsonDocument(record.metadata).toJson(QJsonDocument::Compact);
    if (manifestBytes.size() > 16 * 1024 * 1024 || resultBytes.size() > 64 * 1024 * 1024 || metaBytes.size() > 1024 * 1024) {
        setErr(error, trCorpusF("Campaign manifest/result/metadata exceeds its size bound."));
        return false;
    }
    QString manifestSha = record.manifestSha256.trimmed();
    if (!isHexSha(manifestSha)) {
        const QByteArray canon = canonicalJson(QJsonValue(record.manifest));
        manifestSha = qualitySha256Hex(canon.isEmpty() ? manifestBytes : canon);
    }
    const QString created = record.createdAt.isEmpty() || !validTimestamp(record.createdAt) ? nowUtc() : record.createdAt;
    const QString updated = record.updatedAt.isEmpty() || !validTimestamp(record.updatedAt) ? created : record.updatedAt;
    if (!db_.transaction()) {
        setErr(error, trCorpusF("Cannot start campaign upsert transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO experiment_campaigns(id, schema, name, state, workspace, created_at, updated_at, manifest_sha256, "
                             "manifest_json, result_json, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(record.id, 128));
    q.addBindValue(nonNull(record.schema, 128));
    q.addBindValue(nonNull(record.name, 256));
    q.addBindValue(nonNull(record.state, 32));
    q.addBindValue(nonNull(record.workspace, 500));
    q.addBindValue(nonNull(created, 64));
    q.addBindValue(nonNull(updated, 64));
    q.addBindValue(manifestSha);
    q.addBindValue(QString::fromUtf8(manifestBytes));
    q.addBindValue(QString::fromUtf8(resultBytes));
    q.addBindValue(QString::fromUtf8(metaBytes));
    if (!q.exec()) {
        const QString err = q.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot store campaign record: %1").arg(err));
        return false;
    }
    QSqlQuery del(db_);
    del.prepare(QStringLiteral("DELETE FROM campaign_experiment_links WHERE campaign_id = ?"));
    del.addBindValue(nonNull(record.id, 128));
    if (!del.exec()) {
        const QString err = del.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot refresh campaign experiment links: %1").arg(err));
        return false;
    }
    const QJsonArray experiments = record.result.value(QStringLiteral("experiments")).toArray();
    int index = 0;
    for (const QJsonValue &ev : experiments) {
        if (index >= 512)
            break;
        const QJsonObject e = ev.toObject();
        QSqlQuery lq(db_);
        lq.prepare(QStringLiteral("INSERT OR REPLACE INTO campaign_experiment_links(campaign_id, item_index, experiment_id, state, cached, result_sha256, "
                                  "profile_id, firmware_sha) VALUES(?, ?, ?, ?, ?, ?, ?, ?)"));
        lq.addBindValue(nonNull(record.id, 128));
        lq.addBindValue(index);
        lq.addBindValue(nonNull(e.value(QStringLiteral("experimentId")).toString(), 160));
        lq.addBindValue(nonNull(e.value(QStringLiteral("state")).toString(), 32));
        lq.addBindValue(e.value(QStringLiteral("cached")).toBool(false) ? 1 : 0);
        lq.addBindValue(nonNull(e.value(QStringLiteral("resultSha256")).toString(), 64));
        lq.addBindValue(nonNull(e.value(QStringLiteral("profileId")).toString(), 160));
        lq.addBindValue(nonNull(e.value(QStringLiteral("firmwareSha256")).toString(), 64));
        if (!lq.exec()) {
            const QString err = lq.lastError().text();
            db_.rollback();
            setErr(error, trCorpusF("Cannot store campaign experiment link: %1").arg(err));
            return false;
        }
        ++index;
    }
    if (!db_.commit()) {
        const QString err = db_.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot commit campaign record: %1").arg(err));
        return false;
    }
    setErr(error, QString());
    return true;
}

std::optional<CorpusCampaignRecord> CorpusIndex::campaign(const QString &id, QString *error) const
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, schema, name, state, workspace, created_at, updated_at, manifest_sha256, manifest_json, result_json, metadata_json "
                             "FROM experiment_campaigns WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Campaign lookup failed: %1").arg(q.lastError().text()));
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    CorpusCampaignRecord r;
    r.id = q.value(0).toString();
    r.schema = q.value(1).toString();
    r.name = q.value(2).toString();
    r.state = q.value(3).toString();
    r.workspace = q.value(4).toString();
    r.createdAt = q.value(5).toString();
    r.updatedAt = q.value(6).toString();
    r.manifestSha256 = q.value(7).toString();
    parseMeta(q.value(8), r.manifest, 16 * 1024 * 1024);
    parseMeta(q.value(9), r.result, 64 * 1024 * 1024);
    parseMeta(q.value(10), r.metadata, 1024 * 1024);
    return r;
}

QVector<CorpusCampaignRecord> CorpusIndex::campaigns(const QString &state, const QString &text, int limit, int offset, QString *error) const
{
    QVector<CorpusCampaignRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 200 : limit, 1, 1000);
    const int off = std::clamp(offset, 0, 1000000);
    QString sql = QStringLiteral("SELECT id, schema, name, state, workspace, created_at, updated_at, manifest_sha256, manifest_json, result_json, metadata_json "
                                 "FROM experiment_campaigns");
    QStringList where;
    QVariantList binds;
    if (!state.trimmed().isEmpty()) {
        where.append(QStringLiteral("state = ?"));
        binds.append(state.trimmed().left(32));
    }
    if (!text.trimmed().isEmpty()) {
        const QString pat = likeEscape(text.trimmed());
        where.append(QStringLiteral("(id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR state LIKE ? ESCAPE '\\' OR workspace LIKE ? ESCAPE '\\' OR metadata_json LIKE ? ESCAPE '\\')"));
        for (int i = 0; i < 5; ++i)
            binds.append(pat);
    }
    if (!where.isEmpty())
        sql += QStringLiteral(" WHERE ") + where.join(QStringLiteral(" AND "));
    sql += QStringLiteral(" ORDER BY updated_at DESC, id LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    q.prepare(sql);
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setErr(error, trCorpusF("Campaign query failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CorpusCampaignRecord r;
        r.id = q.value(0).toString();
        r.schema = q.value(1).toString();
        r.name = q.value(2).toString();
        r.state = q.value(3).toString();
        r.workspace = q.value(4).toString();
        r.createdAt = q.value(5).toString();
        r.updatedAt = q.value(6).toString();
        r.manifestSha256 = q.value(7).toString();
        parseMeta(q.value(8), r.manifest, 16 * 1024 * 1024);
        parseMeta(q.value(9), r.result, 64 * 1024 * 1024);
        parseMeta(q.value(10), r.metadata, 1024 * 1024);
        out.append(r);
    }
    return out;
}

QVector<CorpusCaseSearchRecord> CorpusIndex::searchCaseRecords(const QString &text, const QString &kind, int limit, int offset,
                                                               QString *error) const
{
    QVector<CorpusCaseSearchRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    const QString needle = text.trimmed();
    if (needle.size() > 200) {
        setErr(error, trCorpusF("Case search text exceeds 200 characters."));
        return out;
    }
    const QString kindFilter = kind.trimmed();
    static const QSet<QString> kinds = {QStringLiteral("investigation_case"), QStringLiteral("case_evidence"), QStringLiteral("case_hypothesis"),
                                        QStringLiteral("case_finding"), QStringLiteral("case_evidence_link")};
    if (!kindFilter.isEmpty() && !kinds.contains(kindFilter)) {
        setErr(error, trCorpusF("Unsupported case search kind '%1'.").arg(kindFilter.left(64)));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 100 : limit, 1, 500);
    const int off = std::clamp(offset, 0, 100000);
    const QString pattern = likeEscape(needle);
    QStringList branches;
    QVariantList binds;
    auto addBranch = [&](const QString &kindName, const QString &selectColumns, const QString &fromWhere, const QString &haystack) {
        if (!kindFilter.isEmpty() && kindFilter != kindName)
            return;
        QString b = QStringLiteral("SELECT '") + kindName + QStringLiteral("' AS kind, ") + selectColumns + QStringLiteral(" FROM ") +
                    fromWhere;
        if (!needle.isEmpty()) {
            b += QStringLiteral(" WHERE (") + haystack + QStringLiteral(") LIKE ? ESCAPE '\\'");
            binds.append(pattern);
        }
        branches.append(b);
    };
    addBranch(QStringLiteral("investigation_case"), QStringLiteral("id AS case_id, id AS record_id, title AS title, description AS snippet"),
              QStringLiteral("investigation_cases"),
              QStringLiteral("id || ' ' || title || ' ' || description || ' ' || status || ' ' || metadata_json"));
    addBranch(QStringLiteral("case_evidence"), QStringLiteral("case_id, id AS record_id, title AS title, (kind || ' - ' || domain || ' - ' || availability || ' - ' || description || ' - ' || source_ref) AS snippet"),
              QStringLiteral("case_evidence"),
              QStringLiteral("id || ' ' || case_id || ' ' || kind || ' ' || domain || ' ' || title || ' ' || description || ' ' || source_ref || ' ' || availability || ' ' || metadata_json"));
    addBranch(QStringLiteral("case_hypothesis"), QStringLiteral("case_id, id AS record_id, title AS title, (statement || ' - ' || status) AS snippet"),
              QStringLiteral("case_hypotheses"),
              QStringLiteral("id || ' ' || case_id || ' ' || title || ' ' || statement || ' ' || status || ' ' || metadata_json"));
    addBranch(QStringLiteral("case_finding"), QStringLiteral("case_id, id AS record_id, title AS title, (statement || ' - ' || classification) AS snippet"),
              QStringLiteral("case_findings"),
              QStringLiteral("id || ' ' || case_id || ' ' || hypothesis_id || ' ' || title || ' ' || statement || ' ' || classification || ' ' || metadata_json"));
    addBranch(QStringLiteral("case_evidence_link"),
              QStringLiteral("e.case_id AS case_id, (l.subject_kind || ':' || l.subject_id || '->' || l.evidence_id || ':' || l.relation) AS record_id, l.relation AS title, (l.note || ' - ' || l.subject_kind || ' ' || l.subject_id || ' evidence ' || l.evidence_id) AS snippet"),
              QStringLiteral("case_evidence_links l JOIN case_evidence e ON e.id = l.evidence_id"),
              QStringLiteral("l.subject_kind || ' ' || l.subject_id || ' ' || l.evidence_id || ' ' || l.relation || ' ' || l.note || ' ' || e.case_id || ' ' || e.title"));
    if (branches.isEmpty())
        return out;
    const QString sql = branches.join(QStringLiteral(" UNION ALL ")) + QStringLiteral(" ORDER BY kind, case_id, record_id LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    if (!q.prepare(sql)) {
        setErr(error, trCorpusF("Case search query could not be prepared: %1").arg(q.lastError().text()));
        return out;
    }
    for (const QVariant &b : binds)
        q.addBindValue(b);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setErr(error, trCorpusF("Case search failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CorpusCaseSearchRecord r;
        r.kind = q.value(0).toString();
        r.caseId = q.value(1).toString();
        r.id = q.value(2).toString();
        r.title = q.value(3).toString().left(512);
        r.snippet = q.value(4).toString().left(2048);
        out.append(r);
    }
    if (error)
        error->clear();
    return out;
}

bool CorpusIndex::addInvestigationCase(const InvestigationCaseRecord &record, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> statuses = {QStringLiteral("open"), QStringLiteral("active"), QStringLiteral("on_hold"),
                                           QStringLiteral("resolved"), QStringLiteral("closed"), QStringLiteral("archived")};
    if (!isSafeToken(record.id, 128) || record.title.trimmed().isEmpty() || record.title.size() > 256 || record.description.size() > 16384 || !statuses.contains(record.status) || QJsonDocument(record.metadata).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024) {
        setErr(error, trCorpusF("Investigation case id/title/status/description/metadata is missing or invalid."));
        return false;
    }
    const QString created = record.createdAt.isEmpty() || !validTimestamp(record.createdAt) ? nowUtc() : record.createdAt;
    const QString modified = record.modifiedAt.isEmpty() || !validTimestamp(record.modifiedAt) ? created : record.modifiedAt;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO investigation_cases(id, title, description, status, created_at, modified_at, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(record.id, 128));
    q.addBindValue(nonNull(record.title, 256));
    q.addBindValue(nonNull(record.description, 16384));
    q.addBindValue(nonNull(record.status, 32));
    q.addBindValue(nonNull(created, 64));
    q.addBindValue(nonNull(modified, 64));
    q.addBindValue(compactJson(record.metadata));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot create investigation case: %1").arg(q.lastError().text()));
        return false;
    }
    setErr(error, QString());
    return true;
}

bool CorpusIndex::updateInvestigationCase(const QString &id, const QString &title, const QString &description, const QString &status,
                                          const QJsonObject &metadata, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    const auto existing = investigationCase(id, error);
    if (!existing)
        return false;
    static const QSet<QString> statuses = {QStringLiteral("open"), QStringLiteral("active"), QStringLiteral("on_hold"),
                                           QStringLiteral("resolved"), QStringLiteral("closed"), QStringLiteral("archived")};
    const QString newTitle = title.trimmed().isEmpty() ? existing->title : title.trimmed();
    const QString newDesc = description.isNull() ? existing->description : description.left(16384);
    const QString newStatus = status.trimmed().isEmpty() ? existing->status : status.trimmed();
    const QJsonObject newMeta = metadata.isEmpty() ? existing->metadata : metadata;
    if (newTitle.size() > 256 || !statuses.contains(newStatus) || QJsonDocument(newMeta).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024) {
        setErr(error, trCorpusF("Investigation case update fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("UPDATE investigation_cases SET title = ?, description = ?, status = ?, modified_at = ?, metadata_json = ? WHERE id = ?"));
    q.addBindValue(nonNull(newTitle, 256));
    q.addBindValue(newDesc);
    q.addBindValue(nonNull(newStatus, 32));
    q.addBindValue(nowUtc());
    q.addBindValue(compactJson(newMeta));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot update investigation case: %1").arg(q.lastError().text()));
        return false;
    }
    setErr(error, QString());
    return true;
}

std::optional<InvestigationCaseRecord> CorpusIndex::investigationCase(const QString &id, QString *error) const
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, title, description, status, created_at, modified_at, metadata_json FROM investigation_cases WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Investigation case lookup failed: %1").arg(q.lastError().text()));
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    InvestigationCaseRecord r;
    r.id = q.value(0).toString();
    r.title = q.value(1).toString();
    r.description = q.value(2).toString();
    r.status = q.value(3).toString();
    r.createdAt = q.value(4).toString();
    r.modifiedAt = q.value(5).toString();
    parseMeta(q.value(6), r.metadata, 2 * 1024 * 1024);
    return r;
}

QVector<InvestigationCaseRecord> CorpusIndex::investigationCases(const QString &status, const QString &text, int limit, int offset,
                                                                 QString *error) const
{
    QVector<InvestigationCaseRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 200 : limit, 1, 1000);
    const int off = std::clamp(offset, 0, 1000000);
    QString sql = QStringLiteral("SELECT id, title, description, status, created_at, modified_at, metadata_json FROM investigation_cases");
    QStringList where;
    QVariantList binds;
    if (!status.trimmed().isEmpty()) {
        where.append(QStringLiteral("status = ?"));
        binds.append(status.trimmed().left(32));
    }
    if (!text.trimmed().isEmpty()) {
        const QString pat = likeEscape(text.trimmed());
        where.append(QStringLiteral("(id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR metadata_json LIKE ? ESCAPE '\\')"));
        for (int i = 0; i < 4; ++i)
            binds.append(pat);
    }
    if (!where.isEmpty())
        sql += QStringLiteral(" WHERE ") + where.join(QStringLiteral(" AND "));
    sql += QStringLiteral(" ORDER BY modified_at DESC, id LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    q.prepare(sql);
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setErr(error, trCorpusF("Investigation case query failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        InvestigationCaseRecord r;
        r.id = q.value(0).toString();
        r.title = q.value(1).toString();
        r.description = q.value(2).toString();
        r.status = q.value(3).toString();
        r.createdAt = q.value(4).toString();
        r.modifiedAt = q.value(5).toString();
        parseMeta(q.value(6), r.metadata, 2 * 1024 * 1024);
        out.append(r);
    }
    return out;
}

bool CorpusIndex::deleteInvestigationCase(const QString &id, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    if (!db_.transaction()) {
        setErr(error, trCorpusF("Cannot start case deletion transaction."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM investigation_cases WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec() || q.numRowsAffected() <= 0) {
        const QString err = q.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot delete investigation case: %1").arg(err.isEmpty() ? trCorpusF("case not found") : err));
        return false;
    }
    // Links have no FK to hypothesis/finding subjects; remove any orphaned link rows for deleted case evidence/subjects.
    QSqlQuery dl(db_);
    if (!dl.exec(QStringLiteral("DELETE FROM case_evidence_links WHERE evidence_id NOT IN (SELECT id FROM case_evidence) OR "
                                "(subject_kind = 'hypothesis' AND subject_id NOT IN (SELECT id FROM case_hypotheses)) OR "
                                "(subject_kind = 'finding' AND subject_id NOT IN (SELECT id FROM case_findings))"))) {
        const QString err = dl.lastError().text();
        db_.rollback();
        setErr(error, err);
        return false;
    }
    if (!db_.commit()) {
        const QString err = db_.lastError().text();
        db_.rollback();
        setErr(error, err);
        return false;
    }
    setErr(error, QString());
    return true;
}

bool CorpusIndex::addCaseEvidence(const CaseEvidenceRecord &record, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> avail = {QStringLiteral("available"), QStringLiteral("missing"), QStringLiteral("redacted"),
                                        QStringLiteral("superseded"), QStringLiteral("unresolved_in_corpus"), QStringLiteral("unverifiable")};
    if (!isSafeToken(record.id, 128) || !isSafeToken(record.caseId, 128) || !isSafeToken(record.kind, 64) || !isKnownObservationDomain(record.domain) || !avail.contains(record.availability) || record.title.trimmed().isEmpty() || record.title.size() > 256 || record.description.size() > 8192 || (record.sha256.size() > 0 && !isHexSha(record.sha256)) || record.sourceRef.size() > 256 || QJsonDocument(record.metadata).toJson(QJsonDocument::Compact).size() > 512 * 1024) {
        setErr(error, trCorpusF("Case evidence id/case/kind/domain/availability/metadata is missing or invalid."));
        return false;
    }
    if (!caseExists(db_, record.caseId)) {
        setErr(error, trCorpusF("Investigation case does not exist for case evidence."));
        return false;
    }
    const QString created = record.createdAt.isEmpty() || !validTimestamp(record.createdAt) ? nowUtc() : record.createdAt;
    if (!db_.transaction()) {
        setErr(error, trCorpusF("Cannot start evidence transaction."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO case_evidence(id, case_id, kind, domain, title, description, sha256, source_ref, availability, metadata_json, created_at) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(record.id, 128));
    q.addBindValue(nonNull(record.caseId, 128));
    q.addBindValue(nonNull(record.kind, 64));
    q.addBindValue(nonNull(record.domain, 96));
    q.addBindValue(nonNull(record.title, 256));
    q.addBindValue(nonNull(record.description, 8192));
    q.addBindValue(nonNull(record.sha256, 64));
    q.addBindValue(nonNull(record.sourceRef, 256));
    q.addBindValue(nonNull(record.availability, 32));
    q.addBindValue(compactJson(record.metadata));
    q.addBindValue(nonNull(created, 64));
    if (!q.exec()) {
        const QString err = q.lastError().text();
        db_.rollback();
        setErr(error, trCorpusF("Cannot add case evidence: %1").arg(err));
        return false;
    }
    if (!touchCase(db_, record.caseId, error)) {
        db_.rollback();
        return false;
    }
    if (!db_.commit()) {
        const QString err = db_.lastError().text();
        db_.rollback();
        setErr(error, err);
        return false;
    }
    setErr(error, QString());
    return true;
}

namespace {
CaseEvidenceRecord readCaseEvidenceRow(const QSqlQuery &q)
{
    CaseEvidenceRecord r;
    r.id = q.value(0).toString();
    r.caseId = q.value(1).toString();
    r.kind = q.value(2).toString();
    r.domain = q.value(3).toString();
    r.title = q.value(4).toString();
    r.description = q.value(5).toString();
    r.sha256 = q.value(6).toString();
    r.sourceRef = q.value(7).toString();
    r.availability = q.value(8).toString();
    parseMeta(q.value(9), r.metadata, 512 * 1024);
    r.createdAt = q.value(10).toString();
    return r;
}

void resolveCaseEvidenceInCorpus(const QSqlDatabase &db, CaseEvidenceRecord &r)
{
    r.resolvedInCorpus = false;
    r.resolutionDetail.clear();
    if (r.availability == QStringLiteral("missing")) {
        r.resolutionDetail = trCorpusF("Evidence was marked missing by the analyst/case record.");
        return;
    }
    if (r.availability == QStringLiteral("superseded")) {
        r.resolutionDetail = trCorpusF("Evidence was superseded by another recorded item; the original reference is retained.");
        return;
    }
    if (r.availability == QStringLiteral("redacted")) {
        r.resolutionDetail = trCorpusF("Evidence is redacted; sensitive content is intentionally unavailable.");
        return;
    }
    if (r.availability == QStringLiteral("unverifiable")) {
        r.resolutionDetail = trCorpusF("Evidence is marked unverifiable; integrity/availability cannot be confirmed from this corpus.");
        return;
    }
    auto exists = [&](const QString &sql, const QVariant &bind) {
        QSqlQuery q(db);
        q.prepare(sql);
        q.addBindValue(bind);
        return q.exec() && q.next();
    };
    if (!r.sha256.isEmpty()) {
        if (exists(QStringLiteral("SELECT 1 FROM firmwares WHERE sha256 = ?"), r.sha256)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced firmware digest exists in this corpus.");
            return;
        }
        if (exists(QStringLiteral("SELECT 1 FROM hardware_observations WHERE sha256 = ?"), r.sha256)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced observation digest exists in this corpus.");
            return;
        }
        if (exists(QStringLiteral("SELECT 1 FROM lab_records WHERE sha256 = ?"), r.sha256)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced laboratory record digest exists in this corpus.");
            return;
        }
    }
    if (r.sourceRef.startsWith(QStringLiteral("observation:"))) {
        const QString sha = r.sourceRef.mid(QStringLiteral("observation:").size()).section(QLatin1Char(':'), 0, 0);
        if (exists(QStringLiteral("SELECT 1 FROM hardware_observations WHERE sha256 = ?"), sha)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced observation exists in this corpus.");
            return;
        }
    } else if (r.sourceRef.startsWith(QStringLiteral("firmware:"))) {
        const QString sha = r.sourceRef.mid(QStringLiteral("firmware:").size()).section(QLatin1Char(':'), 0, 0);
        if (exists(QStringLiteral("SELECT 1 FROM firmwares WHERE sha256 = ?"), sha)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced firmware exists in this corpus.");
            return;
        }
    } else if (r.sourceRef.startsWith(QStringLiteral("lab:"))) {
        const QString exp = r.sourceRef.mid(QStringLiteral("lab:").size()).section(QLatin1Char(':'), 0, 0);
        if (exists(QStringLiteral("SELECT 1 FROM lab_records WHERE experiment_id = ?"), exp)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced laboratory experiment exists in this corpus.");
            return;
        }
    } else if (r.sourceRef.startsWith(QStringLiteral("case:"))) {
        const QString other = r.sourceRef.mid(QStringLiteral("case:").size()).section(QLatin1Char(':'), 0, 0);
        if (exists(QStringLiteral("SELECT 1 FROM investigation_cases WHERE id = ?"), other)) {
            r.resolvedInCorpus = true;
            r.resolutionDetail = trCorpusF("Referenced investigation case exists in this corpus.");
            return;
        }
    }
    r.resolutionDetail = trCorpusF("Evidence source/digest is not present in this corpus; it may be external, moved, deleted or superseded. The case reference is retained without fabricating resolution.");
}
} // namespace

QVector<CaseEvidenceRecord> CorpusIndex::caseEvidence(const QString &caseId, QString *error) const
{
    QVector<CaseEvidenceRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, case_id, kind, domain, title, description, sha256, source_ref, availability, metadata_json, created_at "
                             "FROM case_evidence WHERE case_id = ? ORDER BY created_at, id"));
    q.addBindValue(nonNull(caseId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Case evidence lookup failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CaseEvidenceRecord r = readCaseEvidenceRow(q);
        resolveCaseEvidenceInCorpus(db_, r);
        out.append(r);
    }
    return out;
}

std::optional<CaseEvidenceRecord> CorpusIndex::caseEvidenceItem(const QString &evidenceId, QString *error) const
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, case_id, kind, domain, title, description, sha256, source_ref, availability, metadata_json, created_at "
                             "FROM case_evidence WHERE id = ?"));
    q.addBindValue(nonNull(evidenceId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Case evidence lookup failed: %1").arg(q.lastError().text()));
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    CaseEvidenceRecord r = readCaseEvidenceRow(q);
    resolveCaseEvidenceInCorpus(db_, r);
    return r;
}

bool CorpusIndex::deleteCaseEvidence(const QString &evidenceId, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    const auto item = caseEvidenceItem(evidenceId, error);
    if (!item)
        return false;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM case_evidence WHERE id = ?"));
    q.addBindValue(nonNull(evidenceId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot delete case evidence: %1").arg(q.lastError().text()));
        return false;
    }
    touchCase(db_, item->caseId, nullptr);
    setErr(error, QString());
    return true;
}

bool CorpusIndex::addCaseHypothesis(const CaseHypothesisRecord &record, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> statuses = {QStringLiteral("proposed"), QStringLiteral("supported"), QStringLiteral("contradicted"),
                                           QStringLiteral("inconclusive"), QStringLiteral("rejected"), QStringLiteral("open")};
    if (!isSafeToken(record.id, 128) || !isSafeToken(record.caseId, 128) || record.title.trimmed().isEmpty() || record.title.size() > 256 || record.statement.trimmed().isEmpty() || record.statement.size() > 8192 || !statuses.contains(record.status) || QJsonDocument(record.metadata).toJson(QJsonDocument::Compact).size() > 512 * 1024) {
        setErr(error, trCorpusF("Hypothesis id/case/title/statement/status is missing or invalid."));
        return false;
    }
    if (!caseExists(db_, record.caseId)) {
        setErr(error, trCorpusF("Investigation case does not exist for hypothesis."));
        return false;
    }
    const QString created = record.createdAt.isEmpty() || !validTimestamp(record.createdAt) ? nowUtc() : record.createdAt;
    const QString updated = record.updatedAt.isEmpty() || !validTimestamp(record.updatedAt) ? created : record.updatedAt;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO case_hypotheses(id, case_id, title, statement, status, created_at, updated_at, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(record.id, 128));
    q.addBindValue(nonNull(record.caseId, 128));
    q.addBindValue(nonNull(record.title, 256));
    q.addBindValue(nonNull(record.statement, 8192));
    q.addBindValue(nonNull(record.status, 32));
    q.addBindValue(nonNull(created, 64));
    q.addBindValue(nonNull(updated, 64));
    q.addBindValue(compactJson(record.metadata));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot add hypothesis: %1").arg(q.lastError().text()));
        return false;
    }
    touchCase(db_, record.caseId, nullptr);
    setErr(error, QString());
    return true;
}

bool CorpusIndex::updateCaseHypothesisStatus(const QString &id, const QString &status, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> statuses = {QStringLiteral("proposed"), QStringLiteral("supported"), QStringLiteral("contradicted"),
                                           QStringLiteral("inconclusive"), QStringLiteral("rejected"), QStringLiteral("open")};
    if (!statuses.contains(status.trimmed())) {
        setErr(error, trCorpusF("Unsupported hypothesis status."));
        return false;
    }
    QSqlQuery lookup(db_);
    lookup.prepare(QStringLiteral("SELECT case_id FROM case_hypotheses WHERE id = ?"));
    lookup.addBindValue(id.trimmed().left(128));
    if (!lookup.exec() || !lookup.next()) {
        setErr(error, trCorpusF("Hypothesis was not found."));
        return false;
    }
    const QString caseId = lookup.value(0).toString();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("UPDATE case_hypotheses SET status = ?, updated_at = ? WHERE id = ?"));
    q.addBindValue(nonNull(status.trimmed(), 32));
    q.addBindValue(nowUtc());
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot update hypothesis status: %1").arg(q.lastError().text()));
        return false;
    }
    touchCase(db_, caseId, nullptr);
    setErr(error, QString());
    return true;
}

QVector<CaseHypothesisRecord> CorpusIndex::caseHypotheses(const QString &caseId, QString *error) const
{
    QVector<CaseHypothesisRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, case_id, title, statement, status, created_at, updated_at, metadata_json FROM case_hypotheses "
                             "WHERE case_id = ? ORDER BY created_at, id"));
    q.addBindValue(nonNull(caseId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Hypothesis lookup failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CaseHypothesisRecord r;
        r.id = q.value(0).toString();
        r.caseId = q.value(1).toString();
        r.title = q.value(2).toString();
        r.statement = q.value(3).toString();
        r.status = q.value(4).toString();
        r.createdAt = q.value(5).toString();
        r.updatedAt = q.value(6).toString();
        parseMeta(q.value(7), r.metadata, 512 * 1024);
        out.append(r);
    }
    return out;
}

bool CorpusIndex::deleteCaseHypothesis(const QString &id, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    QSqlQuery lookup(db_);
    lookup.prepare(QStringLiteral("SELECT case_id FROM case_hypotheses WHERE id = ?"));
    lookup.addBindValue(id.trimmed().left(128));
    if (!lookup.exec() || !lookup.next()) {
        setErr(error, trCorpusF("Hypothesis was not found."));
        return false;
    }
    const QString caseId = lookup.value(0).toString();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM case_hypotheses WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot delete hypothesis: %1").arg(q.lastError().text()));
        return false;
    }
    QSqlQuery dl(db_);
    dl.prepare(QStringLiteral("DELETE FROM case_evidence_links WHERE subject_kind = 'hypothesis' AND subject_id = ?"));
    dl.addBindValue(nonNull(id.trimmed(), 128));
    if (!dl.exec()) {
        setErr(error, dl.lastError().text());
        return false;
    }
    touchCase(db_, caseId, nullptr);
    setErr(error, QString());
    return true;
}

bool CorpusIndex::addCaseFinding(const CaseFindingRecord &record, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> classes = {QStringLiteral("analyst_authored"), QStringLiteral("derived_from_evidence"),
                                          QStringLiteral("parser_fact"), QStringLiteral("hypothesis_evaluation")};
    if (!isSafeToken(record.id, 128) || !isSafeToken(record.caseId, 128) || record.title.trimmed().isEmpty() || record.title.size() > 256 || record.statement.trimmed().isEmpty() || record.statement.size() > 8192 || !classes.contains(record.classification) || QJsonDocument(record.metadata).toJson(QJsonDocument::Compact).size() > 512 * 1024) {
        setErr(error, trCorpusF("Finding id/case/title/statement/classification is missing or invalid."));
        return false;
    }
    if (!caseExists(db_, record.caseId)) {
        setErr(error, trCorpusF("Investigation case does not exist for finding."));
        return false;
    }
    if (!record.hypothesisId.isEmpty()) {
        QSqlQuery hq(db_);
        hq.prepare(QStringLiteral("SELECT case_id FROM case_hypotheses WHERE id = ?"));
        hq.addBindValue(record.hypothesisId.left(128));
        if (!hq.exec() || !hq.next() || hq.value(0).toString() != record.caseId) {
            setErr(error, trCorpusF("Finding hypothesis does not exist in the same investigation case."));
            return false;
        }
    }
    const QString created = record.createdAt.isEmpty() || !validTimestamp(record.createdAt) ? nowUtc() : record.createdAt;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO case_findings(id, case_id, hypothesis_id, title, statement, classification, created_at, metadata_json) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(record.id, 128));
    q.addBindValue(nonNull(record.caseId, 128));
    q.addBindValue(nonNull(record.hypothesisId, 128));
    q.addBindValue(nonNull(record.title, 256));
    q.addBindValue(nonNull(record.statement, 8192));
    q.addBindValue(nonNull(record.classification, 64));
    q.addBindValue(nonNull(created, 64));
    q.addBindValue(compactJson(record.metadata));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot add finding: %1").arg(q.lastError().text()));
        return false;
    }
    touchCase(db_, record.caseId, nullptr);
    setErr(error, QString());
    return true;
}

QVector<CaseFindingRecord> CorpusIndex::caseFindings(const QString &caseId, QString *error) const
{
    QVector<CaseFindingRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id, case_id, hypothesis_id, title, statement, classification, created_at, metadata_json FROM case_findings "
                             "WHERE case_id = ? ORDER BY created_at, id"));
    q.addBindValue(nonNull(caseId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Finding lookup failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CaseFindingRecord r;
        r.id = q.value(0).toString();
        r.caseId = q.value(1).toString();
        r.hypothesisId = q.value(2).toString();
        r.title = q.value(3).toString();
        r.statement = q.value(4).toString();
        r.classification = q.value(5).toString();
        r.createdAt = q.value(6).toString();
        parseMeta(q.value(7), r.metadata, 512 * 1024);
        out.append(r);
    }
    return out;
}

bool CorpusIndex::deleteCaseFinding(const QString &id, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    QSqlQuery lookup(db_);
    lookup.prepare(QStringLiteral("SELECT case_id FROM case_findings WHERE id = ?"));
    lookup.addBindValue(id.trimmed().left(128));
    if (!lookup.exec() || !lookup.next()) {
        setErr(error, trCorpusF("Finding was not found."));
        return false;
    }
    const QString caseId = lookup.value(0).toString();
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM case_findings WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot delete finding: %1").arg(q.lastError().text()));
        return false;
    }
    QSqlQuery dl(db_);
    dl.prepare(QStringLiteral("DELETE FROM case_evidence_links WHERE subject_kind = 'finding' AND subject_id = ?"));
    dl.addBindValue(nonNull(id.trimmed(), 128));
    if (!dl.exec()) {
        setErr(error, dl.lastError().text());
        return false;
    }
    touchCase(db_, caseId, nullptr);
    setErr(error, QString());
    return true;
}

bool CorpusIndex::addCaseEvidenceLink(const CaseEvidenceLinkRecord &link, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    static const QSet<QString> relations = {QStringLiteral("supporting"), QStringLiteral("contradicting"), QStringLiteral("contextual")};
    if (!isSafeToken(link.subjectKind, 16) || !isSafeToken(link.subjectId, 128) || !isSafeToken(link.evidenceId, 128) || !relations.contains(link.relation) || link.note.size() > 2048) {
        setErr(error, trCorpusF("Case evidence link subject/evidence/relation is missing or invalid."));
        return false;
    }
    const auto ev = caseEvidenceItem(link.evidenceId, error);
    if (!ev)
        return false;
    if (!subjectBelongsToCase(db_, link.subjectKind, link.subjectId, ev->caseId)) {
        setErr(error, trCorpusF("Evidence link subject does not exist in the evidence's investigation case."));
        return false;
    }
    const QString created = link.createdAt.isEmpty() || !validTimestamp(link.createdAt) ? nowUtc() : link.createdAt;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT INTO case_evidence_links(subject_kind, subject_id, evidence_id, relation, note, created_at) VALUES(?, ?, ?, ?, ?, ?) "
                             "ON CONFLICT(subject_kind, subject_id, evidence_id, relation) DO UPDATE SET note = excluded.note"));
    q.addBindValue(nonNull(link.subjectKind, 16));
    q.addBindValue(nonNull(link.subjectId, 128));
    q.addBindValue(nonNull(link.evidenceId, 128));
    q.addBindValue(nonNull(link.relation, 16));
    q.addBindValue(nonNull(link.note, 2048));
    q.addBindValue(nonNull(created, 64));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot store case evidence link: %1").arg(q.lastError().text()));
        return false;
    }
    touchCase(db_, ev->caseId, nullptr);
    setErr(error, QString());
    return true;
}

bool CorpusIndex::removeCaseEvidenceLink(const QString &subjectKind, const QString &subjectId, const QString &evidenceId,
                                         const QString &relation, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM case_evidence_links WHERE subject_kind = ? AND subject_id = ? AND evidence_id = ? AND relation = ?"));
    q.addBindValue(nonNull(subjectKind, 16));
    q.addBindValue(nonNull(subjectId, 128));
    q.addBindValue(nonNull(evidenceId, 128));
    q.addBindValue(nonNull(relation, 16));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot remove case evidence link: %1").arg(q.lastError().text()));
        return false;
    }
    if (q.numRowsAffected() <= 0) {
        setErr(error, trCorpusF("Case evidence link was not found."));
        return false;
    }
    setErr(error, QString());
    return true;
}

QVector<CaseEvidenceLinkRecord> CorpusIndex::caseEvidenceLinks(const QString &caseId, const QString &subjectId, QString *error) const
{
    QVector<CaseEvidenceLinkRecord> out;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return out;
    }
    QString sql = QStringLiteral("SELECT l.subject_kind, l.subject_id, l.evidence_id, l.relation, l.note, e.case_id, e.title, e.domain, e.availability, e.sha256, l.created_at "
                                 "FROM case_evidence_links l JOIN case_evidence e ON e.id = l.evidence_id WHERE e.case_id = ?");
    if (!subjectId.trimmed().isEmpty())
        sql += QStringLiteral(" AND l.subject_id = ?");
    sql += QStringLiteral(" ORDER BY l.subject_kind, l.subject_id, l.relation, l.evidence_id");
    QSqlQuery q(db_);
    q.prepare(sql);
    q.addBindValue(nonNull(caseId.trimmed(), 128));
    if (!subjectId.trimmed().isEmpty())
        q.addBindValue(nonNull(subjectId.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Case evidence link lookup failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CaseEvidenceLinkRecord l;
        l.subjectKind = q.value(0).toString();
        l.subjectId = q.value(1).toString();
        l.evidenceId = q.value(2).toString();
        l.relation = q.value(3).toString();
        l.note = q.value(4).toString();
        l.caseId = q.value(5).toString();
        l.evidenceTitle = q.value(6).toString();
        l.evidenceDomain = q.value(7).toString();
        l.evidenceAvailability = q.value(8).toString();
        l.evidenceSha256 = q.value(9).toString();
        l.createdAt = q.value(10).toString();
        out.append(l);
    }
    return out;
}

bool CorpusIndex::recordBundleVerification(const QString &id, const QString &caseId, const QString &bundleSha256, const QString &schemaName,
                                           const QString &integrityStatus, const QString &signatureStatus, const QString &signerStatus,
                                           const QString &verifiedAt, const QJsonObject &verificationJson, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    if (!isSafeToken(id, 128) || !isHexSha(bundleSha256.toLower()) || schemaName.size() > 128 || integrityStatus.size() > 32 || signatureStatus.size() > 32 || signerStatus.size() > 32 || !validTimestamp(verifiedAt) || QJsonDocument(verificationJson).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024) {
        setErr(error, trCorpusF("Bundle verification record id/digest/statuses/timestamp is missing or invalid."));
        return false;
    }
    if (!caseId.isEmpty() && !caseExists(db_, caseId)) {
        setErr(error, trCorpusF("Bundle verification references a case that does not exist."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO bundle_verifications(id, case_id, bundle_sha256, schema_name, integrity_status, signature_status, "
                             "signer_status, verified_at, verification_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(nonNull(id, 128));
    q.addBindValue(nonNull(caseId, 128));
    q.addBindValue(bundleSha256.toLower());
    q.addBindValue(nonNull(schemaName, 128));
    q.addBindValue(nonNull(integrityStatus, 32));
    q.addBindValue(nonNull(signatureStatus, 32));
    q.addBindValue(nonNull(signerStatus, 32));
    q.addBindValue(nonNull(verifiedAt, 64));
    q.addBindValue(compactJson(verificationJson));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot store bundle verification record: %1").arg(q.lastError().text()));
        return false;
    }
    setErr(error, QString());
    return true;
}

QJsonObject CorpusIndex::bundleVerifications(const QString &caseId, int limit, QString *error) const
{
    QJsonArray arr;
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trCorpusF("Corpus is not open.")}, {QStringLiteral("records"), arr}};
    }
    const int lim = std::clamp(limit <= 0 ? 200 : limit, 1, 1000);
    QString sql = QStringLiteral("SELECT id, case_id, bundle_sha256, schema_name, integrity_status, signature_status, signer_status, verified_at, verification_json "
                                 "FROM bundle_verifications");
    if (!caseId.trimmed().isEmpty())
        sql += QStringLiteral(" WHERE case_id = ?");
    sql += QStringLiteral(" ORDER BY verified_at DESC, id LIMIT ?");
    QSqlQuery q(db_);
    q.prepare(sql);
    if (!caseId.trimmed().isEmpty())
        q.addBindValue(nonNull(caseId.trimmed(), 128));
    q.addBindValue(lim);
    if (!q.exec()) {
        setErr(error, trCorpusF("Bundle verification query failed: %1").arg(q.lastError().text()));
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), q.lastError().text()}, {QStringLiteral("records"), arr}};
    }
    while (q.next()) {
        QJsonObject verification;
        parseMeta(q.value(8), verification, 2 * 1024 * 1024);
        arr.append(QJsonObject{{QStringLiteral("id"), q.value(0).toString()}, {QStringLiteral("caseId"), q.value(1).toString()}, {QStringLiteral("bundleSha256"), q.value(2).toString()}, {QStringLiteral("schema"), q.value(3).toString()}, {QStringLiteral("integrityStatus"), q.value(4).toString()}, {QStringLiteral("signatureStatus"), q.value(5).toString()}, {QStringLiteral("signerStatus"), q.value(6).toString()}, {QStringLiteral("verifiedAt"), q.value(7).toString()}, {QStringLiteral("verification"), verification}});
    }
    return QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.bundle-verifications.v1")}, {QStringLiteral("recordCount"), arr.size()}, {QStringLiteral("records"), arr}};
}

bool CorpusIndex::deleteBundleVerification(const QString &id, QString *error)
{
    if (!open_) {
        setErr(error, trCorpusF("Corpus is not open."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM bundle_verifications WHERE id = ?"));
    q.addBindValue(nonNull(id.trimmed(), 128));
    if (!q.exec()) {
        setErr(error, trCorpusF("Cannot delete bundle verification: %1").arg(q.lastError().text()));
        return false;
    }
    if (q.numRowsAffected() <= 0) {
        setErr(error, trCorpusF("Bundle verification record was not found."));
        return false;
    }
    setErr(error, QString());
    return true;
}

QJsonObject corpusObservationToJson(const CorpusObservationRecord &r)
{
    return QJsonObject{{QStringLiteral("sha256"), r.sha256}, {QStringLiteral("documentId"), r.documentId}, {QStringLiteral("documentType"), r.documentType}, {QStringLiteral("observationDomain"), r.observationDomain}, {QStringLiteral("domainDescription"), observationDomainDescription(r.observationDomain)}, {QStringLiteral("schema"), r.schema}, {QStringLiteral("synthetic"), r.synthetic}, {QStringLiteral("sourceId"), r.sourceId}, {QStringLiteral("manufacturer"), r.manufacturer}, {QStringLiteral("productName"), r.productName}, {QStringLiteral("boardProduct"), r.boardProduct}, {QStringLiteral("firmwareSha256"), r.firmwareSha}, {QStringLiteral("observedAt"), r.observedAt}, {QStringLiteral("importedAt"), r.importedAt}, {QStringLiteral("metadata"), r.metadata}};
}

QJsonObject corpusCampaignToJson(const CorpusCampaignRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("schema"), r.schema}, {QStringLiteral("name"), r.name}, {QStringLiteral("state"), r.state}, {QStringLiteral("workspace"), r.workspace}, {QStringLiteral("createdAt"), r.createdAt}, {QStringLiteral("updatedAt"), r.updatedAt}, {QStringLiteral("manifestSha256"), r.manifestSha256}, {QStringLiteral("manifest"), r.manifest}, {QStringLiteral("result"), r.result}, {QStringLiteral("metadata"), r.metadata}};
}

QJsonObject investigationCaseToJson(const InvestigationCaseRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("title"), r.title}, {QStringLiteral("description"), r.description}, {QStringLiteral("status"), r.status}, {QStringLiteral("createdAt"), r.createdAt}, {QStringLiteral("modifiedAt"), r.modifiedAt}, {QStringLiteral("metadata"), r.metadata}};
}

QJsonObject caseEvidenceToJson(const CaseEvidenceRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("caseId"), r.caseId}, {QStringLiteral("kind"), r.kind}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("domainDescription"), observationDomainDescription(r.domain)}, {QStringLiteral("title"), r.title}, {QStringLiteral("description"), r.description}, {QStringLiteral("sha256"), r.sha256}, {QStringLiteral("sourceRef"), r.sourceRef}, {QStringLiteral("availability"), r.availability}, {QStringLiteral("resolvedInCorpus"), r.resolvedInCorpus}, {QStringLiteral("resolutionDetail"), r.resolutionDetail}, {QStringLiteral("metadata"), r.metadata}, {QStringLiteral("createdAt"), r.createdAt}};
}

QJsonObject caseHypothesisToJson(const CaseHypothesisRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("caseId"), r.caseId}, {QStringLiteral("title"), r.title}, {QStringLiteral("statement"), r.statement}, {QStringLiteral("status"), r.status}, {QStringLiteral("createdAt"), r.createdAt}, {QStringLiteral("updatedAt"), r.updatedAt}, {QStringLiteral("metadata"), r.metadata}};
}

QJsonObject caseFindingToJson(const CaseFindingRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("caseId"), r.caseId}, {QStringLiteral("hypothesisId"), r.hypothesisId}, {QStringLiteral("title"), r.title}, {QStringLiteral("statement"), r.statement}, {QStringLiteral("classification"), r.classification}, {QStringLiteral("createdAt"), r.createdAt}, {QStringLiteral("metadata"), r.metadata}};
}

QJsonObject caseEvidenceLinkToJson(const CaseEvidenceLinkRecord &r)
{
    return QJsonObject{{QStringLiteral("subjectKind"), r.subjectKind}, {QStringLiteral("subjectId"), r.subjectId}, {QStringLiteral("evidenceId"), r.evidenceId}, {QStringLiteral("relation"), r.relation}, {QStringLiteral("note"), r.note}, {QStringLiteral("caseId"), r.caseId}, {QStringLiteral("evidenceTitle"), r.evidenceTitle}, {QStringLiteral("evidenceDomain"), r.evidenceDomain}, {QStringLiteral("evidenceAvailability"), r.evidenceAvailability}, {QStringLiteral("evidenceSha256"), r.evidenceSha256}, {QStringLiteral("createdAt"), r.createdAt}};
}

} // namespace fs
