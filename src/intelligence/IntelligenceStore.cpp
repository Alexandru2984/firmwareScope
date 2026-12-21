#include "intelligence/IntelligenceStore.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QJsonArray>
#include <QUuid>
#include <QVariant>

#include <algorithm>
#include <limits>

namespace fs {
namespace {

QString trIntelStore(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

QString dbText(const QString &s)
{
    return (s.isNull() || s.isEmpty()) ? QStringLiteral("") : s;
}

QString makeConnectionName()
{
    return QStringLiteral("firmwarescope-intelligence-%1").arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
}

bool setError(QString *error, const QString &message)
{
    if (error)
        *error = message;
    return false;
}

QJsonArray stringListJsonHelper(const QStringList &list)
{
    QJsonArray arr;
    for (const QString &s : list)
        arr.append(s);
    return arr;
}

QStringList forensicSchemaStatements()
{
    return {
        QStringLiteral("CREATE TABLE IF NOT EXISTS investigations ("
                       "id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, metadata_json TEXT NOT NULL)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS investigation_evidence ("
                       "investigation_id TEXT NOT NULL, cache_key TEXT NOT NULL, sha256 TEXT NOT NULL, snapshot_digest TEXT NOT NULL, "
                       "label TEXT NOT NULL, role TEXT NOT NULL, source_filename TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, "
                       "added_at TEXT NOT NULL, metadata_json TEXT NOT NULL, PRIMARY KEY(investigation_id, cache_key))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_intel_inv_evidence_sha ON investigation_evidence(sha256)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS analyst_annotations ("
                       "id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, "
                       "target_path TEXT NOT NULL, author TEXT NOT NULL, classification TEXT NOT NULL, text TEXT NOT NULL, "
                       "tags_json TEXT NOT NULL, event_timestamp TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, metadata_json TEXT NOT NULL)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_intel_annotations_inv ON analyst_annotations(investigation_id)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS ghidra_runs ("
                       "id TEXT PRIMARY KEY, analysis_key TEXT NOT NULL, snapshot_digest TEXT NOT NULL, image_sha256 TEXT NOT NULL, "
                       "module_id TEXT NOT NULL, module_path TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL, result_json TEXT NOT NULL)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_intel_ghidra_image ON ghidra_runs(image_sha256)")};
}

} // namespace

IntelligenceStore::IntelligenceStore() = default;

IntelligenceStore::~IntelligenceStore()
{
    close();
}

void IntelligenceStore::close()
{
    if (open_) {
        db_.close();
        open_ = false;
    }
    if (!connectionName_.isEmpty()) {
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
    }
    path_.clear();
    schemaVersion_ = 0;
}

bool IntelligenceStore::open(const QString &path, QString *error)
{
    close();
    if (path.trimmed().isEmpty())
        return setError(error, trIntelStore("Intelligence store path is empty."));
    const QFileInfo fi(path);
    if (fi.exists() && (fi.isSymLink() || !fi.isFile()))
        return setError(error, trIntelStore("Intelligence store path must be a regular file (symbolic links are refused)."));
    const QString parent = fi.absolutePath();
    if (!QDir().mkpath(parent))
        return setError(error, trIntelStore("Cannot create intelligence store directory."));
    path_ = fi.absoluteFilePath();
    connectionName_ = makeConnectionName();
    db_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    db_.setDatabaseName(path_);
    if (!db_.open())
        return setError(error, trIntelStore("Cannot open intelligence store: %1").arg(db_.lastError().text().left(200)));
    open_ = true;
    QSqlQuery pragma(db_);
    pragma.exec(QStringLiteral("PRAGMA busy_timeout=3000"));
    pragma.exec(QStringLiteral("PRAGMA foreign_keys=ON"));
    if (!ensureSchema(error)) {
        close();
        return false;
    }
    return true;
}

bool IntelligenceStore::ensureSchema(QString *error)
{
    QSqlQuery check(db_);
    if (!check.exec(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='meta'")))
        return setError(error, trIntelStore("Cannot inspect intelligence store schema: %1").arg(check.lastError().text().left(200)));
    const bool hasMeta = check.next();
    if (hasMeta) {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("SELECT value FROM meta WHERE key='schema_version'")))
            return setError(error, trIntelStore("Intelligence store metadata is unreadable: %1").arg(q.lastError().text().left(200)));
        if (!q.next())
            return setError(error, trIntelStore("Intelligence store schema version is missing."));
        bool ok = false;
        const int version = q.value(0).toString().toInt(&ok);
        if (!ok || version <= 0)
            return setError(error, trIntelStore("Intelligence store schema version is invalid."));
        if (version > kSchemaVersion)
            return setError(error, trIntelStore("Intelligence store schema version %1 is newer than supported version %2; refusing to modify it.")
                                       .arg(version)
                                       .arg(kSchemaVersion));
        if (version < kSchemaVersion) {
            if (!migrateSchema(version, error))
                return false;
            schemaVersion_ = kSchemaVersion;
            return true;
        }
        schemaVersion_ = version;
        return true;
    }
    QSqlQuery tables(db_);
    if (!tables.exec(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table'")))
        return setError(error, trIntelStore("Cannot inspect intelligence store tables: %1").arg(tables.lastError().text().left(200)));
    if (tables.next())
        return setError(error, trIntelStore("Existing database does not contain FirmwareScope intelligence metadata; refusing to modify unknown schema."));
    if (!db_.transaction())
        return setError(error, trIntelStore("Cannot start intelligence store schema transaction."));
    QStringList statements = {
        QStringLiteral("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"),
        QStringLiteral("CREATE TABLE analyses ("
                       "cache_key TEXT PRIMARY KEY, sha256 TEXT NOT NULL, image_name TEXT NOT NULL, image_size INTEGER NOT NULL DEFAULT 0, "
                       "format_key TEXT NOT NULL, format_label TEXT NOT NULL, support_status TEXT NOT NULL, architecture TEXT NOT NULL, "
                       "findings_count INTEGER NOT NULL DEFAULT 0, component_count INTEGER NOT NULL DEFAULT 0, source_path TEXT NOT NULL, "
                       "created_at TEXT NOT NULL, snapshot_digest TEXT NOT NULL, result_json TEXT NOT NULL)"),
        QStringLiteral("CREATE INDEX idx_intel_analyses_sha ON analyses(sha256)"),
        QStringLiteral("CREATE INDEX idx_intel_analyses_created ON analyses(created_at)"),
        QStringLiteral("CREATE TABLE comparisons ("
                       "id TEXT PRIMARY KEY, baseline_sha256 TEXT NOT NULL, target_sha256 TEXT NOT NULL, baseline_name TEXT NOT NULL, "
                       "target_name TEXT NOT NULL, findings_introduced INTEGER NOT NULL DEFAULT 0, findings_resolved INTEGER NOT NULL DEFAULT 0, "
                       "created_at TEXT NOT NULL, comparison_digest TEXT NOT NULL, result_json TEXT NOT NULL)"),
        QStringLiteral("CREATE INDEX idx_intel_comparisons_created ON comparisons(created_at)"),
        QStringLiteral("INSERT INTO meta(key,value) VALUES('schema_version','2')"),
        QStringLiteral("INSERT INTO meta(key,value) VALUES('created_at','created')")};
    statements += forensicSchemaStatements();
    for (const QString &sql : statements) {
        QSqlQuery q(db_);
        if (!q.exec(sql)) {
            db_.rollback();
            return setError(error, trIntelStore("Cannot initialize intelligence store schema: %1").arg(q.lastError().text().left(240)));
        }
    }
    if (!db_.commit()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot commit intelligence store schema."));
    }
    schemaVersion_ = kSchemaVersion;
    return true;
}

bool IntelligenceStore::migrateSchema(int fromVersion, QString *error)
{
    if (fromVersion < 1 || fromVersion >= kSchemaVersion)
        return setError(error, trIntelStore("Intelligence store schema version %1 is unsupported.").arg(fromVersion));
    if (!db_.transaction())
        return setError(error, trIntelStore("Cannot start intelligence store schema migration transaction."));
    // Additive schema v1 -> v2: preserve all existing analysis/comparison rows and add forensic workspace tables.
    for (const QString &sql : forensicSchemaStatements()) {
        QSqlQuery q(db_);
        if (!q.exec(sql)) {
            db_.rollback();
            return setError(error, trIntelStore("Cannot migrate intelligence store schema: %1").arg(q.lastError().text().left(240)));
        }
    }
    QSqlQuery upd(db_);
    upd.prepare(QStringLiteral("UPDATE meta SET value=? WHERE key='schema_version'"));
    upd.addBindValue(QString::number(kSchemaVersion));
    if (!upd.exec() || upd.numRowsAffected() != 1) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot update intelligence store schema version during migration."));
    }
    if (!db_.commit()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot commit intelligence store schema migration."));
    }
    return true;
}

bool IntelligenceStore::putAnalysis(const FirmwareAnalysisResult &analysis, const QString &snapshotDigest, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    if (analysis.cacheKey.isEmpty() || analysis.snapshot.sha256.isEmpty())
        return setError(error, trIntelStore("Analysis cache key and firmware SHA-256 are required."));
    if (analysis.snapshot.schema != QString::fromLatin1(kIntelligenceSnapshotSchema))
        return setError(error, trIntelStore("Analysis snapshot schema is unsupported."));
    const QString computed = analysis.snapshot.analyticalDigest();
    if (computed != snapshotDigest)
        return setError(error, trIntelStore("Analysis snapshot digest does not match analytical snapshot content."));
    QJsonObject stored;
    stored.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.intelligence.stored-analysis.v1"));
    stored.insert(QStringLiteral("cacheKey"), analysis.cacheKey);
    stored.insert(QStringLiteral("snapshot"), analysis.snapshot.toAnalyticalJson());
    stored.insert(QStringLiteral("snapshotDigest"), snapshotDigest);
    stored.insert(QStringLiteral("execution"), QJsonObject{{QStringLiteral("sourcePath"), analysis.sourcePath},
                                                           {QStringLiteral("analysisTimestamp"), analysis.analysisTimestamp},
                                                           {QStringLiteral("cacheHit"), analysis.cacheHit}});
    const QByteArray json = QJsonDocument(stored).toJson(QJsonDocument::Compact);
    if (json.size() > kMaxResultJsonBytes)
        return setError(error, trIntelStore("Analysis snapshot exceeds the repository storage limit (%1 bytes).").arg(kMaxResultJsonBytes));
    const QString createdAt = analysis.analysisTimestamp.trimmed().isEmpty()
                                  ? QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)
                                  : analysis.analysisTimestamp.trimmed().left(64);
    if (!db_.transaction())
        return setError(error, trIntelStore("Cannot start analysis persistence transaction."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO analyses(cache_key,sha256,image_name,image_size,format_key,format_label,support_status,architecture,"
                             "findings_count,component_count,source_path,created_at,snapshot_digest,result_json) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(analysis.cacheKey);
    q.addBindValue(analysis.snapshot.sha256);
    q.addBindValue(analysis.snapshot.imageName.trimmed().isEmpty() ? QStringLiteral("firmware") : analysis.snapshot.imageName.left(200));
    q.addBindValue(static_cast<qint64>(std::min<uint64_t>(analysis.snapshot.imageSize, static_cast<uint64_t>(std::numeric_limits<qint64>::max()))));
    q.addBindValue(analysis.snapshot.formatKey.trimmed().isEmpty() ? QStringLiteral("unknown") : analysis.snapshot.formatKey.left(120));
    q.addBindValue(analysis.snapshot.formatLabel.trimmed().isEmpty() ? QStringLiteral("Unknown format") : analysis.snapshot.formatLabel.left(240));
    q.addBindValue(analysis.snapshot.supportStatus.trimmed().isEmpty() ? QStringLiteral("unknown") : analysis.snapshot.supportStatus.left(64));
    q.addBindValue(analysis.snapshot.primaryArchitecture.trimmed().isEmpty() ? QStringLiteral("unknown") : analysis.snapshot.primaryArchitecture.left(80));
    q.addBindValue(analysis.snapshot.findings.size());
    q.addBindValue(analysis.snapshot.components.size());
    q.addBindValue(analysis.sourcePath.trimmed().isEmpty() ? QStringLiteral("unknown") : analysis.sourcePath.left(1024));
    q.addBindValue(createdAt.trimmed().isEmpty() ? QStringLiteral("unknown") : createdAt);
    q.addBindValue(snapshotDigest);
    q.addBindValue(QString::fromUtf8(json));
    if (!q.exec()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot store intelligence analysis: %1").arg(q.lastError().text().left(240)));
    }
    if (!db_.commit()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot commit intelligence analysis."));
    }
    return true;
}

bool IntelligenceStore::getAnalysis(const QString &cacheKey, FirmwareAnalysisResult *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    if (cacheKey.trimmed().isEmpty())
        return setError(error, trIntelStore("Analysis cache key is empty."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT result_json, snapshot_digest FROM analyses WHERE cache_key=?"));
    q.addBindValue(cacheKey.trimmed());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query stored analysis: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("Stored analysis was not found."));
    const QByteArray json = q.value(0).toString().toUtf8();
    const QString storedDigest = q.value(1).toString();
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return setError(error, trIntelStore("Stored analysis JSON is corrupt and failed verification."));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.intelligence.stored-analysis.v1"))
        return setError(error, trIntelStore("Stored analysis schema is unsupported."));
    if (root.value(QStringLiteral("cacheKey")).toString() != cacheKey.trimmed())
        return setError(error, trIntelStore("Stored analysis cache key mismatch."));
    const QJsonObject snapshotObj = root.value(QStringLiteral("snapshot")).toObject();
    FirmwareAnalysisSnapshot snap = FirmwareAnalysisSnapshot::fromJson(snapshotObj);
    const QString engine = snap.engineVersion;
    const bool supportedEngine = engine == QString::fromLatin1(kIntelligenceEngineVersion) ||
                                 engine == QString::fromLatin1(kIntelligenceEngineVersionV1);
    if (snap.schema != QString::fromLatin1(kIntelligenceSnapshotSchema) || !supportedEngine)
        return setError(error, trIntelStore("Stored analysis was produced by an unsupported engine/snapshot version."));
    const QString computed = snap.analyticalDigest();
    if (computed != storedDigest || root.value(QStringLiteral("snapshotDigest")).toString() != storedDigest)
        return setError(error, trIntelStore("Stored analysis failed digest verification (corrupted or modified cache entry)."));
    const QJsonObject exec = root.value(QStringLiteral("execution")).toObject();
    FirmwareAnalysisResult r;
    r.ok = true;
    r.cancelled = false;
    r.cacheHit = true;
    r.cacheKey = cacheKey.trimmed();
    r.sourcePath = exec.value(QStringLiteral("sourcePath")).toString();
    r.analysisTimestamp = exec.value(QStringLiteral("analysisTimestamp")).toString();
    r.snapshot = std::move(snap);
    if (out)
        *out = std::move(r);
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::getAnalysisBySha(const QString &sha256, FirmwareAnalysisResult *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT cache_key FROM analyses WHERE sha256=? ORDER BY created_at DESC, rowid DESC LIMIT 1"));
    q.addBindValue(sha256.trimmed().toLower());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query stored analysis by SHA-256: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("No stored analysis exists for that SHA-256."));
    return getAnalysis(q.value(0).toString(), out, error);
}

bool IntelligenceStore::hasAnalysis(const QString &cacheKey) const
{
    if (!open_ || cacheKey.trimmed().isEmpty())
        return false;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT 1 FROM analyses WHERE cache_key=? LIMIT 1"));
    q.addBindValue(cacheKey.trimmed());
    return q.exec() && q.next();
}

QVector<QJsonObject> IntelligenceStore::listAnalyses(int maxRows, QString *error) const
{
    QVector<QJsonObject> out;
    if (!open_) {
        setError(error, trIntelStore("Intelligence store is not open."));
        return out;
    }
    const int limit = std::clamp(maxRows, 1, 500);
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT cache_key,sha256,image_name,image_size,format_key,format_label,support_status,architecture,"
                             "findings_count,component_count,source_path,created_at,snapshot_digest FROM analyses ORDER BY created_at DESC, rowid DESC LIMIT ?"));
    q.addBindValue(limit);
    if (!q.exec()) {
        setError(error, trIntelStore("Cannot list stored analyses: %1").arg(q.lastError().text().left(200)));
        return out;
    }
    while (q.next()) {
        out.append(QJsonObject{{QStringLiteral("cacheKey"), q.value(0).toString()},
                               {QStringLiteral("sha256"), q.value(1).toString()},
                               {QStringLiteral("imageName"), q.value(2).toString()},
                               {QStringLiteral("imageSize"), static_cast<double>(q.value(3).toLongLong())},
                               {QStringLiteral("formatKey"), q.value(4).toString()},
                               {QStringLiteral("formatLabel"), q.value(5).toString()},
                               {QStringLiteral("supportStatus"), q.value(6).toString()},
                               {QStringLiteral("architecture"), q.value(7).toString()},
                               {QStringLiteral("findingsCount"), q.value(8).toInt()},
                               {QStringLiteral("componentCount"), q.value(9).toInt()},
                               {QStringLiteral("sourcePath"), q.value(10).toString()},
                               {QStringLiteral("createdAt"), q.value(11).toString()},
                               {QStringLiteral("snapshotDigest"), q.value(12).toString()}});
    }
    if (error)
        error->clear();
    return out;
}

bool IntelligenceStore::putComparison(const QString &id, const FirmwareComparisonResult &comparison,
                                      const FirmwareAnalysisResult &baseline, const FirmwareAnalysisResult &target,
                                      const QString &createdAt, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    if (id.trimmed().isEmpty())
        return setError(error, trIntelStore("Comparison id is empty."));
    if (comparison.schema != QString::fromLatin1(kIntelligenceComparisonSchema))
        return setError(error, trIntelStore("Comparison schema is unsupported."));
    QJsonObject obj = comparison.toAnalyticalJson();
    const QString digest = intelligenceJsonDigest(obj);
    const QByteArray json = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    if (json.size() > kMaxResultJsonBytes)
        return setError(error, trIntelStore("Comparison snapshot exceeds the repository storage limit."));
    const QJsonObject summary = comparison.summary.toJson();
    if (!db_.transaction())
        return setError(error, trIntelStore("Cannot start comparison persistence transaction."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO comparisons(id,baseline_sha256,target_sha256,baseline_name,target_name,"
                             "findings_introduced,findings_resolved,created_at,comparison_digest,result_json) VALUES(?,?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(id.trimmed());
    q.addBindValue(baseline.snapshot.sha256);
    q.addBindValue(target.snapshot.sha256);
    q.addBindValue(baseline.snapshot.imageName.left(200));
    q.addBindValue(target.snapshot.imageName.left(200));
    q.addBindValue(comparison.summary.findingsIntroduced);
    q.addBindValue(comparison.summary.findingsResolved);
    q.addBindValue(createdAt.trimmed().isEmpty() ? QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) : createdAt.trimmed().left(64));
    q.addBindValue(digest);
    q.addBindValue(QString::fromUtf8(json));
    if (!q.exec()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot store comparison: %1").arg(q.lastError().text().left(240)));
    }
    if (!db_.commit()) {
        db_.rollback();
        return setError(error, trIntelStore("Cannot commit comparison."));
    }
    return true;
}

bool IntelligenceStore::getComparison(const QString &id, FirmwareComparisonResult *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT result_json, comparison_digest FROM comparisons WHERE id=?"));
    q.addBindValue(id.trimmed());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query comparison: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("Stored comparison was not found."));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(q.value(0).toString().toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return setError(error, trIntelStore("Stored comparison is corrupt."));
    const QJsonObject obj = doc.object();
    if (intelligenceJsonDigest(obj) != q.value(1).toString())
        return setError(error, trIntelStore("Stored comparison failed digest verification."));
    FirmwareComparisonResult r = FirmwareComparisonResult::fromJson(obj);
    r.ok = true;
    if (out)
        *out = std::move(r);
    if (error)
        error->clear();
    return true;
}

QVector<QJsonObject> IntelligenceStore::listComparisons(int maxRows, QString *error) const
{
    QVector<QJsonObject> out;
    if (!open_) {
        setError(error, trIntelStore("Intelligence store is not open."));
        return out;
    }
    const int limit = std::clamp(maxRows, 1, 500);
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id,baseline_sha256,target_sha256,baseline_name,target_name,findings_introduced,findings_resolved,created_at "
                             "FROM comparisons ORDER BY created_at DESC, rowid DESC LIMIT ?"));
    q.addBindValue(limit);
    if (!q.exec()) {
        setError(error, trIntelStore("Cannot list comparisons: %1").arg(q.lastError().text().left(200)));
        return out;
    }
    while (q.next()) {
        out.append(QJsonObject{{QStringLiteral("id"), q.value(0).toString()},
                               {QStringLiteral("baselineSha256"), q.value(1).toString()},
                               {QStringLiteral("targetSha256"), q.value(2).toString()},
                               {QStringLiteral("baselineName"), q.value(3).toString()},
                               {QStringLiteral("targetName"), q.value(4).toString()},
                               {QStringLiteral("findingsIntroduced"), q.value(5).toInt()},
                               {QStringLiteral("findingsResolved"), q.value(6).toInt()},
                               {QStringLiteral("createdAt"), q.value(7).toString()}});
    }
    if (error)
        error->clear();
    return out;
}

bool IntelligenceStore::putInvestigation(const ForensicInvestigation &investigation, QString *idOut, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    ForensicInvestigation inv = investigation;
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (inv.id.trimmed().isEmpty())
        inv.id = QStringLiteral("inv-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (inv.title.trimmed().isEmpty())
        return setError(error, trIntelStore("Investigation title is required."));
    if (inv.title.size() > 240 || inv.description.size() > 8192)
        return setError(error, trIntelStore("Investigation title/description exceeds bounded length."));
    if (inv.createdAt.trimmed().isEmpty())
        inv.createdAt = now;
    if (inv.updatedAt.trimmed().isEmpty())
        inv.updatedAt = now;
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO investigations(id,title,description,created_at,updated_at,metadata_json) VALUES(?,?,?,?,?,?)"));
    q.addBindValue(dbText(inv.id.left(160)));
    q.addBindValue(dbText(inv.title.left(240)));
    q.addBindValue(dbText(inv.description.left(8192)));
    q.addBindValue(dbText(inv.createdAt.left(64)));
    q.addBindValue(dbText(inv.updatedAt.left(64)));
    q.addBindValue(QString::fromUtf8(QJsonDocument(inv.metadata).toJson(QJsonDocument::Compact)));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot store investigation: %1").arg(q.lastError().text().left(240)));
    if (idOut)
        *idOut = inv.id;
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::getInvestigation(const QString &id, ForensicInvestigation *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id,title,description,created_at,updated_at,metadata_json FROM investigations WHERE id=?"));
    q.addBindValue(id.trimmed().left(160));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query investigation: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("Investigation was not found."));
    ForensicInvestigation inv;
    inv.id = q.value(0).toString();
    inv.title = q.value(1).toString();
    inv.description = q.value(2).toString();
    inv.createdAt = q.value(3).toString();
    inv.updatedAt = q.value(4).toString();
    inv.metadata = QJsonDocument::fromJson(q.value(5).toString().toUtf8()).object();
    QSqlQuery eq(db_);
    eq.prepare(QStringLiteral("SELECT cache_key,sha256,snapshot_digest,label,role,source_filename,size,added_at,metadata_json "
                              "FROM investigation_evidence WHERE investigation_id=? ORDER BY cache_key"));
    eq.addBindValue(inv.id);
    if (!eq.exec())
        return setError(error, trIntelStore("Cannot query investigation evidence: %1").arg(eq.lastError().text().left(200)));
    while (eq.next()) {
        ForensicEvidenceIdentity e;
        e.cacheKey = eq.value(0).toString();
        e.sha256 = eq.value(1).toString();
        e.snapshotDigest = eq.value(2).toString();
        e.label = eq.value(3).toString();
        e.role = eq.value(4).toString();
        e.sourceFilename = eq.value(5).toString();
        e.size = static_cast<uint64_t>(std::max<qint64>(0, eq.value(6).toLongLong()));
        e.addedAt = eq.value(7).toString();
        e.metadata = QJsonDocument::fromJson(eq.value(8).toString().toUtf8()).object();
        inv.evidence.append(std::move(e));
    }
    if (out)
        *out = std::move(inv);
    if (error)
        error->clear();
    return true;
}

QVector<ForensicInvestigation> IntelligenceStore::listInvestigations(int maxRows, QString *error)
{
    QVector<ForensicInvestigation> out;
    if (!open_) {
        setError(error, trIntelStore("Intelligence store is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id FROM investigations ORDER BY updated_at DESC, created_at DESC LIMIT ?"));
    q.addBindValue(std::clamp(maxRows, 1, 500));
    if (!q.exec()) {
        setError(error, trIntelStore("Cannot list investigations: %1").arg(q.lastError().text().left(200)));
        return out;
    }
    QStringList ids;
    while (q.next())
        ids.append(q.value(0).toString());
    for (const QString &id : ids) {
        ForensicInvestigation inv;
        QString err;
        if (getInvestigation(id, &inv, &err))
            out.append(std::move(inv));
    }
    if (error)
        error->clear();
    return out;
}

bool IntelligenceStore::addInvestigationEvidence(const QString &investigationId, ForensicEvidenceIdentity identity, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    const QString invId = investigationId.trimmed().left(160);
    ForensicInvestigation inv;
    if (!getInvestigation(invId, &inv, error))
        return false;
    if (identity.cacheKey.trimmed().isEmpty() && identity.sha256.trimmed().isEmpty())
        return setError(error, trIntelStore("Evidence identity requires a cache key or SHA-256."));
    // Link only to an existing verified immutable analysis snapshot.
    QSqlQuery aq(db_);
    QString storedDigest, storedSha, storedName, storedSource;
    qint64 storedSize = 0;
    if (!identity.cacheKey.trimmed().isEmpty()) {
        aq.prepare(QStringLiteral("SELECT snapshot_digest,sha256,image_name,source_path,image_size FROM analyses WHERE cache_key=?"));
        aq.addBindValue(identity.cacheKey.trimmed());
    } else {
        aq.prepare(QStringLiteral("SELECT snapshot_digest,sha256,image_name,source_path,image_size FROM analyses WHERE sha256=? ORDER BY created_at DESC, rowid DESC LIMIT 1"));
        aq.addBindValue(identity.sha256.trimmed().toLower());
    }
    if (!aq.exec() || !aq.next())
        return setError(error, trIntelStore("Linked immutable analysis snapshot was not found in the intelligence store."));
    storedDigest = aq.value(0).toString();
    storedSha = aq.value(1).toString();
    storedName = aq.value(2).toString();
    storedSource = aq.value(3).toString();
    storedSize = aq.value(4).toLongLong();
    if (!identity.sha256.trimmed().isEmpty() && identity.sha256.trimmed().toLower() != storedSha)
        return setError(error, trIntelStore("Evidence SHA-256 does not match the stored immutable analysis snapshot."));
    if (!identity.snapshotDigest.trimmed().isEmpty() && identity.snapshotDigest.trimmed() != storedDigest)
        return setError(error, trIntelStore("Evidence snapshot digest does not match verified stored analysis."));
    identity.cacheKey = identity.cacheKey.trimmed().isEmpty() ? QString() : identity.cacheKey.trimmed();
    if (identity.cacheKey.isEmpty()) {
        QSqlQuery ck(db_);
        ck.prepare(QStringLiteral("SELECT cache_key FROM analyses WHERE sha256=? AND snapshot_digest=? ORDER BY created_at DESC, rowid DESC LIMIT 1"));
        ck.addBindValue(storedSha);
        ck.addBindValue(storedDigest);
        if (!ck.exec() || !ck.next())
            return setError(error, trIntelStore("Cannot resolve stored analysis cache key for evidence."));
        identity.cacheKey = ck.value(0).toString();
    }
    identity.sha256 = storedSha;
    identity.snapshotDigest = storedDigest;
    if (identity.label.trimmed().isEmpty())
        identity.label = storedName;
    if (identity.sourceFilename.trimmed().isEmpty())
        identity.sourceFilename = QFileInfo(storedSource).fileName();
    if (identity.size == 0)
        identity.size = static_cast<uint64_t>(std::max<qint64>(0, storedSize));
    if (identity.addedAt.trimmed().isEmpty())
        identity.addedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO investigation_evidence(investigation_id,cache_key,sha256,snapshot_digest,label,role,source_filename,size,added_at,metadata_json) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(dbText(invId));
    q.addBindValue(dbText(identity.cacheKey));
    q.addBindValue(dbText(identity.sha256));
    q.addBindValue(dbText(identity.snapshotDigest));
    q.addBindValue(dbText(identity.label.left(240)));
    q.addBindValue(dbText(identity.role.left(80)));
    q.addBindValue(dbText(identity.sourceFilename.left(300)));
    q.addBindValue(static_cast<qint64>(std::min<uint64_t>(identity.size, static_cast<uint64_t>(std::numeric_limits<qint64>::max()))));
    q.addBindValue(dbText(identity.addedAt.left(64)));
    q.addBindValue(QString::fromUtf8(QJsonDocument(identity.metadata).toJson(QJsonDocument::Compact)));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot link investigation evidence: %1").arg(q.lastError().text().left(240)));
    QSqlQuery upd(db_);
    upd.prepare(QStringLiteral("UPDATE investigations SET updated_at=? WHERE id=?"));
    upd.addBindValue(QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    upd.addBindValue(invId);
    upd.exec();
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::removeInvestigationEvidence(const QString &investigationId, const QString &cacheKey, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM investigation_evidence WHERE investigation_id=? AND cache_key=?"));
    q.addBindValue(investigationId.trimmed().left(160));
    q.addBindValue(cacheKey.trimmed());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot unlink investigation evidence: %1").arg(q.lastError().text().left(200)));
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::putAnnotation(const ForensicAnnotation &annotation, QString *idOut, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    const QString allowed[] = {QStringLiteral("note"), QStringLiteral("observation"), QStringLiteral("hypothesis"), QStringLiteral("conclusion"), QStringLiteral("todo")};
    if (!std::any_of(std::begin(allowed), std::end(allowed), [&](const QString &c) { return c == annotation.classification; }))
        return setError(error, trIntelStore("Annotation classification is not supported."));
    if (annotation.text.trimmed().isEmpty() || annotation.text.size() > 16384)
        return setError(error, trIntelStore("Annotation text must be non-empty and bounded to 16384 characters."));
    if (annotation.investigationId.trimmed().isEmpty())
        return setError(error, trIntelStore("Annotation requires an investigation id."));
    QSqlQuery ck(db_);
    ck.prepare(QStringLiteral("SELECT 1 FROM investigations WHERE id=? LIMIT 1"));
    ck.addBindValue(annotation.investigationId.trimmed());
    if (!ck.exec() || !ck.next())
        return setError(error, trIntelStore("Annotation investigation does not exist."));
    ForensicAnnotation a = annotation;
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (a.id.trimmed().isEmpty())
        a.id = QStringLiteral("ann-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (a.createdAt.trimmed().isEmpty())
        a.createdAt = now;
    a.updatedAt = now;
    if (a.author.trimmed().isEmpty())
        a.author = QStringLiteral("analyst");
    if (a.text.size() > 16384 || a.targetId.size() > 1024 || a.targetPath.size() > 1024)
        return setError(error, trIntelStore("Annotation target/text exceeds bounded length."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO analyst_annotations(id,investigation_id,target_type,target_id,target_path,author,classification,text,tags_json,event_timestamp,created_at,updated_at,metadata_json) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(dbText(a.id.left(120)));
    q.addBindValue(dbText(a.investigationId.trimmed().left(160)));
    q.addBindValue(dbText(a.targetType.left(64)));
    q.addBindValue(dbText(a.targetId.left(1024)));
    q.addBindValue(dbText(a.targetPath.left(1024)));
    q.addBindValue(dbText(a.author.left(120)));
    q.addBindValue(dbText(a.classification));
    q.addBindValue(dbText(a.text));
    q.addBindValue(QString::fromUtf8(QJsonDocument(stringListJsonHelper(a.tags)).toJson(QJsonDocument::Compact)));
    q.addBindValue(dbText(a.eventTimestamp.left(64)));
    q.addBindValue(dbText(a.createdAt.left(64)));
    q.addBindValue(dbText(a.updatedAt.left(64)));
    q.addBindValue(QString::fromUtf8(QJsonDocument(a.metadata).toJson(QJsonDocument::Compact)));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot store annotation: %1").arg(q.lastError().text().left(240)));
    QSqlQuery upd(db_);
    upd.prepare(QStringLiteral("UPDATE investigations SET updated_at=? WHERE id=?"));
    upd.addBindValue(now);
    upd.addBindValue(a.investigationId.trimmed());
    upd.exec();
    if (idOut)
        *idOut = a.id;
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::getAnnotation(const QString &id, ForensicAnnotation *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT id,investigation_id,target_type,target_id,target_path,author,classification,text,tags_json,event_timestamp,created_at,updated_at,metadata_json "
                             "FROM analyst_annotations WHERE id=?"));
    q.addBindValue(id.trimmed());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query annotation: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("Annotation was not found."));
    ForensicAnnotation a;
    a.id = q.value(0).toString();
    a.investigationId = q.value(1).toString();
    a.targetType = q.value(2).toString();
    a.targetId = q.value(3).toString();
    a.targetPath = q.value(4).toString();
    a.author = q.value(5).toString();
    a.classification = q.value(6).toString();
    a.text = q.value(7).toString();
    for (const QJsonValue &v : QJsonDocument::fromJson(q.value(8).toString().toUtf8()).array()) {
        if (v.isString())
            a.tags.append(v.toString());
    }
    a.eventTimestamp = q.value(9).toString();
    a.createdAt = q.value(10).toString();
    a.updatedAt = q.value(11).toString();
    a.metadata = QJsonDocument::fromJson(q.value(12).toString().toUtf8()).object();
    if (out)
        *out = std::move(a);
    if (error)
        error->clear();
    return true;
}

QVector<ForensicAnnotation> IntelligenceStore::listAnnotations(const QString &investigationId, int maxRows, QString *error) const
{
    QVector<ForensicAnnotation> out;
    if (!open_) {
        setError(error, trIntelStore("Intelligence store is not open."));
        return out;
    }
    QSqlQuery q(db_);
    if (investigationId.trimmed().isEmpty()) {
        q.prepare(QStringLiteral("SELECT id FROM analyst_annotations ORDER BY created_at, id LIMIT ?"));
        q.addBindValue(std::clamp(maxRows, 1, 4096));
    } else {
        q.prepare(QStringLiteral("SELECT id FROM analyst_annotations WHERE investigation_id=? ORDER BY created_at, id LIMIT ?"));
        q.addBindValue(investigationId.trimmed());
        q.addBindValue(std::clamp(maxRows, 1, 4096));
    }
    if (!q.exec()) {
        setError(error, trIntelStore("Cannot list annotations: %1").arg(q.lastError().text().left(200)));
        return out;
    }
    QStringList ids;
    while (q.next())
        ids.append(q.value(0).toString());
    for (const QString &id : ids) {
        ForensicAnnotation a;
        QString err;
        if (getAnnotation(id, &a, &err))
            out.append(std::move(a));
    }
    if (error)
        error->clear();
    return out;
}

bool IntelligenceStore::removeAnnotation(const QString &id, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("DELETE FROM analyst_annotations WHERE id=?"));
    q.addBindValue(id.trimmed());
    if (!q.exec())
        return setError(error, trIntelStore("Cannot remove annotation: %1").arg(q.lastError().text().left(200)));
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::putGhidraRun(const ForensicGhidraRun &run, QString *error)
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    if (run.id.trimmed().isEmpty() || run.analysisKey.trimmed().isEmpty() || run.state.trimmed().isEmpty())
        return setError(error, trIntelStore("Ghidra run requires id, analysis key and state."));
    ForensicGhidraRun r = run;
    if (r.createdAt.trimmed().isEmpty())
        r.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const QByteArray json = QJsonDocument(r.toJson()).toJson(QJsonDocument::Compact);
    if (json.size() > kMaxResultJsonBytes)
        return setError(error, trIntelStore("Ghidra run record exceeds repository storage limit."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO ghidra_runs(id,analysis_key,snapshot_digest,image_sha256,module_id,module_path,state,created_at,result_json) "
                             "VALUES(?,?,?,?,?,?,?,?,?)"));
    q.addBindValue(dbText(r.id.left(160)));
    q.addBindValue(dbText(r.analysisKey.left(256)));
    q.addBindValue(dbText(r.snapshotDigest.left(128)));
    q.addBindValue(dbText(r.imageSha256.left(128)));
    q.addBindValue(dbText(r.moduleId.left(512)));
    q.addBindValue(dbText(r.modulePath.left(1024)));
    q.addBindValue(dbText(r.state.left(64)));
    q.addBindValue(dbText(r.createdAt.left(64)));
    q.addBindValue(QString::fromUtf8(json));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot store Ghidra provenance run: %1").arg(q.lastError().text().left(240)));
    if (error)
        error->clear();
    return true;
}

bool IntelligenceStore::getGhidraRun(const QString &id, ForensicGhidraRun *out, QString *error) const
{
    if (!open_)
        return setError(error, trIntelStore("Intelligence store is not open."));
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT result_json FROM ghidra_runs WHERE id=?"));
    q.addBindValue(id.trimmed().left(160));
    if (!q.exec())
        return setError(error, trIntelStore("Cannot query Ghidra run: %1").arg(q.lastError().text().left(200)));
    if (!q.next())
        return setError(error, trIntelStore("Ghidra run was not found."));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(q.value(0).toString().toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return setError(error, trIntelStore("Stored Ghidra run JSON is corrupt."));
    if (out)
        *out = ForensicGhidraRun::fromJson(doc.object());
    if (error)
        error->clear();
    return true;
}

QVector<ForensicGhidraRun> IntelligenceStore::listGhidraRuns(const QString &imageSha256, const QString &snapshotDigest,
                                                             int maxRows, QString *error) const
{
    QVector<ForensicGhidraRun> out;
    if (!open_) {
        setError(error, trIntelStore("Intelligence store is not open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!imageSha256.trimmed().isEmpty() && !snapshotDigest.trimmed().isEmpty()) {
        q.prepare(QStringLiteral("SELECT result_json FROM ghidra_runs WHERE image_sha256=? AND snapshot_digest=? ORDER BY created_at DESC, rowid DESC LIMIT ?"));
        q.addBindValue(imageSha256.trimmed());
        q.addBindValue(snapshotDigest.trimmed());
        q.addBindValue(std::clamp(maxRows, 1, 500));
    } else if (!imageSha256.trimmed().isEmpty()) {
        q.prepare(QStringLiteral("SELECT result_json FROM ghidra_runs WHERE image_sha256=? ORDER BY created_at DESC, rowid DESC LIMIT ?"));
        q.addBindValue(imageSha256.trimmed());
        q.addBindValue(std::clamp(maxRows, 1, 500));
    } else {
        q.prepare(QStringLiteral("SELECT result_json FROM ghidra_runs ORDER BY created_at DESC, rowid DESC LIMIT ?"));
        q.addBindValue(std::clamp(maxRows, 1, 500));
    }
    if (!q.exec()) {
        setError(error, trIntelStore("Cannot list Ghidra runs: %1").arg(q.lastError().text().left(200)));
        return out;
    }
    while (q.next()) {
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(q.value(0).toString().toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject())
            out.append(ForensicGhidraRun::fromJson(doc.object()));
    }
    if (error)
        error->clear();
    return out;
}

} // namespace fs
