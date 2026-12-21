#include "intelligence/IntelligenceStore.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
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
    if (!check.exec(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='meta'"))) {
        return setError(error, trIntelStore("Cannot inspect intelligence store schema: %1").arg(check.lastError().text().left(200)));
    }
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
            // Only v1 exists at this milestone; future additive migrations must be added explicitly.
            return setError(error, trIntelStore("Intelligence store schema version %1 is unsupported.").arg(version));
        }
        schemaVersion_ = version;
        return true;
    }
    // Refuse to adopt a non-empty database that lacks our metadata table.
    QSqlQuery tables(db_);
    if (!tables.exec(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table'")))
        return setError(error, trIntelStore("Cannot inspect intelligence store tables: %1").arg(tables.lastError().text().left(200)));
    if (tables.next())
        return setError(error, trIntelStore("Existing database does not contain FirmwareScope intelligence metadata; refusing to modify unknown schema."));
    if (!db_.transaction())
        return setError(error, trIntelStore("Cannot start intelligence store schema transaction."));
    const QStringList statements = {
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
        QStringLiteral("INSERT INTO meta(key,value) VALUES('schema_version','1')"),
        QStringLiteral("INSERT INTO meta(key,value) VALUES('created_at','created')")};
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
    if (snap.schema != QString::fromLatin1(kIntelligenceSnapshotSchema) || snap.engineVersion != QString::fromLatin1(kIntelligenceEngineVersion))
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

} // namespace fs
