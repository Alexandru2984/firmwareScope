#include "research/CorpusIndex.h"

#include "binary/Binary.h"
#include "core/Hash.h"
#include "core/Version.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

std::atomic<quint64> gCorpusConnectionCounter{0};

QString trCorpus(const char *text)
{
    return QCoreApplication::translate("CorpusIndex", text);
}

void setError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

QString timestampNow(const CorpusAddOptions &options)
{
    if (options.deterministicTimestamp)
        return QStringLiteral("1970-01-01T00:00:00.000Z");
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString jsonCompact(const QJsonObject &object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QJsonObject parseJsonObject(const QString &text)
{
    if (text.trimmed().isEmpty())
        return {};
    const QJsonDocument doc = QJsonDocument::fromJson(text.toUtf8());
    return doc.isObject() ? doc.object() : QJsonObject{};
}

QStringList parseJsonStringList(const QString &text)
{
    QStringList out;
    const QJsonDocument doc = QJsonDocument::fromJson(text.toUtf8());
    if (!doc.isArray())
        return out;
    for (const QJsonValue &v : doc.array()) {
        if (out.size() >= 256)
            break;
        const QString s = v.toString().trimmed();
        if (!s.isEmpty())
            out.append(s.left(512));
    }
    return out;
}

QString jsonStringList(const QStringList &list)
{
    return QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(list)).toJson(QJsonDocument::Compact));
}

QStringList boundedList(const QStringList &list, int maxItems, int maxLength = 256)
{
    QStringList out;
    for (const QString &raw : list) {
        if (out.size() >= maxItems)
            break;
        const QString s = raw.trimmed().left(maxLength);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

bool validSha256(const QString &text)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(text).hasMatch();
}

QString nn(const QString &text, int maxLen)
{
    QString out = text.left(maxLen);
    if (out.isNull())
        out = QStringLiteral("");
    return out;
}

QString likePattern(const QString &raw, bool prefixOnly = false)
{
    QString escaped = raw.left(200);
    escaped.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    escaped.replace(QLatin1Char('%'), QStringLiteral("\\%"));
    escaped.replace(QLatin1Char('_'), QStringLiteral("\\_"));
    return prefixOnly ? escaped + QStringLiteral("%") : QStringLiteral("%") + escaped + QStringLiteral("%");
}

void appendClause(QString &where, QVariantList &binds, const QString &clause, const QVariant &value)
{
    where += where.isEmpty() ? QStringLiteral(" WHERE ") : QStringLiteral(" AND ");
    where += clause;
    binds.append(value);
}

void appendClauseMulti(QString &where, QVariantList &binds, const QString &clause,
                       const QStringList &valuesForEachPlaceholder)
{
    where += where.isEmpty() ? QStringLiteral(" WHERE ") : QStringLiteral(" AND ");
    where += clause;
    for (const QString &v : valuesForEachPlaceholder)
        binds.append(v);
}

void appendNoBind(QString &where, const QString &clause)
{
    where += where.isEmpty() ? QStringLiteral(" WHERE ") : QStringLiteral(" AND ");
    where += clause;
}

CorpusFirmwareRecord readFirmwareRow(const QSqlQuery &q)
{
    CorpusFirmwareRecord r;
    r.sha256 = q.value(0).toString();
    r.label = q.value(1).toString();
    r.manufacturer = q.value(2).toString();
    r.deviceFamily = q.value(3).toString();
    r.deviceModel = q.value(4).toString();
    r.hardwareRevision = q.value(5).toString();
    r.versionLabel = q.value(6).toString();
    r.releaseDate = q.value(7).toString();
    r.architecture = q.value(8).toString();
    r.formatKey = q.value(9).toString();
    r.formatLabel = q.value(10).toString();
    r.operatingSystem = q.value(11).toString();
    r.provenance = q.value(12).toString();
    r.collection = q.value(13).toString();
    r.tags = parseJsonStringList(q.value(14).toString());
    r.sourcePath = q.value(15).toString();
    r.sourceFilename = q.value(16).toString();
    r.size = q.value(17).toLongLong();
    r.mtimeMs = q.value(18).toLongLong();
    r.parserVersion = q.value(19).toString();
    r.importStatus = q.value(20).toString();
    r.analysisState = q.value(21).toString();
    r.limitations = parseJsonStringList(q.value(22).toString());
    r.externalTools = parseJsonObject(q.value(23).toString());
    r.linkedProjects = parseJsonStringList(q.value(24).toString());
    r.parentSha = q.value(25).toString();
    r.importedAt = q.value(26).toString();
    r.indexedAt = q.value(27).toString();
    r.nodeCount = q.value(28).toInt();
    r.fileCount = q.value(29).toInt();
    r.filesystemCount = q.value(30).toInt();
    r.executableCount = q.value(31).toInt();
    r.packageCount = q.value(32).toInt();
    r.certificateCount = q.value(33).toInt();
    r.artifactCount = q.value(34).toInt();
    r.symbolCount = q.value(35).toInt();
    r.componentCount = q.value(36).toInt();
    r.matchedReferences = q.value(37).toInt();
    r.truncated = q.value(38).toInt() != 0;
    return r;
}

CorpusArtifactRecord readArtifactRow(const QSqlQuery &q)
{
    CorpusArtifactRecord a;
    a.occurrenceId = q.value(0).toLongLong();
    a.sha256 = q.value(1).toString();
    a.firmwareSha = q.value(2).toString();
    a.size = static_cast<uint64_t>(std::max<qint64>(0, q.value(3).toLongLong()));
    a.kind = q.value(4).toString();
    a.scope = q.value(5).toString();
    a.path = q.value(6).toString();
    a.name = q.value(7).toString();
    a.origin = q.value(8).toString();
    const qint64 off = q.value(9).toLongLong();
    a.sourceOffset = off < 0 ? kInvalidOffset : static_cast<uint64_t>(off);
    a.derived = q.value(10).toInt() != 0;
    a.provenance = q.value(11).toString();
    a.toolVersion = q.value(12).toString();
    a.metadata = parseJsonObject(q.value(13).toString());
    a.createdAt = q.value(14).toString();
    return a;
}

QString artifactSelectColumns()
{
    return QStringLiteral("SELECT o.id, o.sha256, o.firmware_sha, COALESCE((SELECT c.size FROM artifact_contents c WHERE c.sha256 = o.sha256), 0) AS size, "
                          "o.kind, o.scope, o.path, o.name, o.origin, o.source_offset, o.derived, o.provenance, o.tool_version, "
                          "o.metadata_json, o.created_at");
}

QString firmwareSelectColumns()
{
    return QStringLiteral("SELECT sha256,label,manufacturer,device_family,device_model,hardware_revision,version_label,release_date,"
                          "architecture,format_key,format_label,operating_system,source_provenance,collection,tags_json,source_path,"
                          "source_filename,size,mtime_ms,parser_version,import_status,analysis_state,limitations_json,external_tools_json,"
                          "linked_projects_json,parent_sha,imported_at,indexed_at,node_count,file_count,filesystem_count,"
                          "executable_count,package_count,certificate_count,artifact_count,symbol_count,component_count,matched_references,truncated");
}

QString componentSelectColumns()
{
    return QStringLiteral("SELECT c.firmware_sha, c.layer, c.component_id, c.name, c.vendor, c.component_type, c.version, "
                          "c.version_confidence, c.identification_state, c.confidence, c.source, c.evidence_ids_json, "
                          "c.source_paths_json, c.conflicts_json, c.provenance_summary, c.created_at");
}

CorpusComponentRecord readComponentRow(const QSqlQuery &q)
{
    CorpusComponentRecord c;
    c.firmwareSha = q.value(0).toString();
    c.layer = q.value(1).toString();
    c.componentId = q.value(2).toString();
    c.name = q.value(3).toString();
    c.vendor = q.value(4).toString();
    c.componentType = q.value(5).toString();
    c.version = q.value(6).toString();
    c.versionConfidence = q.value(7).toString();
    c.identificationState = q.value(8).toString();
    c.confidence = q.value(9).toString();
    c.source = q.value(10).toString();
    c.evidenceIds = parseJsonStringList(q.value(11).toString());
    c.sourcePaths = parseJsonStringList(q.value(12).toString());
    c.conflicts = parseJsonStringList(q.value(13).toString());
    c.provenanceSummary = q.value(14).toString();
    c.createdAt = q.value(15).toString();
    return c;
}

CorpusPackageRecord readPackageRow(const QSqlQuery &q)
{
    CorpusPackageRecord p;
    p.firmwareSha = q.value(0).toString();
    p.manager = q.value(1).toString();
    p.name = q.value(2).toString();
    p.version = q.value(3).toString();
    p.architecture = q.value(4).toString();
    p.status = q.value(5).toString();
    p.depends = q.value(6).toString();
    p.sourcePath = q.value(7).toString();
    p.evidence = parseJsonStringList(q.value(8).toString());
    return p;
}

void appendFirmwareFilters(QString &where, QVariantList &binds, const CorpusQuery &query, const QString &alias)
{
    auto col = [&](const QString &name) {
        return alias.isEmpty() ? name : alias + QLatin1Char('.') + name;
    };
    if (!query.firmwareSha.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("sha256")) + QStringLiteral(" = ?"), query.firmwareSha.trimmed().toLower());
    if (!query.manufacturer.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("manufacturer")) + QStringLiteral(" = ? COLLATE NOCASE"), query.manufacturer.trimmed());
    if (!query.deviceFamily.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("device_family")) + QStringLiteral(" = ? COLLATE NOCASE"), query.deviceFamily.trimmed());
    if (!query.deviceModel.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("device_model")) + QStringLiteral(" = ? COLLATE NOCASE"), query.deviceModel.trimmed());
    if (!query.versionLabel.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("version_label")) + QStringLiteral(" = ? COLLATE NOCASE"), query.versionLabel.trimmed());
    if (!query.architecture.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("architecture")) + QStringLiteral(" = ? COLLATE NOCASE"), query.architecture.trimmed());
    if (!query.formatKey.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("format_key")) + QStringLiteral(" = ?"), query.formatKey.trimmed());
    if (!query.collection.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("collection")) + QStringLiteral(" = ? COLLATE NOCASE"), query.collection.trimmed());
    if (!query.tag.trimmed().isEmpty())
        appendClause(where, binds, col(QStringLiteral("tags_json")) + QStringLiteral(" LIKE ? ESCAPE '\\'"),
                     QStringLiteral("%\"") + query.tag.trimmed().left(64).replace(QLatin1Char('%'), QStringLiteral("\\%")) +
                         QStringLiteral("\"%"));
}

int countRows(const QSqlDatabase &db, const QString &sql, const QVariantList &binds, int fallback)
{
    QSqlQuery q(db);
    if (!q.prepare(sql))
        return fallback;
    for (const QVariant &v : binds)
        q.addBindValue(v);
    if (!q.exec() || !q.next())
        return fallback;
    return q.value(0).toInt();
}

} // namespace

CorpusIndex::CorpusIndex() = default;

CorpusIndex::~CorpusIndex()
{
    close();
}

bool CorpusIndex::exec(const QString &sql, QString *error, const QVariantList &binds) const
{
    QSqlQuery q(db_);
    if (!q.prepare(sql)) {
        setError(error, q.lastError().text());
        return false;
    }
    for (const QVariant &v : binds)
        q.addBindValue(v);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return false;
    }
    return true;
}

bool CorpusIndex::openConnection(const QString &databasePath, bool create, QString *error, bool readOnly)
{
    if (open_)
        close();
    connectionName_ = QStringLiteral("firmwarescope_corpus_%1").arg(++gCorpusConnectionCounter);
    db_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    if (readOnly)
        db_.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
    db_.setDatabaseName(databasePath);
    if (!db_.open()) {
        const QString err = db_.lastError().text();
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
        setError(error, trCorpus("Cannot open corpus database '%1': %2").arg(databasePath, err));
        return false;
    }
    QSqlQuery q(db_);
    const QStringList pragmas = readOnly
                                    ? QStringList{QStringLiteral("PRAGMA foreign_keys = ON"), QStringLiteral("PRAGMA busy_timeout = 5000"),
                                                  QStringLiteral("PRAGMA query_only = ON")}
                                    : QStringList{QStringLiteral("PRAGMA foreign_keys = ON"), QStringLiteral("PRAGMA busy_timeout = 5000"),
                                                  QStringLiteral("PRAGMA journal_mode = WAL"), QStringLiteral("PRAGMA synchronous = NORMAL")};
    for (const QString &p : pragmas) {
        if (!q.exec(p)) {
            setError(error, trCorpus("Cannot configure corpus database: %1").arg(q.lastError().text()));
            close();
            return false;
        }
    }
    if (create) {
        const QByteArray enc = QFile::encodeName(databasePath);
        (void)::chmod(enc.constData(), 0600);
    }
    open_ = true;
    readOnly_ = readOnly;
    return true;
}

void CorpusIndex::close()
{
    if (!connectionName_.isEmpty()) {
        if (db_.isValid())
            db_.close();
        db_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
    }
    open_ = false;
    readOnly_ = false;
    schemaVersion_ = 0;
    rootPath_.clear();
    databasePath_.clear();
}

bool CorpusIndex::createSchema(QString *error)
{
    const QStringList statements = {
        QStringLiteral("CREATE TABLE IF NOT EXISTS corpus_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS firmwares ("
                       "sha256 TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', manufacturer TEXT NOT NULL DEFAULT '', "
                       "device_family TEXT NOT NULL DEFAULT '', device_model TEXT NOT NULL DEFAULT '', hardware_revision TEXT NOT NULL DEFAULT '', "
                       "version_label TEXT NOT NULL DEFAULT '', release_date TEXT NOT NULL DEFAULT '', architecture TEXT NOT NULL DEFAULT '', "
                       "format_key TEXT NOT NULL DEFAULT '', format_label TEXT NOT NULL DEFAULT '', operating_system TEXT NOT NULL DEFAULT '', "
                       "source_provenance TEXT NOT NULL DEFAULT '', collection TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '[]', "
                       "source_path TEXT NOT NULL DEFAULT '', source_filename TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, "
                       "mtime_ms INTEGER NOT NULL DEFAULT 0, parser_version TEXT NOT NULL DEFAULT '', import_status TEXT NOT NULL DEFAULT 'indexed', "
                       "analysis_state TEXT NOT NULL DEFAULT 'indexed', limitations_json TEXT NOT NULL DEFAULT '[]', external_tools_json TEXT NOT NULL DEFAULT '{}', "
                       "linked_projects_json TEXT NOT NULL DEFAULT '[]', parent_sha TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL DEFAULT '', "
                       "indexed_at TEXT NOT NULL DEFAULT '', node_count INTEGER NOT NULL DEFAULT 0, file_count INTEGER NOT NULL DEFAULT 0, "
                       "filesystem_count INTEGER NOT NULL DEFAULT 0, executable_count INTEGER NOT NULL DEFAULT 0, package_count INTEGER NOT NULL DEFAULT 0, "
                       "certificate_count INTEGER NOT NULL DEFAULT 0, artifact_count INTEGER NOT NULL DEFAULT 0, symbol_count INTEGER NOT NULL DEFAULT 0, "
                       "component_count INTEGER NOT NULL DEFAULT 0, matched_references INTEGER NOT NULL DEFAULT 0, truncated INTEGER NOT NULL DEFAULT 0)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS artifact_contents ("
                       "sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, primary_kind TEXT NOT NULL DEFAULT '', "
                       "first_seen_at TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS artifact_occurrences ("
                       "id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL REFERENCES artifact_contents(sha256), "
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, kind TEXT NOT NULL, "
                       "scope TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', "
                       "origin TEXT NOT NULL DEFAULT 'original', source_offset INTEGER NOT NULL DEFAULT -1, derived INTEGER NOT NULL DEFAULT 0, "
                       "provenance TEXT NOT NULL DEFAULT '', tool_version TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}', "
                       "created_at TEXT NOT NULL DEFAULT '', UNIQUE(firmware_sha, sha256, kind, scope, path, origin))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_occ_firmware ON artifact_occurrences(firmware_sha)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_occ_sha ON artifact_occurrences(sha256)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_occ_kind ON artifact_occurrences(kind)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_occ_path ON artifact_occurrences(path)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS components ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, layer TEXT NOT NULL, "
                       "component_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '', "
                       "component_type TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', version_confidence TEXT NOT NULL DEFAULT 'unknown', "
                       "identification_state TEXT NOT NULL DEFAULT 'unknown', confidence TEXT NOT NULL DEFAULT 'unknown', source TEXT NOT NULL DEFAULT '', "
                       "evidence_ids_json TEXT NOT NULL DEFAULT '[]', source_paths_json TEXT NOT NULL DEFAULT '[]', conflicts_json TEXT NOT NULL DEFAULT '[]', "
                       "provenance_summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(firmware_sha, layer, component_id))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_components_id ON components(component_id)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_components_firmware ON components(firmware_sha)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS packages ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, manager TEXT NOT NULL, "
                       "name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', architecture TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '', "
                       "depends TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '', evidence_json TEXT NOT NULL DEFAULT '[]', "
                       "PRIMARY KEY(firmware_sha, manager, name, version, source_path))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_packages_name ON packages(name)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS symbols ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, artifact_sha TEXT NOT NULL, "
                       "name TEXT NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL, source_path TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(firmware_sha, artifact_sha, name, direction, kind))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_symbols_sha ON symbols(artifact_sha)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS strings ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, artifact_sha TEXT NOT NULL, "
                       "value TEXT NOT NULL, kind TEXT NOT NULL, source_path TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(firmware_sha, artifact_sha, value, kind))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_strings_value ON strings(value)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS analyses ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, kind TEXT NOT NULL, "
                       "summary_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(firmware_sha, kind))"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS genealogy_explicit ("
                       "parent_sha TEXT NOT NULL, child_sha TEXT NOT NULL, relation TEXT NOT NULL DEFAULT 'explicit_parent', "
                       "confidence TEXT NOT NULL DEFAULT 'confirmed_user_metadata', score REAL NOT NULL DEFAULT 1.0, "
                       "evidence_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(parent_sha, child_sha, relation))"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS lab_records ("
                       "id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', firmware_sha TEXT NOT NULL DEFAULT '', "
                       "sha256 TEXT NOT NULL DEFAULT '', artifact_kind TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', "
                       "lab_id TEXT NOT NULL DEFAULT '', experiment_id TEXT NOT NULL DEFAULT '', schema TEXT NOT NULL DEFAULT '', "
                       "created_at TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_kind ON lab_records(kind)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_firmware ON lab_records(firmware_sha)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_experiment ON lab_records(experiment_id)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS hardware_observations ("
                       "sha256 TEXT PRIMARY KEY, document_id TEXT NOT NULL, document_type TEXT NOT NULL, observation_domain TEXT NOT NULL, "
                       "schema_name TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 0, source_id TEXT NOT NULL DEFAULT '', "
                       "manufacturer TEXT NOT NULL DEFAULT '', product_name TEXT NOT NULL DEFAULT '', board_product TEXT NOT NULL DEFAULT '', "
                       "firmware_sha TEXT NOT NULL DEFAULT '', observed_at TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL, "
                       "document_json TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_type ON hardware_observations(document_type)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_domain ON hardware_observations(observation_domain)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_firmware ON hardware_observations(firmware_sha)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS experiment_campaigns ("
                       "id TEXT PRIMARY KEY, schema TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, workspace TEXT NOT NULL DEFAULT '', "
                       "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, manifest_sha256 TEXT NOT NULL DEFAULT '', "
                       "manifest_json TEXT NOT NULL, result_json TEXT NOT NULL DEFAULT '{}', metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_state ON experiment_campaigns(state)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS campaign_experiment_links ("
                       "campaign_id TEXT NOT NULL REFERENCES experiment_campaigns(id) ON DELETE CASCADE, item_index INTEGER NOT NULL, "
                       "experiment_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '', cached INTEGER NOT NULL DEFAULT 0, "
                       "result_sha256 TEXT NOT NULL DEFAULT '', profile_id TEXT NOT NULL DEFAULT '', firmware_sha TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(campaign_id, item_index))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_links_exp ON campaign_experiment_links(experiment_id)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_links_fw ON campaign_experiment_links(firmware_sha)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS investigation_cases ("
                       "id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open', "
                       "created_at TEXT NOT NULL, modified_at TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_status ON investigation_cases(status)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_modified ON investigation_cases(modified_at)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS case_evidence ("
                       "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, kind TEXT NOT NULL, "
                       "domain TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', "
                       "source_ref TEXT NOT NULL DEFAULT '', availability TEXT NOT NULL DEFAULT 'available', metadata_json TEXT NOT NULL DEFAULT '{}', "
                       "created_at TEXT NOT NULL DEFAULT '')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_case ON case_evidence(case_id)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_sha ON case_evidence(sha256)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_domain ON case_evidence(domain)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS case_hypotheses ("
                       "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, title TEXT NOT NULL, "
                       "statement TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'proposed', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
                       "metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_hyp_case ON case_hypotheses(case_id)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS case_findings ("
                       "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, "
                       "hypothesis_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, statement TEXT NOT NULL, "
                       "classification TEXT NOT NULL DEFAULT 'analyst_authored', created_at TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_finding_case ON case_findings(case_id)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS case_evidence_links ("
                       "subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, evidence_id TEXT NOT NULL REFERENCES case_evidence(id) ON DELETE CASCADE, "
                       "relation TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', "
                       "PRIMARY KEY(subject_kind, subject_id, evidence_id, relation))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_links_subject ON case_evidence_links(subject_kind, subject_id)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_links_evidence ON case_evidence_links(evidence_id)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS bundle_verifications ("
                       "id TEXT PRIMARY KEY, case_id TEXT NOT NULL DEFAULT '', bundle_sha256 TEXT NOT NULL, schema_name TEXT NOT NULL, "
                       "integrity_status TEXT NOT NULL, signature_status TEXT NOT NULL, signer_status TEXT NOT NULL, verified_at TEXT NOT NULL, "
                       "verification_json TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_bundle_case ON bundle_verifications(case_id)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_bundle_sha ON bundle_verifications(bundle_sha256)"),
        QStringLiteral("CREATE TABLE IF NOT EXISTS binary_features ("
                       "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, artifact_sha TEXT NOT NULL, "
                       "schema_version TEXT NOT NULL, algorithm TEXT NOT NULL, format_key TEXT NOT NULL DEFAULT '', "
                       "architecture TEXT NOT NULL DEFAULT '', bits INTEGER NOT NULL DEFAULT 0, endianness TEXT NOT NULL DEFAULT '', "
                       "artifact_size INTEGER NOT NULL DEFAULT 0, raw_sha256 TEXT NOT NULL DEFAULT '', normalized_sha256 TEXT NOT NULL DEFAULT '', "
                       "feature_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(firmware_sha, artifact_sha))"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_artifact ON binary_features(artifact_sha)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_raw ON binary_features(raw_sha256)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_normalized ON binary_features(normalized_sha256)"),
        QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_arch_format ON binary_features(architecture, format_key)"),
        QStringLiteral("INSERT OR REPLACE INTO corpus_meta(key, value) VALUES('schema_id', 'firmwarescope.research-corpus.v1')"),
        QStringLiteral("INSERT OR REPLACE INTO corpus_meta(key, value) VALUES('schema_version', '4')"),
        QStringLiteral("PRAGMA user_version = 4"),
    };
    for (const QString &sql : statements) {
        if (!exec(sql, error))
            return false;
    }
    schemaVersion_ = 4;
    return true;
}

bool CorpusIndex::createNew(const QString &rootDirectory, QString *error)
{
    const QString trimmed = rootDirectory.trimmed();
    if (trimmed.isEmpty()) {
        setError(error, trCorpus("Corpus root directory path is empty."));
        return false;
    }
    const QFileInfo fi(trimmed);
    if (fi.exists()) {
        if (fi.isSymLink() || !fi.isDir()) {
            setError(error, trCorpus("Corpus root must be a real directory (not a symbolic link or file): %1").arg(trimmed));
            return false;
        }
        if (!QDir(fi.absoluteFilePath()).entryList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System).isEmpty()) {
            setError(error, trCorpus("Corpus directory already exists and is not empty; refusing to reuse or overwrite: %1").arg(trimmed));
            return false;
        }
    } else {
        if (!QDir().mkpath(trimmed)) {
            setError(error, trCorpus("Cannot create corpus directory '%1'.").arg(trimmed));
            return false;
        }
        (void)::chmod(QFile::encodeName(QFileInfo(trimmed).absoluteFilePath()).constData(), 0700);
    }
    const QString root = QFileInfo(trimmed).absoluteFilePath();
    const QFileInfo rootInfo(root);
    if (rootInfo.isSymLink() || !rootInfo.isDir()) {
        setError(error, trCorpus("Corpus root is not a safe directory: %1").arg(root));
        return false;
    }
    const QString dbPath = QDir(root).filePath(QString::fromLatin1(kDatabaseFileName));
    if (QFileInfo::exists(dbPath)) {
        setError(error, trCorpus("Corpus database already exists; refusing to overwrite: %1").arg(dbPath));
        return false;
    }
    if (!openConnection(dbPath, true, error))
        return false;
    QString err;
    if (!createSchema(&err)) {
        close();
        QFile::remove(dbPath);
        QFile::remove(dbPath + QStringLiteral("-wal"));
        QFile::remove(dbPath + QStringLiteral("-shm"));
        setError(error, err);
        return false;
    }
    rootPath_ = root;
    databasePath_ = dbPath;
    return true;
}

bool CorpusIndex::openReadOnly(const QString &rootDirectory, QString *error)
{
    const QString trimmed = rootDirectory.trimmed();
    if (trimmed.isEmpty()) {
        setError(error, trCorpus("Corpus root directory path is empty."));
        return false;
    }
    const QFileInfo rootInfo(trimmed);
    if (!rootInfo.exists() || rootInfo.isSymLink() || !rootInfo.isDir()) {
        setError(error, trCorpus("Corpus root is missing, not a directory or is a symbolic link: %1").arg(trimmed));
        return false;
    }
    const QString root = rootInfo.absoluteFilePath();
    const QString dbPath = QDir(root).filePath(QString::fromLatin1(kDatabaseFileName));
    const QFileInfo dbInfo(dbPath);
    if (!dbInfo.exists() || dbInfo.isSymLink() || !dbInfo.isFile()) {
        setError(error, trCorpus("Corpus database is missing, not a regular file or is a symbolic link: %1").arg(dbPath));
        return false;
    }
    if (!openConnection(dbPath, false, error, true))
        return false;
    int version = -1;
    QString schemaId;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("PRAGMA user_version")) || !q.next()) {
            setError(error, trCorpus("Cannot read corpus schema version: %1").arg(q.lastError().text()));
            close();
            return false;
        }
        version = q.value(0).toInt();
        QSqlQuery mq(db_);
        if (!mq.exec(QStringLiteral("SELECT value FROM corpus_meta WHERE key='schema_id'")) || !mq.next()) {
            setError(error, trCorpus("Database is not a FirmwareScope research corpus (missing schema identifier)."));
            close();
            return false;
        }
        schemaId = mq.value(0).toString();
    }
    if (schemaId != QString::fromLatin1(kSchemaId)) {
        setError(error, trCorpus("Unsupported corpus schema identifier '%1' (expected '%2').").arg(schemaId.left(64), QString::fromLatin1(kSchemaId)));
        close();
        return false;
    }
    if (version != kSchemaVersion) {
        setError(error, trCorpus("Corpus schema version %1 requires a writable open/migration to version %2; read-only access was not granted.").arg(version).arg(kSchemaVersion));
        close();
        return false;
    }
    schemaVersion_ = version;
    rootPath_ = root;
    databasePath_ = dbPath;
    return true;
}

bool CorpusIndex::backupDatabase(const QString &destinationPath, QString *error) const
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (readOnly_) {
        setError(error, trCorpus("A read-only corpus cannot be used as a backup source through this method."));
        return false;
    }
    const QString destTrimmed = destinationPath.trimmed();
    if (destTrimmed.isEmpty() || destTrimmed.contains(QChar('\0'))) {
        setError(error, trCorpus("Backup destination path is empty or invalid."));
        return false;
    }
    const QFileInfo dest(destTrimmed);
    if (dest.exists() || dest.isSymLink()) {
        setError(error, trCorpus("Refusing to overwrite existing backup path: %1").arg(destTrimmed));
        return false;
    }
    const QFileInfo parent(dest.absolutePath());
    if (!parent.exists() || !parent.isDir() || parent.isSymLink()) {
        setError(error, trCorpus("Backup destination directory does not exist or is a symbolic link: %1").arg(dest.absolutePath()));
        return false;
    }
    QString escaped = dest.absoluteFilePath();
    escaped.replace(QLatin1Char('\''), QStringLiteral("''"));
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("VACUUM INTO '%1'").arg(escaped))) {
        setError(error, trCorpus("Corpus backup failed: %1").arg(q.lastError().text()));
        QFile::remove(dest.absoluteFilePath());
        return false;
    }
    const QFileInfo written(dest.absoluteFilePath());
    if (!written.exists() || !written.isFile() || written.isSymLink() || written.size() == 0) {
        QFile::remove(dest.absoluteFilePath());
        setError(error, trCorpus("Corpus backup did not produce a regular file."));
        return false;
    }
    if (::chmod(QFile::encodeName(written.absoluteFilePath()).constData(), 0600) != 0) {
        QFile::remove(dest.absoluteFilePath());
        setError(error, trCorpus("Cannot restrict corpus backup file permissions."));
        return false;
    }
    if (error)
        error->clear();
    return true;
}

bool CorpusIndex::open(const QString &rootDirectory, QString *error)
{
    const QString trimmed = rootDirectory.trimmed();
    if (trimmed.isEmpty()) {
        setError(error, trCorpus("Corpus root directory path is empty."));
        return false;
    }
    const QFileInfo rootInfo(trimmed);
    if (!rootInfo.exists() || rootInfo.isSymLink() || !rootInfo.isDir()) {
        setError(error, trCorpus("Corpus root is missing, not a directory or is a symbolic link: %1").arg(trimmed));
        return false;
    }
    const QString root = rootInfo.absoluteFilePath();
    const QString dbPath = QDir(root).filePath(QString::fromLatin1(kDatabaseFileName));
    const QFileInfo dbInfo(dbPath);
    if (!dbInfo.exists() || dbInfo.isSymLink() || !dbInfo.isFile()) {
        setError(error, trCorpus("Corpus database is missing, not a regular file or is a symbolic link: %1").arg(dbPath));
        return false;
    }
    if (!openConnection(dbPath, false, error))
        return false;
    int version = -1;
    QString schemaId;
    {
        QSqlQuery q(db_);
        if (!q.exec(QStringLiteral("PRAGMA user_version")) || !q.next()) {
            setError(error, trCorpus("Cannot read corpus schema version: %1").arg(q.lastError().text()));
            close();
            return false;
        }
        version = q.value(0).toInt();
        QSqlQuery mq(db_);
        if (!mq.exec(QStringLiteral("SELECT value FROM corpus_meta WHERE key='schema_id'")) || !mq.next()) {
            setError(error, trCorpus("Database is not a FirmwareScope research corpus (missing schema identifier)."));
            close();
            return false;
        }
        schemaId = mq.value(0).toString();
    }
    if (schemaId != QString::fromLatin1(kSchemaId)) {
        setError(error, trCorpus("Unsupported corpus schema identifier '%1' (expected '%2').").arg(schemaId.left(64), QString::fromLatin1(kSchemaId)));
        close();
        return false;
    }
    if (version == 1) {
        // Additive migration from 0.7 corpus schema v1: create bounded lab_records metadata table.
        if (!db_.transaction()) {
            setError(error, trCorpus("Cannot start corpus v1 to v2 migration transaction: %1").arg(db_.lastError().text()));
            close();
            return false;
        }
        const QStringList migration = {
            QStringLiteral("CREATE TABLE IF NOT EXISTS lab_records ("
                           "id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', firmware_sha TEXT NOT NULL DEFAULT '', "
                           "sha256 TEXT NOT NULL DEFAULT '', artifact_kind TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', "
                           "lab_id TEXT NOT NULL DEFAULT '', experiment_id TEXT NOT NULL DEFAULT '', schema TEXT NOT NULL DEFAULT '', "
                           "created_at TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_kind ON lab_records(kind)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_firmware ON lab_records(firmware_sha)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_lab_experiment ON lab_records(experiment_id)"),
            QStringLiteral("INSERT OR REPLACE INTO corpus_meta(key, value) VALUES('schema_version', '2')"),
            QStringLiteral("PRAGMA user_version = 2"),
        };
        for (const QString &sql : migration) {
            if (!exec(sql, error)) {
                db_.rollback();
                close();
                return false;
            }
        }
        if (!db_.commit()) {
            setError(error, trCorpus("Cannot commit corpus v1 to v2 migration: %1").arg(db_.lastError().text()));
            db_.rollback();
            close();
            return false;
        }
        version = 2;
    }
    if (version == 2) {
        // Additive migration from 0.8 corpus schema v2 to 0.9 schema v3: observations, cases,
        // campaign records and bundle verifications. Existing firmware/lab rows are untouched.
        if (!db_.transaction()) {
            setError(error, trCorpus("Cannot start corpus v2 to v3 migration transaction: %1").arg(db_.lastError().text()));
            close();
            return false;
        }
        const QStringList migration = {
            QStringLiteral("CREATE TABLE IF NOT EXISTS hardware_observations ("
                           "sha256 TEXT PRIMARY KEY, document_id TEXT NOT NULL, document_type TEXT NOT NULL, observation_domain TEXT NOT NULL, "
                           "schema_name TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 0, source_id TEXT NOT NULL DEFAULT '', "
                           "manufacturer TEXT NOT NULL DEFAULT '', product_name TEXT NOT NULL DEFAULT '', board_product TEXT NOT NULL DEFAULT '', "
                           "firmware_sha TEXT NOT NULL DEFAULT '', observed_at TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL, "
                           "document_json TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_type ON hardware_observations(document_type)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_domain ON hardware_observations(observation_domain)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_obs_firmware ON hardware_observations(firmware_sha)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS experiment_campaigns ("
                           "id TEXT PRIMARY KEY, schema TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, workspace TEXT NOT NULL DEFAULT '', "
                           "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, manifest_sha256 TEXT NOT NULL DEFAULT '', "
                           "manifest_json TEXT NOT NULL, result_json TEXT NOT NULL DEFAULT '{}', metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_state ON experiment_campaigns(state)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS campaign_experiment_links ("
                           "campaign_id TEXT NOT NULL REFERENCES experiment_campaigns(id) ON DELETE CASCADE, item_index INTEGER NOT NULL, "
                           "experiment_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '', cached INTEGER NOT NULL DEFAULT 0, "
                           "result_sha256 TEXT NOT NULL DEFAULT '', profile_id TEXT NOT NULL DEFAULT '', firmware_sha TEXT NOT NULL DEFAULT '', "
                           "PRIMARY KEY(campaign_id, item_index))"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_links_exp ON campaign_experiment_links(experiment_id)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_campaign_links_fw ON campaign_experiment_links(firmware_sha)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS investigation_cases ("
                           "id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open', "
                           "created_at TEXT NOT NULL, modified_at TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_status ON investigation_cases(status)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_modified ON investigation_cases(modified_at)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS case_evidence ("
                           "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, kind TEXT NOT NULL, "
                           "domain TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', "
                           "source_ref TEXT NOT NULL DEFAULT '', availability TEXT NOT NULL DEFAULT 'available', metadata_json TEXT NOT NULL DEFAULT '{}', "
                           "created_at TEXT NOT NULL DEFAULT '')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_case ON case_evidence(case_id)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_sha ON case_evidence(sha256)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_evidence_domain ON case_evidence(domain)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS case_hypotheses ("
                           "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, title TEXT NOT NULL, "
                           "statement TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'proposed', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
                           "metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_hyp_case ON case_hypotheses(case_id)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS case_findings ("
                           "id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES investigation_cases(id) ON DELETE CASCADE, "
                           "hypothesis_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, statement TEXT NOT NULL, "
                           "classification TEXT NOT NULL DEFAULT 'analyst_authored', created_at TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_finding_case ON case_findings(case_id)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS case_evidence_links ("
                           "subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, evidence_id TEXT NOT NULL REFERENCES case_evidence(id) ON DELETE CASCADE, "
                           "relation TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', "
                           "PRIMARY KEY(subject_kind, subject_id, evidence_id, relation))"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_links_subject ON case_evidence_links(subject_kind, subject_id)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_case_links_evidence ON case_evidence_links(evidence_id)"),
            QStringLiteral("CREATE TABLE IF NOT EXISTS bundle_verifications ("
                           "id TEXT PRIMARY KEY, case_id TEXT NOT NULL DEFAULT '', bundle_sha256 TEXT NOT NULL, schema_name TEXT NOT NULL, "
                           "integrity_status TEXT NOT NULL, signature_status TEXT NOT NULL, signer_status TEXT NOT NULL, verified_at TEXT NOT NULL, "
                           "verification_json TEXT NOT NULL DEFAULT '{}')"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_bundle_case ON bundle_verifications(case_id)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_bundle_sha ON bundle_verifications(bundle_sha256)"),
            QStringLiteral("INSERT OR REPLACE INTO corpus_meta(key, value) VALUES('schema_version', '3')"),
            QStringLiteral("PRAGMA user_version = 3"),
        };
        for (const QString &sql : migration) {
            if (!exec(sql, error)) {
                db_.rollback();
                close();
                return false;
            }
        }
        if (!db_.commit()) {
            setError(error, trCorpus("Cannot commit corpus v2 to v3 migration: %1").arg(db_.lastError().text()));
            db_.rollback();
            close();
            return false;
        }
        version = 3;
    }
    if (version == 3) {
        // Additive migration from 1.1 corpus schema v3 to 1.2 schema v4: versioned binary
        // feature records used for indexed exact/approximate executable research. Existing rows
        // are preserved untouched; firmware can be rebuilt explicitly to populate features.
        if (!db_.transaction()) {
            setError(error, trCorpus("Cannot start corpus v3 to v4 migration transaction: %1").arg(db_.lastError().text()));
            close();
            return false;
        }
        const QStringList migration = {
            QStringLiteral("CREATE TABLE IF NOT EXISTS binary_features ("
                           "firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE, artifact_sha TEXT NOT NULL, "
                           "schema_version TEXT NOT NULL, algorithm TEXT NOT NULL, format_key TEXT NOT NULL DEFAULT '', "
                           "architecture TEXT NOT NULL DEFAULT '', bits INTEGER NOT NULL DEFAULT 0, endianness TEXT NOT NULL DEFAULT '', "
                           "artifact_size INTEGER NOT NULL DEFAULT 0, raw_sha256 TEXT NOT NULL DEFAULT '', normalized_sha256 TEXT NOT NULL DEFAULT '', "
                           "feature_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(firmware_sha, artifact_sha))"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_artifact ON binary_features(artifact_sha)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_raw ON binary_features(raw_sha256)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_normalized ON binary_features(normalized_sha256)"),
            QStringLiteral("CREATE INDEX IF NOT EXISTS idx_binf_arch_format ON binary_features(architecture, format_key)"),
            QStringLiteral("INSERT OR REPLACE INTO corpus_meta(key, value) VALUES('schema_version', '4')"),
            QStringLiteral("PRAGMA user_version = 4"),
        };
        for (const QString &sql : migration) {
            if (!exec(sql, error)) {
                db_.rollback();
                close();
                return false;
            }
        }
        if (!db_.commit()) {
            setError(error, trCorpus("Cannot commit corpus v3 to v4 migration: %1").arg(db_.lastError().text()));
            db_.rollback();
            close();
            return false;
        }
        version = 4;
    }
    if (version != kSchemaVersion) {
        setError(error, trCorpus("Unsupported corpus schema version %1 / identifier '%2' (expected %3 / %4).")
                            .arg(version)
                            .arg(schemaId.left(64))
                            .arg(kSchemaVersion)
                            .arg(QString::fromLatin1(kSchemaId)));
        close();
        return false;
    }
    schemaVersion_ = version;
    rootPath_ = root;
    databasePath_ = dbPath;
    // Interrupted indexing transactions are rolled back by SQLite. Remove any unreferenced
    // content rows left by an abnormal termination without touching firmware or investigations.
    (void)cleanupOrphanedContents(nullptr);
    return true;
}

bool CorpusIndex::integrityCheck(QString *error) const
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("PRAGMA integrity_check")) || !q.next()) {
        setError(error, trCorpus("Corpus integrity check failed: %1").arg(q.lastError().text()));
        return false;
    }
    const QString result = q.value(0).toString();
    if (result.compare(QStringLiteral("ok"), Qt::CaseInsensitive) != 0) {
        setError(error, trCorpus("Corpus SQLite integrity check reported: %1").arg(result.left(500)));
        return false;
    }
    QSqlQuery fk(db_);
    if (!fk.exec(QStringLiteral("PRAGMA foreign_key_check"))) {
        setError(error, trCorpus("Corpus foreign-key check failed: %1").arg(fk.lastError().text()));
        return false;
    }
    if (fk.next()) {
        setError(error, trCorpus("Corpus foreign-key check reported an orphaned reference in table '%1'.")
                            .arg(fk.value(0).toString().left(80)));
        return false;
    }
    return true;
}

bool CorpusIndex::deleteFirmwareData(const QString &sha256, QString *error) const
{
    if (!exec(QStringLiteral("DELETE FROM artifact_occurrences WHERE firmware_sha = ?"), error, {sha256}))
        return false;
    if (!exec(QStringLiteral("DELETE FROM artifact_contents WHERE sha256 NOT IN (SELECT DISTINCT sha256 FROM artifact_occurrences)"), error))
        return false;
    for (const QString &table : {QStringLiteral("components"), QStringLiteral("packages"), QStringLiteral("symbols"),
                                 QStringLiteral("strings"), QStringLiteral("analyses"), QStringLiteral("binary_features")}) {
        if (!exec(QStringLiteral("DELETE FROM %1 WHERE firmware_sha = ?").arg(table), error, {sha256}))
            return false;
    }
    if (!exec(QStringLiteral("DELETE FROM genealogy_explicit WHERE child_sha = ?"), error, {sha256}))
        return false;
    return true;
}

int CorpusIndex::cleanupOrphanedContents(QString *error)
{
    if (!open_)
        return 0;
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("DELETE FROM artifact_contents WHERE sha256 NOT IN (SELECT DISTINCT sha256 FROM artifact_occurrences)"))) {
        setError(error, q.lastError().text());
        return 0;
    }
    return static_cast<int>(std::max<qint64>(0, q.numRowsAffected()));
}

bool CorpusIndex::applyMetadataUpdate(const QString &sha256, const CorpusAddOptions &options, bool replaceFields, QString *error)
{
    const auto existing = firmware(sha256, error);
    if (!existing) {
        if (error && error->isEmpty())
            *error = trCorpus("Firmware is not registered in this corpus: %1").arg(sha256);
        return false;
    }
    CorpusFirmwareRecord rec = *existing;
    auto assignIf = [&](QString &field, const QString &value) {
        if (!value.trimmed().isEmpty())
            field = value.trimmed();
    };
    if (replaceFields || !options.label.trimmed().isEmpty())
        rec.label = options.label.trimmed().isEmpty() ? rec.label : options.label.trimmed();
    assignIf(rec.manufacturer, options.manufacturer);
    assignIf(rec.deviceFamily, options.deviceFamily);
    assignIf(rec.deviceModel, options.deviceModel);
    assignIf(rec.hardwareRevision, options.hardwareRevision);
    assignIf(rec.versionLabel, options.versionLabel);
    assignIf(rec.releaseDate, options.releaseDate);
    assignIf(rec.architecture, options.architecture);
    assignIf(rec.operatingSystem, options.operatingSystem);
    assignIf(rec.provenance, options.provenance);
    assignIf(rec.collection, options.collection);
    assignIf(rec.parentSha, options.parentSha);
    if (!options.tags.isEmpty())
        rec.tags = boundedList(options.tags, 64, 64);
    if (!options.linkedProjects.isEmpty())
        rec.linkedProjects = boundedList(options.linkedProjects, 32, 128);
    if (!options.externalTools.isEmpty()) {
        for (auto it = options.externalTools.constBegin(); it != options.externalTools.constEnd(); ++it)
            rec.externalTools.insert(it.key().left(64), it.value().left(160));
    }
    const QString ts = timestampNow(options);
    bool ok = exec(QStringLiteral("UPDATE firmwares SET label=?, manufacturer=?, device_family=?, device_model=?, hardware_revision=?, "
                                  "version_label=?, release_date=?, architecture=?, operating_system=?, source_provenance=?, collection=?, "
                                  "tags_json=?, external_tools_json=?, linked_projects_json=?, parent_sha=? WHERE sha256=?"),
                   error,
                   {nn(rec.label, 300), nn(rec.manufacturer, 200), nn(rec.deviceFamily, 200), nn(rec.deviceModel, 200),
                    nn(rec.hardwareRevision, 120), nn(rec.versionLabel, 120), nn(rec.releaseDate, 64), nn(rec.architecture, 128),
                    nn(rec.operatingSystem, 200), nn(rec.provenance, 400), nn(rec.collection, 200), jsonStringList(rec.tags),
                    jsonCompact(rec.externalTools), jsonStringList(rec.linkedProjects), nn(rec.parentSha, 64), sha256});
    if (ok && !rec.parentSha.isEmpty()) {
        ok = exec(QStringLiteral("INSERT OR REPLACE INTO genealogy_explicit(parent_sha, child_sha, relation, confidence, score, evidence_json, created_at) "
                                 "VALUES(?, ?, 'explicit_parent', 'confirmed_user_metadata', 1.0, ?, ?)"),
                  error,
                  {rec.parentSha, sha256,
                   jsonCompact(QJsonObject{{QStringLiteral("source"), QStringLiteral("user-supplied parent metadata")},
                                           {QStringLiteral("chronologyBasis"), QStringLiteral("explicit_parent_metadata")}}),
                   ts});
    }
    return ok;
}

bool CorpusIndex::updateFirmwareMetadata(const QString &sha256, const CorpusAddOptions &options, QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (!validSha256(sha256)) {
        setError(error, trCorpus("Invalid firmware SHA-256."));
        return false;
    }
    return applyMetadataUpdate(sha256, options, false, error);
}

QVector<CorpusFirmwareRecord> CorpusIndex::firmwares(QString *error) const
{
    QVector<CorpusFirmwareRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(firmwareSelectColumns() + QStringLiteral(" FROM firmwares ORDER BY imported_at, sha256"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readFirmwareRow(q));
    return out;
}

std::optional<CorpusFirmwareRecord> CorpusIndex::firmware(const QString &sha256, QString *error) const
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(firmwareSelectColumns() + QStringLiteral(" FROM firmwares WHERE sha256 = ?"));
    q.addBindValue(sha256.toLower());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    return readFirmwareRow(q);
}

CorpusSummary CorpusIndex::summary(QString *error) const
{
    CorpusSummary s;
    s.rootPath = rootPath_;
    s.databasePath = databasePath_;
    if (!open_) {
        s.error = trCorpus("Corpus is not open.");
        setError(error, s.error);
        return s;
    }
    s.schemaVersion = QString::number(schemaVersion_);
    auto scalar = [&](const QString &sql) -> qint64 {
        QSqlQuery q(db_);
        if (!q.exec(sql) || !q.next())
            return 0;
        return q.value(0).toLongLong();
    };
    s.firmwareCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM firmwares")));
    s.artifactOccurrenceCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM artifact_occurrences")));
    s.uniqueArtifactCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM artifact_contents")));
    s.sharedArtifactCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM (SELECT sha256 FROM artifact_occurrences GROUP BY sha256 HAVING COUNT(DISTINCT firmware_sha) > 1)")));
    s.sharedArtifactOccurrences = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM artifact_occurrences WHERE sha256 IN (SELECT sha256 FROM artifact_occurrences GROUP BY sha256 HAVING COUNT(DISTINCT firmware_sha) > 1)")));
    s.componentCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM components")));
    s.packageCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM packages")));
    s.symbolCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM symbols")));
    s.stringCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM strings")));
    s.genealogyLinkCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM genealogy_explicit")));
    s.observationCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM hardware_observations")));
    s.caseCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM investigation_cases")));
    s.campaignCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM experiment_campaigns")));
    s.bundleVerificationCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM bundle_verifications")));
    s.binaryFeatureCount = static_cast<int>(scalar(QStringLiteral("SELECT COUNT(*) FROM binary_features")));
    s.artifactMetadataBytes = scalar(QStringLiteral("SELECT COALESCE(SUM(LENGTH(metadata_json)), 0) FROM artifact_occurrences"));
    const QFileInfo dbfi(databasePath_);
    s.databaseSizeBytes = dbfi.exists() ? dbfi.size() : 0;
    s.ok = true;
    return s;
}

QVector<CorpusArtifactRecord> CorpusIndex::artifactsForFirmware(const QString &sha256, int maxResults, QString *error) const
{
    QVector<CorpusArtifactRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(artifactSelectColumns() + QStringLiteral(" FROM artifact_occurrences o WHERE o.firmware_sha = ? ORDER BY o.id LIMIT ?"));
    q.addBindValue(sha256);
    q.addBindValue(std::clamp(maxResults, 1, 200000));
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readArtifactRow(q));
    return out;
}

QVector<CorpusArtifactRecord> CorpusIndex::occurrencesForHash(const QString &artifactSha256, QString *error) const
{
    QVector<CorpusArtifactRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    if (!validSha256(artifactSha256.toLower())) {
        setError(error, trCorpus("Invalid artifact SHA-256."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(artifactSelectColumns() + QStringLiteral(" FROM artifact_occurrences o WHERE o.sha256 = ? ORDER BY o.firmware_sha, o.kind, o.path LIMIT 200000"));
    q.addBindValue(artifactSha256.toLower());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readArtifactRow(q));
    return out;
}

QVector<CorpusArtifactRecord> CorpusIndex::findExactArtifact(const QString &artifactSha256, QString *error) const
{
    return occurrencesForHash(artifactSha256.toLower(), error);
}

std::optional<CorpusArtifactRecord> CorpusIndex::artifactByOccurrenceId(qint64 occurrenceId, QString *error) const
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return std::nullopt;
    }
    QSqlQuery q(db_);
    q.prepare(artifactSelectColumns() + QStringLiteral(" FROM artifact_occurrences o WHERE o.id = ?"));
    q.addBindValue(occurrenceId);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return std::nullopt;
    }
    if (!q.next())
        return std::nullopt;
    return readArtifactRow(q);
}

QVector<CorpusArtifactRecord> CorpusIndex::executableArtifacts(int maxResults, QString *error) const
{
    QVector<CorpusArtifactRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(artifactSelectColumns() + QStringLiteral(
                                            " FROM artifact_occurrences o WHERE o.kind LIKE 'executable%' OR o.kind = 'embedded.executable' "
                                            "ORDER BY o.firmware_sha, o.kind, o.path LIMIT ?"));
    q.addBindValue(std::clamp(maxResults, 1, 100000));
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readArtifactRow(q));
    return out;
}

QVector<CorpusComponentRecord> CorpusIndex::componentsForFirmware(const QString &sha256, QString *error) const
{
    QVector<CorpusComponentRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(componentSelectColumns() + QStringLiteral(" FROM components c WHERE c.firmware_sha = ? ORDER BY c.layer, c.component_id"));
    q.addBindValue(sha256);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readComponentRow(q));
    return out;
}

QVector<CorpusPackageRecord> CorpusIndex::packagesForFirmware(const QString &sha256, QString *error) const
{
    QVector<CorpusPackageRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT firmware_sha, manager, name, version, architecture, status, depends, source_path, evidence_json "
                             "FROM packages WHERE firmware_sha = ? ORDER BY manager, name, version"));
    q.addBindValue(sha256);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.append(readPackageRow(q));
    return out;
}

QVector<CorpusSymbolRecord> CorpusIndex::symbolsForFirmware(const QString &sha256, int maxResults, QString *error) const
{
    QVector<CorpusSymbolRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT firmware_sha, artifact_sha, name, direction, kind, source_path FROM symbols WHERE firmware_sha = ? ORDER BY artifact_sha, name LIMIT ?"));
    q.addBindValue(sha256);
    q.addBindValue(std::clamp(maxResults, 1, 500000));
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        CorpusSymbolRecord s;
        s.firmwareSha = q.value(0).toString();
        s.artifactSha = q.value(1).toString();
        s.name = q.value(2).toString();
        s.direction = q.value(3).toString();
        s.kind = q.value(4).toString();
        s.sourcePath = q.value(5).toString();
        out.append(s);
    }
    return out;
}

QVector<CorpusStringRecord> CorpusIndex::stringsForFirmware(const QString &sha256, int maxResults, QString *error) const
{
    QVector<CorpusStringRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT firmware_sha, artifact_sha, value, kind, source_path FROM strings WHERE firmware_sha = ? ORDER BY artifact_sha, value LIMIT ?"));
    q.addBindValue(sha256);
    q.addBindValue(std::clamp(maxResults, 1, 200000));
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        CorpusStringRecord s;
        s.firmwareSha = q.value(0).toString();
        s.artifactSha = q.value(1).toString();
        s.value = q.value(2).toString();
        s.kind = q.value(3).toString();
        s.sourcePath = q.value(4).toString();
        out.append(s);
    }
    return out;
}

QJsonObject CorpusIndex::analysesForFirmware(const QString &sha256, QString *error) const
{
    QJsonObject out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT kind, summary_json FROM analyses WHERE firmware_sha = ? ORDER BY kind"));
    q.addBindValue(sha256);
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next())
        out.insert(q.value(0).toString(), parseJsonObject(q.value(1).toString()));
    return out;
}

QVector<CorpusGenealogyLink> CorpusIndex::genealogyLinks(QString *error) const
{
    QVector<CorpusGenealogyLink> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    if (!q.exec(QStringLiteral("SELECT parent_sha, child_sha, relation, confidence, score, evidence_json, created_at FROM genealogy_explicit ORDER BY parent_sha, child_sha, relation"))) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        CorpusGenealogyLink l;
        l.parentSha = q.value(0).toString();
        l.childSha = q.value(1).toString();
        l.relation = q.value(2).toString();
        l.confidence = q.value(3).toString();
        l.score = q.value(4).toDouble();
        l.evidence = parseJsonObject(q.value(5).toString());
        l.createdAt = q.value(6).toString();
        out.append(l);
    }
    return out;
}

bool CorpusIndex::addGenealogyLink(const CorpusGenealogyLink &link, QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (!validSha256(link.parentSha) || !validSha256(link.childSha) || link.parentSha == link.childSha) {
        setError(error, trCorpus("Genealogy link requires two distinct valid firmware SHA-256 values."));
        return false;
    }
    return exec(QStringLiteral("INSERT OR REPLACE INTO genealogy_explicit(parent_sha, child_sha, relation, confidence, score, evidence_json, created_at) VALUES(?,?,?,?,?,?,?)"),
                error,
                {link.parentSha.toLower(), link.childSha.toLower(), link.relation.left(64), link.confidence.left(48), link.score,
                 jsonCompact(link.evidence), link.createdAt.isEmpty() ? timestampNow({}) : link.createdAt});
}

bool CorpusIndex::clearGenealogyLinks(QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    return exec(QStringLiteral("DELETE FROM genealogy_explicit WHERE relation != 'explicit_parent'"), error);
}

QHash<QString, int> CorpusIndex::sharedArtifactCounts(QString *error) const
{
    QHash<QString, int> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery pairQ(db_);
    if (pairQ.exec(QStringLiteral("SELECT a.firmware_sha, b.firmware_sha, COUNT(DISTINCT a.sha256) FROM artifact_occurrences a "
                                  "JOIN artifact_occurrences b ON a.sha256 = b.sha256 AND a.firmware_sha < b.firmware_sha "
                                  "GROUP BY a.firmware_sha, b.firmware_sha"))) {
        while (pairQ.next()) {
            const QString key = pairQ.value(0).toString() + QLatin1Char('|') + pairQ.value(1).toString();
            out.insert(key, pairQ.value(2).toInt());
        }
    } else {
        setError(error, pairQ.lastError().text());
    }
    return out;
}

QJsonObject corpusFirmwareToJson(const CorpusFirmwareRecord &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("sha256"), r.sha256);
    o.insert(QStringLiteral("label"), r.label);
    o.insert(QStringLiteral("manufacturer"), r.manufacturer);
    o.insert(QStringLiteral("deviceFamily"), r.deviceFamily);
    o.insert(QStringLiteral("deviceModel"), r.deviceModel);
    o.insert(QStringLiteral("hardwareRevision"), r.hardwareRevision);
    o.insert(QStringLiteral("versionLabel"), r.versionLabel);
    o.insert(QStringLiteral("releaseDate"), r.releaseDate);
    o.insert(QStringLiteral("architecture"), r.architecture);
    o.insert(QStringLiteral("formatKey"), r.formatKey);
    o.insert(QStringLiteral("formatLabel"), r.formatLabel);
    o.insert(QStringLiteral("operatingSystem"), r.operatingSystem);
    o.insert(QStringLiteral("provenance"), r.provenance);
    o.insert(QStringLiteral("collection"), r.collection);
    o.insert(QStringLiteral("tags"), QJsonArray::fromStringList(r.tags));
    o.insert(QStringLiteral("sourceFilename"), r.sourceFilename);
    o.insert(QStringLiteral("sourcePathOmitted"), true);
    o.insert(QStringLiteral("size"), static_cast<double>(r.size));
    o.insert(QStringLiteral("mtimeMs"), static_cast<double>(r.mtimeMs));
    o.insert(QStringLiteral("parserVersion"), r.parserVersion);
    o.insert(QStringLiteral("importStatus"), r.importStatus);
    o.insert(QStringLiteral("analysisState"), r.analysisState);
    o.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations));
    o.insert(QStringLiteral("externalTools"), r.externalTools);
    o.insert(QStringLiteral("linkedProjects"), QJsonArray::fromStringList(r.linkedProjects));
    o.insert(QStringLiteral("parentSha"), r.parentSha);
    o.insert(QStringLiteral("importedAt"), r.importedAt);
    o.insert(QStringLiteral("indexedAt"), r.indexedAt);
    o.insert(QStringLiteral("nodeCount"), r.nodeCount);
    o.insert(QStringLiteral("fileCount"), r.fileCount);
    o.insert(QStringLiteral("filesystemCount"), r.filesystemCount);
    o.insert(QStringLiteral("executableCount"), r.executableCount);
    o.insert(QStringLiteral("packageCount"), r.packageCount);
    o.insert(QStringLiteral("certificateCount"), r.certificateCount);
    o.insert(QStringLiteral("artifactCount"), r.artifactCount);
    o.insert(QStringLiteral("symbolCount"), r.symbolCount);
    o.insert(QStringLiteral("componentCount"), r.componentCount);
    o.insert(QStringLiteral("matchedReferences"), r.matchedReferences);
    o.insert(QStringLiteral("truncated"), r.truncated);
    return o;
}

QJsonObject corpusArtifactToJson(const CorpusArtifactRecord &a)
{
    QJsonObject o;
    o.insert(QStringLiteral("occurrenceId"), static_cast<double>(a.occurrenceId));
    o.insert(QStringLiteral("sha256"), a.sha256);
    o.insert(QStringLiteral("firmwareSha"), a.firmwareSha);
    o.insert(QStringLiteral("size"), static_cast<double>(a.size));
    o.insert(QStringLiteral("kind"), a.kind);
    o.insert(QStringLiteral("scope"), a.scope);
    o.insert(QStringLiteral("path"), a.path);
    o.insert(QStringLiteral("name"), a.name);
    o.insert(QStringLiteral("origin"), a.origin);
    o.insert(QStringLiteral("sourceOffset"), a.sourceOffset == kInvalidOffset ? QString() : QStringLiteral("0x%1").arg(a.sourceOffset, 0, 16));
    o.insert(QStringLiteral("derived"), a.derived);
    o.insert(QStringLiteral("provenance"), a.provenance);
    o.insert(QStringLiteral("toolVersion"), a.toolVersion);
    o.insert(QStringLiteral("metadata"), a.metadata);
    o.insert(QStringLiteral("createdAt"), a.createdAt);
    return o;
}

QJsonObject corpusComponentToJson(const CorpusComponentRecord &c)
{
    QJsonObject o;
    o.insert(QStringLiteral("firmwareSha"), c.firmwareSha);
    o.insert(QStringLiteral("layer"), c.layer);
    o.insert(QStringLiteral("componentId"), c.componentId);
    o.insert(QStringLiteral("name"), c.name);
    o.insert(QStringLiteral("vendor"), c.vendor);
    o.insert(QStringLiteral("componentType"), c.componentType);
    o.insert(QStringLiteral("version"), c.version);
    o.insert(QStringLiteral("versionConfidence"), c.versionConfidence);
    o.insert(QStringLiteral("identificationState"), c.identificationState);
    o.insert(QStringLiteral("confidence"), c.confidence);
    o.insert(QStringLiteral("source"), c.source);
    o.insert(QStringLiteral("evidenceIds"), QJsonArray::fromStringList(c.evidenceIds));
    o.insert(QStringLiteral("sourcePaths"), QJsonArray::fromStringList(c.sourcePaths));
    o.insert(QStringLiteral("conflicts"), QJsonArray::fromStringList(c.conflicts));
    o.insert(QStringLiteral("provenanceSummary"), c.provenanceSummary);
    o.insert(QStringLiteral("createdAt"), c.createdAt);
    return o;
}

QJsonObject corpusPackageToJson(const CorpusPackageRecord &p)
{
    QJsonObject o;
    o.insert(QStringLiteral("firmwareSha"), p.firmwareSha);
    o.insert(QStringLiteral("manager"), p.manager);
    o.insert(QStringLiteral("name"), p.name);
    o.insert(QStringLiteral("version"), p.version);
    o.insert(QStringLiteral("architecture"), p.architecture);
    o.insert(QStringLiteral("status"), p.status);
    o.insert(QStringLiteral("depends"), p.depends);
    o.insert(QStringLiteral("sourcePath"), p.sourcePath);
    o.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(p.evidence));
    return o;
}

QJsonObject corpusSymbolToJson(const CorpusSymbolRecord &s)
{
    QJsonObject o;
    o.insert(QStringLiteral("firmwareSha"), s.firmwareSha);
    o.insert(QStringLiteral("artifactSha"), s.artifactSha);
    o.insert(QStringLiteral("name"), s.name);
    o.insert(QStringLiteral("direction"), s.direction);
    o.insert(QStringLiteral("kind"), s.kind);
    o.insert(QStringLiteral("sourcePath"), s.sourcePath);
    return o;
}

QJsonObject corpusStringToJson(const CorpusStringRecord &s)
{
    QJsonObject o;
    o.insert(QStringLiteral("firmwareSha"), s.firmwareSha);
    o.insert(QStringLiteral("artifactSha"), s.artifactSha);
    o.insert(QStringLiteral("value"), s.value);
    o.insert(QStringLiteral("kind"), s.kind);
    o.insert(QStringLiteral("sourcePath"), s.sourcePath);
    return o;
}

QJsonObject corpusGenealogyLinkToJson(const CorpusGenealogyLink &l)
{
    QJsonObject o;
    o.insert(QStringLiteral("parentSha"), l.parentSha);
    o.insert(QStringLiteral("childSha"), l.childSha);
    o.insert(QStringLiteral("relation"), l.relation);
    o.insert(QStringLiteral("confidence"), l.confidence);
    o.insert(QStringLiteral("score"), l.score);
    o.insert(QStringLiteral("evidence"), l.evidence);
    o.insert(QStringLiteral("createdAt"), l.createdAt);
    return o;
}

QJsonObject corpusSummaryToJson(const CorpusSummary &s)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.corpus-summary.v1"));
    o.insert(QStringLiteral("ok"), s.ok);
    o.insert(QStringLiteral("error"), s.error);
    o.insert(QStringLiteral("rootPath"), s.rootPath);
    o.insert(QStringLiteral("databaseFilename"), QFileInfo(s.databasePath).fileName());
    o.insert(QStringLiteral("schemaVersion"), s.schemaVersion);
    o.insert(QStringLiteral("firmwareCount"), s.firmwareCount);
    o.insert(QStringLiteral("artifactOccurrenceCount"), s.artifactOccurrenceCount);
    o.insert(QStringLiteral("uniqueArtifactCount"), s.uniqueArtifactCount);
    o.insert(QStringLiteral("sharedArtifactCount"), s.sharedArtifactCount);
    o.insert(QStringLiteral("sharedArtifactOccurrences"), s.sharedArtifactOccurrences);
    o.insert(QStringLiteral("componentCount"), s.componentCount);
    o.insert(QStringLiteral("packageCount"), s.packageCount);
    o.insert(QStringLiteral("symbolCount"), s.symbolCount);
    o.insert(QStringLiteral("stringCount"), s.stringCount);
    o.insert(QStringLiteral("genealogyLinkCount"), s.genealogyLinkCount);
    o.insert(QStringLiteral("observationCount"), s.observationCount);
    o.insert(QStringLiteral("caseCount"), s.caseCount);
    o.insert(QStringLiteral("campaignCount"), s.campaignCount);
    o.insert(QStringLiteral("bundleVerificationCount"), s.bundleVerificationCount);
    o.insert(QStringLiteral("binaryFeatureCount"), s.binaryFeatureCount);
    o.insert(QStringLiteral("artifactMetadataBytes"), static_cast<double>(s.artifactMetadataBytes));
    o.insert(QStringLiteral("databaseSizeBytes"), static_cast<double>(s.databaseSizeBytes));
    o.insert(QStringLiteral("truncated"), s.truncated);
    return o;
}

QJsonObject corpusVerifyToJson(const CorpusVerifyResult &v)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), v.ok);
    o.insert(QStringLiteral("error"), v.error);
    o.insert(QStringLiteral("sha256"), v.sha256);
    o.insert(QStringLiteral("status"), v.status);
    o.insert(QStringLiteral("expectedSha256"), v.expectedSha256);
    o.insert(QStringLiteral("actualSha256"), v.actualSha256);
    o.insert(QStringLiteral("expectedSize"), static_cast<double>(v.expectedSize));
    o.insert(QStringLiteral("actualSize"), static_cast<double>(v.actualSize));
    o.insert(QStringLiteral("detail"), v.detail);
    return o;
}

QJsonObject corpusQueryResultToJson(const CorpusQueryResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.corpus-query.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("mode"), r.mode);
    o.insert(QStringLiteral("total"), r.total);
    o.insert(QStringLiteral("limit"), r.limit);
    o.insert(QStringLiteral("offset"), r.offset);
    o.insert(QStringLiteral("hasMore"), r.hasMore);
    if (r.mode == QStringLiteral("firmwares")) {
        QJsonArray arr;
        for (const CorpusFirmwareRecord &f : r.firmwares)
            arr.append(corpusFirmwareToJson(f));
        o.insert(QStringLiteral("firmwares"), arr);
    } else if (r.mode == QStringLiteral("components")) {
        QJsonArray arr;
        for (const CorpusComponentRecord &c : r.components)
            arr.append(corpusComponentToJson(c));
        o.insert(QStringLiteral("components"), arr);
    } else if (r.mode == QStringLiteral("symbols")) {
        QJsonArray arr;
        for (const CorpusSymbolRecord &s : r.symbols)
            arr.append(corpusSymbolToJson(s));
        o.insert(QStringLiteral("symbols"), arr);
    } else if (r.mode == QStringLiteral("strings")) {
        QJsonArray arr;
        for (const CorpusStringRecord &s : r.strings)
            arr.append(corpusStringToJson(s));
        o.insert(QStringLiteral("strings"), arr);
    } else if (r.mode == QStringLiteral("lab")) {
        QJsonArray arr;
        for (const CorpusLabRecord &r2 : r.labRecords)
            arr.append(corpusLabRecordToJson(r2));
        o.insert(QStringLiteral("labRecords"), arr);
    } else if (r.mode == QStringLiteral("observations")) {
        QJsonArray arr;
        for (const CorpusObservationRecord &r2 : r.observations)
            arr.append(corpusObservationToJson(r2));
        o.insert(QStringLiteral("observations"), arr);
    } else if (r.mode == QStringLiteral("cases")) {
        QJsonArray arr;
        for (const InvestigationCaseRecord &r2 : r.cases)
            arr.append(investigationCaseToJson(r2));
        o.insert(QStringLiteral("cases"), arr);
    } else if (r.mode == QStringLiteral("case_evidence")) {
        QJsonArray arr;
        for (const CaseEvidenceRecord &r2 : r.caseEvidence)
            arr.append(caseEvidenceToJson(r2));
        o.insert(QStringLiteral("caseEvidence"), arr);
        QJsonArray harr, farr, larr;
        for (const CaseHypothesisRecord &h : r.caseHypotheses)
            harr.append(caseHypothesisToJson(h));
        for (const CaseFindingRecord &f : r.caseFindings)
            farr.append(caseFindingToJson(f));
        for (const CaseEvidenceLinkRecord &l : r.caseEvidenceLinks)
            larr.append(caseEvidenceLinkToJson(l));
        o.insert(QStringLiteral("hypotheses"), harr);
        o.insert(QStringLiteral("findings"), farr);
        o.insert(QStringLiteral("evidenceLinks"), larr);
    } else if (r.mode == QStringLiteral("campaigns")) {
        QJsonArray arr;
        for (const CorpusCampaignRecord &r2 : r.campaigns)
            arr.append(corpusCampaignToJson(r2));
        o.insert(QStringLiteral("campaigns"), arr);
    } else {
        QJsonArray arr;
        for (const CorpusArtifactRecord &a : r.artifacts)
            arr.append(corpusArtifactToJson(a));
        o.insert(QStringLiteral("artifacts"), arr);
    }
    return o;
}

CorpusQueryResult CorpusIndex::query(const CorpusQuery &query, QString *error, const CancellationToken &token) const
{
    CorpusQueryResult res;
    res.mode = query.mode.trimmed().toLower();
    if (res.mode.isEmpty()) {
        if (!query.componentId.trimmed().isEmpty() || !query.componentName.trimmed().isEmpty() ||
            !query.evidenceClass.trimmed().isEmpty() || !query.componentLayer.trimmed().isEmpty() ||
            query.unresolvedOnly)
            res.mode = QStringLiteral("components");
        else if (!query.symbol.trimmed().isEmpty() || !query.direction.trimmed().isEmpty())
            res.mode = QStringLiteral("symbols");
        else
            res.mode = QStringLiteral("artifacts");
    }
    if (!open_) {
        res.error = trCorpus("Corpus is not open.");
        setError(error, res.error);
        return res;
    }
    const bool knownMode = res.mode == QStringLiteral("artifacts") || res.mode == QStringLiteral("components") ||
                           res.mode == QStringLiteral("symbols") || res.mode == QStringLiteral("strings") ||
                           res.mode == QStringLiteral("firmwares") || res.mode == QStringLiteral("lab") ||
                           res.mode == QStringLiteral("observations") || res.mode == QStringLiteral("cases") ||
                           res.mode == QStringLiteral("case_evidence") || res.mode == QStringLiteral("campaigns");
    if (!knownMode) {
        res.error = trCorpus("Unsupported corpus query mode '%1'.").arg(res.mode.left(40));
        setError(error, res.error);
        return res;
    }
    res.limit = std::clamp(query.limit <= 0 ? 200 : query.limit, 1, 5000);
    res.offset = std::clamp(query.offset, 0, 1000000);

    if (res.mode == QStringLiteral("lab")) {
        QString lerr;
        const QVector<CorpusLabRecord> all = labRecords(query.kind, query.text, 5000, 0, &lerr);
        if (!lerr.isEmpty()) {
            res.error = lerr;
            setError(error, res.error);
            return res;
        }
        QVector<CorpusLabRecord> filtered;
        for (const CorpusLabRecord &r : all) {
            token.throwIfCancelled();
            if (!query.firmwareSha.trimmed().isEmpty() && r.firmwareSha.compare(query.firmwareSha.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.experimentId.trimmed().isEmpty() && r.experimentId != query.experimentId.trimmed())
                continue;
            if (!query.sha256.trimmed().isEmpty() && r.sha256.compare(query.sha256.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            filtered.append(r);
        }
        res.total = filtered.size();
        res.labRecords = filtered.mid(res.offset, res.limit);
        res.hasMore = res.offset + res.labRecords.size() < res.total;
        res.ok = true;
        return res;
    }
    if (res.mode == QStringLiteral("observations")) {
        QString lerr;
        QVector<CorpusObservationRecord> all = observations(query.documentType, query.kind, query.text, 5000, 0, &lerr);
        if (!lerr.isEmpty()) {
            res.error = lerr;
            setError(error, res.error);
            return res;
        }
        QVector<CorpusObservationRecord> filtered;
        for (const CorpusObservationRecord &o : all) {
            token.throwIfCancelled();
            if (!query.observationDomain.trimmed().isEmpty() && o.observationDomain != query.observationDomain.trimmed())
                continue;
            if (!query.firmwareSha.trimmed().isEmpty() && o.firmwareSha.compare(query.firmwareSha.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.sha256.trimmed().isEmpty() && o.sha256.compare(query.sha256.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            filtered.append(o);
        }
        res.total = filtered.size();
        res.observations = filtered.mid(res.offset, res.limit);
        res.hasMore = res.offset + res.observations.size() < res.total;
        res.ok = true;
        return res;
    }
    if (res.mode == QStringLiteral("cases")) {
        QString lerr;
        QVector<InvestigationCaseRecord> all = investigationCases(query.status, query.text, 5000, 0, &lerr);
        if (!lerr.isEmpty()) {
            res.error = lerr;
            setError(error, res.error);
            return res;
        }
        QVector<InvestigationCaseRecord> filtered;
        for (const InvestigationCaseRecord &c : all) {
            token.throwIfCancelled();
            if (!query.firmwareSha.trimmed().isEmpty()) {
                QStringList fws;
                for (const QJsonValue &v : c.metadata.value(QStringLiteral("firmwareSha256List")).toArray())
                    fws.append(v.toString());
                if (!fws.contains(query.firmwareSha.trimmed().toLower()))
                    continue;
            }
            filtered.append(c);
        }
        res.total = filtered.size();
        res.cases = filtered.mid(res.offset, res.limit);
        res.hasMore = res.offset + res.cases.size() < res.total;
        res.ok = true;
        return res;
    }
    if (res.mode == QStringLiteral("case_evidence")) {
        if (query.caseId.trimmed().isEmpty()) {
            res.error = trCorpus("case_evidence query mode requires a caseId filter.");
            setError(error, res.error);
            return res;
        }
        QString lerr;
        QVector<CaseEvidenceRecord> all = caseEvidence(query.caseId.trimmed(), &lerr);
        if (!lerr.isEmpty()) {
            res.error = lerr;
            setError(error, res.error);
            return res;
        }
        QVector<CaseEvidenceRecord> filtered;
        for (const CaseEvidenceRecord &e : all) {
            token.throwIfCancelled();
            if (!query.observationDomain.trimmed().isEmpty() && e.domain != query.observationDomain.trimmed())
                continue;
            if (!query.kind.trimmed().isEmpty() && e.kind != query.kind.trimmed())
                continue;
            if (!query.sha256.trimmed().isEmpty() && e.sha256.compare(query.sha256.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            filtered.append(e);
        }
        res.total = filtered.size();
        res.caseEvidence = filtered.mid(res.offset, res.limit);
        res.caseHypotheses = caseHypotheses(query.caseId.trimmed());
        res.caseFindings = caseFindings(query.caseId.trimmed());
        res.caseEvidenceLinks = caseEvidenceLinks(query.caseId.trimmed());
        res.hasMore = res.offset + res.caseEvidence.size() < res.total;
        res.ok = true;
        return res;
    }
    if (res.mode == QStringLiteral("campaigns")) {
        QString lerr;
        QVector<CorpusCampaignRecord> all = campaigns(query.status, query.text, 5000, 0, &lerr);
        if (!lerr.isEmpty()) {
            res.error = lerr;
            setError(error, res.error);
            return res;
        }
        QVector<CorpusCampaignRecord> filtered;
        for (const CorpusCampaignRecord &c : all) {
            token.throwIfCancelled();
            if (!query.campaignId.trimmed().isEmpty() && c.id != query.campaignId.trimmed())
                continue;
            filtered.append(c);
        }
        res.total = filtered.size();
        res.campaigns = filtered.mid(res.offset, res.limit);
        res.hasMore = res.offset + res.campaigns.size() < res.total;
        res.ok = true;
        return res;
    }
    if (res.mode == QStringLiteral("firmwares")) {
        const QVector<CorpusFirmwareRecord> all = firmwares();
        QVector<CorpusFirmwareRecord> filtered;
        const QString needle = query.text.trimmed();
        const QString shaFilter = query.sha256.trimmed().toLower();
        for (const CorpusFirmwareRecord &f : all) {
            token.throwIfCancelled();
            if (!query.firmwareSha.trimmed().isEmpty() && f.sha256 != query.firmwareSha.trimmed().toLower())
                continue;
            if (!shaFilter.isEmpty() && f.sha256 != shaFilter)
                continue;
            if (!query.manufacturer.trimmed().isEmpty() && f.manufacturer.compare(query.manufacturer.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.deviceFamily.trimmed().isEmpty() && f.deviceFamily.compare(query.deviceFamily.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.deviceModel.trimmed().isEmpty() && f.deviceModel.compare(query.deviceModel.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.versionLabel.trimmed().isEmpty() && f.versionLabel.compare(query.versionLabel.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.architecture.trimmed().isEmpty() && f.architecture.compare(query.architecture.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.formatKey.trimmed().isEmpty() && f.formatKey != query.formatKey.trimmed())
                continue;
            if (!query.collection.trimmed().isEmpty() && f.collection.compare(query.collection.trimmed(), Qt::CaseInsensitive) != 0)
                continue;
            if (!query.tag.trimmed().isEmpty() && !f.tags.contains(query.tag.trimmed(), Qt::CaseInsensitive))
                continue;
            if (!needle.isEmpty()) {
                bool hit = false;
                const QStringList fields = {f.sha256, f.label, f.manufacturer, f.deviceFamily, f.deviceModel, f.hardwareRevision,
                                            f.versionLabel, f.releaseDate, f.architecture, f.formatKey, f.formatLabel, f.operatingSystem,
                                            f.provenance, f.collection, f.sourceFilename, f.parserVersion, f.importStatus, f.analysisState};
                for (const QString &field : fields) {
                    if (field.contains(needle, Qt::CaseInsensitive)) {
                        hit = true;
                        break;
                    }
                }
                if (!hit) {
                    for (const QString &tag : f.tags) {
                        if (tag.contains(needle, Qt::CaseInsensitive)) {
                            hit = true;
                            break;
                        }
                    }
                }
                if (!hit && jsonCompact(f.externalTools).contains(needle, Qt::CaseInsensitive))
                    hit = true;
                if (!hit)
                    continue;
            }
            filtered.append(f);
        }
        res.total = static_cast<int>(filtered.size());
        for (int i = res.offset; i < filtered.size() && res.firmwares.size() < res.limit; ++i)
            res.firmwares.append(filtered.at(i));
        res.hasMore = res.offset + static_cast<int>(res.firmwares.size()) < res.total;
        res.ok = true;
        return res;
    }

    if (res.mode == QStringLiteral("artifacts")) {
        QString where;
        QVariantList binds;
        appendFirmwareFilters(where, binds, query, QStringLiteral("f"));
        if (!query.kind.trimmed().isEmpty()) {
            if (query.kind.trimmed().endsWith(QLatin1Char('.')))
                appendClause(where, binds, QStringLiteral("o.kind LIKE ? ESCAPE '\\'"), likePattern(query.kind.trimmed(), true));
            else
                appendClause(where, binds, QStringLiteral("o.kind = ?"), query.kind.trimmed().left(96));
        }
        const QString at = query.artifactType.trimmed().toLower();
        if (at == QStringLiteral("executable"))
            appendNoBind(where, QStringLiteral("(o.kind LIKE 'executable.%' OR o.kind = 'embedded.executable')"));
        else if (at == QStringLiteral("library"))
            appendNoBind(where, QStringLiteral("((o.metadata_json LIKE '%\"soname\":\"%' AND o.metadata_json NOT LIKE '%\"soname\":\"\"%') OR o.path LIKE '%.so%' OR o.name LIKE '%.so%')"));
        else if (at == QStringLiteral("kernel_module"))
            appendNoBind(where, QStringLiteral("(o.path LIKE '%.ko' OR o.name LIKE '%.ko' OR o.metadata_json LIKE '%\"moduleRole\":\"%'))"));
        else if (at == QStringLiteral("certificate"))
            appendNoBind(where, QStringLiteral("(o.kind = 'certificate.x509' OR o.kind = 'embedded.certificate')"));
        else if (at == QStringLiteral("acpi"))
            appendNoBind(where, QStringLiteral("o.kind LIKE 'acpi.%'"));
        else if (at == QStringLiteral("filesystem") || at == QStringLiteral("file"))
            appendNoBind(where, QStringLiteral("(o.kind = 'embedded.file' OR o.kind = 'uefi.section.raw' OR o.kind LIKE 'embedded.%')"));
        else if (at == QStringLiteral("uefi_module"))
            appendNoBind(where, QStringLiteral("(o.scope = 'uefi' OR o.kind LIKE 'uefi.%')"));
        else if (!at.isEmpty())
            appendClause(where, binds, QStringLiteral("o.kind LIKE ? ESCAPE '\\'"), likePattern(at, true));
        if (!query.sha256.trimmed().isEmpty()) {
            const QString sha = query.sha256.trimmed().toLower();
            if (validSha256(sha))
                appendClause(where, binds, QStringLiteral("o.sha256 = ?"), sha);
            else
                appendClause(where, binds, QStringLiteral("o.sha256 LIKE ? ESCAPE '\\'"), likePattern(sha));
        }
        if (!query.path.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("o.path LIKE ? ESCAPE '\\'"), likePattern(query.path));
        if (!query.guid.trimmed().isEmpty()) {
            const QString pattern = likePattern(query.guid.trimmed().toUpper());
            appendClauseMulti(where, binds, QStringLiteral("(o.metadata_json LIKE ? ESCAPE '\\' OR o.name LIKE ? ESCAPE '\\' OR o.path LIKE ? ESCAPE '\\')"),
                              {pattern, pattern, pattern});
        }
        if (!query.libraryName.trimmed().isEmpty()) {
            const QString pattern = likePattern(query.libraryName.trimmed());
            appendClauseMulti(where, binds, QStringLiteral("(o.metadata_json LIKE ? ESCAPE '\\' OR o.path LIKE ? ESCAPE '\\' OR o.name LIKE ? ESCAPE '\\')"),
                              {pattern, pattern, pattern});
        }
        if (!query.acpiMethod.trimmed().isEmpty()) {
            appendClause(where, binds, QStringLiteral("EXISTS (SELECT 1 FROM symbols s WHERE s.artifact_sha = o.sha256 AND s.kind = 'method_candidate' AND s.name = ?)"),
                         query.acpiMethod.trimmed().left(240));
        }
        if (!query.text.trimmed().isEmpty()) {
            const QString pattern = likePattern(query.text.trimmed());
            const QStringList fields = {QStringLiteral("o.path"), QStringLiteral("o.name"), QStringLiteral("o.kind"),
                                        QStringLiteral("o.scope"), QStringLiteral("o.sha256"), QStringLiteral("o.provenance"),
                                        QStringLiteral("o.metadata_json"), QStringLiteral("f.label"), QStringLiteral("f.manufacturer"),
                                        QStringLiteral("f.device_family"), QStringLiteral("f.device_model"), QStringLiteral("f.version_label"),
                                        QStringLiteral("f.operating_system"), QStringLiteral("f.collection"), QStringLiteral("f.tags_json"),
                                        QStringLiteral("f.source_filename")};
            QStringList clauses;
            for (const QString &field : fields) {
                clauses.append(field + QStringLiteral(" LIKE ? ESCAPE '\\'"));
                binds.append(pattern);
            }
            appendNoBind(where, QStringLiteral("(") + clauses.join(QStringLiteral(" OR ")) + QStringLiteral(")"));
        }
        const QString from = QStringLiteral(" FROM artifact_occurrences o JOIN firmwares f ON f.sha256 = o.firmware_sha") + where;
        res.total = countRows(db_, QStringLiteral("SELECT COUNT(*)") + from, binds, 0);
        QSqlQuery q(db_);
        q.prepare(artifactSelectColumns() + from + QStringLiteral(" ORDER BY o.firmware_sha, o.kind, o.path, o.id LIMIT ? OFFSET ?"));
        for (const QVariant &v : binds)
            q.addBindValue(v);
        q.addBindValue(res.limit);
        q.addBindValue(res.offset);
        if (!q.exec()) {
            res.error = q.lastError().text();
            setError(error, res.error);
            return res;
        }
        while (q.next()) {
            token.throwIfCancelled();
            res.artifacts.append(readArtifactRow(q));
        }
        res.hasMore = res.offset + static_cast<int>(res.artifacts.size()) < res.total;
        res.ok = true;
        return res;
    }

    if (res.mode == QStringLiteral("components")) {
        QString where;
        QVariantList binds;
        appendFirmwareFilters(where, binds, query, QStringLiteral("f"));
        if (!query.componentId.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("c.component_id = ?"), query.componentId.trimmed().left(64));
        if (!query.componentLayer.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("c.layer = ?"), query.componentLayer.trimmed().left(32));
        if (!query.componentName.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("c.name LIKE ? ESCAPE '\\'"), likePattern(query.componentName.trimmed()));
        if (!query.evidenceClass.trimmed().isEmpty()) {
            const QString ec = query.evidenceClass.trimmed();
            appendClauseMulti(where, binds,
                              QStringLiteral("(c.identification_state = ? OR c.confidence = ? OR c.version_confidence = ?)"),
                              {ec, ec, ec});
        }
        if (query.unresolvedOnly)
            appendNoBind(where, QStringLiteral("(c.version = '' OR c.version_confidence = 'unknown' OR c.identification_state = 'referenced_only' OR (c.conflicts_json != '[]' AND c.conflicts_json != ''))"));
        if (!query.text.trimmed().isEmpty()) {
            const QString pattern = likePattern(query.text.trimmed());
            const QStringList fields = {QStringLiteral("c.component_id"), QStringLiteral("c.name"), QStringLiteral("c.vendor"),
                                        QStringLiteral("c.component_type"), QStringLiteral("c.version"), QStringLiteral("c.provenance_summary"),
                                        QStringLiteral("c.conflicts_json"), QStringLiteral("c.evidence_ids_json"),
                                        QStringLiteral("c.source_paths_json"), QStringLiteral("f.label"), QStringLiteral("f.manufacturer"),
                                        QStringLiteral("f.device_family"), QStringLiteral("f.device_model"), QStringLiteral("f.version_label")};
            QStringList clauses;
            for (const QString &field : fields) {
                clauses.append(field + QStringLiteral(" LIKE ? ESCAPE '\\'"));
                binds.append(pattern);
            }
            appendNoBind(where, QStringLiteral("(") + clauses.join(QStringLiteral(" OR ")) + QStringLiteral(")"));
        }
        const QString from = QStringLiteral(" FROM components c JOIN firmwares f ON f.sha256 = c.firmware_sha") + where;
        res.total = countRows(db_, QStringLiteral("SELECT COUNT(*)") + from, binds, 0);
        QSqlQuery q(db_);
        q.prepare(componentSelectColumns() + from + QStringLiteral(" ORDER BY c.component_id, c.firmware_sha, c.layer LIMIT ? OFFSET ?"));
        for (const QVariant &v : binds)
            q.addBindValue(v);
        q.addBindValue(res.limit);
        q.addBindValue(res.offset);
        if (!q.exec()) {
            res.error = q.lastError().text();
            setError(error, res.error);
            return res;
        }
        while (q.next()) {
            token.throwIfCancelled();
            res.components.append(readComponentRow(q));
        }
        res.hasMore = res.offset + static_cast<int>(res.components.size()) < res.total;
        res.ok = true;
        return res;
    }

    if (res.mode == QStringLiteral("symbols")) {
        QString where;
        QVariantList binds;
        appendFirmwareFilters(where, binds, query, QStringLiteral("f"));
        if (!query.direction.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("s.direction = ?"), query.direction.trimmed().left(32));
        if (!query.kind.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("s.kind = ?"), query.kind.trimmed().left(64));
        if (!query.symbol.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("s.name = ?"), query.symbol.trimmed().left(240));
        if (!query.acpiMethod.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("(s.name = ? AND s.kind = 'method_candidate')"), query.acpiMethod.trimmed().left(240));
        if (!query.sha256.trimmed().isEmpty())
            appendClause(where, binds, QStringLiteral("s.artifact_sha = ?"), query.sha256.trimmed().toLower());
        if (!query.text.trimmed().isEmpty()) {
            const QString pattern = likePattern(query.text.trimmed());
            const QStringList fields = {QStringLiteral("s.name"), QStringLiteral("s.source_path"), QStringLiteral("s.kind"),
                                        QStringLiteral("s.direction"), QStringLiteral("f.label"), QStringLiteral("f.manufacturer"),
                                        QStringLiteral("f.device_family"), QStringLiteral("f.version_label")};
            QStringList clauses;
            for (const QString &field : fields) {
                clauses.append(field + QStringLiteral(" LIKE ? ESCAPE '\\'"));
                binds.append(pattern);
            }
            appendNoBind(where, QStringLiteral("(") + clauses.join(QStringLiteral(" OR ")) + QStringLiteral(")"));
        }
        const QString from = QStringLiteral(" FROM symbols s JOIN firmwares f ON f.sha256 = s.firmware_sha") + where;
        res.total = countRows(db_, QStringLiteral("SELECT COUNT(*)") + from, binds, 0);
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("SELECT s.firmware_sha, s.artifact_sha, s.name, s.direction, s.kind, s.source_path") + from +
                  QStringLiteral(" ORDER BY s.firmware_sha, s.artifact_sha, s.name, s.direction LIMIT ? OFFSET ?"));
        for (const QVariant &v : binds)
            q.addBindValue(v);
        q.addBindValue(res.limit);
        q.addBindValue(res.offset);
        if (!q.exec()) {
            res.error = q.lastError().text();
            setError(error, res.error);
            return res;
        }
        while (q.next()) {
            token.throwIfCancelled();
            CorpusSymbolRecord s;
            s.firmwareSha = q.value(0).toString();
            s.artifactSha = q.value(1).toString();
            s.name = q.value(2).toString();
            s.direction = q.value(3).toString();
            s.kind = q.value(4).toString();
            s.sourcePath = q.value(5).toString();
            res.symbols.append(s);
        }
        res.hasMore = res.offset + static_cast<int>(res.symbols.size()) < res.total;
        res.ok = true;
        return res;
    }

    // strings
    QString where;
    QVariantList binds;
    appendFirmwareFilters(where, binds, query, QStringLiteral("f"));
    if (!query.kind.trimmed().isEmpty())
        appendClause(where, binds, QStringLiteral("st.kind = ?"), query.kind.trimmed().left(32));
    if (!query.sha256.trimmed().isEmpty())
        appendClause(where, binds, QStringLiteral("st.artifact_sha = ?"), query.sha256.trimmed().toLower());
    if (!query.text.trimmed().isEmpty()) {
        const QString pattern = likePattern(query.text.trimmed());
        const QStringList fields = {QStringLiteral("st.value"), QStringLiteral("st.source_path"), QStringLiteral("f.label"),
                                    QStringLiteral("f.manufacturer"), QStringLiteral("f.device_family"), QStringLiteral("f.version_label")};
        QStringList clauses;
        for (const QString &field : fields) {
            clauses.append(field + QStringLiteral(" LIKE ? ESCAPE '\\'"));
            binds.append(pattern);
        }
        appendNoBind(where, QStringLiteral("(") + clauses.join(QStringLiteral(" OR ")) + QStringLiteral(")"));
    }
    const QString from = QStringLiteral(" FROM strings st JOIN firmwares f ON f.sha256 = st.firmware_sha") + where;
    res.total = countRows(db_, QStringLiteral("SELECT COUNT(*)") + from, binds, 0);
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT st.firmware_sha, st.artifact_sha, st.value, st.kind, st.source_path") + from +
              QStringLiteral(" ORDER BY st.firmware_sha, st.artifact_sha, st.value LIMIT ? OFFSET ?"));
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(res.limit);
    q.addBindValue(res.offset);
    if (!q.exec()) {
        res.error = q.lastError().text();
        setError(error, res.error);
        return res;
    }
    while (q.next()) {
        token.throwIfCancelled();
        CorpusStringRecord s;
        s.firmwareSha = q.value(0).toString();
        s.artifactSha = q.value(1).toString();
        s.value = q.value(2).toString();
        s.kind = q.value(3).toString();
        s.sourcePath = q.value(4).toString();
        res.strings.append(s);
    }
    res.hasMore = res.offset + static_cast<int>(res.strings.size()) < res.total;
    res.ok = true;
    return res;
}

QJsonObject corpusLabRecordToJson(const CorpusLabRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id},
                       {QStringLiteral("kind"), r.kind},
                       {QStringLiteral("title"), r.title},
                       {QStringLiteral("firmwareSha"), r.firmwareSha},
                       {QStringLiteral("sha256"), r.sha256},
                       {QStringLiteral("artifactKind"), r.artifactKind},
                       {QStringLiteral("path"), r.path},
                       {QStringLiteral("labId"), r.labId},
                       {QStringLiteral("experimentId"), r.experimentId},
                       {QStringLiteral("schema"), r.schema},
                       {QStringLiteral("createdAt"), r.createdAt},
                       {QStringLiteral("metadata"), r.metadata}};
}

bool CorpusIndex::addLabRecord(const CorpusLabRecord &record, QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (record.id.trimmed().isEmpty() || record.id.size() > 160 || record.kind.trimmed().isEmpty() || record.kind.size() > 64 || record.title.size() > 500 || record.metadata.size() > 1024) {
        setError(error, trCorpus("Laboratory corpus record id/kind/title/metadata fields are missing or exceed bounds."));
        return false;
    }
    const QByteArray metadataBytes = QJsonDocument(record.metadata).toJson(QJsonDocument::Compact);
    if (metadataBytes.size() > 1024 * 1024) {
        setError(error, trCorpus("Laboratory corpus record metadata exceeds the 1 MiB bound."));
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO lab_records(id, kind, title, firmware_sha, sha256, artifact_kind, path, lab_id, experiment_id, schema, created_at, metadata_json) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(record.id.left(160));
    q.addBindValue(record.kind.left(64));
    q.addBindValue(record.title.left(500));
    q.addBindValue(record.firmwareSha.left(64));
    q.addBindValue(record.sha256.left(64));
    q.addBindValue(record.artifactKind.left(64));
    q.addBindValue(record.path.left(500));
    q.addBindValue(record.labId.left(160));
    q.addBindValue(record.experimentId.left(160));
    q.addBindValue(record.schema.left(128));
    q.addBindValue(record.createdAt.left(64));
    q.addBindValue(QString::fromUtf8(metadataBytes));
    if (!q.exec()) {
        setError(error, trCorpus("Cannot store laboratory corpus record: %1").arg(q.lastError().text()));
        return false;
    }
    return true;
}

QVector<CorpusLabRecord> CorpusIndex::labRecords(const QString &kind, const QString &text, int limit, int offset, QString *error) const
{
    QVector<CorpusLabRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    const int lim = std::clamp(limit <= 0 ? 200 : limit, 1, 5000);
    const int off = std::clamp(offset, 0, 1000000);
    QString sql = QStringLiteral("SELECT id, kind, title, firmware_sha, sha256, artifact_kind, path, lab_id, experiment_id, schema, created_at, metadata_json FROM lab_records");
    QStringList where;
    QVariantList binds;
    if (!kind.trimmed().isEmpty()) {
        where.append(QStringLiteral("kind = ?"));
        binds.append(kind.trimmed().left(64));
    }
    if (!text.trimmed().isEmpty()) {
        const QString pattern = likePattern(text.trimmed());
        where.append(QStringLiteral("(id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR experiment_id LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\' OR metadata_json LIKE ? ESCAPE '\\')"));
        for (int i = 0; i < 6; ++i)
            binds.append(pattern);
    }
    if (!where.isEmpty())
        sql += QStringLiteral(" WHERE ") + where.join(QStringLiteral(" AND "));
    sql += QStringLiteral(" ORDER BY created_at DESC, id LIMIT ? OFFSET ?");
    QSqlQuery q(db_);
    q.prepare(sql);
    for (const QVariant &v : binds)
        q.addBindValue(v);
    q.addBindValue(lim);
    q.addBindValue(off);
    if (!q.exec()) {
        setError(error, trCorpus("Laboratory corpus query failed: %1").arg(q.lastError().text()));
        return out;
    }
    while (q.next()) {
        CorpusLabRecord r;
        r.id = q.value(0).toString();
        r.kind = q.value(1).toString();
        r.title = q.value(2).toString();
        r.firmwareSha = q.value(3).toString();
        r.sha256 = q.value(4).toString();
        r.artifactKind = q.value(5).toString();
        r.path = q.value(6).toString();
        r.labId = q.value(7).toString();
        r.experimentId = q.value(8).toString();
        r.schema = q.value(9).toString();
        r.createdAt = q.value(10).toString();
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(q.value(11).toString().toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject())
            r.metadata = doc.object();
        out.append(r);
    }
    return out;
}

} // namespace fs
