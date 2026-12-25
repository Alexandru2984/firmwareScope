#include "development/DevelopmentStore.h"

#include "development/DevelopmentTypes.h"

#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QUuid>

#include <algorithm>

namespace fs {
namespace {

bool safeStoreToken(const QString &value, int maxLen = 96)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$"));
    return !value.isEmpty() && value.size() <= maxLen && re.match(value).hasMatch();
}

bool compactJsonWithin(const QJsonObject &o, int maxBytes)
{
    return o.isEmpty() || QJsonDocument(o).toJson(QJsonDocument::Compact).size() <= maxBytes;
}

QString nn(const QString &value)
{
    return value.isNull() ? QStringLiteral("") : value;
}

void setStoreErr(QString *error, const QString &msg)
{
    if (error)
        *error = msg;
}

void clearStoreErr(QString *error)
{
    if (error)
        error->clear();
}

bool execSql(QSqlDatabase &db, const QString &sql, QString *error)
{
    QSqlQuery q(db);
    if (!q.exec(sql)) {
        setStoreErr(error, trDev("Development store SQL failed: %1").arg(q.lastError().text().left(300)));
        return false;
    }
    return true;
}

const QStringList kV1Statements = {
    QStringLiteral("CREATE TABLE IF NOT EXISTS workspaces(id TEXT PRIMARY KEY, project_name TEXT NOT NULL, source_root TEXT NOT NULL, revision_label TEXT NOT NULL DEFAULT '', architecture TEXT NOT NULL DEFAULT '', template_id TEXT NOT NULL DEFAULT '', trust_class TEXT NOT NULL DEFAULT '', build_authorized INTEGER NOT NULL DEFAULT 0, manifest_json TEXT NOT NULL DEFAULT '{}', metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS build_profiles(id TEXT PRIMARY KEY, name TEXT NOT NULL, project_id TEXT NOT NULL, profile_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS builds(id TEXT PRIMARY KEY, profile_id TEXT NOT NULL, state TEXT NOT NULL, backend TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '', finished_at TEXT NOT NULL DEFAULT '', duration_ms INTEGER NOT NULL DEFAULT 0, source_digest TEXT NOT NULL DEFAULT '', profile_hash TEXT NOT NULL DEFAULT '', manifest_json TEXT NOT NULL DEFAULT '{}', log_excerpt TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS build_artifacts(build_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, metadata_json TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(build_id, id))"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS validations(id TEXT PRIMARY KEY, build_id TEXT NOT NULL, profile_id TEXT NOT NULL, state TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL)"),
};

const QStringList kV2AdditionalStatements = {
    QStringLiteral("CREATE TABLE IF NOT EXISTS toolchain_registrations(id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, source_root TEXT NOT NULL DEFAULT '', tools_json TEXT NOT NULL DEFAULT '{}', validation_json TEXT NOT NULL DEFAULT '{}', registered_at TEXT NOT NULL, validated_at TEXT NOT NULL DEFAULT '')"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS workspace_preferences(key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS comparison_records(id TEXT PRIMARY KEY, kind TEXT NOT NULL, left_id TEXT NOT NULL, right_id TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS source_revisions(id TEXT PRIMARY KEY, revision_label TEXT NOT NULL, source_digest TEXT NOT NULL, captured_at TEXT NOT NULL, file_manifest_json TEXT NOT NULL)"),
};

const QStringList kV3AdditionalStatements = {
    QStringLiteral("CREATE TABLE IF NOT EXISTS development_build_matrices(id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'planned', matrix_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"),
    QStringLiteral("CREATE TABLE IF NOT EXISTS development_validation_matrices(id TEXT PRIMARY KEY, project_id TEXT NOT NULL, build_matrix_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'planned', matrix_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"),
};

QString nowIso()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QJsonObject parseJsonObject(const QString &text)
{
    const QJsonDocument d = QJsonDocument::fromJson(text.toUtf8());
    return d.isObject() ? d.object() : QJsonObject{};
}

} // namespace

QString developmentStorePath(const QString &workspaceRoot)
{
    return QDir(workspaceRoot).absolutePath() + QStringLiteral("/.firmwareScope/development.sqlite");
}

bool createDevelopmentDatabaseV1(const QString &path, QString *error)
{
    if (path.trimmed().isEmpty()) {
        setStoreErr(error, trDev("Development database path is empty."));
        return false;
    }
    if (QFileInfo::exists(path) || QFileInfo(path).isSymLink()) {
        setStoreErr(error, trDev("Development database already exists; refusing to overwrite."));
        return false;
    }
    if (!QDir().mkpath(QFileInfo(path).absolutePath())) {
        setStoreErr(error, trDev("Cannot create development database directory."));
        return false;
    }
    const QString conn = QStringLiteral("fsdev_v1_") + QUuid::createUuid().toString(QUuid::Id128);
    bool ok = false;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(path);
        if (!db.open()) {
            setStoreErr(error, trDev("Cannot create schema v1 development database: %1").arg(db.lastError().text().left(240)));
        } else {
            ok = db.transaction();
            if (ok) {
                for (const QString &sql : kV1Statements)
                    ok = ok && execSql(db, sql, error);
            }
            if (ok)
                ok = execSql(db, QStringLiteral("PRAGMA user_version = 1"), error);
            if (ok) {
                ok = db.commit();
                if (!ok)
                    setStoreErr(error, trDev("Cannot commit schema v1 development database."));
            } else {
                db.rollback();
            }
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(conn);
    if (ok)
        clearStoreErr(error);
    return ok;
}

bool migrateDevelopmentDatabase(const QString &path, int failAfterStep, QString *error)
{
    if (path.trimmed().isEmpty()) {
        setStoreErr(error, trDev("Development database path is empty."));
        return false;
    }
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile() || fi.isSymLink()) {
        setStoreErr(error, trDev("Development database is missing or not a regular non-symlink file."));
        return false;
    }
    const QString conn = QStringLiteral("fsdev_migrate_") + QUuid::createUuid().toString(QUuid::Id128);
    bool ok = false;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(path);
        if (!db.open()) {
            setStoreErr(error, trDev("Cannot open development database for migration: %1").arg(db.lastError().text().left(240)));
        } else {
            QSqlQuery versionQuery(db);
            int version = 0;
            if (versionQuery.exec(QStringLiteral("PRAGMA user_version")) && versionQuery.next())
                version = versionQuery.value(0).toInt();
            if (version == kDevelopmentStoreSchemaVersion) {
                ok = true;
            } else if (version != 1 && version != 2) {
                setStoreErr(error, version > kDevelopmentStoreSchemaVersion
                                       ? trDev("Development database schema version %1 is newer than this application supports (supported: 1, 2, 3); it was not modified.").arg(version)
                                       : trDev("Development database schema version %1 is unsupported; expected schema v1, v2 or v3.").arg(version));
            } else if (!db.transaction()) {
                setStoreErr(error, trDev("Cannot begin development database migration transaction."));
            } else {
                ok = true;
                int step = 0;
                QStringList migrationStatements;
                if (version == 1)
                    migrationStatements += kV2AdditionalStatements;
                migrationStatements += kV3AdditionalStatements;
                for (const QString &sql : migrationStatements) {
                    if (failAfterStep >= 0 && step >= failAfterStep) {
                        ok = false;
                        setStoreErr(error, trDev("Simulated development database migration failure after %1 step(s).").arg(step));
                        break;
                    }
                    if (!execSql(db, sql, error)) {
                        ok = false;
                        break;
                    }
                    ++step;
                }
                if (ok && failAfterStep >= 0 && step >= failAfterStep) {
                    ok = false;
                    setStoreErr(error, trDev("Simulated development database migration failure before schema version update."));
                }
                if (ok && !execSql(db, QStringLiteral("PRAGMA user_version = 3"), error))
                    ok = false;
                if (ok) {
                    if (!db.commit()) {
                        ok = false;
                        setStoreErr(error, trDev("Cannot commit development database migration: %1").arg(db.lastError().text().left(240)));
                    }
                } else {
                    db.rollback();
                }
            }
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(conn);
    if (ok)
        clearStoreErr(error);
    return ok;
}

bool DevelopmentStore::exec(const QString &sql, QString *error)
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    if (readOnly_) {
        setStoreErr(error, trDev("Development store is opened read-only."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (!q.exec(sql)) {
        setStoreErr(error, trDev("Development store write failed: %1").arg(q.lastError().text().left(240)));
        return false;
    }
    return true;
}

DevelopmentStore::DevelopmentStore() = default;
DevelopmentStore::~DevelopmentStore()
{
    close();
}

void DevelopmentStore::close()
{
    if (!connectionName_.isEmpty()) {
        {
            QSqlDatabase db = QSqlDatabase::database(connectionName_, false);
            if (db.isOpen())
                db.close();
        }
        QSqlDatabase::removeDatabase(connectionName_);
        connectionName_.clear();
    }
    open_ = false;
    readOnly_ = false;
    schemaVersion_ = 0;
    path_.clear();
}

bool DevelopmentStore::createNew(const QString &path, QString *error)
{
    close();
    if (path.trimmed().isEmpty()) {
        setStoreErr(error, trDev("Development database path is empty."));
        return false;
    }
    if (QFileInfo::exists(path) || QFileInfo(path).isSymLink()) {
        setStoreErr(error, trDev("Development database already exists; refusing to overwrite."));
        return false;
    }
    if (!QDir().mkpath(QFileInfo(path).absolutePath())) {
        setStoreErr(error, trDev("Cannot create development database directory."));
        return false;
    }
    connectionName_ = QStringLiteral("fsdev_") + QUuid::createUuid().toString(QUuid::Id128);
    path_ = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    db.setDatabaseName(path_);
    if (!db.open()) {
        setStoreErr(error, trDev("Cannot create development database: %1").arg(db.lastError().text().left(240)));
        db = QSqlDatabase();
        close();
        return false;
    }
    bool ok = db.transaction();
    for (const QString &sql : kV1Statements)
        ok = ok && execSql(db, sql, error);
    for (const QString &sql : kV2AdditionalStatements)
        ok = ok && execSql(db, sql, error);
    for (const QString &sql : kV3AdditionalStatements)
        ok = ok && execSql(db, sql, error);
    if (ok)
        ok = execSql(db, QStringLiteral("PRAGMA user_version = 3"), error);
    if (ok) {
        ok = db.commit();
        if (!ok)
            setStoreErr(error, trDev("Cannot commit new development database."));
    } else {
        db.rollback();
    }
    db.close();
    if (!ok) {
        QFile::remove(path_);
        db = QSqlDatabase();
        close();
        return false;
    }
    open_ = true;
    readOnly_ = false;
    schemaVersion_ = kDevelopmentStoreSchemaVersion;
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::openInternal(const QString &path, bool readOnly, QString *error)
{
    close();
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile() || fi.isSymLink()) {
        setStoreErr(error, trDev("Development database is missing or not a regular non-symlink file."));
        return false;
    }
    connectionName_ = QStringLiteral("fsdev_") + QUuid::createUuid().toString(QUuid::Id128);
    path_ = fi.canonicalFilePath();
    if (path_.isEmpty())
        path_ = fi.absoluteFilePath();
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
    db.setDatabaseName(path_);
    if (readOnly)
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
    if (!db.open()) {
        setStoreErr(error, trDev("Cannot open development database: %1").arg(db.lastError().text().left(240)));
        db = QSqlDatabase();
        close();
        return false;
    }
    int version = 0;
    {
        QSqlQuery q(db);
        if (q.exec(QStringLiteral("PRAGMA user_version")) && q.next())
            version = q.value(0).toInt();
    }
    if (version > kDevelopmentStoreSchemaVersion) {
        db = QSqlDatabase();
        close();
        setStoreErr(error, trDev("Development database schema version %1 is newer than supported version %2; it was not modified.").arg(version).arg(kDevelopmentStoreSchemaVersion));
        return false;
    }
    if (version != kDevelopmentStoreSchemaVersion) {
        db = QSqlDatabase();
        close();
        if (readOnly) {
            setStoreErr(error, trDev("Development database schema version %1 requires migration; open read-write before read-only inspection.").arg(version));
            return false;
        }
        if (!migrateDevelopmentDatabase(path, -1, error)) {
            close();
            return false;
        }
        // Reopen after migration.
        connectionName_ = QStringLiteral("fsdev_") + QUuid::createUuid().toString(QUuid::Id128);
        path_ = fi.canonicalFilePath();
        db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connectionName_);
        db.setDatabaseName(path_);
        if (!db.open()) {
            setStoreErr(error, trDev("Cannot reopen migrated development database: %1").arg(db.lastError().text().left(240)));
            db = QSqlDatabase();
            close();
            return false;
        }
    }
    open_ = true;
    readOnly_ = readOnly;
    schemaVersion_ = kDevelopmentStoreSchemaVersion;
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::open(const QString &path, QString *error)
{
    return openInternal(path, false, error);
}
bool DevelopmentStore::openReadOnly(const QString &path, QString *error)
{
    return openInternal(path, true, error);
}

bool DevelopmentStore::upsertWorkspace(const DevelopmentWorkspaceRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || r.projectName.trimmed().isEmpty() || r.projectName.size() > 200 ||
        r.manifestJson.size() > 512 * 1024 || r.metadataJson.size() > 256 * 1024 ||
        r.sourceRoot.size() > 500 || r.architecture.size() > 40 || r.trustClass.size() > 80) {
        setStoreErr(error, trDev("Workspace record fields are missing or exceed bounds."));
        return false;
    }
    const QString now = nowIso();
    const QString created = r.createdAt.isEmpty() ? now : r.createdAt.left(64);
    QSqlDatabase db = QSqlDatabase::database(connectionName_);
    if (!db.transaction()) {
        setStoreErr(error, trDev("Cannot begin workspace transaction."));
        return false;
    }
    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT INTO workspaces(id, project_name, source_root, revision_label, architecture, template_id, trust_class, build_authorized, manifest_json, metadata_json, created_at, updated_at) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                             "ON CONFLICT(id) DO UPDATE SET project_name=excluded.project_name, source_root=excluded.source_root, revision_label=excluded.revision_label, "
                             "architecture=excluded.architecture, template_id=excluded.template_id, trust_class=excluded.trust_class, build_authorized=excluded.build_authorized, "
                             "manifest_json=excluded.manifest_json, metadata_json=excluded.metadata_json, updated_at=excluded.updated_at"));
    q.addBindValue(r.id);
    q.addBindValue(nn(r.projectName.left(200)));
    q.addBindValue(nn(r.sourceRoot.left(500)));
    q.addBindValue(nn(r.revisionLabel.left(120)));
    q.addBindValue(nn(r.architecture.left(40)));
    q.addBindValue(nn(r.templateId.left(96)));
    q.addBindValue(nn(r.trustClass.left(80)));
    q.addBindValue(r.buildAuthorized ? 1 : 0);
    q.addBindValue(nn(r.manifestJson));
    q.addBindValue(nn(r.metadataJson));
    q.addBindValue(created);
    q.addBindValue(now);
    if (!q.exec() || !db.commit()) {
        setStoreErr(error, trDev("Cannot save workspace record: %1").arg(q.lastError().text().left(240)));
        db.rollback();
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentWorkspaceRecord> DevelopmentStore::listWorkspaces(QString *error) const
{
    QVector<DevelopmentWorkspaceRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (!q.exec(QStringLiteral("SELECT id, project_name, source_root, revision_label, architecture, template_id, trust_class, build_authorized, manifest_json, metadata_json, created_at, updated_at FROM workspaces ORDER BY updated_at DESC, id"))) {
        setStoreErr(error, trDev("Cannot list workspaces: %1").arg(q.lastError().text().left(240)));
        return out;
    }
    while (q.next()) {
        DevelopmentWorkspaceRecord r;
        r.id = q.value(0).toString();
        r.projectName = q.value(1).toString();
        r.sourceRoot = q.value(2).toString();
        r.revisionLabel = q.value(3).toString();
        r.architecture = q.value(4).toString();
        r.templateId = q.value(5).toString();
        r.trustClass = q.value(6).toString();
        r.buildAuthorized = q.value(7).toInt() != 0;
        r.manifestJson = q.value(8).toString();
        r.metadataJson = q.value(9).toString();
        r.createdAt = q.value(10).toString();
        r.updatedAt = q.value(11).toString();
        out.append(r);
    }
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::workspace(const QString &id, DevelopmentWorkspaceRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, project_name, source_root, revision_label, architecture, template_id, trust_class, build_authorized, manifest_json, metadata_json, created_at, updated_at FROM workspaces WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Workspace record not found."));
        return false;
    }
    out.id = q.value(0).toString();
    out.projectName = q.value(1).toString();
    out.sourceRoot = q.value(2).toString();
    out.revisionLabel = q.value(3).toString();
    out.architecture = q.value(4).toString();
    out.templateId = q.value(5).toString();
    out.trustClass = q.value(6).toString();
    out.buildAuthorized = q.value(7).toInt() != 0;
    out.manifestJson = q.value(8).toString();
    out.metadataJson = q.value(9).toString();
    out.createdAt = q.value(10).toString();
    out.updatedAt = q.value(11).toString();
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::setPreference(const QString &key, const QJsonObject &value, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(key) || !compactJsonWithin(value, 128 * 1024)) {
        setStoreErr(error, trDev("Preference key or value is invalid or exceeds bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO workspace_preferences(key, value_json, updated_at) VALUES(?, ?, ?) "
                             "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at"));
    q.addBindValue(key);
    q.addBindValue(QString::fromUtf8(QJsonDocument(value).toJson(QJsonDocument::Compact)));
    q.addBindValue(nowIso());
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save preference: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::preference(const QString &key, QJsonObject &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT value_json FROM workspace_preferences WHERE key = ?"));
    q.addBindValue(key);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Preference not found."));
        return false;
    }
    out = parseJsonObject(q.value(0).toString());
    clearStoreErr(error);
    return true;
}

QJsonObject DevelopmentStore::preferences(QString *error) const
{
    QJsonObject out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (!q.exec(QStringLiteral("SELECT key, value_json FROM workspace_preferences ORDER BY key"))) {
        setStoreErr(error, trDev("Cannot list preferences."));
        return out;
    }
    while (q.next()) {
        out.insert(q.value(0).toString(), parseJsonObject(q.value(1).toString()));
        if (out.size() >= 256)
            break;
    }
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::upsertToolchain(const DevelopmentToolchainRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || r.name.trimmed().isEmpty() || r.kind.trimmed().isEmpty() ||
        r.toolsJson.size() > 512 * 1024 || r.validationJson.size() > 256 * 1024) {
        setStoreErr(error, trDev("Toolchain registration fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO toolchain_registrations(id, name, kind, source_root, tools_json, validation_json, registered_at, validated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
                             "ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, source_root=excluded.source_root, tools_json=excluded.tools_json, "
                             "validation_json=excluded.validation_json, validated_at=excluded.validated_at"));
    q.addBindValue(r.id);
    q.addBindValue(nn(r.name.left(200)));
    q.addBindValue(nn(r.kind.left(80)));
    q.addBindValue(nn(r.sourceRoot.left(500)));
    q.addBindValue(nn(r.toolsJson));
    q.addBindValue(nn(r.validationJson));
    q.addBindValue(r.registeredAt.isEmpty() ? nowIso() : r.registeredAt.left(64));
    q.addBindValue(nn(r.validatedAt.left(64)));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save toolchain registration: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentToolchainRecord> DevelopmentStore::listToolchains(QString *error) const
{
    QVector<DevelopmentToolchainRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (!q.exec(QStringLiteral("SELECT id, name, kind, source_root, tools_json, validation_json, registered_at, validated_at FROM toolchain_registrations ORDER BY id"))) {
        setStoreErr(error, trDev("Cannot list toolchains."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                    q.value(4).toString(), q.value(5).toString(), q.value(6).toString(), q.value(7).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::toolchain(const QString &id, DevelopmentToolchainRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, name, kind, source_root, tools_json, validation_json, registered_at, validated_at FROM toolchain_registrations WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Toolchain registration not found."));
        return false;
    }
    out = {q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
           q.value(4).toString(), q.value(5).toString(), q.value(6).toString(), q.value(7).toString()};
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::deleteToolchain(const QString &id, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("DELETE FROM toolchain_registrations WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || q.numRowsAffected() <= 0) {
        setStoreErr(error, trDev("Toolchain registration not found."));
        return false;
    }
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::upsertBuildProfile(const DevelopmentBuildProfileRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.projectId) || r.name.trimmed().isEmpty() || r.profileJson.size() > 256 * 1024) {
        setStoreErr(error, trDev("Build profile record fields are invalid or exceed bounds."));
        return false;
    }
    const QString now = nowIso();
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO build_profiles(id, name, project_id, profile_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?) "
                             "ON CONFLICT(id) DO UPDATE SET name=excluded.name, project_id=excluded.project_id, profile_json=excluded.profile_json, updated_at=excluded.updated_at"));
    q.addBindValue(r.id);
    q.addBindValue(nn(r.name.left(200)));
    q.addBindValue(nn(r.projectId));
    q.addBindValue(nn(r.profileJson));
    q.addBindValue(r.createdAt.isEmpty() ? now : r.createdAt.left(64));
    q.addBindValue(now);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save build profile: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentBuildProfileRecord> DevelopmentStore::listBuildProfiles(const QString &projectId, QString *error) const
{
    QVector<DevelopmentBuildProfileRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (projectId.isEmpty())
        q.prepare(QStringLiteral("SELECT id, name, project_id, profile_json, created_at, updated_at FROM build_profiles ORDER BY updated_at DESC, id"));
    else {
        q.prepare(QStringLiteral("SELECT id, name, project_id, profile_json, created_at, updated_at FROM build_profiles WHERE project_id = ? ORDER BY updated_at DESC, id"));
        q.addBindValue(projectId);
    }
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list build profiles."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::buildProfile(const QString &id, DevelopmentBuildProfileRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, name, project_id, profile_json, created_at, updated_at FROM build_profiles WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Build profile not found."));
        return false;
    }
    out = {q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()};
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::insertBuild(const DevelopmentBuildRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.profileId) || r.manifestJson.size() > 2 * 1024 * 1024 || r.logExcerpt.size() > 128 * 1024) {
        setStoreErr(error, trDev("Build record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO builds(id, profile_id, state, backend, started_at, finished_at, duration_ms, source_digest, profile_hash, manifest_json, log_excerpt, error, created_at) "
                             "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(r.id);
    q.addBindValue(r.profileId);
    q.addBindValue(nn(r.state.left(32)));
    q.addBindValue(nn(r.backend.left(80)));
    q.addBindValue(nn(r.startedAt.left(64)));
    q.addBindValue(nn(r.finishedAt.left(64)));
    q.addBindValue(static_cast<qlonglong>(r.durationMs));
    q.addBindValue(nn(r.sourceDigest.left(64)));
    q.addBindValue(nn(r.profileHash.left(64)));
    q.addBindValue(nn(r.manifestJson));
    q.addBindValue(nn(r.logExcerpt));
    q.addBindValue(nn(r.error.left(600)));
    q.addBindValue(r.createdAt.isEmpty() ? nowIso() : r.createdAt.left(64));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot insert build record: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::updateBuild(const DevelopmentBuildRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || r.manifestJson.size() > 2 * 1024 * 1024 || r.logExcerpt.size() > 128 * 1024) {
        setStoreErr(error, trDev("Build record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("UPDATE builds SET state=?, backend=?, finished_at=?, duration_ms=?, source_digest=?, profile_hash=?, manifest_json=?, log_excerpt=?, error=? WHERE id=?"));
    q.addBindValue(nn(r.state.left(32)));
    q.addBindValue(nn(r.backend.left(80)));
    q.addBindValue(nn(r.finishedAt.left(64)));
    q.addBindValue(static_cast<qlonglong>(r.durationMs));
    q.addBindValue(nn(r.sourceDigest.left(64)));
    q.addBindValue(nn(r.profileHash.left(64)));
    q.addBindValue(nn(r.manifestJson));
    q.addBindValue(nn(r.logExcerpt));
    q.addBindValue(nn(r.error.left(600)));
    q.addBindValue(r.id);
    if (!q.exec() || q.numRowsAffected() <= 0) {
        setStoreErr(error, trDev("Build record not found or cannot be updated."));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentBuildRecord> DevelopmentStore::listBuilds(int limit, QString *error) const
{
    QVector<DevelopmentBuildRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, profile_id, state, backend, started_at, finished_at, duration_ms, source_digest, profile_hash, manifest_json, log_excerpt, error, created_at FROM builds ORDER BY created_at DESC, id LIMIT ?"));
    q.addBindValue(std::clamp(limit, 1, 1000));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list builds."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(),
                    q.value(5).toString(), q.value(6).toLongLong(), q.value(7).toString(), q.value(8).toString(), q.value(9).toString(),
                    q.value(10).toString(), q.value(11).toString(), q.value(12).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::build(const QString &id, DevelopmentBuildRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, profile_id, state, backend, started_at, finished_at, duration_ms, source_digest, profile_hash, manifest_json, log_excerpt, error, created_at FROM builds WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Build record not found."));
        return false;
    }
    out = {q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(),
           q.value(5).toString(), q.value(6).toLongLong(), q.value(7).toString(), q.value(8).toString(), q.value(9).toString(),
           q.value(10).toString(), q.value(11).toString(), q.value(12).toString()};
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::replaceBuildArtifacts(const QString &buildId, const QVector<DevelopmentBuildArtifactRecord> &artifacts, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(buildId) || artifacts.size() > 512) {
        setStoreErr(error, trDev("Build artifact list is invalid or exceeds bounds."));
        return false;
    }
    QSqlDatabase db = QSqlDatabase::database(connectionName_);
    if (!db.transaction()) {
        setStoreErr(error, trDev("Cannot begin artifact transaction."));
        return false;
    }
    QSqlQuery del(db);
    del.prepare(QStringLiteral("DELETE FROM build_artifacts WHERE build_id = ?"));
    del.addBindValue(buildId);
    bool ok = del.exec();
    for (const DevelopmentBuildArtifactRecord &a : artifacts) {
        if (!ok)
            break;
        if (!safeStoreToken(a.id) || a.path.size() > 1000 || a.sha256.size() > 64 || a.metadataJson.size() > 256 * 1024) {
            setStoreErr(error, trDev("Build artifact record is invalid or exceeds bounds."));
            ok = false;
            break;
        }
        QSqlQuery q(db);
        q.prepare(QStringLiteral("INSERT INTO build_artifacts(build_id, id, kind, path, sha256, size, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?)"));
        q.addBindValue(buildId);
        q.addBindValue(nn(a.id));
        q.addBindValue(nn(a.kind.left(64)));
        q.addBindValue(nn(a.path.left(1000)));
        q.addBindValue(nn(a.sha256.left(64)));
        q.addBindValue(static_cast<qlonglong>(a.size));
        q.addBindValue(nn(a.metadataJson));
        if (!q.exec()) {
            setStoreErr(error, trDev("Cannot insert build artifact: %1").arg(q.lastError().text().left(200)));
            ok = false;
        }
    }
    if (ok) {
        if (!db.commit()) {
            setStoreErr(error, trDev("Cannot commit build artifacts."));
            ok = false;
        }
    } else {
        db.rollback();
    }
    if (ok)
        clearStoreErr(error);
    return ok;
}

QVector<DevelopmentBuildArtifactRecord> DevelopmentStore::buildArtifacts(const QString &buildId, QString *error) const
{
    QVector<DevelopmentBuildArtifactRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT build_id, id, kind, path, sha256, size, metadata_json FROM build_artifacts WHERE build_id = ? ORDER BY id"));
    q.addBindValue(buildId);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list build artifacts."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(),
                    q.value(4).toString(), q.value(5).toLongLong(), q.value(6).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::insertValidation(const DevelopmentValidationRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.buildId) || !safeStoreToken(r.profileId) || r.resultJson.size() > 2 * 1024 * 1024) {
        setStoreErr(error, trDev("Validation record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO validations(id, build_id, profile_id, state, result_json, created_at) VALUES(?, ?, ?, ?, ?, ?)"));
    q.addBindValue(r.id);
    q.addBindValue(r.buildId);
    q.addBindValue(r.profileId);
    q.addBindValue(nn(r.state.left(32)));
    q.addBindValue(nn(r.resultJson));
    q.addBindValue(r.createdAt.isEmpty() ? nowIso() : r.createdAt.left(64));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot insert validation record: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentValidationRecord> DevelopmentStore::listValidations(const QString &buildId, QString *error) const
{
    QVector<DevelopmentValidationRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (buildId.isEmpty())
        q.prepare(QStringLiteral("SELECT id, build_id, profile_id, state, result_json, created_at FROM validations ORDER BY created_at DESC, id"));
    else {
        q.prepare(QStringLiteral("SELECT id, build_id, profile_id, state, result_json, created_at FROM validations WHERE build_id = ? ORDER BY created_at DESC, id"));
        q.addBindValue(buildId);
    }
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list validations."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::validation(const QString &id, DevelopmentValidationRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, build_id, profile_id, state, result_json, created_at FROM validations WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Validation record not found."));
        return false;
    }
    out = {q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()};
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::insertComparison(const DevelopmentComparisonRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.leftId) || !safeStoreToken(r.rightId) || r.resultJson.size() > 2 * 1024 * 1024) {
        setStoreErr(error, trDev("Comparison record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO comparison_records(id, kind, left_id, right_id, result_json, created_at) VALUES(?, ?, ?, ?, ?, ?)"));
    q.addBindValue(r.id);
    q.addBindValue(nn(r.kind.left(64)));
    q.addBindValue(r.leftId);
    q.addBindValue(r.rightId);
    q.addBindValue(nn(r.resultJson));
    q.addBindValue(r.createdAt.isEmpty() ? nowIso() : r.createdAt.left(64));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot insert comparison record: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentComparisonRecord> DevelopmentStore::listComparisons(const QString &kind, QString *error) const
{
    QVector<DevelopmentComparisonRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    if (kind.isEmpty())
        q.prepare(QStringLiteral("SELECT id, kind, left_id, right_id, result_json, created_at FROM comparison_records ORDER BY created_at DESC, id"));
    else {
        q.prepare(QStringLiteral("SELECT id, kind, left_id, right_id, result_json, created_at FROM comparison_records WHERE kind = ? ORDER BY created_at DESC, id"));
        q.addBindValue(kind);
    }
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list comparisons."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::comparison(const QString &id, DevelopmentComparisonRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, kind, left_id, right_id, result_json, created_at FROM comparison_records WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Comparison record not found."));
        return false;
    }
    out = {q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString(), q.value(5).toString()};
    clearStoreErr(error);
    return true;
}

bool DevelopmentStore::insertSourceRevision(const DevelopmentSourceRevisionRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store is not writable."));
        return false;
    }
    if (!safeStoreToken(r.id) || r.sourceDigest.size() > 64 || r.fileManifestJson.size() > 2 * 1024 * 1024) {
        setStoreErr(error, trDev("Source revision record is invalid or exceeds bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO source_revisions(id, revision_label, source_digest, captured_at, file_manifest_json) VALUES(?, ?, ?, ?, ?) "
                             "ON CONFLICT(id) DO UPDATE SET revision_label=excluded.revision_label, source_digest=excluded.source_digest, captured_at=excluded.captured_at, file_manifest_json=excluded.file_manifest_json"));
    q.addBindValue(r.id);
    q.addBindValue(nn(r.revisionLabel.left(120)));
    q.addBindValue(nn(r.sourceDigest.left(64)));
    q.addBindValue(r.capturedAt.isEmpty() ? nowIso() : r.capturedAt.left(64));
    q.addBindValue(nn(r.fileManifestJson));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save source revision: %1").arg(q.lastError().text().left(200)));
        return false;
    }
    clearStoreErr(error);
    return true;
}

QVector<DevelopmentSourceRevisionRecord> DevelopmentStore::listSourceRevisions(int limit, QString *error) const
{
    QVector<DevelopmentSourceRevisionRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, revision_label, source_digest, captured_at, file_manifest_json FROM source_revisions ORDER BY captured_at DESC, id LIMIT ?"));
    q.addBindValue(std::clamp(limit, 1, 500));
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list source revisions."));
        return out;
    }
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(), q.value(3).toString(), q.value(4).toString()});
    clearStoreErr(error);
    return out;
}

bool DevelopmentStore::upsertBuildMatrix(const DevelopmentBuildMatrixRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store must be open writable to save a build matrix."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.projectId) || r.name.trimmed().isEmpty() || r.name.size() > 200 || !compactJsonWithin(QJsonObject{{QStringLiteral("v"), 1}}, 65536)) {
        setStoreErr(error, trDev("Build matrix record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO development_build_matrices(id, project_id, name, state, matrix_json, created_at, updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET project_id=excluded.project_id, name=excluded.name, state=excluded.state, matrix_json=excluded.matrix_json, updated_at=excluded.updated_at"));
    const QString now = nowIso();
    q.addBindValue(r.id);
    q.addBindValue(r.projectId);
    q.addBindValue(r.name.left(200));
    q.addBindValue(r.state.left(32));
    q.addBindValue(r.matrixJson.left(4 * 1024 * 1024));
    q.addBindValue(r.createdAt.isEmpty() ? now : r.createdAt);
    q.addBindValue(now);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save build matrix: %1").arg(q.lastError().text().left(240)));
        return false;
    }
    return true;
}

QVector<DevelopmentBuildMatrixRecord> DevelopmentStore::listBuildMatrices(int limit, QString *error) const
{
    QVector<DevelopmentBuildMatrixRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    const int bounded = std::clamp(limit, 1, 500);
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, project_id, name, state, matrix_json, created_at, updated_at FROM development_build_matrices ORDER BY updated_at DESC, id LIMIT ?"));
    q.addBindValue(bounded);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list build matrices: %1").arg(q.lastError().text().left(240)));
        return out;
    }
    while (q.next()) {
        DevelopmentBuildMatrixRecord r;
        r.id = q.value(0).toString();
        r.projectId = q.value(1).toString();
        r.name = q.value(2).toString();
        r.state = q.value(3).toString();
        r.matrixJson = q.value(4).toString();
        r.createdAt = q.value(5).toString();
        r.updatedAt = q.value(6).toString();
        out.append(r);
    }
    return out;
}

bool DevelopmentStore::buildMatrix(const QString &id, DevelopmentBuildMatrixRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, project_id, name, state, matrix_json, created_at, updated_at FROM development_build_matrices WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Build matrix not found."));
        return false;
    }
    out.id = q.value(0).toString();
    out.projectId = q.value(1).toString();
    out.name = q.value(2).toString();
    out.state = q.value(3).toString();
    out.matrixJson = q.value(4).toString();
    out.createdAt = q.value(5).toString();
    out.updatedAt = q.value(6).toString();
    return true;
}

bool DevelopmentStore::upsertValidationMatrix(const DevelopmentValidationMatrixRecord &r, QString *error)
{
    if (!open_ || readOnly_) {
        setStoreErr(error, trDev("Development store must be open writable to save a validation matrix."));
        return false;
    }
    if (!safeStoreToken(r.id) || !safeStoreToken(r.projectId) || r.name.trimmed().isEmpty() || r.name.size() > 200 || r.matrixJson.size() > 4 * 1024 * 1024) {
        setStoreErr(error, trDev("Validation matrix record fields are invalid or exceed bounds."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("INSERT INTO development_validation_matrices(id, project_id, build_matrix_id, name, state, matrix_json, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET project_id=excluded.project_id, build_matrix_id=excluded.build_matrix_id, name=excluded.name, state=excluded.state, matrix_json=excluded.matrix_json, updated_at=excluded.updated_at"));
    const QString now = nowIso();
    q.addBindValue(r.id);
    q.addBindValue(r.projectId);
    q.addBindValue(r.buildMatrixId.isNull() ? QStringLiteral("") : r.buildMatrixId.left(96));
    q.addBindValue(r.name.left(200));
    q.addBindValue(r.state.left(32));
    q.addBindValue(r.matrixJson.left(4 * 1024 * 1024));
    q.addBindValue(r.createdAt.isEmpty() ? now : r.createdAt);
    q.addBindValue(now);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot save validation matrix: %1").arg(q.lastError().text().left(240)));
        return false;
    }
    return true;
}

QVector<DevelopmentValidationMatrixRecord> DevelopmentStore::listValidationMatrices(int limit, QString *error) const
{
    QVector<DevelopmentValidationMatrixRecord> out;
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return out;
    }
    const int bounded = std::clamp(limit, 1, 500);
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, project_id, build_matrix_id, name, state, matrix_json, created_at, updated_at FROM development_validation_matrices ORDER BY updated_at DESC, id LIMIT ?"));
    q.addBindValue(bounded);
    if (!q.exec()) {
        setStoreErr(error, trDev("Cannot list validation matrices: %1").arg(q.lastError().text().left(240)));
        return out;
    }
    while (q.next()) {
        DevelopmentValidationMatrixRecord r;
        r.id = q.value(0).toString();
        r.projectId = q.value(1).toString();
        r.buildMatrixId = q.value(2).toString();
        r.name = q.value(3).toString();
        r.state = q.value(4).toString();
        r.matrixJson = q.value(5).toString();
        r.createdAt = q.value(6).toString();
        r.updatedAt = q.value(7).toString();
        out.append(r);
    }
    return out;
}

bool DevelopmentStore::validationMatrix(const QString &id, DevelopmentValidationMatrixRecord &out, QString *error) const
{
    if (!open_) {
        setStoreErr(error, trDev("Development store is not open."));
        return false;
    }
    QSqlQuery q(QSqlDatabase::database(connectionName_));
    q.prepare(QStringLiteral("SELECT id, project_id, build_matrix_id, name, state, matrix_json, created_at, updated_at FROM development_validation_matrices WHERE id = ?"));
    q.addBindValue(id);
    if (!q.exec() || !q.next()) {
        setStoreErr(error, trDev("Validation matrix not found."));
        return false;
    }
    out.id = q.value(0).toString();
    out.projectId = q.value(1).toString();
    out.buildMatrixId = q.value(2).toString();
    out.name = q.value(3).toString();
    out.state = q.value(4).toString();
    out.matrixJson = q.value(5).toString();
    out.createdAt = q.value(6).toString();
    out.updatedAt = q.value(7).toString();
    return true;
}

} // namespace fs
