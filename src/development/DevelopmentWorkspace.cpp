#include "development/DevelopmentWorkspace.h"

#include "core/Version.h"
#include "development/DevelopmentToolchain.h"
#include "lab/LabCommon.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>

namespace fs {
namespace {

bool ensureStoreDirectory(const QString &root, QString *error)
{
    const QString storeDir = root + QStringLiteral("/.firmwareScope");
    const QFileInfo sfi(storeDir);
    if (sfi.exists() || sfi.isSymLink()) {
        if (sfi.isSymLink() || !sfi.isDir()) {
            if (error)
                *error = trDev("Internal .firmwareScope store path is symbolic or not a directory.");
            return false;
        }
        return true;
    }
    if (!QDir().mkpath(storeDir)) {
        if (error)
            *error = trDev("Cannot create internal .firmwareScope store directory.");
        return false;
    }
    return true;
}

void syncWorkspaceRecord(const DevelopmentWorkspaceContext &ctx, DevelopmentWorkspaceRecord &rec)
{
    rec.id = ctx.manifest.workspaceId;
    rec.projectName = ctx.manifest.projectName;
    rec.sourceRoot = ctx.workspaceRoot;
    rec.revisionLabel = ctx.manifest.revisionLabel;
    rec.architecture = ctx.manifest.architecture;
    rec.templateId = ctx.manifest.templateId;
    rec.trustClass = ctx.manifest.trustClass;
    rec.buildAuthorized = ctx.manifest.buildAuthorized;
    rec.manifestJson = QString::fromUtf8(QJsonDocument(developmentProjectManifestToJson(ctx.manifest)).toJson(QJsonDocument::Compact));
    rec.metadataJson = QString::fromUtf8(QJsonDocument(ctx.manifest.metadata).toJson(QJsonDocument::Compact));
}

} // namespace

bool captureDevelopmentSourceRevision(const QString &workspaceDir, DevelopmentStore &store,
                                      const DevelopmentProjectManifest &manifest,
                                      const DevelopmentSourceInspection &inspection,
                                      QString *revisionIdOut, QString *error)
{
    Q_UNUSED(workspaceDir);
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to capture a source revision.");
        return false;
    }
    if (!inspection.ok || inspection.sourceDigest.size() != 64) {
        if (error)
            *error = trDev("Cannot capture a source revision from an unsuccessful inspection.");
        return false;
    }
    QJsonArray files;
    for (const DevelopmentFileEntry &f : inspection.files) {
        files.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("kind"), f.kind}, {QStringLiteral("size"), static_cast<double>(f.size)}, {QStringLiteral("sha256"), f.sha256}});
    }
    QJsonObject manifestObj{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.source-revision.v1")},
                            {QStringLiteral("projectId"), manifest.projectId},
                            {QStringLiteral("revisionLabel"), manifest.revisionLabel},
                            {QStringLiteral("sourceDigest"), inspection.sourceDigest},
                            {QStringLiteral("fileCount"), files.size()},
                            {QStringLiteral("files"), files},
                            {QStringLiteral("note"), trDev("Recorded text-file metadata and hashes only; source bytes are not copied into the development database.")}};
    const QString id = QStringLiteral("rev-") + inspection.sourceDigest.left(16);
    DevelopmentSourceRevisionRecord rev;
    rev.id = id;
    rev.revisionLabel = manifest.revisionLabel;
    rev.sourceDigest = inspection.sourceDigest;
    rev.capturedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    rev.fileManifestJson = QString::fromUtf8(QJsonDocument(manifestObj).toJson(QJsonDocument::Compact));
    if (!store.insertSourceRevision(rev, error))
        return false;
    if (revisionIdOut)
        *revisionIdOut = id;
    if (error)
        error->clear();
    return true;
}

bool openDevelopmentWorkspace(const QString &workspaceDir, DevelopmentStore &store, DevelopmentWorkspaceContext *out,
                              bool createStore, bool readOnly, const CancellationToken &token)
{
    DevelopmentWorkspaceContext ctx;
    if (workspaceDir.trimmed().isEmpty()) {
        ctx.error = trDev("Development workspace directory is empty.");
        if (out)
            *out = ctx;
        return false;
    }
    const QFileInfo rootInfo(workspaceDir);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink()) {
        ctx.error = trDev("Development workspace must be an existing regular directory (symlinks are rejected).");
        if (out)
            *out = ctx;
        return false;
    }
    ctx.workspaceRoot = QDir(workspaceDir).canonicalPath();
    const QString manifestPath = ctx.workspaceRoot + QStringLiteral("/project-manifest.json");
    if (!loadDevelopmentProjectManifestFile(manifestPath, ctx.manifest, &ctx.error)) {
        if (out)
            *out = ctx;
        return false;
    }
    ctx.inspection = inspectDevelopmentSourceTree(ctx.workspaceRoot, token);
    if (!ctx.inspection.ok) {
        ctx.error = ctx.inspection.error;
        if (out)
            *out = ctx;
        return false;
    }
    if (!ctx.inspection.projectManifestValid) {
        ctx.error = trDev("The project-manifest.json is present but failed validation during inspection.");
        if (out)
            *out = ctx;
        return false;
    }
    const QString storeDir = ctx.workspaceRoot + QStringLiteral("/.firmwareScope");
    const QFileInfo sfi(storeDir);
    if (sfi.isSymLink()) {
        ctx.error = trDev("Internal .firmwareScope store path is symbolic; refusing to open.");
        if (out)
            *out = ctx;
        return false;
    }
    ctx.storePath = developmentStorePath(ctx.workspaceRoot);
    const QFileInfo dbfi(ctx.storePath);
    if (dbfi.isSymLink()) {
        ctx.error = trDev("Development database path is symbolic; refusing to open.");
        if (out)
            *out = ctx;
        return false;
    }
    if (!dbfi.exists()) {
        if (!createStore || readOnly) {
            ctx.error = trDev("Development workspace store does not exist yet; open it writable to initialize it.");
            if (out)
                *out = ctx;
            return false;
        }
        QString derr;
        if (!ensureStoreDirectory(ctx.workspaceRoot, &derr) || !store.createNew(ctx.storePath, &derr)) {
            ctx.error = derr;
            if (out)
                *out = ctx;
            return false;
        }
        ctx.databaseCreated = true;
    } else {
        QString oerr;
        const bool opened = readOnly ? store.openReadOnly(ctx.storePath, &oerr) : store.open(ctx.storePath, &oerr);
        if (!opened) {
            ctx.error = oerr;
            if (out)
                *out = ctx;
            return false;
        }
    }
    if (!readOnly) {
        syncWorkspaceRecord(ctx, ctx.record);
        ctx.record.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        QString serr;
        if (!store.upsertWorkspace(ctx.record, &serr)) {
            store.close();
            ctx.error = serr;
            if (out)
                *out = ctx;
            return false;
        }
    } else {
        DevelopmentWorkspaceRecord existing;
        QString lerr;
        if (store.workspace(ctx.manifest.workspaceId, existing, &lerr))
            ctx.record = existing;
    }
    if (!readOnly) {
        QString revErr;
        captureDevelopmentSourceRevision(ctx.workspaceRoot, store, ctx.manifest, ctx.inspection, &ctx.sourceRevisionId, &revErr);
    }
    ctx.ok = true;
    ctx.error.clear();
    if (out)
        *out = ctx;
    return true;
}

bool authorizeDevelopmentWorkspaceBuild(const QString &workspaceDir, bool authorize, const QString &reason, QString *error,
                                        const CancellationToken &token)
{
    if (workspaceDir.trimmed().isEmpty()) {
        if (error)
            *error = trDev("Development workspace directory is empty.");
        return false;
    }
    const QFileInfo rootFi(workspaceDir);
    if (!rootFi.exists() || !rootFi.isDir() || rootFi.isSymLink()) {
        if (error)
            *error = trDev("Development workspace must be an existing regular directory.");
        return false;
    }
    const QString root = QDir(workspaceDir).canonicalPath();
    DevelopmentProjectManifest manifest;
    QString merr;
    if (!loadDevelopmentProjectManifestFile(root + QStringLiteral("/project-manifest.json"), manifest, &merr)) {
        if (error)
            *error = merr;
        return false;
    }
    if (manifest.trustClass != QLatin1String(kTrustOwnerAuthored)) {
        if (error)
            *error = trDev("Only explicitly owner-authored original workspaces may be authorized for controlled builds (trust class '%1' is not authorizable).").arg(manifest.trustClass.left(80));
        return false;
    }
    if (reason.trimmed().isEmpty() || reason.size() > 300) {
        if (error)
            *error = trDev("An explicit owner authorization reason (1-300 characters) is required for build authorization changes.");
        return false;
    }
    manifest.buildAuthorized = authorize;
    QJsonObject meta = manifest.metadata;
    QJsonObject authorization{{QStringLiteral("authorized"), authorize},
                              {QStringLiteral("reason"), reason.trimmed().left(300)},
                              {QStringLiteral("changedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                              {QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion)}};
    meta.insert(QStringLiteral("lastBuildAuthorization"), authorization);
    meta.insert(QStringLiteral("buildExecutionAutoEnabled"), false);
    manifest.metadata = meta;
    if (!saveDevelopmentProjectManifestFile(root + QStringLiteral("/project-manifest.json"), manifest, true, &merr)) {
        if (error)
            *error = merr;
        return false;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(root, store, &ctx, true, false, token)) {
        if (error)
            *error = ctx.error;
        return false;
    }
    store.close();
    if (error)
        error->clear();
    return true;
}

} // namespace fs
