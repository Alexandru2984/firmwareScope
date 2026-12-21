#include "app/AppController.h"

#include "ai/DevelopmentAssistantContext.h"
#include "core/Version.h"
#include "development/DevelopmentBuild.h"
#include "development/DevelopmentInspection.h"
#include "development/DevelopmentIntegration.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTemplates.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentTypes.h"
#include "development/DevelopmentValidation.h"
#include "development/DevelopmentWorkspace.h"
#include "forensics/ResearchCaseIntegration.h"
#include "lab/LabCommon.h"
#include "research/CorpusIndex.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTimer>

#include <algorithm>

namespace fs {
namespace {

QString trAppD(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

QJsonObject jsonObjectFromVariant(const QVariant &value)
{
    if (value.metaType().id() == QMetaType::QJsonObject)
        return value.toJsonObject();
    return QJsonObject::fromVariantMap(value.toMap());
}

QVariantList jsonArrayToVariantList(const QJsonArray &array)
{
    QVariantList out;
    for (const QJsonValue &v : array)
        out.append(v.toVariant());
    return out;
}

QString devSourceLanguageForPath(const QString &path)
{
    const QString lower = path.toLower();
    if (lower.endsWith(QStringLiteral(".c")))
        return QStringLiteral("c");
    if (lower.endsWith(QStringLiteral(".h")) || lower.endsWith(QStringLiteral(".hpp")) || lower.endsWith(QStringLiteral(".inc")))
        return QStringLiteral("header");
    if (lower.endsWith(QStringLiteral(".inf")) || lower.endsWith(QStringLiteral(".dec")) ||
        lower.endsWith(QStringLiteral(".dsc")) || lower.endsWith(QStringLiteral(".fdf")))
        return QStringLiteral("edk2");
    if (lower.endsWith(QStringLiteral(".json")))
        return QStringLiteral("json");
    if (lower.endsWith(QStringLiteral(".md")))
        return QStringLiteral("markdown");
    return QStringLiteral("plain");
}

QJsonObject devBuildSummary(const DevelopmentBuildRecord &r)
{
    QJsonObject manifest;
    const QJsonDocument d = QJsonDocument::fromJson(r.manifestJson.toUtf8());
    if (d.isObject())
        manifest = d.object();
    const QJsonObject profile = manifest.value(QStringLiteral("profile")).toObject();
    return QJsonObject{
        {QStringLiteral("id"), r.id},
        {QStringLiteral("profileId"), r.profileId},
        {QStringLiteral("state"), r.state},
        {QStringLiteral("backend"), r.backend},
        {QStringLiteral("startedAt"), r.startedAt},
        {QStringLiteral("finishedAt"), r.finishedAt},
        {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
        {QStringLiteral("sourceDigest"), r.sourceDigest},
        {QStringLiteral("profileHash"), r.profileHash},
        {QStringLiteral("error"), r.error.left(400)},
        {QStringLiteral("target"), profile.value(QStringLiteral("target")).toString()},
        {QStringLiteral("optimization"), profile.value(QStringLiteral("optimization")).toString()},
        {QStringLiteral("primaryArtifactSha256"), manifest.value(QStringLiteral("primaryArtifactSha256")).toString()},
        {QStringLiteral("summary"), manifest.value(QStringLiteral("summary")).toString()},
        {QStringLiteral("artifactCount"), manifest.value(QStringLiteral("artifacts")).toArray().size()},
        {QStringLiteral("artifactCount"), manifest.value(QStringLiteral("artifacts")).toArray().size()},
        {QStringLiteral("sourceFileCount"), manifest.value(QStringLiteral("sourceFileCount")).toInt(manifest.value(QStringLiteral("sourceFiles")).toArray().size())},
        {QStringLiteral("diagnostics"), manifest.value(QStringLiteral("diagnostics")).toArray()},
        {QStringLiteral("artifacts"), manifest.value(QStringLiteral("artifacts")).toArray()},
        {QStringLiteral("sourceToArtifact"), manifest.value(QStringLiteral("sourceToArtifact")).toObject()},
        {QStringLiteral("manifest"), manifest}};
}

void refreshListsFromStore(const QString &workspace, QVariantList &toolchains, QVariantList &profiles, QVariantList &builds,
                           QVariantList &validations, QVariantList &validationProfiles, QString *error)
{
    toolchains.clear();
    profiles.clear();
    builds.clear();
    validations.clear();
    validationProfiles.clear();
    if (workspace.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(workspace), &err)) {
        if (error)
            *error = err;
        return;
    }
    for (const DevelopmentToolchainRecord &t : store.listToolchains(&err)) {
        const QJsonObject inspection = lookupDevelopmentToolchainJson(t);
        QJsonArray toolArr;
        for (const QJsonValue &tv : inspection.value(QStringLiteral("tools")).toArray()) {
            const QJsonObject tool = tv.toObject();
            toolArr.append(QJsonObject{{QStringLiteral("id"), tool.value(QStringLiteral("id")).toString()},
                                       {QStringLiteral("name"), tool.value(QStringLiteral("name")).toString()},
                                       {QStringLiteral("available"), tool.value(QStringLiteral("available")).toBool()},
                                       {QStringLiteral("version"), tool.value(QStringLiteral("version")).toString()},
                                       {QStringLiteral("path"), tool.value(QStringLiteral("path")).toString()},
                                       {QStringLiteral("compatibilityState"), tool.value(QStringLiteral("compatibilityState")).toString()}});
        }
        toolchains.append(QJsonObject{{QStringLiteral("id"), t.id}, {QStringLiteral("name"), t.name}, {QStringLiteral("kind"), t.kind}, {QStringLiteral("sourceRoot"), t.sourceRoot}, {QStringLiteral("registeredAt"), t.registeredAt}, {QStringLiteral("validatedAt"), t.validatedAt}, {QStringLiteral("localUefiBuildReady"), inspection.value(QStringLiteral("localUefiBuildReady")).toBool(false)}, {QStringLiteral("edk2BuildReady"), inspection.value(QStringLiteral("edk2BuildReady")).toBool(false)}, {QStringLiteral("compatibilityState"), inspection.value(QStringLiteral("compatibilityState")).toString()}, {QStringLiteral("missingForLocalUefiBuild"), inspection.value(QStringLiteral("missingForLocalUefiBuild")).toArray()}, {QStringLiteral("missingForEdk2Build"), inspection.value(QStringLiteral("missingForEdk2Build")).toArray()}, {QStringLiteral("validation"), QJsonDocument::fromJson(t.validationJson.toUtf8()).object()}, {QStringLiteral("tools"), toolArr}}.toVariantMap());
    }
    for (const DevelopmentBuildProfileRecord &p : store.listBuildProfiles(QString(), &err)) {
        const QJsonObject profile = QJsonDocument::fromJson(p.profileJson.toUtf8()).object();
        const DevelopmentBuildProfile parsed = developmentBuildProfileFromJson(profile, nullptr);
        profiles.append(QJsonObject{{QStringLiteral("id"), p.id}, {QStringLiteral("name"), p.name}, {QStringLiteral("projectId"), p.projectId}, {QStringLiteral("profileHash"), developmentBuildProfileHash(parsed)}, {QStringLiteral("profile"), profile}, {QStringLiteral("createdAt"), p.createdAt}, {QStringLiteral("updatedAt"), p.updatedAt}}.toVariantMap());
    }
    for (const DevelopmentBuildRecord &b : store.listBuilds(100, &err))
        builds.append(devBuildSummary(b).toVariantMap());
    for (const DevelopmentValidationRecord &v : store.listValidations(QString(), &err)) {
        const QJsonObject r = QJsonDocument::fromJson(v.resultJson.toUtf8()).object();
        QJsonObject item{{QStringLiteral("id"), v.id}, {QStringLiteral("buildId"), v.buildId}, {QStringLiteral("profileId"), v.profileId}, {QStringLiteral("state"), v.state}, {QStringLiteral("createdAt"), v.createdAt}, {QStringLiteral("missingAssertions"), r.value(QStringLiteral("missingAssertions")).toArray()}, {QStringLiteral("runtime"), r.value(QStringLiteral("runtime")).toObject()}, {QStringLiteral("firmware"), r.value(QStringLiteral("firmware")).toObject()}, {QStringLiteral("assertions"), r.value(QStringLiteral("assertions")).toArray()}, {QStringLiteral("summary"), r.value(QStringLiteral("summary")).toString()}};
        validations.append(item.toVariantMap());
    }
    const QJsonObject prefs = store.preferences(&err);
    for (auto it = prefs.constBegin(); it != prefs.constEnd(); ++it) {
        if (!it.key().startsWith(QStringLiteral("valprof:")))
            continue;
        const QJsonObject p = it.value().toObject();
        validationProfiles.append(QJsonObject{{QStringLiteral("id"), it.key().mid(8)},
                                              {QStringLiteral("name"), p.value(QStringLiteral("name")).toString()},
                                              {QStringLiteral("profile"), p},
                                              {QStringLiteral("expectedMarkers"), p.value(QStringLiteral("expectedMarkers")).toArray()},
                                              {QStringLiteral("completionMarker"), p.value(QStringLiteral("completionMarker")).toString()}}
                                      .toVariantMap());
    }
    store.close();
    if (error)
        error->clear();
}

QJsonObject devValidationResultUiJson(const DevelopmentValidationResult &r)
{
    QJsonObject out = r.result;
    if (out.isEmpty())
        out = QJsonObject{{QStringLiteral("schema"), QString::fromLatin1(kDevelopmentValidationResultSchema)},
                          {QStringLiteral("state"), r.state},
                          {QStringLiteral("error"), r.error.left(600)}};
    out.insert(QStringLiteral("validationId"), r.validationId);
    out.insert(QStringLiteral("buildId"), r.buildId);
    out.insert(QStringLiteral("validationProfileId"), r.validationProfileId);
    out.insert(QStringLiteral("state"), r.state);
    out.insert(QStringLiteral("ok"), r.ok);
    out.insert(QStringLiteral("error"), r.error.left(600));
    out.insert(QStringLiteral("durationMs"), static_cast<double>(r.durationMs));
    out.insert(QStringLiteral("serialLogPath"), r.serialLogPath);
    out.insert(QStringLiteral("experimentResultPath"), r.experimentResultPath);
    out.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    out.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations));
    return out;
}

} // namespace

void AppController::devInitialize()
{
    devTemplates_.clear();
    for (const DevelopmentTemplateInfo &t : developmentTemplates())
        devTemplates_.append(developmentTemplateToJson(t).toVariantMap());
    if (devWorkspace_.isEmpty()) {
        const QString saved = settings_.value(QStringLiteral("workspace/lastDevWorkspace")).toString();
        if (!saved.isEmpty() && QFileInfo(saved).isDir())
            devWorkspace_ = saved;
    }
    if (devInfo_.isEmpty()) {
        devInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                               {QStringLiteral("workspace"), devWorkspace_},
                               {QStringLiteral("message"), trAppD("Open or create an original development workspace to inspect EDK II descriptors, edit source, run controlled builds and validate artifacts in the isolated virtual laboratory.")},
                               {QStringLiteral("error"), QString()}};
    }
    devSourceLanguage_ = QStringLiteral("plain");
    devSourceReadOnly_ = true;
    emit devTemplatesChanged();
    emit devChanged();
}

void AppController::devPreviewProject(const QString &templateId, const QString &projectId, const QString &projectName, const QString &architecture)
{
    const DevelopmentProjectPreview preview = previewDevelopmentProject(templateId, projectId, projectName,
                                                                        architecture.trimmed().isEmpty() ? QStringLiteral("X64") : architecture,
                                                                        CancellationToken{});
    if (!preview.ok) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), preview.error);
        devInfo_.insert(QStringLiteral("message"), preview.error);
        emit devChanged();
        return;
    }
    QJsonObject p = preview.preview;
    p.insert(QStringLiteral("ok"), true);
    devPreview_ = p.toVariantMap();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("idle"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Template preview generated %1 file(s); creating the project will not overwrite existing files and will not authorize or execute builds.").arg(preview.files.size()));
    emit devChanged();
}

void AppController::devCreateProject(const QString &workspaceDir, const QString &templateId, const QString &projectId,
                                     const QString &projectName, const QString &architecture)
{
    DevelopmentProjectCreateOptions opts;
    opts.workspaceDir = workspaceDir.trimmed();
    opts.templateId = templateId.trimmed();
    opts.projectId = projectId.trimmed();
    opts.projectName = projectName.trimmed();
    opts.architecture = architecture.trimmed().isEmpty() ? QStringLiteral("X64") : architecture.trimmed();
    const DevelopmentProjectCreateResult created = createDevelopmentProject(opts, CancellationToken{});
    if (!created.ok) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), created.error);
        devInfo_.insert(QStringLiteral("message"), created.error);
        emit devChanged();
        showMessage(QStringLiteral("error"), trAppD("Cannot create development project: %1").arg(created.error.left(240)));
        return;
    }
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Created original project '%1' (%2 file(s)). Build execution is not authorized yet.").arg(created.projectId.left(80)).arg(created.createdFiles.size()));
    devInfo_.insert(QStringLiteral("buildAuthorized"), false);
    devWorkspace_ = created.workspaceDir;
    saveSetting(QStringLiteral("workspace/lastDevWorkspace"), devWorkspace_);
    emit devChanged();
    showMessage(QStringLiteral("success"), trAppD("Created original development project '%1'. Build authorization remains disabled until explicitly granted.").arg(created.projectId.left(80)));
    devOpenWorkspace(created.workspaceDir);
}

void AppController::devOpenWorkspace(const QString &workspacePath)
{
    const QString requested = workspacePath.trimmed();
    cancelJobsByTag(QStringLiteral("development"));
    if (requested.isEmpty()) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), trAppD("Development workspace path is empty."));
        devInfo_.insert(QStringLiteral("message"), trAppD("Select an existing development workspace directory."));
        emit devChanged();
        return;
    }
    const QString oldWorkspace = devWorkspace_;
    struct Snapshot {
        bool ok = false;
        QString error;
        QString workspace;
        QJsonObject inspection;
        QJsonObject manifest;
        QVariantList toolchains;
        QVariantList profiles;
        QVariantList builds;
        QVariantList validations;
        QVariantList validationProfiles;
        QString sourceRevisionId;
        int storeSchemaVersion = 0;
    };
    auto result = std::make_shared<Snapshot>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("open"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Inspecting development workspace source tree and descriptor declarations (read-only)…"));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppD("Open development workspace"), QStringLiteral("development"), [result, requested](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        try {
            report(10, trAppD("Validating workspace manifest and trust boundary…"));
            DevelopmentStore store;
            DevelopmentWorkspaceContext ctx;
            if (!openDevelopmentWorkspace(requested, store, &ctx, true, false, token)) {
                result->error = ctx.error.isEmpty() ? trAppD("Cannot open development workspace.") : ctx.error;
                return;
            }
            report(35, trAppD("Inspecting bounded source files and INF/DEC/DSC/FDF declarations…"));
            result->workspace = ctx.workspaceRoot;
            result->inspection = developmentSourceInspectionToJson(ctx.inspection);
            result->manifest = developmentProjectManifestToJson(ctx.manifest);
            result->sourceRevisionId = ctx.sourceRevisionId;
            result->storeSchemaVersion = store.schemaVersion();
            report(70, trAppD("Loading registered toolchains, build profiles, build history and validations…"));
            refreshListsFromStore(ctx.workspaceRoot, result->toolchains, result->profiles, result->builds, result->validations, result->validationProfiles, &result->error);
            store.close();
            if (!result->error.isEmpty())
                return;
            result->ok = true;
            report(100, trAppD("Development workspace opened"));
        } catch (const Cancelled &) {
            result->error = QStringLiteral("__fs_cancelled__");
        } }, [this, result, oldWorkspace]() {
        if (!result->ok) {
            const QString msg = result->error == QStringLiteral("__fs_cancelled__") ? trAppD("Development workspace open cancelled.") : result->error;
            devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            devInfo_.insert(QStringLiteral("error"), msg.left(600));
            devInfo_.insert(QStringLiteral("message"), msg.left(600));
            emit devChanged();
            showMessage(QStringLiteral("warning"), msg.left(300));
            return;
        }
        const bool workspaceChanged = oldWorkspace != result->workspace;
        devWorkspace_ = result->workspace;
        devInspection_ = result->inspection.toVariantMap();
        devToolchains_ = result->toolchains;
        devBuildProfiles_ = result->profiles;
        devBuilds_ = result->builds;
        devValidations_ = result->validations;
        devValidationProfiles_ = result->validationProfiles;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("task"), QStringLiteral("workspace"));
        devInfo_.insert(QStringLiteral("workspace"), devWorkspace_);
        devInfo_.insert(QStringLiteral("projectId"), result->manifest.value(QStringLiteral("projectId")).toString());
        devInfo_.insert(QStringLiteral("projectName"), result->manifest.value(QStringLiteral("projectName")).toString());
        devInfo_.insert(QStringLiteral("templateId"), result->manifest.value(QStringLiteral("templateId")).toString());
        devInfo_.insert(QStringLiteral("architecture"), result->manifest.value(QStringLiteral("architecture")).toString());
        devInfo_.insert(QStringLiteral("trustClass"), result->manifest.value(QStringLiteral("trustClass")).toString());
        devInfo_.insert(QStringLiteral("trustDescription"), developmentTrustClassDescription(result->manifest.value(QStringLiteral("trustClass")).toString()));
        devInfo_.insert(QStringLiteral("buildAuthorized"), result->manifest.value(QStringLiteral("buildAuthorized")).toBool(false));
        devInfo_.insert(QStringLiteral("revisionLabel"), result->manifest.value(QStringLiteral("revisionLabel")).toString());
        devInfo_.insert(QStringLiteral("sourceDigest"), result->inspection.value(QStringLiteral("sourceDigest")).toString());
        devInfo_.insert(QStringLiteral("sourceRevisionId"), result->sourceRevisionId);
        devInfo_.insert(QStringLiteral("storeSchemaVersion"), result->storeSchemaVersion);
        devInfo_.insert(QStringLiteral("sourceFileCount"), result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("sourceFiles")).toInt());
        devInfo_.insert(QStringLiteral("fileCount"), result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("files")).toInt());
        devInfo_.insert(QStringLiteral("error"), QString());
        devInfo_.insert(QStringLiteral("message"), trAppD("Workspace %1 opened: %2 file(s), %3 package(s), %4 module(s), %5 platform(s); trust=%6; controlled builds %7.")
                                                             .arg(result->manifest.value(QStringLiteral("projectId")).toString().left(80))
                                                             .arg(result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("files")).toInt())
                                                             .arg(result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("packages")).toInt())
                                                             .arg(result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("modules")).toInt())
                                                             .arg(result->inspection.value(QStringLiteral("counts")).toObject().value(QStringLiteral("platforms")).toInt())
                                                             .arg(result->manifest.value(QStringLiteral("trustClass")).toString())
                                                             .arg(result->manifest.value(QStringLiteral("buildAuthorized")).toBool(false) ? trAppD("authorized") : trAppD("not authorized")));
        saveSetting(QStringLiteral("workspace/lastDevWorkspace"), devWorkspace_);
        if (workspaceChanged) {
            devSelectedBuild_.clear();
            devSelectedArtifact_.clear();
            devArtifactInspection_.clear();
            devValidationResult_.clear();
            devComparison_.clear();
            devSourcePath_.clear();
            devSourceText_.clear();
            devSourceSha256_.clear();
            devSourceError_.clear();
            devSourceLanguage_ = QStringLiteral("plain");
            devSourceReadOnly_ = true;
            devSourceModified_ = false;
            devSearchHits_.clear();
            devSearchInfo_.clear();
            emit devSourceChanged();
            emit devSearchChanged();
        }
        emit devSelectionChanged();
        emit devChanged();
        showMessage(QStringLiteral("info"), trAppD("Opened development workspace %1.").arg(result->manifest.value(QStringLiteral("projectId")).toString().left(80))); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Development workspace open cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(600));
        devInfo_.insert(QStringLiteral("message"), msg.left(600));
        emit devChanged();
        showMessage(QStringLiteral("warning"), msg.left(300)); });
}

void AppController::devRefreshWorkspace()
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("No development workspace is open to refresh."));
        return;
    }
    devOpenWorkspace(devWorkspace_);
}

void AppController::devCloseWorkspace()
{
    cancelJobsByTag(QStringLiteral("development"));
    devWorkspace_.clear();
    devInfo_.clear();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("idle"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Development workspace closed. Source buffers are not written unless explicitly saved."));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInspection_.clear();
    devPreview_.clear();
    devToolchains_.clear();
    devBuildProfiles_.clear();
    devBuilds_.clear();
    devSelectedBuild_.clear();
    devSelectedArtifact_.clear();
    devArtifactInspection_.clear();
    devValidations_.clear();
    devValidationProfiles_.clear();
    devValidationResult_.clear();
    devComparison_.clear();
    devSourcePath_.clear();
    devSourceText_.clear();
    devSourceSha256_.clear();
    devSourceError_.clear();
    devSourceLanguage_ = QStringLiteral("plain");
    devSourceReadOnly_ = true;
    devSourceModified_ = false;
    devSearchHits_.clear();
    devSearchInfo_.clear();
    saveSetting(QStringLiteral("workspace/lastDevWorkspace"), QString());
    emit devSourceChanged();
    emit devSearchChanged();
    emit devSelectionChanged();
    emit devChanged();
}

void AppController::devAuthorizeBuild(bool authorize, const QString &reason)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before changing build authorization."));
        return;
    }
    QString err;
    if (!authorizeDevelopmentWorkspaceBuild(devWorkspace_, authorize, reason, &err, CancellationToken{})) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devInfo_.insert(QStringLiteral("buildAuthorized"), authorize);
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), authorize ? trAppD("Controlled build execution explicitly authorized for this owner-authored original workspace.") : trAppD("Controlled build authorization removed from this workspace."));
    if (devInspection_.contains(QStringLiteral("buildAuthorized")))
        devInspection_.insert(QStringLiteral("buildAuthorized"), authorize);
    emit devChanged();
    showMessage(authorize ? QStringLiteral("success") : QStringLiteral("info"), devInfo_.value(QStringLiteral("message")).toString());
    devRefreshWorkspace();
}

void AppController::devInspectToolchains(const QString &explicitDir, const QString &edk2SourcePath)
{
    struct Result {
        bool ok = false;
        QString error;
        QJsonObject inspection;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("tools"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Inspecting explicitly configured local development tool locations (read-only version queries only)…"));
    emit devChanged();
    startJob(trAppD("Inspect development toolchains"), QStringLiteral("development"), [result, explicitDir, edk2SourcePath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        report(15, trAppD("Probing local tool executables with bounded version queries…"));
        const DevelopmentToolchainInspection inspection = inspectDevelopmentToolchains(explicitDir, edk2SourcePath, token);
        result->ok = inspection.ok;
        result->error = inspection.error;
        result->inspection = inspection.toJson();
        report(100, trAppD("Toolchain inspection complete")); }, [this, result]() {
        if (!result->ok) {
            devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            devInfo_.insert(QStringLiteral("error"), result->error.left(500));
            devInfo_.insert(QStringLiteral("message"), result->error.left(500));
            emit devChanged();
            return;
        }
        devToolInspection_ = result->inspection.toVariantMap();
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), QString());
        devInfo_.insert(QStringLiteral("message"), trAppD("Toolchain inspection: local UEFI build ready=%1; EDK II BaseTools build ready=%2; state=%3. Discovery never installs tools or changes system configuration.")
                                                             .arg(result->inspection.value(QStringLiteral("localUefiBuildReady")).toBool(false) ? QStringLiteral("yes") : QStringLiteral("no"))
                                                             .arg(result->inspection.value(QStringLiteral("edk2BuildReady")).toBool(false) ? QStringLiteral("yes") : QStringLiteral("no"))
                                                             .arg(result->inspection.value(QStringLiteral("compatibilityState")).toString()));
        emit devChanged(); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Toolchain inspection cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged(); });
}

void AppController::devRegisterToolchain(const QString &id, const QString &name, const QString &explicitDir, const QString &edk2SourcePath)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before registering a local toolchain."));
        return;
    }
    if (id.trimmed().isEmpty() || name.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Toolchain registration requires an identifier and a name."));
        return;
    }
    const QString ws = devWorkspace_;
    struct Result {
        bool ok = false;
        QString error;
        DevelopmentToolchainRecord record;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Registering explicitly trusted local toolchain paths and recording executable hashes/versions…"));
    emit devChanged();
    startJob(trAppD("Register local toolchain"), QStringLiteral("development"), [result, ws, id, name, explicitDir, edk2SourcePath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        report(20, trAppD("Opening workspace store and validating explicit local tool paths…"));
        DevelopmentStore store;
        QString err;
        if (!store.open(developmentStorePath(ws), &err)) {
            result->error = err;
            return;
        }
        DevelopmentToolchainRegisterOptions opts;
        opts.id = id.trimmed();
        opts.name = name.trimmed();
        opts.explicitDirectory = explicitDir.trimmed();
        opts.edk2SourcePath = edk2SourcePath.trimmed();
        result->ok = registerDevelopmentToolchain(store, opts, &result->record, &result->error, token);
        store.close();
        report(100, trAppD("Local toolchain registration complete")); }, [this, result]() {
        if (!result->ok) {
            devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            devInfo_.insert(QStringLiteral("error"), result->error.left(500));
            devInfo_.insert(QStringLiteral("message"), result->error.left(500));
            emit devChanged();
            showMessage(QStringLiteral("error"), result->error.left(300));
            return;
        }
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), QString());
        devInfo_.insert(QStringLiteral("message"), trAppD("Registered explicitly trusted local toolchain '%1'. Only registered toolchains can be selected by validated build profiles.").arg(result->record.id.left(80)));
        emit devChanged();
        showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Toolchain registration cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged(); });
}

void AppController::devValidateToolchain(const QString &id)
{
    if (devWorkspace_.isEmpty() || id.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Select a registered toolchain to validate in an open development workspace."));
        return;
    }
    const QString ws = devWorkspace_;
    const QString tcId = id.trimmed();
    struct Result {
        bool ok = false;
        QString error;
        QJsonObject validation;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Revalidating registered toolchain executable hashes and version outputs…"));
    emit devChanged();
    startJob(trAppD("Validate registered toolchain"), QStringLiteral("development"), [result, ws, tcId](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
        DevelopmentStore store;
        QString err;
        if (!store.open(developmentStorePath(ws), &err)) {
            result->error = err;
            return;
        }
        result->ok = validateAndRefreshDevelopmentToolchain(store, tcId, QString(), &result->validation, &result->error, token);
        store.close(); }, [this, result]() {
        if (!result->ok) {
            devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            devInfo_.insert(QStringLiteral("error"), result->error.left(500));
            devInfo_.insert(QStringLiteral("message"), result->error.left(500));
            emit devChanged();
            return;
        }
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), QString());
        devInfo_.insert(QStringLiteral("message"), trAppD("Toolchain validation status: %1 (backend ready: %2). Modified, missing or incompatible tools are rejected by build preflight.")
                                                             .arg(result->validation.value(QStringLiteral("status")).toString(),
                                                                  result->validation.value(QStringLiteral("backendReady")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")));
        emit devChanged();
        showMessage(result->validation.value(QStringLiteral("status")).toString() == QStringLiteral("valid") ? QStringLiteral("success") : QStringLiteral("warning"),
                    devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Toolchain validation cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged(); });
}

void AppController::devSaveBuildProfile(const QString &id, const QString &name, const QString &toolchainId, const QString &backend,
                                        const QString &target, const QString &optimization, bool reproducibleTimestamp, int timeoutMs, bool includeDebugInfo)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before creating a build profile."));
        return;
    }
    DevelopmentBuildProfile profile;
    profile.id = id.trimmed();
    profile.name = name.trimmed();
    profile.projectId = devInfo_.value(QStringLiteral("projectId")).toString();
    profile.architecture = QStringLiteral("X64");
    profile.backend = backend.trimmed();
    profile.toolchainId = toolchainId.trimmed();
    profile.target = target.trimmed().toUpper();
    profile.optimization = optimization.trimmed();
    profile.reproducibleTimestamp = reproducibleTimestamp;
    profile.timeoutMs = timeoutMs;
    profile.includeDebugInfo = includeDebugInfo;
    profile.sourceRevision = devInfo_.value(QStringLiteral("revisionLabel")).toString();
    QString err;
    DevelopmentStore store;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    const bool ok = saveDevelopmentBuildProfile(store, profile, false, &err);
    store.close();
    if (!ok) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Saved validated structured build profile '%1' (%2).").arg(profile.id.left(60), profile.name.left(100)));
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devCancel()
{
    cancelJobsByTag(QStringLiteral("development"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Development cancellation requested; active worker process groups/files will be cleaned."));
    emit devChanged();
}

void AppController::devSelectBuild(const QString &buildId)
{
    if (devWorkspace_.isEmpty() || buildId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    DevelopmentBuildRecord rec;
    if (!store.build(buildId.trimmed(), rec, &err)) {
        store.close();
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    QJsonObject manifest = QJsonDocument::fromJson(rec.manifestJson.toUtf8()).object();
    QJsonArray storedArtifacts;
    for (const DevelopmentBuildArtifactRecord &a : store.buildArtifacts(rec.id, &err)) {
        storedArtifacts.append(QJsonObject{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("relativePath"), QDir(devWorkspace_).relativeFilePath(a.path).left(500)}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}, {QStringLiteral("metadata"), QJsonDocument::fromJson(a.metadataJson.toUtf8()).object()}});
    }
    store.close();
    QJsonObject selected = manifest;
    selected.insert(QStringLiteral("record"), QJsonObject{{QStringLiteral("id"), rec.id}, {QStringLiteral("profileId"), rec.profileId}, {QStringLiteral("state"), rec.state}, {QStringLiteral("backend"), rec.backend}, {QStringLiteral("startedAt"), rec.startedAt}, {QStringLiteral("finishedAt"), rec.finishedAt}, {QStringLiteral("durationMs"), static_cast<double>(rec.durationMs)}, {QStringLiteral("sourceDigest"), rec.sourceDigest}, {QStringLiteral("profileHash"), rec.profileHash}, {QStringLiteral("error"), rec.error.left(400)}, {QStringLiteral("createdAt"), rec.createdAt}});
    selected.insert(QStringLiteral("storedArtifacts"), storedArtifacts);
    selected.insert(QStringLiteral("logExcerpt"), rec.logExcerpt.left(8000));
    devSelectedBuild_ = selected.toVariantMap();
    devSelectedArtifact_.clear();
    devArtifactInspection_.clear();
    emit devSelectionChanged();
    // Default to primary artifact inspection so artifact metadata/links are immediately visible.
    if (!storedArtifacts.isEmpty()) {
        const QString primaryId = storedArtifacts.first().toObject().value(QStringLiteral("id")).toString();
        if (!primaryId.isEmpty())
            devSelectArtifact(rec.id, primaryId);
    }
}

void AppController::devSelectArtifact(const QString &buildId, const QString &artifactId)
{
    if (devWorkspace_.isEmpty())
        return;
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    QJsonObject report;
    bool currentOk = false;
    if (!buildDevelopmentArtifactInspection(devWorkspace_, store, buildId.trimmed(), artifactId.trimmed(), report, &currentOk, &err)) {
        store.close();
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    store.close();
    devArtifactInspection_ = report.toVariantMap();
    QJsonObject selected{{QStringLiteral("buildId"), buildId.trimmed()}, {QStringLiteral("artifactId"), report.value(QStringLiteral("artifactId")).toString()}, {QStringLiteral("kind"), report.value(QStringLiteral("artifactKind")).toString()}, {QStringLiteral("sha256"), report.value(QStringLiteral("sha256")).toString()}, {QStringLiteral("relativePath"), report.value(QStringLiteral("relativePath")).toString()}, {QStringLiteral("size"), report.value(QStringLiteral("size")).toDouble()}, {QStringLiteral("verifiedCurrent"), currentOk}, {QStringLiteral("metadata"), report.value(QStringLiteral("metadata")).toObject()}, {QStringLiteral("analysis"), report.value(QStringLiteral("artifactAnalysis")).toObject()}, {QStringLiteral("sourceToArtifact"), report.value(QStringLiteral("sourceToArtifact")).toObject()}};
    devSelectedArtifact_ = selected.toVariantMap();
    emit devSelectionChanged();
}

void AppController::devRunBuild(const QString &profileId)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before running a controlled build."));
        return;
    }
    if (profileId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Select a registered validated build profile first."));
        return;
    }
    const QString ws = devWorkspace_;
    struct Result {
        DevelopmentBuildResult result;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("build"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Running controlled development build with preflight validation, bounded process execution and artifact provenance…"));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppD("Controlled development build"), QStringLiteral("development"), [result, ws, profileId](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { result->result = runDevelopmentBuild(ws, profileId.trimmed(), token, [&](const QString &message, int percent) {
                                                                                                                                                                                                           report(std::clamp(percent, 0, 100), message.left(200));
                                                                                                                                                                                                       }); }, [this, result]() {
        const DevelopmentBuildResult &r = result->result;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), r.ok ? QString() : r.error.left(500));
        devInfo_.insert(QStringLiteral("message"), r.ok ? trAppD("Controlled build %1 completed: %2 artifact(s), primary SHA-256 %3; diagnostics %4.")
                                                             .arg(r.buildId.left(60), QString::number(r.artifacts.size()), r.outputSha256.left(16), QString::number(r.diagnostics.size()))
                                                             : trAppD("Build %1 finished with state %2: %3").arg(r.buildId.left(60), r.state, r.error.left(300)));
        devInfo_.insert(QStringLiteral("lastBuildId"), r.buildId);
        devInfo_.insert(QStringLiteral("lastBuildState"), r.state);
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        emit devChanged();
        if (!r.buildId.isEmpty())
            devSelectBuild(r.buildId);
        showMessage(r.ok ? QStringLiteral("success") : QStringLiteral("warning"), devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Development build cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged();
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        emit devChanged();
        showMessage(QStringLiteral("warning"), msg.left(300)); });
}

bool AppController::devOpenSourceFile(const QString &path)
{
    if (devWorkspace_.isEmpty()) {
        devSourceError_ = trAppD("Open a development workspace before opening a source file.");
        emit devSourceChanged();
        return false;
    }
    const DevelopmentFileRead file = readDevelopmentSourceFile(devWorkspace_, path.trimmed(), 2 * 1024 * 1024);
    if (!file.ok) {
        devSourceError_ = file.error;
        emit devSourceChanged();
        return false;
    }
    devSourcePath_ = path.trimmed();
    devSourceText_ = file.text;
    devSourceSha256_ = file.sha256;
    devSourceError_.clear();
    devSourceLanguage_ = devSourceLanguageForPath(path);
    devSourceReadOnly_ = file.readOnly;
    devSourceModified_ = false;
    emit devSourceChanged();
    return true;
}

bool AppController::devSaveSourceFile(const QString &text)
{
    if (devWorkspace_.isEmpty() || devSourcePath_.isEmpty()) {
        devSourceError_ = trAppD("No source file is open to save.");
        emit devSourceChanged();
        return false;
    }
    const QByteArray bytes = text.toUtf8();
    DevelopmentFileWriteOptions opts;
    opts.create = false;
    opts.expectedSha256 = devSourceSha256_;
    opts.requireProjectMember = true;
    const DevelopmentFileWriteResult written = writeDevelopmentSourceFile(devWorkspace_, devSourcePath_, bytes, opts, CancellationToken{});
    if (!written.ok) {
        devSourceError_ = written.externalModification
                              ? trAppD("Source file changed externally since it was loaded (%1). Reload before saving; the buffer was not overwritten.").arg(written.error.left(300))
                              : written.error.left(500);
        devInfo_.insert(QStringLiteral("error"), devSourceError_);
        emit devSourceChanged();
        emit devChanged();
        return false;
    }
    devSourceText_ = text;
    devSourceSha256_ = written.sha256;
    devSourceError_.clear();
    devSourceLanguage_ = devSourceLanguageForPath(devSourcePath_);
    devSourceModified_ = false;
    devInfo_.insert(QStringLiteral("message"), trAppD("Saved original source file %1 atomically (SHA-256 %2).").arg(devSourcePath_.left(200), written.sha256.left(16)));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devSourceChanged();
    emit devChanged();
    devRefreshWorkspace();
    return true;
}

bool AppController::devCreateSourceFile(const QString &path, const QString &text)
{
    if (devWorkspace_.isEmpty()) {
        devSourceError_ = trAppD("Open a development workspace before creating a source file.");
        emit devSourceChanged();
        return false;
    }
    DevelopmentFileWriteOptions opts;
    opts.create = true;
    const DevelopmentFileWriteResult written = writeDevelopmentSourceFile(devWorkspace_, path.trimmed(), text.toUtf8(), opts, CancellationToken{});
    if (!written.ok) {
        devSourceError_ = written.error.left(500);
        devInfo_.insert(QStringLiteral("error"), devSourceError_);
        emit devSourceChanged();
        emit devChanged();
        return false;
    }
    if (!devOpenSourceFile(path.trimmed()))
        return false;
    devInfo_.insert(QStringLiteral("message"), trAppD("Created new text file %1 within the development workspace.").arg(path.trimmed().left(200)));
    emit devChanged();
    devRefreshWorkspace();
    return true;
}

bool AppController::devReloadSourceFile()
{
    if (devSourcePath_.isEmpty())
        return false;
    return devOpenSourceFile(devSourcePath_);
}

void AppController::devSetSourceModified(bool modified)
{
    devSourceModified_ = modified;
}

void AppController::devSearchSources(const QString &query)
{
    const QString q = query.trimmed().left(200);
    if (devWorkspace_.isEmpty() || q.isEmpty()) {
        devSearchHits_.clear();
        devSearchInfo_ = QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trAppD("Enter a search query in an open development workspace.")}, {QStringLiteral("query"), q}, {QStringLiteral("hits"), 0}};
        emit devSearchChanged();
        return;
    }
    const DevelopmentSearchResult result = searchDevelopmentSourceFiles(devWorkspace_, q, 200, CancellationToken{});
    devSearchHits_.clear();
    for (const DevelopmentSearchHit &h : result.hits) {
        devSearchHits_.append(QVariantMap{{QStringLiteral("path"), h.path}, {QStringLiteral("line"), h.line}, {QStringLiteral("column"), h.column}, {QStringLiteral("excerpt"), h.excerpt}});
    }
    devSearchInfo_ = QVariantMap{{QStringLiteral("ok"), result.ok}, {QStringLiteral("error"), result.error.left(400)}, {QStringLiteral("query"), result.query}, {QStringLiteral("scannedFiles"), result.scannedFiles}, {QStringLiteral("truncated"), result.truncated}, {QStringLiteral("hits"), devSearchHits_.size()}};
    emit devSearchChanged();
}

void AppController::devSaveValidationProfile(const QString &id, const QString &name, const QString &projectId, const QString &markersCsv,
                                             const QString &serialContainsCsv, const QString &completionMarker, int timeoutMs)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before creating a validation profile."));
        return;
    }
    DevelopmentValidationProfile profile;
    profile.id = id.trimmed();
    profile.name = name.trimmed();
    profile.projectId = projectId.trimmed().isEmpty() ? devInfo_.value(QStringLiteral("projectId")).toString() : projectId.trimmed();
    const QRegularExpression splitRe(QStringLiteral("[,;\\n]"));
    for (const QString &m : markersCsv.split(splitRe, Qt::SkipEmptyParts)) {
        const QString t = m.trimmed();
        if (!t.isEmpty() && !profile.expectedMarkers.contains(t) && profile.expectedMarkers.size() < 16)
            profile.expectedMarkers.append(t);
    }
    for (const QString &s : serialContainsCsv.split(splitRe, Qt::SkipEmptyParts)) {
        const QString t = s.trimmed();
        if (!t.isEmpty() && !profile.expectedSerialContains.contains(t) && profile.expectedSerialContains.size() < 16)
            profile.expectedSerialContains.append(t);
    }
    profile.completionMarker = completionMarker.trimmed().isEmpty() ? QStringLiteral("FSDEV:DONE:0") : completionMarker.trimmed();
    profile.timeoutMs = std::clamp(timeoutMs, 2000, 300000);
    QString err;
    DevelopmentStore store;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    const bool ok = saveDevelopmentValidationProfile(store, profile, false, &err);
    store.close();
    if (!ok) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Saved validated development validation profile '%1' (%2).").arg(profile.id.left(60), profile.name.left(100)));
    refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devRunValidation(const QString &buildId, const QString &validationProfileId)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Open a development workspace before running isolated validation."));
        return;
    }
    if (buildId.trimmed().isEmpty() || validationProfileId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Select a completed build and a development validation profile."));
        return;
    }
    const QString ws = devWorkspace_;
    struct Result {
        DevelopmentValidationResult result;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("validation"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Running isolated trusted QEMU/OVMF validation of the registered build artifact with bounded serial marker assertions…"));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppD("Isolated development validation"), QStringLiteral("development"), [result, ws, buildId, validationProfileId](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { result->result = runDevelopmentValidation(ws, buildId.trimmed(), validationProfileId.trimmed(), token, [&](const QString &message, int percent) {
                                                                                                                                                                                                                                 report(std::clamp(percent, 0, 100), message.left(200));
                                                                                                                                                                                                                             }); }, [this, result]() {
        const DevelopmentValidationResult &r = result->result;
        devValidationResult_ = devValidationResultUiJson(r).toVariantMap();
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), r.ok ? QString() : r.error.left(500));
        devInfo_.insert(QStringLiteral("message"), r.ok ? trAppD("Isolated validation %1 passed all recorded assertions; observed markers %2; artifact %3.")
                                                             .arg(r.validationId.left(60)).arg(r.experimentSummary.value(QStringLiteral("markerCount")).toInt()).arg(r.result.value(QStringLiteral("artifact")).toObject().value(QStringLiteral("sha256")).toString().left(16))
                                                             : trAppD("Isolated validation %1 finished with state %2: %3").arg(r.validationId.left(60), r.state, r.error.left(260)));
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        emit devChanged();
        emit devSelectionChanged();
        showMessage(r.ok ? QStringLiteral("success") : QStringLiteral("warning"), devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Isolated development validation cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged();
        refreshListsFromStore(devWorkspace_, devToolchains_, devBuildProfiles_, devBuilds_, devValidations_, devValidationProfiles_, nullptr);
        emit devChanged();
        showMessage(QStringLiteral("warning"), msg.left(300)); });
}

void AppController::devSelectValidation(const QString &validationId)
{
    if (devWorkspace_.isEmpty() || validationId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    DevelopmentValidationRecord rec;
    if (!store.validation(validationId.trimmed(), rec, &err)) {
        store.close();
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    store.close();
    QJsonObject result = QJsonDocument::fromJson(rec.resultJson.toUtf8()).object();
    result.insert(QStringLiteral("validationId"), rec.id);
    result.insert(QStringLiteral("buildId"), rec.buildId);
    result.insert(QStringLiteral("validationProfileId"), rec.profileId);
    result.insert(QStringLiteral("state"), rec.state);
    result.insert(QStringLiteral("recordedAt"), rec.createdAt);
    result.insert(QStringLiteral("ok"), rec.state == QStringLiteral("passed"));
    devValidationResult_ = result.toVariantMap();
    emit devSelectionChanged();
}

void AppController::devCompareBuilds(const QString &leftBuildId, const QString &rightBuildId)
{
    if (devWorkspace_.isEmpty() || leftBuildId.trimmed().isEmpty() || rightBuildId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Select two recorded builds in an open development workspace to compare."));
        return;
    }
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    QJsonObject result;
    const bool ok = storeDevelopmentBuildComparison(store, leftBuildId.trimmed(), rightBuildId.trimmed(), &result, &err);
    store.close();
    if (!ok) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devComparison_ = result.toVariantMap();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Build comparison recorded: identical artifact hashes=%1. %2")
                                                   .arg(result.value(QStringLiteral("identicalArtifactHashes")).toBool() ? QStringLiteral("yes") : QStringLiteral("no"),
                                                        result.value(QStringLiteral("conclusion")).toString().left(260)));
    emit devChanged();
    showMessage(QStringLiteral("info"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devCompareValidations(const QString &leftValidationId, const QString &rightValidationId)
{
    if (devWorkspace_.isEmpty() || leftValidationId.trimmed().isEmpty() || rightValidationId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("Select two recorded validations in an open development workspace to compare."));
        return;
    }
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        return;
    }
    QJsonObject result;
    const bool ok = storeDevelopmentValidationComparison(store, leftValidationId.trimmed(), rightValidationId.trimmed(), &result, &err);
    store.close();
    if (!ok) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devComparison_ = result.toVariantMap();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppD("Validation comparison recorded: %1").arg(result.value(QStringLiteral("conclusion")).toString().left(300)));
    emit devChanged();
    showMessage(QStringLiteral("info"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devIndexInCorpus(const QString &corpusDir)
{
    if (devWorkspace_.isEmpty() || corpusDir.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("An open development workspace and an existing research corpus directory are required for metadata indexing."));
        return;
    }
    const QString ws = devWorkspace_;
    const QString corpusPath = corpusDir.trimmed();
    struct Result {
        bool ok = false;
        QString error;
        int builds = 0, validations = 0, comparisons = 0;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("message"), trAppD("Indexing metadata-only development project, source revision, build, validation and comparison records into the research corpus…"));
    emit devChanged();
    startJob(trAppD("Index development metadata in research corpus"), QStringLiteral("development"), [result, ws, corpusPath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        DevelopmentStore store;
        DevelopmentWorkspaceContext ctx;
        if (!openDevelopmentWorkspace(ws, store, &ctx, true, false, token)) {
            result->error = ctx.error;
            return;
        }
        CorpusIndex corpus;
        QString err;
        if (!corpus.open(corpusPath, &err)) {
            result->error = err;
            store.close();
            return;
        }
        bool ok = indexDevelopmentWorkspaceInCorpus(corpus, ctx, &err);
        if (ok) {
            for (const DevelopmentBuildRecord &b : store.listBuilds(200, &err)) {
                if (!indexDevelopmentBuildInCorpus(corpus, store, b.id, &err)) {
                    ok = false;
                    break;
                }
                ++result->builds;
            }
        }
        if (ok) {
            for (const DevelopmentValidationRecord &v : store.listValidations(QString(), &err)) {
                if (!indexDevelopmentValidationInCorpus(corpus, store, v.id, &err)) {
                    ok = false;
                    break;
                }
                ++result->validations;
            }
        }
        if (ok) {
            for (const DevelopmentComparisonRecord &c : store.listComparisons(QString(), &err)) {
                if (!indexDevelopmentComparisonInCorpus(corpus, store, c.id, &err)) {
                    ok = false;
                    break;
                }
                ++result->comparisons;
            }
        }
        if (ok) {
            for (const DevelopmentBuildMatrixRecord &m : store.listBuildMatrices(100, &err)) {
                if (!indexDevelopmentBuildMatrixInCorpus(corpus, store, m.id, &err)) {
                    ok = false;
                    break;
                }
            }
            for (const DevelopmentValidationMatrixRecord &m : store.listValidationMatrices(100, &err)) {
                if (!indexDevelopmentValidationMatrixInCorpus(corpus, store, m.id, &err)) {
                    ok = false;
                    break;
                }
            }
        }
        store.close();
        corpus.close();
        result->ok = ok;
        result->error = ok ? QString() : err; }, [this, result]() {
        if (!result->ok) {
            devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            devInfo_.insert(QStringLiteral("error"), result->error.left(500));
            devInfo_.insert(QStringLiteral("message"), result->error.left(500));
            emit devChanged();
            showMessage(QStringLiteral("error"), result->error.left(300));
            return;
        }
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        devInfo_.insert(QStringLiteral("error"), QString());
        devInfo_.insert(QStringLiteral("message"), trAppD("Indexed metadata-only development records into corpus: %1 build(s), %2 validation(s), %3 comparison(s). No source trees or artifact bytes were copied.").arg(result->builds).arg(result->validations).arg(result->comparisons));
        emit devChanged();
        showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppD("Development corpus indexing cancelled.") : error;
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), msg.left(500));
        devInfo_.insert(QStringLiteral("message"), msg.left(500));
        emit devChanged(); });
}

void AppController::devRecordEvidence(const QString &corpusDir, const QString &caseId, const QString &kind, const QString &title)
{
    if (devWorkspace_.isEmpty() || corpusDir.trimmed().isEmpty() || caseId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("An open development workspace, research corpus directory and investigation case id are required to record deliberate case evidence."));
        return;
    }
    QString evidenceKind;
    QJsonObject report;
    if (kind == QStringLiteral("workspace")) {
        evidenceKind = QStringLiteral("development_workspace");
        report = devInspection_.isEmpty() ? QJsonObject{} : QJsonObject::fromVariantMap(devInspection_);
    } else if (kind == QStringLiteral("build")) {
        evidenceKind = QStringLiteral("development_build");
        report = jsonObjectFromVariant(devSelectedBuild_);
        if (!report.contains(QStringLiteral("schema")) && devSelectedBuild_.contains(QStringLiteral("manifest")))
            report = jsonObjectFromVariant(devSelectedBuild_.value(QStringLiteral("manifest")));
    } else if (kind == QStringLiteral("validation")) {
        evidenceKind = QStringLiteral("development_validation");
        report = devValidationResult_.isEmpty() ? QJsonObject{} : QJsonObject::fromVariantMap(devValidationResult_);
    } else if (kind == QStringLiteral("build_comparison")) {
        evidenceKind = QStringLiteral("development_build_comparison");
        report = devComparison_.isEmpty() ? QJsonObject{} : QJsonObject::fromVariantMap(devComparison_);
    } else if (kind == QStringLiteral("validation_comparison")) {
        evidenceKind = QStringLiteral("development_validation_comparison");
        report = devComparison_.isEmpty() ? QJsonObject{} : QJsonObject::fromVariantMap(devComparison_);
    } else if (kind == QStringLiteral("artifact")) {
        evidenceKind = QStringLiteral("development_artifact_inspection");
        report = devArtifactInspection_.isEmpty() ? QJsonObject{} : QJsonObject::fromVariantMap(devArtifactInspection_);
    } else {
        showMessage(QStringLiteral("warning"), trAppD("Unsupported development evidence kind '%1'.").arg(kind.left(60)));
        return;
    }
    if (report.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("No selected development record of kind '%1' is loaded to record as case evidence.").arg(kind.left(60)));
        return;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(corpusDir.trimmed(), &err)) {
        showMessage(QStringLiteral("error"), trAppD("Cannot open research corpus for case evidence: %1").arg(err.left(240)));
        return;
    }
    const ResearchCaseEvidenceResult attached = recordResearchReportInCase(corpus, caseId.trimmed(), evidenceKind, report,
                                                                           QByteArray{}, title.trimmed(), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    corpus.close();
    if (!attached.ok) {
        devInfo_.insert(QStringLiteral("error"), attached.error.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), trAppD("Cannot record development case evidence: %1").arg(attached.error.left(300)));
        return;
    }
    devInfo_.insert(QStringLiteral("message"), trAppD("Recorded deliberate metadata-only development evidence %1 (%2) in case %3; no hypothesis or finding was created automatically.").arg(attached.evidence.id, evidenceKind, caseId.trimmed().left(80)));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devExportReport(const QString &format, const QString &outputPath, bool overwrite)
{
    if (devWorkspace_.isEmpty() || outputPath.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppD("An open development workspace and explicit output file path are required for metadata-only report export."));
        return;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    QString err;
    if (!openDevelopmentWorkspace(devWorkspace_, store, &ctx, true, false, CancellationToken{})) {
        showMessage(QStringLiteral("error"), trAppD("Cannot open workspace for report export: %1").arg(ctx.error.left(240)));
        return;
    }
    const QJsonObject report = buildDevelopmentWorkspaceReport(store, ctx.manifest, ctx.inspection, &err);
    store.close();
    if (!report.value(QStringLiteral("ok")).toBool()) {
        showMessage(QStringLiteral("error"), err.isEmpty() ? trAppD("Cannot build development workspace report.") : err.left(300));
        return;
    }
    QByteArray bytes;
    if (format.trimmed().toLower() == QStringLiteral("markdown") || format.trimmed().toLower() == QStringLiteral("md"))
        bytes = renderDevelopmentWorkspaceReportMarkdown(report).toUtf8();
    else {
        QJsonObject out = report;
        out.insert(QStringLiteral("tool"), QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                                                       {QStringLiteral("version"), QString::fromLatin1(kAppVersion)},
                                                       {QStringLiteral("parserVersion"), QString::fromLatin1(kAppVersion)}});
        bytes = QJsonDocument(out).toJson(QJsonDocument::Indented);
    }
    if (!labWriteFileAtomic(QFileInfo(outputPath.trimmed()).absoluteFilePath(), bytes, overwrite, false, &err)) {
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), trAppD("Cannot write development report: %1").arg(err.left(300)));
        return;
    }
    devInfo_.insert(QStringLiteral("message"), trAppD("Wrote metadata-only development workspace report (%1 bytes) to %2.").arg(bytes.size()).arg(QFileInfo(outputPath.trimmed()).absoluteFilePath()));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devOpenArtifactInAnalyzer(const QString &buildId, const QString &artifactId)
{
    if (devWorkspace_.isEmpty())
        return;
    DevelopmentStore store;
    QString err;
    if (!store.open(developmentStorePath(devWorkspace_), &err)) {
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    QString artifactPath;
    for (const DevelopmentBuildArtifactRecord &a : store.buildArtifacts(buildId.trimmed(), &err)) {
        if (a.id == artifactId.trimmed() || (artifactId.trimmed().isEmpty() && a.kind == QStringLiteral("uefi_application"))) {
            artifactPath = a.path;
            break;
        }
    }
    store.close();
    if (artifactPath.isEmpty() || !QFileInfo::exists(artifactPath)) {
        showMessage(QStringLiteral("warning"), trAppD("Built artifact is missing from the recorded build location; open the build record to inspect its provenance or rebuild."));
        return;
    }
    if (openImagePath(artifactPath)) {
        setCurrentPage(QStringLiteral("overview"));
        showMessage(QStringLiteral("info"), trAppD("Opening built original artifact in the existing read-only FirmwareScope analyzer. Original build bytes are not modified."));
    }
}

QList<AiContextSection> AppController::buildDevelopmentAssistantSections(QString &scopeTitle, QString &error)
{
    DevelopmentAssistantInput input;
    if (!devInspection_.isEmpty())
        input.workspaceInspection = QJsonObject::fromVariantMap(devInspection_);
    input.sourcePath = devSourcePath_;
    input.sourceText = devSourceText_.left(6000);
    input.sourceSha256 = devSourceSha256_;
    input.sourceLanguage = devSourceLanguage_;
    input.sourceModified = devSourceModified_;
    input.sourceReadOnly = devSourceReadOnly_;
    if (!devSelectedBuild_.isEmpty()) {
        if (devSelectedBuild_.contains(QStringLiteral("manifest")) && devSelectedBuild_.value(QStringLiteral("manifest")).canConvert<QVariantMap>())
            input.selectedBuildManifest = jsonObjectFromVariant(devSelectedBuild_.value(QStringLiteral("manifest")));
        else
            input.selectedBuildManifest = QJsonObject::fromVariantMap(devSelectedBuild_);
    }
    if (!devArtifactInspection_.isEmpty())
        input.selectedArtifactInspection = QJsonObject::fromVariantMap(devArtifactInspection_);
    if (!devValidationResult_.isEmpty())
        input.selectedValidationResult = QJsonObject::fromVariantMap(devValidationResult_);
    if (!devComparison_.isEmpty())
        input.comparisonResult = QJsonObject::fromVariantMap(devComparison_);
    if (!devArchCatalog_.isEmpty())
        input.architectureCatalog = QJsonObject::fromVariantMap(devArchCatalog_);
    if (!devSelectedBuildMatrix_.isEmpty())
        input.buildMatrix = QJsonObject::fromVariantMap(devSelectedBuildMatrix_);
    if (!devSelectedValidationMatrix_.isEmpty())
        input.validationMatrix = QJsonObject::fromVariantMap(devSelectedValidationMatrix_);
    return ::fs::buildDevelopmentAssistantSections(input, scopeTitle, error);
}

} // namespace fs
