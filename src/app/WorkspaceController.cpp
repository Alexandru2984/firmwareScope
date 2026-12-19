#include "app/AppController.h"

#include "core/Version.h"
#include "forensics/CaseTemplates.h"
#include "research/CorpusIndex.h"
#include "workspace/DemoWorkspace.h"
#include "workspace/GlobalSearch.h"
#include "workspace/WorkspaceTools.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QTimer>
#include <QWindow>

#include <algorithm>

namespace fs {
namespace {

QString trWs(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

QString chooseWorkspaceDirectory(const QString &title, const QString &initial)
{
    QFileDialog dialog(nullptr, title);
    dialog.setFileMode(QFileDialog::Directory);
    dialog.setOption(QFileDialog::ShowDirsOnly, true);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    if (!initial.isEmpty() && QFileInfo(initial).exists())
        dialog.setDirectory(initial);
    if (QWindow *active = QGuiApplication::focusWindow()) {
        dialog.setWindowModality(Qt::WindowModal);
        (void)dialog.winId();
        if (QWindow *dialogWindow = dialog.windowHandle())
            dialogWindow->setTransientParent(active);
    } else {
        dialog.setWindowModality(Qt::ApplicationModal);
    }
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QString chooseWorkspaceProjectFile(const QString &title, const QString &initial)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    dialog.setFileMode(QFileDialog::ExistingFile);
    dialog.setNameFilter(QStringLiteral("FirmwareScope projects (*.fsproj);;SQLite databases (*.sqlite *.db);;All files (*)"));
    if (!initial.isEmpty() && QFileInfo(initial).exists())
        dialog.setDirectory(initial);
    if (QWindow *active = QGuiApplication::focusWindow()) {
        dialog.setWindowModality(Qt::WindowModal);
        (void)dialog.winId();
        if (QWindow *dialogWindow = dialog.windowHandle())
            dialogWindow->setTransientParent(active);
    } else {
        dialog.setWindowModality(Qt::ApplicationModal);
    }
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QJsonObject variantToObject(const QVariant &v)
{
    if (!v.isValid())
        return {};
    if (v.typeId() == QMetaType::QJsonObject)
        return v.toJsonObject();
    return QJsonObject::fromVariantMap(v.toMap());
}

} // namespace

void AppController::initializeWorkspaceFeatures()
{
    onboardingCompleted_ = settings_.value(QStringLiteral("onboarding/completed"), false).toBool();
    onboardingDismissed_ = settings_.value(QStringLiteral("onboarding/dismissed"), false).toBool();
    pageHistory_.clear();
    pageHistory_.append(currentPage_);
    pageHistoryIndex_ = 0;
    investigationTemplates_.clear();
    for (const InvestigationTemplate &t : builtInInvestigationTemplates()) {
        QVariantMap m = investigationTemplateToJson(t).toVariantMap();
        m.insert(QStringLiteral("checklistCount"), t.checklist.size());
        m.insert(QStringLiteral("fabricatedEvidence"), false);
        investigationTemplates_.append(m);
    }
    refreshLastWorkspaceInfo();
    onboardingInfo_ = QVariantMap{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.onboarding.v1")},
        {QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion)},
        {QStringLiteral("required"), onboardingRequired()},
        {QStringLiteral("newInstallation"), !onboardingCompleted_ && !settings_.contains(QStringLiteral("onboarding/dismissed"))},
        {QStringLiteral("safeOfflineDefaults"), true},
        {QStringLiteral("aiRequired"), false},
        {QStringLiteral("demoAvailable"), true},
        {QStringLiteral("demoLabel"), trWs("Optional safe synthetic demonstration workspace (clearly labelled synthetic; cannot be re-runnable on existing files)")},
        {QStringLiteral("settingsFile"), settings_.fileName()},
        {QStringLiteral("lastWorkspace"), lastWorkspaceInfo_},
    };
    workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                                 {QStringLiteral("message"), trWs("Workspace tools are read-only until you explicitly create a backup or restore into a new directory.")}};
    globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}, {QStringLiteral("message"), trWs("Use global search to query indexed metadata and annotations.")}};
}

void AppController::refreshLastWorkspaceInfo()
{
    QString project = settings_.value(QStringLiteral("workspace/lastProject"), QString()).toString();
    QString corpus = settings_.value(QStringLiteral("workspace/lastCorpus"), QString()).toString();
    QString lab = settings_.value(QStringLiteral("workspace/lastLabWorkspace"), QString()).toString();
    const auto validFile = [](const QString &path) {
        const QFileInfo fi(path);
        return !path.isEmpty() && fi.exists() && fi.isFile() && !fi.isSymLink();
    };
    const auto validDir = [](const QString &path) {
        const QFileInfo fi(path);
        return !path.isEmpty() && fi.exists() && fi.isDir() && !fi.isSymLink();
    };
    lastWorkspaceInfo_ = QVariantMap{{QStringLiteral("projectPath"), project},
                                     {QStringLiteral("projectFileName"), validFile(project) ? QFileInfo(project).fileName() : QString()},
                                     {QStringLiteral("projectAvailable"), validFile(project)},
                                     {QStringLiteral("corpusDir"), corpus},
                                     {QStringLiteral("corpusAvailable"), validDir(corpus)},
                                     {QStringLiteral("labWorkspace"), lab},
                                     {QStringLiteral("labAvailable"), validDir(lab)}};
    onboardingInfo_.insert(QStringLiteral("lastWorkspace"), lastWorkspaceInfo_);
}

void AppController::recordPageVisit(const QString &page)
{
    if (suppressPageHistory_ || page.trimmed().isEmpty())
        return;
    if (pageHistoryIndex_ >= 0 && pageHistoryIndex_ < pageHistory_.size() && pageHistory_.at(pageHistoryIndex_) == page)
        return;
    while (pageHistory_.size() > pageHistoryIndex_ + 1)
        pageHistory_.removeLast();
    if (pageHistory_.isEmpty() || pageHistory_.last() != page) {
        pageHistory_.append(page);
        while (pageHistory_.size() > 64)
            pageHistory_.removeFirst();
        pageHistoryIndex_ = pageHistory_.size() - 1;
        emit navigationHistoryChanged();
    }
}

void AppController::navigateBack()
{
    if (pageHistoryIndex_ <= 0)
        return;
    --pageHistoryIndex_;
    const QString page = pageHistory_.at(pageHistoryIndex_);
    suppressPageHistory_ = true;
    setCurrentPage(page);
    suppressPageHistory_ = false;
    emit navigationHistoryChanged();
}

void AppController::navigateForward()
{
    if (pageHistoryIndex_ < 0 || pageHistoryIndex_ + 1 >= pageHistory_.size())
        return;
    ++pageHistoryIndex_;
    const QString page = pageHistory_.at(pageHistoryIndex_);
    suppressPageHistory_ = true;
    setCurrentPage(page);
    suppressPageHistory_ = false;
    emit navigationHistoryChanged();
}

QVariantMap AppController::workspaceSettingsSnapshot() const
{
    QJsonObject prefs{
        {QStringLiteral("ui/theme"), themeMode_},
        {QStringLiteral("ui/language"), language_},
        {QStringLiteral("hex/bytesPerRow"), bytesPerRow_},
        {QStringLiteral("hex/grouping"), grouping_},
        {QStringLiteral("ui/sidebarWidth"), sidebarWidth_},
        {QStringLiteral("ui/inspectorWidth"), inspectorWidth_},
        {QStringLiteral("ui/dockHeight"), dockHeight_},
        {QStringLiteral("ui/layoutPresets"), variantToObject(settings_.value(QStringLiteral("ui/layoutPresets")))},
        {QStringLiteral("ai/provider"), aiProvider_},
        {QStringLiteral("ai/endpoint"), aiEndpoint_},
        {QStringLiteral("ai/model"), aiModelName_},
        {QStringLiteral("ai/contextBudget"), aiContextBudget_},
        {QStringLiteral("ai/maxTokens"), aiMaxTokens_},
        {QStringLiteral("ai/timeoutMs"), aiTimeoutMs_},
        {QStringLiteral("ai/temperature"), aiTemperature_},
        {QStringLiteral("ai/streaming"), aiStreaming_},
        {QStringLiteral("ai/saveToProject"), aiSaveToProject_},
    };
    return prefs.toVariantMap();
}

// ---------------------------------------------------------------------------
// Unified global search
// ---------------------------------------------------------------------------

void AppController::performGlobalSearch(const QString &query, const QString &scope, int offset)
{
    const bool tooLong = query.trimmed().size() > 200;
    const QString text = query.trimmed().left(200);
    const QString normalizedScope = scope.trimmed().toLower().isEmpty() ? QStringLiteral("all") : scope.trimmed().toLower();
    const int boundedOffset = std::clamp(offset, 0, 300);
    globalSearchQuery_ = text;
    globalSearchScope_ = normalizedScope;
    const int generation = ++globalSearchGeneration_;
    cancelJobsByTag(QStringLiteral("globalsearch"));
    globalSearchResults_.clear();
    if (tooLong) {
        globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")},
                                        {QStringLiteral("message"), trWs("Search text is too long.")},
                                        {QStringLiteral("error"), trWs("Search text exceeds 200 characters.")}};
        emit globalSearchChanged();
        return;
    }
    if (text.isEmpty()) {
        globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                                        {QStringLiteral("query"), text},
                                        {QStringLiteral("scope"), normalizedScope},
                                        {QStringLiteral("message"), trWs("Enter text to search indexed project and corpus metadata.")}};
        emit globalSearchChanged();
        return;
    }
    const QString activeProjectPath = projectPath();
    const QString corpusDir = !investigationCorpusDir_.isEmpty() ? investigationCorpusDir_ : researchCorpusDir_;
    const QPointer<AppController> self(this);
    globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                    {QStringLiteral("query"), text},
                                    {QStringLiteral("scope"), normalizedScope},
                                    {QStringLiteral("offset"), boundedOffset},
                                    {QStringLiteral("message"), trWs("Searching bounded project/corpus metadata…")}};
    emit globalSearchChanged();
    auto result = std::make_shared<QJsonObject>();
    startJob(trWs("Global search: %1").arg(text.left(80)), QStringLiteral("globalsearch"), [result, text, normalizedScope, boundedOffset, activeProjectPath, corpusDir](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(20, trWs("Opening selected project/corpus read-only…"));
                 token.throwIfCancelled();
                 ProjectStore project;
                 QString err;
                 ProjectStore *store = nullptr;
                 if (!activeProjectPath.isEmpty()) {
                     if (project.openReadOnly(activeProjectPath, &err)) {
                         store = &project;
                     } else {
                         result->insert(QStringLiteral("warning"), err);
                     }
                 }
                 token.throwIfCancelled();
                 report(60, trWs("Searching indexed entities, annotations, cases and observations…"));
                 GlobalSearchQuery q;
                 q.text = text;
                 q.scope = normalizedScope;
                 q.limit = 50;
                 q.offset = boundedOffset;
                 QString searchErr;
                 const QJsonObject found = searchWorkspace(store, corpusDir, q, &searchErr);
                 project.close();
                 if (!found.value(QStringLiteral("ok")).toBool()) {
                     result->insert(QStringLiteral("error"), searchErr.isEmpty() ? trWs("Global search failed.") : searchErr);
                     return;
                 }
                 *result = found;
                 QStringList warnings = result->value(QStringLiteral("warnings")).toVariant().toStringList();
                 if (result->contains(QStringLiteral("warning"))) {
                     warnings.prepend(result->value(QStringLiteral("warning")).toString());
                     result->remove(QStringLiteral("warning"));
                     result->insert(QStringLiteral("warnings"), QJsonArray::fromStringList(warnings));
                 }
                 result->insert(QStringLiteral("corpusSearched"), result->value(QStringLiteral("corpusSearched")).toBool() && !corpusDir.isEmpty());
                 report(100, trWs("Search completed.")); }, [this, result, generation, normalizedScope, boundedOffset]() {
                 if (globalSearchGeneration_ != generation)
                     return;
                 const QJsonArray items = result->value(QStringLiteral("results")).toArray();
                 globalSearchResults_ = items.toVariantList();
                 QVariantMap info = result->toVariantMap();
                 info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 info.insert(QStringLiteral("message"), trWs("Found %1 result(s)%2.").arg(items.size()).arg(result->value(QStringLiteral("hasMore")).toBool() ? trWs("; more available") : QString()));
                 globalSearchInfo_ = info;
                 emit globalSearchChanged(); }, [this, generation](const QString &error) {
                 if (globalSearchGeneration_ != generation)
                     return;
                 globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                                 {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trWs("Global search cancelled.") : error},
                                                 {QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? QString() : error}};
                 emit globalSearchChanged(); });
}

void AppController::clearGlobalSearch()
{
    ++globalSearchGeneration_;
    cancelJobsByTag(QStringLiteral("globalsearch"));
    globalSearchQuery_.clear();
    globalSearchScope_ = QStringLiteral("all");
    globalSearchResults_.clear();
    globalSearchInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                                    {QStringLiteral("message"), trWs("Use global search to query indexed metadata and annotations.")}};
    emit globalSearchChanged();
}

void AppController::openGlobalSearchResult(int row)
{
    if (row < 0 || row >= globalSearchResults_.size())
        return;
    const QVariantMap item = globalSearchResults_.at(row).toMap();
    const QString source = item.value(QStringLiteral("source")).toString();
    const QString category = item.value(QStringLiteral("category")).toString();
    const QString imageSha = item.value(QStringLiteral("projectImageSha")).toString();
    const QString caseId = item.value(QStringLiteral("caseId")).toString();
    recordTimeline(QStringLiteral("search"), trWs("Opened global search result"), item.value(QStringLiteral("title")).toString().left(120));
    if (source == QStringLiteral("project")) {
        if (!imageSha.isEmpty()) {
            for (int i = 0; i < imageCount(); ++i) {
                if (ImageDocument *doc = documentForSize(i); doc && doc->sha256_.compare(imageSha, Qt::CaseInsensitive) == 0) {
                    setActiveImageIndex(i);
                    break;
                }
            }
            if (projectOpen() && activeDocument() == nullptr) {
                QString err;
                const auto images = projectStore().images(&err);
                for (const ProjectImage &pi : images) {
                    if (pi.sha256.compare(imageSha, Qt::CaseInsensitive) == 0 && QFileInfo::exists(pi.path)) {
                        openImagePath(pi.path);
                        break;
                    }
                }
            }
        }
        if (category == QStringLiteral("project_entity")) {
            knowledgeQuery_ = globalSearchQuery_;
            refreshKnowledgeSearch();
            setCurrentPage(QStringLiteral("knowledge"));
        } else if (category == QStringLiteral("project_profile") || category == QStringLiteral("project_comparison")) {
            setCurrentPage(QStringLiteral("reports"));
        } else if (category == QStringLiteral("project_saved_search")) {
            setCurrentPage(QStringLiteral("knowledge"));
        } else if (!imageSha.isEmpty()) {
            setCurrentPage(QStringLiteral("explorer"));
        } else {
            setCurrentPage(QStringLiteral("knowledge"));
        }
        return;
    }
    const QString corpusDir = investigationCorpusDir_.isEmpty() ? researchCorpusDir_ : investigationCorpusDir_;
    if (!corpusDir.isEmpty()) {
        if (investigationCorpusDir_ != corpusDir)
            investigationSetCorpus(corpusDir);
        if (!caseId.isEmpty()) {
            investigationOpenCase(caseId);
            setCurrentPage(QStringLiteral("investigation"));
        } else if (category == QStringLiteral("experiment_campaign")) {
            investigationRefresh();
            setCurrentPage(QStringLiteral("investigation"));
        } else {
            investigationRefresh();
            setCurrentPage(QStringLiteral("investigation"));
        }
    }
}

// ---------------------------------------------------------------------------
// Workspace health, backup, verification and restore
// ---------------------------------------------------------------------------

void AppController::workspaceCancel()
{
    ++workspaceGeneration_;
    cancelJobsByTag(QStringLiteral("workspace"));
    workspaceInfo_.insert(QStringLiteral("state"), QStringLiteral("cancelled"));
    workspaceInfo_.insert(QStringLiteral("message"), trWs("Workspace operation cancelled. No source data was changed."));
    emit workspaceChanged();
}

void AppController::workspaceInspectHealth(bool verifyDigests)
{
    const QString proj = projectPath();
    const QString corpus = !investigationCorpusDir_.isEmpty() ? investigationCorpusDir_ : researchCorpusDir_;
    if (proj.isEmpty() && corpus.isEmpty()) {
        workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")},
                                     {QStringLiteral("operation"), QStringLiteral("health")},
                                     {QStringLiteral("message"), trWs("Open a project or select a corpus before health inspection.")},
                                     {QStringLiteral("error"), trWs("No project or corpus is selected.")}};
        emit workspaceChanged();
        return;
    }
    const int generation = ++workspaceGeneration_;
    cancelJobsByTag(QStringLiteral("workspace"));
    workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                 {QStringLiteral("operation"), QStringLiteral("health")},
                                 {QStringLiteral("message"), verifyDigests ? trWs("Inspecting workspace integrity and verifying image digests read-only…") : trWs("Inspecting workspace integrity read-only…")}};
    emit workspaceChanged();
    auto result = std::make_shared<QJsonObject>();
    startJob(trWs("Workspace health inspection"), QStringLiteral("workspace"), [result, proj, corpus, verifyDigests](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 token.throwIfCancelled();
                 report(20, trWs("Running read-only SQLite and reference checks…"));
                 QString err;
                 const QJsonObject reportObj = inspectWorkspaceHealth(proj, corpus, verifyDigests, &err);
                 token.throwIfCancelled();
                 *result = reportObj;
                 if (!reportObj.value(QStringLiteral("ok")).toBool())
                     result->insert(QStringLiteral("error"), err); }, [this, result, generation]() {
                 if (workspaceGeneration_ != generation)
                     return;
                 QVariantMap info = result->toVariantMap();
                 const bool healthy = result->value(QStringLiteral("healthy")).toBool();
                 info.insert(QStringLiteral("state"), result->value(QStringLiteral("ok")).toBool() ? QStringLiteral("done") : QStringLiteral("failed"));
                 info.insert(QStringLiteral("operation"), QStringLiteral("health"));
                 info.insert(QStringLiteral("message"), healthy ? trWs("Workspace health inspection completed: no structural issues detected.")
                                                               : trWs("Workspace health inspection completed with findings; review warnings/errors. No data was modified or discarded."));
                 workspaceInfo_ = info;
                 emit workspaceChanged();
                 showMessage(healthy ? QStringLiteral("info") : QStringLiteral("warning"), workspaceInfo_.value(QStringLiteral("message")).toString()); }, [this, generation](const QString &error) {
                 if (workspaceGeneration_ != generation)
                     return;
                 workspaceInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                              {QStringLiteral("operation"), QStringLiteral("health")},
                                              {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trWs("Workspace health inspection cancelled.") : error},
                                              {QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? QString() : error}};
                 emit workspaceChanged(); });
}

void AppController::workspaceBackupToPath(const QString &outputDir, bool includeCorpus, bool includeSettings)
{
    if (outputDir.trimmed().isEmpty()) {
        workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("operation"), QStringLiteral("backup")}, {QStringLiteral("message"), trWs("Backup destination is empty.")}};
        emit workspaceChanged();
        return;
    }
    const QString proj = projectPath();
    const QString corpus = includeCorpus ? (!investigationCorpusDir_.isEmpty() ? investigationCorpusDir_ : researchCorpusDir_) : QString();
    if (proj.isEmpty() && corpus.isEmpty()) {
        workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")},
                                     {QStringLiteral("operation"), QStringLiteral("backup")},
                                     {QStringLiteral("message"), trWs("Open a project or select a corpus before creating a workspace backup.")},
                                     {QStringLiteral("error"), trWs("No project or corpus is available to back up.")}};
        emit workspaceChanged();
        return;
    }
    const QJsonObject settingsSnapshot = includeSettings ? variantToObject(workspaceSettingsSnapshot()) : QJsonObject{};
    const int generation = ++workspaceGeneration_;
    cancelJobsByTag(QStringLiteral("workspace"));
    workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                 {QStringLiteral("operation"), QStringLiteral("backup")},
                                 {QStringLiteral("message"), trWs("Creating consistent metadata-only snapshots and backup manifest…")}};
    emit workspaceChanged();
    auto result = std::make_shared<QJsonObject>();
    startJob(trWs("Create workspace backup"), QStringLiteral("workspace"), [result, outputDir, proj, corpus, settingsSnapshot](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 token.throwIfCancelled();
                 report(20, trWs("Snapshotting databases read-only and computing SHA-256 digests…"));
                 WorkspaceBackupOptions opts;
                 opts.projectPath = proj;
                 opts.corpusDir = corpus;
                 opts.settings = settingsSnapshot;
                 opts.note = QStringLiteral("Metadata-only workspace backup created by FirmwareScope; firmware images remain external.");
                 QString err;
                 const QJsonObject created = createWorkspaceBackup(outputDir, opts, &err);
                 token.throwIfCancelled();
                 *result = created;
                 if (!created.value(QStringLiteral("ok")).toBool())
                     result->insert(QStringLiteral("error"), err); }, [this, result, generation]() {
                 if (workspaceGeneration_ != generation)
                     return;
                 const bool backupOk = result->value(QStringLiteral("ok")).toBool();
                 QVariantMap info = result->toVariantMap();
                 info.insert(QStringLiteral("state"), backupOk ? QStringLiteral("done") : QStringLiteral("failed"));
                 info.insert(QStringLiteral("operation"), QStringLiteral("backup"));
                 info.insert(QStringLiteral("message"), backupOk
                     ? trWs("Metadata-only workspace backup created at %1. Firmware payloads were not copied.").arg(result->value(QStringLiteral("backupDir")).toString())
                     : trWs("Workspace backup failed: %1").arg(result->value(QStringLiteral("error")).toString()));
                 workspaceInfo_ = info;
                 emit workspaceChanged();
                 showMessage(QStringLiteral("info"), workspaceInfo_.value(QStringLiteral("message")).toString()); }, [this, generation](const QString &error) {
                 if (workspaceGeneration_ != generation)
                     return;
                 workspaceInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                              {QStringLiteral("operation"), QStringLiteral("backup")},
                                              {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trWs("Workspace backup cancelled.") : error},
                                              {QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? QString() : error}};
                 emit workspaceChanged();
                 showMessage(QStringLiteral("error"), trWs("Workspace backup failed: %1").arg(error)); });
}

void AppController::workspaceVerifyBackup(const QString &backupDir)
{
    if (backupDir.trimmed().isEmpty()) {
        workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("operation"), QStringLiteral("verify")}, {QStringLiteral("message"), trWs("Select a workspace backup directory to verify.")}};
        emit workspaceChanged();
        return;
    }
    const int generation = ++workspaceGeneration_;
    cancelJobsByTag(QStringLiteral("workspace"));
    workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                 {QStringLiteral("operation"), QStringLiteral("verify")},
                                 {QStringLiteral("message"), trWs("Verifying backup manifest, digests and SQLite integrity read-only…")}};
    emit workspaceChanged();
    auto result = std::make_shared<QJsonObject>();
    startJob(trWs("Verify workspace backup"), QStringLiteral("workspace"), [result, backupDir](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 token.throwIfCancelled();
                 report(20, trWs("Checking manifest structure and component hashes…"));
                 QString err;
                 const QJsonObject verified = verifyWorkspaceBackup(backupDir, &err);
                 token.throwIfCancelled();
                 *result = verified;
                 if (!verified.value(QStringLiteral("ok")).toBool())
                     result->insert(QStringLiteral("error"), err); }, [this, result, generation]() {
                 if (workspaceGeneration_ != generation)
                     return;
                 QVariantMap info = result->toVariantMap();
                 info.insert(QStringLiteral("state"), result->value(QStringLiteral("ok")).toBool() && result->value(QStringLiteral("valid")).toBool() ? QStringLiteral("done") : QStringLiteral("failed"));
                 info.insert(QStringLiteral("operation"), QStringLiteral("verify"));
                 info.insert(QStringLiteral("message"), result->value(QStringLiteral("valid")).toBool() ? trWs("Backup manifest and component database integrity verified.") : trWs("Backup verification reported problems; no files were modified."));
                 workspaceInfo_ = info;
                 emit workspaceChanged();
                 showMessage(result->value(QStringLiteral("valid")).toBool() ? QStringLiteral("info") : QStringLiteral("error"), workspaceInfo_.value(QStringLiteral("message")).toString()); }, [this, generation](const QString &error) {
                 if (workspaceGeneration_ != generation)
                     return;
                 workspaceInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                              {QStringLiteral("operation"), QStringLiteral("verify")},
                                              {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trWs("Backup verification cancelled.") : error},
                                              {QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? QString() : error}};
                 emit workspaceChanged(); });
}

void AppController::workspaceRestoreBackup(const QString &backupDir, const QString &targetDir)
{
    if (backupDir.trimmed().isEmpty() || targetDir.trimmed().isEmpty()) {
        workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("operation"), QStringLiteral("restore")}, {QStringLiteral("message"), trWs("Select both a backup directory and a new restore destination.")}};
        emit workspaceChanged();
        return;
    }
    const int generation = ++workspaceGeneration_;
    cancelJobsByTag(QStringLiteral("workspace"));
    workspaceInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                 {QStringLiteral("operation"), QStringLiteral("restore")},
                                 {QStringLiteral("message"), trWs("Verifying backup and restoring into a new destination directory (backup is never modified)…")}};
    emit workspaceChanged();
    auto result = std::make_shared<QJsonObject>();
    startJob(trWs("Restore workspace backup"), QStringLiteral("workspace"), [result, backupDir, targetDir](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 token.throwIfCancelled();
                 report(15, trWs("Verifying backup before restore…"));
                 QString err;
                 const QJsonObject restored = restoreWorkspaceBackup(backupDir, targetDir, &err);
                 token.throwIfCancelled();
                 *result = restored;
                 if (!restored.value(QStringLiteral("ok")).toBool())
                     result->insert(QStringLiteral("error"), err); }, [this, result, generation]() {
                 if (workspaceGeneration_ != generation)
                     return;
                 const bool restoreOk = result->value(QStringLiteral("ok")).toBool();
                 QVariantMap info = result->toVariantMap();
                 info.insert(QStringLiteral("state"), restoreOk ? QStringLiteral("done") : QStringLiteral("failed"));
                 info.insert(QStringLiteral("operation"), QStringLiteral("restore"));
                 info.insert(QStringLiteral("message"), restoreOk
                     ? trWs("Backup verified and restored into new workspace %1. The original backup was not modified; firmware images remain external and may need relinking.").arg(result->value(QStringLiteral("targetDir")).toString())
                     : trWs("Workspace restore failed: %1").arg(result->value(QStringLiteral("error")).toString()));
                 workspaceInfo_ = info;
                 emit workspaceChanged();
                 showMessage(QStringLiteral("info"), workspaceInfo_.value(QStringLiteral("message")).toString()); }, [this, generation](const QString &error) {
                 if (workspaceGeneration_ != generation)
                     return;
                 workspaceInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                              {QStringLiteral("operation"), QStringLiteral("restore")},
                                              {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trWs("Workspace restore cancelled.") : error},
                                              {QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? QString() : error}};
                 emit workspaceChanged();
                 showMessage(QStringLiteral("error"), trWs("Workspace restore failed: %1").arg(error)); });
}

void AppController::workspaceBackupDialog()
{
    const QString parent = chooseWorkspaceDirectory(trWs("Select parent directory for metadata-only workspace backup"), QDir::homePath());
    if (parent.isEmpty())
        return;
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    workspaceBackupToPath(QDir(parent).filePath(QStringLiteral("FirmwareScope-workspace-backup-") + stamp), true, true);
}

void AppController::workspaceVerifyBackupDialog()
{
    const QString dir = chooseWorkspaceDirectory(trWs("Select workspace backup directory to verify"), QDir::homePath());
    if (dir.isEmpty())
        return;
    workspaceVerifyBackup(dir);
}

void AppController::workspaceRestoreBackupDialog()
{
    const QString backupDir = chooseWorkspaceDirectory(trWs("Select workspace backup directory to restore"), QDir::homePath());
    if (backupDir.isEmpty())
        return;
    const QString parent = chooseWorkspaceDirectory(trWs("Select parent directory for restored workspace"), QDir::homePath());
    if (parent.isEmpty())
        return;
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    workspaceRestoreBackup(backupDir, QDir(parent).filePath(QStringLiteral("FirmwareScope-restored-workspace-") + stamp));
}

// ---------------------------------------------------------------------------
// Investigation templates and first-run synthetic demo
// ---------------------------------------------------------------------------

bool AppController::investigationCreateCaseWithTemplate(const QString &id, const QString &title, const QString &description,
                                                        const QString &status, const QStringList &firmwareShas, const QStringList &notes,
                                                        const QString &templateId)
{
    const auto tpl = investigationTemplateById(templateId);
    if (!tpl) {
        showMessage(QStringLiteral("error"), trWs("Unknown investigation template '%1'.").arg(templateId.left(80)));
        return false;
    }
    CorpusIndex corpus;
    QString err;
    if (investigationCorpusDir_.trimmed().isEmpty() || !corpus.open(investigationCorpusDir_, &err)) {
        if (err.isEmpty())
            err = trWs("No investigation corpus directory is selected.");
        investigationInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("message"), err}, {QStringLiteral("error"), err}};
        emit investigationChanged();
        return false;
    }
    InvestigationCaseRecord c;
    c.id = id.trimmed();
    c.title = title.trimmed();
    c.description = description.left(16384);
    c.status = status.trimmed().isEmpty() ? QStringLiteral("open") : status.trimmed();
    c.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonObject meta;
    if (!firmwareShas.isEmpty())
        meta.insert(QStringLiteral("firmwareSha256List"), QJsonArray::fromStringList(firmwareShas));
    if (!notes.isEmpty())
        meta.insert(QStringLiteral("notes"), QJsonArray::fromStringList(notes));
    c.metadata = meta;
    if (!applyInvestigationTemplateToCase(*tpl, c, &err)) {
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    if (!corpus.addInvestigationCase(c, &err)) {
        investigationInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("message"), err}, {QStringLiteral("error"), err}};
        emit investigationChanged();
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    investigationInfo_.insert(QStringLiteral("message"), trWs("Created investigation case %1 from template %2 (guidance only; no findings fabricated).").arg(c.id, tpl->id));
    emit investigationChanged();
    investigationRefresh();
    investigationOpenCase(c.id);
    return true;
}

QVariantMap AppController::onboardingCreateDemoAtPath(const QString &path)
{
    if (path.trimmed().isEmpty()) {
        onboardingInfo_.insert(QStringLiteral("error"), trWs("Demo workspace path is empty."));
        emit onboardingChanged();
        return QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trWs("Demo workspace path is empty.")}};
    }
    QString err;
    const QJsonObject created = createSyntheticDemoWorkspace(path, &err);
    if (!created.value(QStringLiteral("ok")).toBool()) {
        onboardingInfo_.insert(QStringLiteral("error"), err);
        onboardingInfo_.insert(QStringLiteral("demoWorkspace"), QVariantMap{});
        emit onboardingChanged();
        showMessage(QStringLiteral("error"), trWs("Cannot create synthetic demo workspace: %1").arg(err));
        return created.toVariantMap();
    }
    const QString projectPath = created.value(QStringLiteral("projectPath")).toString();
    const QString corpusDir = created.value(QStringLiteral("corpusDir")).toString();
    const QString firmwarePath = created.value(QStringLiteral("firmwarePath")).toString();
    const bool opened = openProjectAtPath(projectPath);
    if (!corpusDir.isEmpty()) {
        researchOpenCorpusAtPath(corpusDir);
        investigationSetCorpus(corpusDir);
    }
    if (!firmwarePath.isEmpty())
        openImagePath(firmwarePath);
    if (opened) {
        completeOnboarding();
        setCurrentPage(QStringLiteral("overview"));
    }
    QVariantMap demo = created.toVariantMap();
    demo.insert(QStringLiteral("opened"), opened);
    onboardingInfo_.insert(QStringLiteral("demoWorkspace"), demo);
    onboardingInfo_.insert(QStringLiteral("error"), opened ? QString() : trWs("Synthetic demo was created, but the demo project could not be opened."));
    onboardingInfo_.insert(QStringLiteral("message"), trWs("Created clearly labelled synthetic demo workspace at %1. No vendor firmware or real hardware data is included.").arg(QDir(path).absolutePath()));
    emit onboardingChanged();
    showMessage(opened ? QStringLiteral("info") : QStringLiteral("warning"), onboardingInfo_.value(QStringLiteral("message")).toString());
    return demo;
}

void AppController::onboardingCreateDemoDialog()
{
    const QString parent = chooseWorkspaceDirectory(trWs("Select parent directory for synthetic demo workspace"), QDir::homePath());
    if (parent.isEmpty())
        return;
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    onboardingCreateDemoAtPath(QDir(parent).filePath(QStringLiteral("FirmwareScope-synthetic-demo-") + stamp));
}

void AppController::onboardingOpenExistingProjectDialog()
{
    const QString path = chooseWorkspaceProjectFile(trWs("Open an existing FirmwareScope project"), QString());
    if (path.isEmpty())
        return;
    if (openProjectAtPath(path))
        completeOnboarding();
}

void AppController::completeOnboarding()
{
    onboardingCompleted_ = true;
    onboardingDismissed_ = false;
    saveSetting(QStringLiteral("onboarding/completed"), true);
    saveSetting(QStringLiteral("onboarding/dismissed"), false);
    settings_.sync();
    onboardingInfo_.insert(QStringLiteral("required"), false);
    emit onboardingChanged();
}

void AppController::dismissOnboarding()
{
    onboardingDismissed_ = true;
    saveSetting(QStringLiteral("onboarding/dismissed"), true);
    settings_.sync();
    emit onboardingChanged();
}

void AppController::resetOnboarding()
{
    onboardingCompleted_ = false;
    onboardingDismissed_ = false;
    saveSetting(QStringLiteral("onboarding/completed"), false);
    saveSetting(QStringLiteral("onboarding/dismissed"), false);
    settings_.sync();
    onboardingInfo_.insert(QStringLiteral("required"), true);
    emit onboardingChanged();
}

bool AppController::reopenLastWorkspace()
{
    refreshLastWorkspaceInfo();
    bool any = false;
    const QString proj = lastWorkspaceInfo_.value(QStringLiteral("projectPath")).toString();
    if (lastWorkspaceInfo_.value(QStringLiteral("projectAvailable")).toBool()) {
        if (openProjectAtPath(proj))
            any = true;
        else
            showMessage(QStringLiteral("warning"), trWs("The last project could not be reopened: %1").arg(proj));
    }
    const QString corpus = lastWorkspaceInfo_.value(QStringLiteral("corpusDir")).toString();
    if (lastWorkspaceInfo_.value(QStringLiteral("corpusAvailable")).toBool()) {
        if (researchOpenCorpusAtPath(corpus)) {
            investigationSetCorpus(corpus);
            any = true;
        } else {
            showMessage(QStringLiteral("warning"), trWs("The last corpus could not be reopened: %1").arg(corpus));
        }
    }
    const QString lab = lastWorkspaceInfo_.value(QStringLiteral("labWorkspace")).toString();
    if (lastWorkspaceInfo_.value(QStringLiteral("labAvailable")).toBool()) {
        labSetWorkspace(lab);
        any = true;
    }
    if (any)
        completeOnboarding();
    else
        showMessage(QStringLiteral("info"), trWs("No available last workspace path was found."));
    return any;
}

} // namespace fs
