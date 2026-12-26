#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "knowledge/Knowledge.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <cstring>

namespace fs {

bool AppController::projectOpen() const
{
    const ProjectSession *s = activeProjectSession();
    return s && s->store && s->store->isOpen();
}

QString AppController::projectPath() const
{
    const ProjectSession *s = activeProjectSession();
    return s && s->store ? s->store->path() : QString();
}

ProjectSession *AppController::activeProjectSession() const
{
    if (activeProjectSession_ < 0 || activeProjectSession_ >= static_cast<int>(projectSessions_.size()))
        return nullptr;
    return projectSessions_[static_cast<size_t>(activeProjectSession_)].get();
}

ProjectSession *AppController::projectSessionById(int sessionId) const
{
    if (sessionId <= 0)
        return nullptr;
    for (const auto &session : projectSessions_) {
        if (session && session->id == sessionId)
            return session.get();
    }
    return nullptr;
}

ProjectStore &AppController::projectStore()
{
    ProjectSession *s = activeProjectSession();
    if (s && s->store)
        return *s->store;
    return fallbackProject_;
}

const ProjectStore &AppController::projectStore() const
{
    const ProjectSession *s = activeProjectSession();
    if (s && s->store)
        return *s->store;
    return fallbackProject_;
}

ProjectStore *AppController::storeForDocument(const ImageDocument *doc) const
{
    if (!doc || doc->projectSessionId <= 0 || doc->projectImageId <= 0)
        return nullptr;
    auto *self = const_cast<AppController *>(this);
    ProjectSession *s = self->projectSessionById(doc->projectSessionId);
    if (!s || !s->store || !s->store->isOpen())
        return nullptr;
    return s->store.get();
}

void AppController::refreshProjectTabs()
{
    QVariantList tabs;
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        const ProjectSession *s = projectSessions_[i].get();
        if (!s || !s->store)
            continue;
        int docCount = 0;
        for (const ImageDocument *doc : documents_) {
            if (doc && !doc->closed && doc->projectSessionId == s->id)
                ++docCount;
        }
        QVariantMap m;
        m.insert(QStringLiteral("index"), static_cast<int>(i));
        m.insert(QStringLiteral("id"), s->id);
        m.insert(QStringLiteral("name"), QFileInfo(s->store->path()).fileName());
        m.insert(QStringLiteral("path"), s->store->path());
        m.insert(QStringLiteral("active"), static_cast<int>(i) == activeProjectSession_);
        m.insert(QStringLiteral("open"), s->store->isOpen());
        m.insert(QStringLiteral("imageCount"), static_cast<int>(s->store->images().size()));
        m.insert(QStringLiteral("documentCount"), docCount);
        m.insert(QStringLiteral("status"), s->statusText);
        tabs.append(m);
    }
    projectTabs_ = tabs;
    emit projectTabsChanged();
}

void AppController::bindUnownedDocumentsToActiveProject()
{
    ProjectSession *session = activeProjectSession();
    if (!session || !session->store || !session->store->isOpen())
        return;
    const QVector<ProjectImage> images = session->store->images();
    for (ImageDocument *doc : documents_) {
        if (!doc || doc->closed || doc->projectSessionId != 0)
            continue;
        for (const ProjectImage &pi : images) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectSessionId = session->id;
                doc->projectImageId = pi.id;
                break;
            }
        }
        if (doc->projectSessionId == session->id)
            refreshDocMarks(doc);
    }
}

bool AppController::activateProjectSession(int index)
{
    if (index < 0 || index >= static_cast<int>(projectSessions_.size()))
        return false;
    ProjectSession *previous = activeProjectSession();
    if (previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    const bool changed = activeProjectSession_ != index;
    activeProjectSession_ = index;
    ProjectSession *session = activeProjectSession();
    if (!session)
        return false;
    projectStatusText_ = session->statusText;
    int target = -1;
    if (session->activeDocumentIndex >= 0 && session->activeDocumentIndex < static_cast<int>(documents_.size())) {
        ImageDocument *candidate = documents_[static_cast<size_t>(session->activeDocumentIndex)];
        if (candidate && !candidate->closed && candidate->projectSessionId == session->id)
            target = session->activeDocumentIndex;
    }
    if (target < 0) {
        for (int i = 0; i < static_cast<int>(documents_.size()); ++i) {
            ImageDocument *candidate = documents_[static_cast<size_t>(i)];
            if (candidate && !candidate->closed && candidate->projectSessionId == session->id) {
                target = i;
                break;
            }
        }
    }
    if (changed) {
        emit projectStatusChanged();
        if (target >= 0 && target != activeIndex_ && !aiBusy_)
            activateDocument(target, true);
        else if (target < 0 && activeDocument() && activeDocument()->projectSessionId != 0 &&
                 activeDocument()->projectSessionId != session->id && !aiBusy_)
            activateDocument(-1, true);
        refreshProjectModels();
        updateInspector();
    }
    emit projectTabsChanged();
    return true;
}

bool AppController::selectProjectTab(int index)
{
    return activateProjectSession(index);
}

bool AppController::closeProjectTab(int index)
{
    if (index < 0 || index >= static_cast<int>(projectSessions_.size()))
        return false;
    ProjectSession *closing = projectSessions_[static_cast<size_t>(index)].get();
    if (!closing)
        return false;
    const int closingId = closing->id;
    for (ImageDocument *doc : documents_) {
        if (doc && doc->projectSessionId == closingId) {
            doc->projectSessionId = 0;
            doc->projectImageId = 0;
            doc->chatHistory_.clear();
            refreshDocMarks(doc);
        }
    }
    if (closing->store)
        closing->store->close();
    projectSessions_.erase(projectSessions_.begin() + index);
    if (activeProjectSession_ > index)
        --activeProjectSession_;
    else if (activeProjectSession_ == index)
        activeProjectSession_ = std::min(index, static_cast<int>(projectSessions_.size()) - 1);
    if (activeProjectSession_ < 0) {
        projectStatusText_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        refreshProjectModels();
        restoreChatForActiveDocument();
        updateInspector();
        refreshProjectTabs();
        return true;
    }
    ProjectSession *now = activeProjectSession();
    projectStatusText_ = now ? now->statusText : QString();
    refreshProjectModels();
    restoreChatForActiveDocument();
    updateInspector();
    refreshProjectTabs();
    emit projectStatusChanged();
    return true;
}

void AppController::setProjectStatus(const QString &text)
{
    projectStatusText_ = text;
    if (ProjectSession *s = activeProjectSession())
        s->statusText = text;
    emit projectStatusChanged();
    setStatusText(text);
}

void AppController::refreshProjectModels()
{
    cachedProjectImages_.clear();
    if (!projectStore().isOpen()) {
        projectImagesModel_->clear();
        projectBookmarksModel_->clear();
        projectNotesModel_->clear();
        projectGuidModel_->clear();
        projectSearchesModel_->clear();
        exportHistoryModel_->clear();
        knowledgeModel_->clear();
        knowledgeSummary_.clear();
        knowledgeStatus_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        emit knowledgeChanged();
        projectInfo_.clear();
        projectInfo_.insert(QStringLiteral("open"), false);
        refreshProjectTabs();
        emit projectChanged();
        return;
    }
    QString err;
    cachedProjectImages_ = projectStore().images(&err);
    QList<QVariantMap> imageRows;
    QHash<qint64, QString> labelsById;
    QHash<QString, QString> labelsBySha;
    int idx = 0;
    for (const ProjectImage &pi : cachedProjectImages_) {
        labelsById.insert(pi.id, pi.label.isEmpty() ? QFileInfo(pi.path).fileName() : pi.label);
        labelsBySha.insert(pi.sha256, labelsById.value(pi.id));
        imageRows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("id"), pi.id},
            {QStringLiteral("label"), labelsById.value(pi.id)},
            {QStringLiteral("path"), pi.path},
            {QStringLiteral("sha256"), pi.sha256},
            {QStringLiteral("size"), static_cast<double>(pi.size)},
            {QStringLiteral("status"), pi.status},
            {QStringLiteral("shortSha"), pi.sha256.left(16)},
            {QStringLiteral("linked"), false},
        });
    }
    projectImagesModel_->setRecords(imageRows);
    QList<QVariantMap> bookmarkRows, noteRows;
    idx = 0;
    for (const ProjectImage &pi : cachedProjectImages_) {
        const auto bookmarks = projectStore().bookmarks(pi.id, &err);
        for (const ProjectBookmark &b : bookmarks)
            bookmarkRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), b.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), b.nodeKey}, {QStringLiteral("label"), b.label}});
        const auto notes = projectStore().notes(pi.id, &err);
        for (const ProjectNote &n : notes)
            noteRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), n.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), n.nodeKey}, {QStringLiteral("text"), n.text}});
    }
    projectBookmarksModel_->setRecords(bookmarkRows);
    projectNotesModel_->setRecords(noteRows);
    QList<QVariantMap> guidRows;
    idx = 0;
    for (const ProjectGuidLabel &g : projectStore().guidLabels(&err))
        guidRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), g.id}, {QStringLiteral("guid"), g.guid}, {QStringLiteral("label"), g.label}, {QStringLiteral("source"), g.source}});
    projectGuidModel_->setRecords(guidRows);
    QList<QVariantMap> searchRows;
    idx = 0;
    for (const ProjectSavedSearch &s : projectStore().savedSearches(&err))
        searchRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), s.id}, {QStringLiteral("name"), s.name}, {QStringLiteral("query"), s.query}, {QStringLiteral("mode"), s.mode}});
    projectSearchesModel_->setRecords(searchRows);
    QList<QVariantMap> exportRows;
    idx = 0;
    for (const ProjectExportRecord &e : projectStore().exportHistory(&err))
        exportRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), e.id}, {QStringLiteral("imageSha"), e.imageSha}, {QStringLiteral("format"), e.format}, {QStringLiteral("path"), e.path}, {QStringLiteral("exportedAt"), e.exportedAt}});
    exportHistoryModel_->setRecords(exportRows);
    refreshProjectTabs();
    refreshProjectInfo();
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
    emit projectChanged();
}

void AppController::refreshProjectInfo()
{
    projectInfo_.clear();
    projectInfo_.insert(QStringLiteral("open"), projectStore().isOpen());
    projectInfo_.insert(QStringLiteral("path"), projectStore().path());
    projectInfo_.insert(QStringLiteral("imageCount"), projectImagesModel_->count());
    projectInfo_.insert(QStringLiteral("bookmarkCount"), projectBookmarksModel_->count());
    projectInfo_.insert(QStringLiteral("noteCount"), projectNotesModel_->count());
    projectInfo_.insert(QStringLiteral("guidLabelCount"), projectGuidModel_->count());
    projectInfo_.insert(QStringLiteral("savedSearchCount"), projectSearchesModel_->count());
    projectInfo_.insert(QStringLiteral("schemaVersion"), projectStore().isOpen() ? projectStore().schemaVersion() : 0);
    projectInfo_.insert(QStringLiteral("status"), projectStatusText_);
}

void AppController::refreshKnowledgeSearch()
{
    knowledgeStatus_.clear();
    knowledgeTotal_ = 0;
    knowledgeSummary_.clear();
    if (!knowledgeModel_)
        return;
    if (!projectStore().isOpen()) {
        knowledgeModel_->clear();
        knowledgeSummary_.insert(QStringLiteral("total"), 0);
        knowledgeSummary_.insert(QStringLiteral("counts"), QVariantMap{});
        knowledgeSummary_.insert(QStringLiteral("offset"), 0);
        knowledgeSummary_.insert(QStringLiteral("hasMore"), false);
        knowledgeStatus_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        emit knowledgeChanged();
        return;
    }
    if (!projectSupportsKnowledge(projectStore())) {
        knowledgeModel_->clear();
        knowledgeStatus_ = trApp("The open project schema does not support the knowledge layer.");
        emit knowledgeChanged();
        return;
    }
    ProjectKnowledgeQuery q;
    q.text = knowledgeQuery_.trimmed();
    q.kind = knowledgeKind_.trimmed();
    q.limit = 100;
    q.offset = knowledgeOffset_;
    QString err;
    const ProjectKnowledgePage page = projectStore().searchKnowledge(q, &err);
    if (!err.isEmpty()) {
        knowledgeModel_->clear();
        knowledgeStatus_ = trApp("Knowledge search failed: %1").arg(err);
        knowledgeSummary_.insert(QStringLiteral("total"), 0);
        emit knowledgeChanged();
        return;
    }
    if (page.total > 0 && page.offset >= page.total && page.offset > 0) {
        knowledgeOffset_ = static_cast<int>(((page.total - 1) / page.limit) * page.limit);
        refreshKnowledgeSearch();
        return;
    }
    knowledgeTotal_ = static_cast<int>(page.total);
    QList<QVariantMap> rows;
    int idx = 0;
    for (const ProjectKnowledgeEntity &e : page.items) {
        const QJsonObject payload = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
        const QString navTarget = payload.value(QStringLiteral("navTarget")).toString();
        QString preview = e.searchText;
        if (preview.isEmpty())
            preview = e.name;
        preview.replace(QLatin1Char('\n'), QLatin1Char(' '));
        rows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("id"), e.id},
            {QStringLiteral("imageSha"), e.imageSha},
            {QStringLiteral("shortSha"), e.imageSha.left(16)},
            {QStringLiteral("kind"), e.kind},
            {QStringLiteral("name"), e.name},
            {QStringLiteral("stableKey"), e.stableKey},
            {QStringLiteral("navTarget"), navTarget},
            {QStringLiteral("preview"), preview.left(320)},
            {QStringLiteral("createdAt"), e.createdAt},
        });
    }
    knowledgeModel_->setRecords(rows);
    const QHash<QString, qint64> counts = projectStore().knowledgeCounts(QString(), &err);
    QVariantMap countMap;
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        countMap.insert(it.key(), static_cast<double>(it.value()));
    knowledgeSummary_.insert(QStringLiteral("total"), static_cast<double>(page.total));
    knowledgeSummary_.insert(QStringLiteral("pageCount"), page.items.size());
    knowledgeSummary_.insert(QStringLiteral("offset"), page.offset);
    knowledgeSummary_.insert(QStringLiteral("hasMore"), page.hasMore);
    knowledgeSummary_.insert(QStringLiteral("counts"), countMap);
    knowledgeSummary_.insert(QStringLiteral("kind"), knowledgeKind_);
    knowledgeSummary_.insert(QStringLiteral("query"), knowledgeQuery_);
    knowledgeSummary_.insert(QStringLiteral("schemaVersion"), projectStore().schemaVersion());
    if (page.items.isEmpty())
        knowledgeStatus_ = knowledgeQuery_.trimmed().isEmpty() && (knowledgeKind_.isEmpty() || knowledgeKind_ == QStringLiteral("all"))
                               ? trApp("No knowledge entities indexed yet. Use “Index active image” to build the searchable knowledge layer.")
                               : trApp("No knowledge entities match the current filters.");
    else
        knowledgeStatus_ = trApp("Showing %1-%2 of %3 knowledge entities%4")
                               .arg(page.offset + 1)
                               .arg(page.offset + page.items.size())
                               .arg(page.total)
                               .arg(page.hasMore ? trApp(" (more pages available)") : QString());
    emit knowledgeChanged();
}

void AppController::setKnowledgeQuery(const QString &text)
{
    const QString bounded = text.left(256);
    if (knowledgeQuery_ == bounded)
        return;
    knowledgeQuery_ = bounded;
    emit knowledgeChanged();
}

void AppController::setKnowledgeKind(const QString &kind)
{
    const QString bounded = kind.trimmed().left(64);
    if (knowledgeKind_ == bounded)
        return;
    knowledgeKind_ = bounded;
    emit knowledgeChanged();
}

void AppController::searchKnowledge()
{
    const QString q = knowledgeQuery_.trimmed();
    if (!q.isEmpty()) {
        for (int i = 0; i < knowledgeHistory_.size(); ++i) {
            if (knowledgeHistory_[i].toString().compare(q, Qt::CaseInsensitive) == 0) {
                knowledgeHistory_.removeAt(i);
                break;
            }
        }
        knowledgeHistory_.prepend(q.left(256));
        while (knowledgeHistory_.size() > 12)
            knowledgeHistory_.removeLast();
    }
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
}

bool AppController::saveKnowledgeSearch(const QString &name)
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before saving knowledge searches."));
        return false;
    }
    const QString query = knowledgeQuery_.trimmed();
    if (query.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Enter a knowledge search query before saving it."));
        return false;
    }
    const QString label = name.trimmed().isEmpty() ? trApp("Knowledge: %1").arg(query.left(40)) : name.trimmed().left(80);
    QString err;
    if (!projectStore().addSavedSearch(label, query, QStringLiteral("knowledge"), &err)) {
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    refreshProjectModels();
    recordTimeline(QStringLiteral("search"), trApp("Saved knowledge search %1").arg(label), query);
    showMessage(QStringLiteral("info"), trApp("Saved knowledge search query to the project."));
    return true;
}

void AppController::applySavedSearch(int row)
{
    if (!projectSearchesModel_ || row < 0 || row >= projectSearchesModel_->count())
        return;
    const QVariantMap rec = projectSearchesModel_->recordAt(row);
    const QString query = rec.value(QStringLiteral("query")).toString();
    const QString mode = rec.value(QStringLiteral("mode")).toString();
    if (mode == QStringLiteral("knowledge") || mode == QStringLiteral("text") || mode == QStringLiteral("all")) {
        knowledgeQuery_ = query.left(256);
        knowledgeOffset_ = 0;
        setCurrentPage(QStringLiteral("knowledge"));
        searchKnowledge();
        return;
    }
    if (!activeDocument()) {
        showMessage(QStringLiteral("info"), trApp("Open an image before applying a byte-search query."));
        return;
    }
    setCurrentPage(QStringLiteral("hex"));
    searchHex(query, mode.isEmpty() ? QStringLiteral("text") : mode);
}

void AppController::removeSavedSearch(int row)
{
    if (!projectStore().isOpen() || !projectSearchesModel_ || row < 0 || row >= projectSearchesModel_->count())
        return;
    const QVariantMap rec = projectSearchesModel_->recordAt(row);
    const qint64 id = rec.value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!projectStore().removeSavedSearch(id, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Removed saved search from the project."));
}

void AppController::knowledgeNextPage()
{
    if (knowledgeOffset_ + 100 < knowledgeTotal_) {
        knowledgeOffset_ += 100;
        refreshKnowledgeSearch();
    }
}

void AppController::knowledgePrevPage()
{
    if (knowledgeOffset_ > 0) {
        knowledgeOffset_ = std::max(0, knowledgeOffset_ - 100);
        refreshKnowledgeSearch();
    }
}

void AppController::knowledgeClearFilters()
{
    knowledgeQuery_.clear();
    knowledgeKind_.clear();
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
}

ImageDocument *AppController::documentForSha(const QString &sha) const
{
    for (ImageDocument *doc : documents_) {
        if (doc && !doc->closed && doc->sha256_.compare(sha, Qt::CaseInsensitive) == 0)
            return doc;
    }
    return nullptr;
}

bool AppController::indexDocumentKnowledge(ImageDocument *doc, bool announce)
{
    if (!doc || doc->closed || !doc->image_) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("Open a firmware image before indexing knowledge."));
        return false;
    }
    ProjectStore *docStore = storeForDocument(doc);
    if (!docStore) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("Add the active image to an open project before indexing knowledge."));
        return false;
    }
    if (!projectSupportsKnowledge(*docStore)) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("The open project schema does not support knowledge indexing."));
        return false;
    }
    KnowledgeBuildInput input;
    input.imageSha = doc->sha256_;
    input.imageLabel = doc->name();
    input.image = doc->image_.get();
    std::vector<ExecutableInfo> executables;
    executables.reserve(doc->execRecords_.size());
    for (const ExecutableRecord &rec : doc->execRecords_)
        executables.push_back(rec.info);
    if (!executables.empty())
        input.executables = &executables;
    if (doc->findingsReady)
        input.findings = &doc->findings_;
    if (doc->stringsReady)
        input.strings = &doc->strings_;
    if (!doc->acpi_.tables.empty())
        input.acpi = &doc->acpi_;
    if (doc->aml_.ok || !doc->aml_.objects.isEmpty())
        input.aml = &doc->aml_;
    if (doc->componentInventory_.ok)
        input.components = &doc->componentInventory_;
    if (doc->embedded_.ok)
        input.embedded = &doc->embedded_;
    if (doc->embeddedAnalysis_.ok)
        input.embeddedAnalysis = &doc->embeddedAnalysis_;
    const bool includeGhidra = !doc->ghidraAnalyses_.empty();
    if (includeGhidra)
        input.ghidraAnalyses = &doc->ghidraAnalyses_;
    const KnowledgeBuildResult built = buildKnowledgeEntities(input, 6000);
    if (!built.ok) {
        if (announce)
            showMessage(QStringLiteral("error"), trApp("Knowledge indexing failed: %1").arg(built.error));
        return false;
    }
    QString err;
    if (!storeKnowledgeEntities(*docStore, built.entities, &err)) {
        if (announce)
            showMessage(QStringLiteral("error"), trApp("Could not store knowledge index: %1").arg(err));
        return false;
    }
    QJsonObject details;
    details.insert(QStringLiteral("entities"), built.entities.size());
    details.insert(QStringLiteral("nodeEntities"), built.nodeEntities);
    details.insert(QStringLiteral("stringEntities"), built.stringEntities);
    details.insert(QStringLiteral("findingEntities"), built.findingEntities);
    details.insert(QStringLiteral("analysisEntities"), built.analysisEntities);
    details.insert(QStringLiteral("truncated"), built.truncated);
    details.insert(QStringLiteral("ghidraIncluded"), includeGhidra);
    docStore->addAnalysisHistory(doc->sha256_, QStringLiteral("knowledge-index"), QStringLiteral("done"),
                                 QString::fromUtf8(QJsonDocument(details).toJson(QJsonDocument::Compact)),
                                 trApp("Bounded metadata index; no binary payload stored"), &err);
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
    if (announce) {
        showMessage(QStringLiteral("info"), trApp("Indexed %1 knowledge entities for %2%3.")
                                                .arg(built.entities.size())
                                                .arg(doc->name(), built.truncated ? trApp(" (bounded; some entries omitted)") : QString()));
    }
    return true;
}

void AppController::indexActiveImageKnowledge()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image first."));
        return;
    }
    indexDocumentKnowledge(doc, true);
}

void AppController::navigateKnowledgeRow(int row)
{
    if (!knowledgeModel_ || row < 0 || row >= knowledgeModel_->count()) {
        showMessage(QStringLiteral("info"), trApp("Select a knowledge entity first."));
        return;
    }
    const QVariantMap rec = knowledgeModel_->recordAt(row);
    const QString sha = rec.value(QStringLiteral("imageSha")).toString();
    const QString target = rec.value(QStringLiteral("navTarget")).toString();
    ImageDocument *doc = documentForSha(sha);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The image for this knowledge entity is not currently open. Open or relink it in the project first."));
        return;
    }
    const int docIndex = static_cast<int>(std::find(documents_.begin(), documents_.end(), doc) - documents_.begin());
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
        if (!doc)
            return;
    }
    if (target == QStringLiteral("image:summary") || target.isEmpty()) {
        setCurrentPage(QStringLiteral("overview"));
        updateInspector();
        return;
    }
    if (target.startsWith(QStringLiteral("node:")) || target.startsWith(QStringLiteral("finding:")) ||
        target.startsWith(QStringLiteral("offset:")) || target.startsWith(QStringLiteral("comparison:")) ||
        target.startsWith(QStringLiteral("graph:")) || target.startsWith(QStringLiteral("hex:"))) {
        if (target.startsWith(QStringLiteral("offset:"))) {
            const QStringList parts = target.split(QLatin1Char(':'));
            bool okOff = false, okLen = false;
            const qint64 offset = parts.size() > 1 ? parts[1].toLongLong(&okOff) : 0;
            const int length = parts.size() > 2 ? parts[2].toInt(&okLen) : 64;
            if (okOff)
                goToHexOffset(offset, okLen ? length : 64);
            return;
        }
        navigateToEvidence(target);
        return;
    }
    if (target.startsWith(QStringLiteral("executable:"))) {
        const int index = target.mid(11).toInt();
        if (index >= 0 && index < static_cast<int>(doc->execRecords_.size())) {
            setCurrentPage(QStringLiteral("executables"));
            selectExecutableRow(index);
        }
        return;
    }
    if (target.startsWith(QStringLiteral("acpi:"))) {
        const int row = target.mid(5).toInt();
        setCurrentPage(QStringLiteral("acpi"));
        if (row >= 0)
            selectAcpiRow(row);
        return;
    }
    if (target.startsWith(QStringLiteral("embedded:"))) {
        setCurrentPage(QStringLiteral("embedded"));
        return;
    }
    if (target.startsWith(QStringLiteral("component:"))) {
        setCurrentPage(QStringLiteral("components"));
        return;
    }
    if (target.startsWith(QStringLiteral("ghidra:function:")) || target.startsWith(QStringLiteral("ghidra:symbol:"))) {
        const bool function = target.startsWith(QStringLiteral("ghidra:function:"));
        const QString needle = target.mid(function ? int(std::strlen("ghidra:function:")) : int(std::strlen("ghidra:symbol:")));
        for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
            const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
            if (function) {
                for (int rowIndex = 0; rowIndex < static_cast<int>(analysis.functions.size()); ++rowIndex) {
                    if (analysis.functions[static_cast<size_t>(rowIndex)].name == needle) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraFunction(rowIndex);
                        setCurrentPage(QStringLiteral("ghidra"));
                        updateInspector();
                        return;
                    }
                }
            } else {
                for (int rowIndex = 0; rowIndex < static_cast<int>(analysis.symbols.size()); ++rowIndex) {
                    if (analysis.symbols[static_cast<size_t>(rowIndex)].name == needle) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraSymbol(rowIndex);
                        setCurrentPage(QStringLiteral("ghidra"));
                        updateInspector();
                        return;
                    }
                }
            }
        }
        showMessage(QStringLiteral("info"), trApp("The referenced Ghidra item is not available in the currently imported analyses. Re-run or re-import the analysis."));
        return;
    }
    showMessage(QStringLiteral("info"), trApp("No navigation target is available for this knowledge entity."));
}

void AppController::searchAcrossProjects(const QString &query)
{
    const QString qtext = query.trimmed().left(256);
    QList<QVariantMap> rows;
    crossProjectSearchInfo_.clear();
    crossProjectSearchInfo_.insert(QStringLiteral("query"), qtext);
    if (qtext.isEmpty()) {
        crossProjectSearchModel_->setRecords({});
        crossProjectSearchInfo_.insert(QStringLiteral("status"), trApp("Enter a query to search indexed knowledge across all open project tabs."));
        crossProjectSearchInfo_.insert(QStringLiteral("projectCount"), static_cast<int>(projectSessions_.size()));
        crossProjectSearchInfo_.insert(QStringLiteral("hitCount"), 0);
        emit crossProjectSearchChanged();
        return;
    }
    const int perProjectLimit = 30;
    int searchedProjects = 0;
    int totalHits = 0;
    int idx = 0;
    for (const auto &session : projectSessions_) {
        if (!session || !session->store || !session->store->isOpen())
            continue;
        if (!projectSupportsKnowledge(*session->store))
            continue;
        ++searchedProjects;
        ProjectKnowledgeQuery q;
        q.text = qtext;
        q.limit = perProjectLimit;
        q.offset = 0;
        QString err;
        const ProjectKnowledgePage page = session->store->searchKnowledge(q, &err);
        if (!err.isEmpty())
            continue;
        totalHits += static_cast<int>(page.total);
        const QString pname = QFileInfo(session->store->path()).fileName();
        for (const ProjectKnowledgeEntity &e : page.items) {
            const QJsonObject payload = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
            QString preview = e.searchText.isEmpty() ? e.name : e.searchText;
            preview.replace(QLatin1Char('\n'), QLatin1Char(' '));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("projectId"), session->id},
                {QStringLiteral("projectName"), pname},
                {QStringLiteral("projectPath"), session->store->path()},
                {QStringLiteral("imageSha"), e.imageSha},
                {QStringLiteral("shortSha"), e.imageSha.left(16)},
                {QStringLiteral("kind"), e.kind},
                {QStringLiteral("name"), e.name},
                {QStringLiteral("stableKey"), e.stableKey},
                {QStringLiteral("navTarget"), payload.value(QStringLiteral("navTarget")).toString()},
                {QStringLiteral("preview"), preview.left(260)},
            });
        }
    }
    crossProjectSearchModel_->setRecords(rows);
    crossProjectSearchInfo_.insert(QStringLiteral("projectCount"), searchedProjects);
    crossProjectSearchInfo_.insert(QStringLiteral("totalHits"), totalHits);
    crossProjectSearchInfo_.insert(QStringLiteral("shownHits"), static_cast<int>(rows.size()));
    crossProjectSearchInfo_.insert(QStringLiteral("status"),
                                   trApp("Cross-project search: %1 of %2 matching knowledge entities across %3 open project tab(s) (bounded to %4 per project).")
                                       .arg(rows.size())
                                       .arg(totalHits)
                                       .arg(searchedProjects)
                                       .arg(perProjectLimit));
    emit crossProjectSearchChanged();
}

void AppController::clearCrossProjectSearch()
{
    if (crossProjectSearchModel_)
        crossProjectSearchModel_->setRecords({});
    crossProjectSearchInfo_.clear();
    crossProjectSearchInfo_.insert(QStringLiteral("status"), trApp("Search indexed knowledge in every open project tab."));
    emit crossProjectSearchChanged();
}

void AppController::openCrossProjectSearchHit(int row)
{
    if (!crossProjectSearchModel_ || row < 0 || row >= crossProjectSearchModel_->count())
        return;
    const QVariantMap rec = crossProjectSearchModel_->recordAt(row);
    const int projectId = rec.value(QStringLiteral("projectId")).toInt();
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        if (projectSessions_[i] && projectSessions_[i]->id == projectId) {
            if (static_cast<int>(i) != activeProjectSession_)
                activateProjectSession(static_cast<int>(i));
            break;
        }
    }
    const QString sha = rec.value(QStringLiteral("imageSha")).toString();
    ImageDocument *doc = documentForSha(sha);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The image for this cross-project result is not currently open. Open or add it to its project tab first."));
        return;
    }
    const int docIndex = static_cast<int>(std::find(documents_.begin(), documents_.end(), doc) - documents_.begin());
    if (docIndex != activeIndex_)
        activateDocument(docIndex, true);
    const QString target = rec.value(QStringLiteral("navTarget")).toString();
    if (target.isEmpty() || target == QStringLiteral("image:summary")) {
        setCurrentPage(QStringLiteral("overview"));
        updateInspector();
        return;
    }
    if (target.startsWith(QStringLiteral("node:")) || target.startsWith(QStringLiteral("module:")) ||
        target.startsWith(QStringLiteral("finding:")) || target.startsWith(QStringLiteral("acpi:")) ||
        target.startsWith(QStringLiteral("executable:")) || target.startsWith(QStringLiteral("ghidra:")) ||
        target.startsWith(QStringLiteral("disasm:")) || target.startsWith(QStringLiteral("hex:"))) {
        navigateToEvidence(target);
        return;
    }
    showMessage(QStringLiteral("info"), trApp("No navigation target is available for this cross-project knowledge entity."));
}

void AppController::refreshDocMarks(ImageDocument *doc)
{
    if (!doc)
        return;
    QSet<QString> bookmarked, noted;
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString err;
        for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err))
            bookmarked.insert(b.nodeKey);
        for (const ProjectNote &n : docStore->notes(doc->projectImageId, &err))
            noted.insert(n.nodeKey);
    }
    doc->treeModel_->setMarks(bookmarked, noted);
}

void AppController::newProjectDialog()
{
    const QString path = chooseSaveFile(trApp("Create FirmwareScope project"), QDir::home().filePath(QStringLiteral("analysis.fsproj")), trApp("FirmwareScope projects (*.fsproj)"));
    if (path.isEmpty())
        return;
    createProjectAtPath(path);
}

bool AppController::createProjectAtPath(const QString &path)
{
    if (static_cast<int>(projectSessions_.size()) >= kMaxProjectSessions) {
        setProjectStatus(trApp("Cannot open more than %1 project tabs at once. Close a project tab first.").arg(kMaxProjectSessions));
        showMessage(QStringLiteral("warning"), projectStatusText_);
        return false;
    }
    for (const auto &existing : projectSessions_) {
        if (existing && existing->store && QFileInfo(existing->store->path()).absoluteFilePath() == QFileInfo(path).absoluteFilePath()) {
            setProjectStatus(trApp("Project %1 is already open in another tab.").arg(QFileInfo(path).fileName()));
            return false;
        }
    }
    auto session = std::make_unique<ProjectSession>();
    session->id = nextProjectSessionId_++;
    session->store = std::make_unique<ProjectStore>();
    QString err;
    if (!session->store->createNew(path, &err)) {
        setProjectStatus(trApp("Could not create project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    if (ProjectSession *previous = activeProjectSession(); previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    projectSessions_.push_back(std::move(session));
    const int newIndex = static_cast<int>(projectSessions_.size()) - 1;
    activeProjectSession_ = newIndex;
    ProjectSession *created = activeProjectSession();
    created->statusText = trApp("Created project %1 (schema version %2).").arg(path).arg(created->store->schemaVersion());
    bindUnownedDocumentsToActiveProject();
    if (ImageDocument *current = activeDocument(); current && current->projectSessionId != 0 && current->projectSessionId != created->id && !aiBusy_)
        activateDocument(-1, true);
    setProjectStatus(created->statusText);
    refreshProjectModels();
    refreshProjectTabs();
    recordTimeline(QStringLiteral("project"), trApp("Created project %1").arg(QFileInfo(path).fileName()), path);
    updateInspector();
    return true;
}

void AppController::openProjectDialog()
{
    const QString path = chooseOpenFile(trApp("Open FirmwareScope project"), QDir::homePath(), trApp("FirmwareScope projects (*.fsproj);;SQLite databases (*.sqlite *.db);;All files (*)"));
    if (path.isEmpty())
        return;
    openProjectAtPath(path);
}

bool AppController::openProjectAtPath(const QString &path)
{
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        ProjectSession *existing = projectSessions_[i].get();
        if (existing && existing->store && QFileInfo(existing->store->path()).absoluteFilePath() == QFileInfo(path).absoluteFilePath()) {
            return activateProjectSession(static_cast<int>(i));
        }
    }
    if (static_cast<int>(projectSessions_.size()) >= kMaxProjectSessions) {
        setProjectStatus(trApp("Cannot open more than %1 project tabs at once. Close a project tab first.").arg(kMaxProjectSessions));
        showMessage(QStringLiteral("warning"), projectStatusText_);
        return false;
    }
    auto session = std::make_unique<ProjectSession>();
    session->id = nextProjectSessionId_++;
    session->store = std::make_unique<ProjectStore>();
    QString err;
    if (!session->store->open(path, &err)) {
        setProjectStatus(trApp("Could not open project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        refreshProjectModels();
        return false;
    }
    if (ProjectSession *previous = activeProjectSession(); previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    projectSessions_.push_back(std::move(session));
    const int newIndex = static_cast<int>(projectSessions_.size()) - 1;
    activeProjectSession_ = newIndex;
    ProjectSession *opened = activeProjectSession();
    bindUnownedDocumentsToActiveProject();
    refreshProjectModels();
    refreshProjectTabs();
    if (ImageDocument *current = activeDocument(); current && current->projectSessionId != 0 && current->projectSessionId != opened->id && !aiBusy_)
        activateDocument(-1, true);
    for (ImageDocument *doc : documents_) {
        if (doc && doc->projectSessionId == opened->id)
            refreshDocMarks(doc);
    }
    restoreChatForActiveDocument();
    const QString status = trApp("Opened project %1 (%2 image(s), schema version %3).").arg(path).arg(cachedProjectImages_.size()).arg(opened->store->schemaVersion());
    setProjectStatus(status);
    recordTimeline(QStringLiteral("project"), trApp("Opened project %1").arg(QFileInfo(path).fileName()),
                   trApp("%1 image(s) · schema v%2").arg(cachedProjectImages_.size()).arg(opened->store->schemaVersion()));
    saveSetting(QStringLiteral("workspace/lastProject"), opened->store->path());
    refreshLastWorkspaceInfo();
    emit onboardingChanged();
    updateInspector();
    return true;
}

void AppController::closeProject()
{
    if (activeProjectSession_ < 0) {
        setProjectStatus(trApp("No project is open."));
        return;
    }
    const QString closedName = projectPath().isEmpty() ? QString() : QFileInfo(projectPath()).fileName();
    closeProjectTab(activeProjectSession_);
    if (!closedName.isEmpty())
        setProjectStatus(trApp("Closed project tab %1. Open images remain available as unassigned documents.").arg(closedName));
    refreshProjectModels();
    updateInspector();
}

void AppController::addActiveImageToProject()
{
    ImageDocument *doc = activeDocument();
    ProjectSession *session = activeProjectSession();
    if (!session || !session->store || !session->store->isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Create or open a project before adding an image."));
        return;
    }
    if (!doc)
        return;
    if (doc->projectSessionId != 0 && doc->projectSessionId != session->id) {
        showMessage(QStringLiteral("info"), trApp("The active image belongs to another project tab. Switch to that project tab or close its project to add the image here."));
        return;
    }
    if (doc->projectSessionId == session->id && doc->projectImageId > 0) {
        setProjectStatus(trApp("The active image is already part of this project."));
        return;
    }
    QString err;
    qint64 id = 0;
    const QFileInfo fi(doc->path_);
    if (!session->store->addImage(doc->path_, doc->sha256_, static_cast<qint64>(doc->image_->imageSize), fi.lastModified().toMSecsSinceEpoch(), doc->name_, &err, &id)) {
        setProjectStatus(trApp("Could not add image: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    doc->projectImageId = id;
    doc->projectSessionId = session->id;
    const QSet<QString> marks = doc->treeModel_->bookmarkedKeys();
    for (const QString &key : marks) {
        QString bErr;
        session->store->addBookmark(id, key, QString(), &bErr);
    }
    refreshProjectModels();
    refreshDocMarks(doc);
    indexDocumentKnowledge(doc, false);
    setProjectStatus(trApp("Added %1 to project. The original file is referenced by path and SHA-256; it is not copied into the database.").arg(doc->name_));
    updateInspector();
}

void AppController::verifyProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    QString err;
    const QString status = projectStore().verifyImage(id, &err);
    refreshProjectModels();
    if (!err.isEmpty())
        setProjectStatus(trApp("Image verification error: %1").arg(err));
    else
        setProjectStatus(trApp("Image verification result: %1. SHA-256 is re-hashed from the referenced file; 'modified' means the bytes changed.").arg(status));
}

void AppController::relinkProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    const QString path = chooseOpenFile(trApp("Relink missing or moved source image"), QDir::homePath(), trApp("Firmware and binary images (*.bin *.rom *.cap *.fd *.img *.efi *.exe *.dll *.elf);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().relinkImage(id, path, &err)) {
        setProjectStatus(trApp("Relink failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == id && doc->projectSessionId == activeProjectSession()->id) {
            refreshDocMarks(doc);
            restoreChatForActiveDocument();
        }
    }
    setProjectStatus(trApp("Relinked image after verifying that its SHA-256 matches the project record."));
    updateInspector();
}

void AppController::removeProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const ProjectImage pi = cachedProjectImages_[row];
    QString err;
    if (!projectStore().removeImage(pi.id, &err)) {
        setProjectStatus(trApp("Could not remove image from project: %1").arg(err));
        return;
    }
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == pi.id && doc->projectSessionId == activeProjectSession()->id) {
            doc->projectImageId = 0;
            doc->projectSessionId = 0;
            refreshDocMarks(doc);
        }
    }
    refreshProjectModels();
    setProjectStatus(trApp("Removed %1 from the project database. The firmware file on disk was not modified or deleted.").arg(pi.label.isEmpty() ? pi.path : pi.label));
    updateInspector();
}

void AppController::addGuidLabelFromUi(const QString &guid, const QString &label)
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open or create a project before adding user-defined GUID labels."));
        return;
    }
    QString err;
    if (!projectStore().addGuidLabel(guid, label, QStringLiteral("User-defined"), &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Stored user-defined GUID label in the project. User labels are kept separate from standardized identifiers."));
}

void AppController::removeGuidLabelRow(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= projectGuidModel_->count())
        return;
    const qint64 id = projectGuidModel_->recordAt(row).value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!projectStore().removeGuidLabel(id, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
}

void AppController::backupProjectDialog()
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before creating a database backup."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Back up project database"), QDir::home().filePath(QStringLiteral("firmwarescope-backup.sqlite")),
                                        trApp("SQLite backup files (*.sqlite *.db);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().backupProject(path, &err)) {
        setProjectStatus(trApp("Project backup failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    setProjectStatus(trApp("Created consistent project database backup at %1 (includes annotations, knowledge, caches, profiles and history; never firmware bytes).").arg(path));
    showMessage(QStringLiteral("info"), trApp("Project backup written to %1.").arg(path));
}

void AppController::restoreBackupDialog()
{
    const QString backup = chooseOpenFile(trApp("Select project database backup"), QDir::homePath(), trApp("SQLite backup files (*.sqlite *.db);;All files (*)"));
    if (backup.isEmpty())
        return;
    const QString target = chooseSaveFile(trApp("Restore backup as new project"), QDir::home().filePath(QStringLiteral("restored.fsproj")),
                                          trApp("FirmwareScope projects (*.fsproj)"));
    if (target.isEmpty())
        return;
    if (projectStore().isOpen())
        closeProject();
    QString err;
    if (!ProjectStore::restoreBackup(backup, target, &err)) {
        setProjectStatus(trApp("Backup restore failed: %1").arg(err));
        showMessage(QStringLiteral("error"), trApp("Backup restore failed: %1").arg(err));
        refreshProjectModels();
        return;
    }
    if (!openProjectAtPath(target))
        return;
    setProjectStatus(trApp("Restored project backup into new project %1. Source image files still need relinking if their paths changed.").arg(target));
    showMessage(QStringLiteral("info"), trApp("Restored validated project backup to %1.").arg(target));
}

bool AppController::pruneProjectCaches()
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before pruning caches and history."));
        return false;
    }
    QString err;
    qint64 removed = 0;
    if (!projectStore().pruneCaches(128, 16LL * 1024 * 1024, 100, &removed, &err)) {
        setProjectStatus(trApp("Cache cleanup failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    refreshProjectModels();
    setProjectStatus(trApp("Pruned %1 cached analysis/history record(s); limits: 128 cache entries, 16 MiB cache, 100 history entries.").arg(removed));
    showMessage(QStringLiteral("info"), trApp("Pruned %1 cached analysis/history record(s).").arg(removed));
    return true;
}

} // namespace fs
