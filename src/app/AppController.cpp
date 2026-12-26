#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "core/Version.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFileInfo>
#include <QFuture>
#include <QGuiApplication>
#include <QPalette>
#include <QPointer>
#include <QTranslator>
#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>
#include <functional>

namespace fs {
namespace {

const QStringList kRawDiffRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("offsetA"),
    QStringLiteral("offsetB"),
    QStringLiteral("lengthA"),
    QStringLiteral("lengthB"),
    QStringLiteral("summary"),
};
const QStringList kStructDiffRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("category"),
    QStringLiteral("nodeType"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("details"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("oldSize"),
    QStringLiteral("newSize"),
    QStringLiteral("confidence"),
    QStringLiteral("depth"),
};
const QStringList kDisasmRoles = {
    QStringLiteral("index"),
    QStringLiteral("address"),
    QStringLiteral("bytes"),
    QStringLiteral("mnemonic"),
    QStringLiteral("operands"),
    QStringLiteral("branch"),
    QStringLiteral("call"),
    QStringLiteral("indirect"),
    QStringLiteral("target"),
    QStringLiteral("offset"),
    QStringLiteral("annotation"),
};
const QStringList kGhidraCompareRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("oldName"),
    QStringLiteral("newName"),
    QStringLiteral("oldEntry"),
    QStringLiteral("newEntry"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("confidence"),
    QStringLiteral("details"),
    QStringLiteral("pseudocodeChanged"),
    QStringLiteral("instructionsChanged"),
};
const QStringList kAssistantMessageRoles = {
    QStringLiteral("role"),
    QStringLiteral("text"),
    QStringLiteral("model"),
    QStringLiteral("status"),
    QStringLiteral("error"),
    QStringLiteral("evidenceValid"),
    QStringLiteral("evidenceInvalid"),
    QStringLiteral("evidenceTitles"),
    QStringLiteral("durationText"),
    QStringLiteral("time"),
};
const QStringList kAssistantEvidenceRoles = {QStringLiteral("id"), QStringLiteral("title"), QStringLiteral("valid"),
                                             QStringLiteral("kind"), QStringLiteral("confidence"), QStringLiteral("preview")};
const QStringList kProjectImageRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("label"),
    QStringLiteral("path"),
    QStringLiteral("sha256"),
    QStringLiteral("size"),
    QStringLiteral("status"),
    QStringLiteral("linked"),
    QStringLiteral("shortSha"),
};
const QStringList kProjectBookmarkRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("imageLabel"), QStringLiteral("nodeKey"), QStringLiteral("label")};
const QStringList kProjectNoteRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("imageLabel"), QStringLiteral("nodeKey"), QStringLiteral("text")};
const QStringList kProjectGuidRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("guid"), QStringLiteral("label"), QStringLiteral("source")};
const QStringList kProjectSearchRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("name"), QStringLiteral("query"), QStringLiteral("mode")};
const QStringList kExportHistoryRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("format"), QStringLiteral("path"), QStringLiteral("exportedAt")};
const QStringList kAmlObjectRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("simpleName"),
    QStringLiteral("tableSignature"),
    QStringLiteral("tableIndex"),
    QStringLiteral("offset"),
    QStringLiteral("offsetApproximate"),
    QStringLiteral("detail"),
    QStringLiteral("sourceLine"),
    QStringLiteral("references"),
    QStringLiteral("powerRelated"),
    QStringLiteral("securityRelated"),
    QStringLiteral("external"),
    QStringLiteral("fromExternalTool"),
    QStringLiteral("confidence"),
};
const QStringList kAmlReferenceRoles = {
    QStringLiteral("index"),
    QStringLiteral("from"),
    QStringLiteral("to"),
    QStringLiteral("fromTable"),
    QStringLiteral("toTable"),
    QStringLiteral("kind"),
    QStringLiteral("resolved"),
};
const QStringList kSecurityInventoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("category"),
    QStringLiteral("label"),
    QStringLiteral("detail"),
    QStringLiteral("parseState"),
    QStringLiteral("confidence"),
    QStringLiteral("fileGuid"),
    QStringLiteral("fileName"),
    QStringLiteral("provenance"),
    QStringLiteral("offset"),
    QStringLiteral("sourceOffset"),
    QStringLiteral("length"),
    QStringLiteral("derived"),
    QStringLiteral("fields"),
    QStringLiteral("search"),
};
const QStringList kComponentInventoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("name"),
    QStringLiteral("vendor"),
    QStringLiteral("componentType"),
    QStringLiteral("version"),
    QStringLiteral("versionConfidence"),
    QStringLiteral("identificationState"),
    QStringLiteral("confidence"),
    QStringLiteral("source"),
    QStringLiteral("evidence"),
    QStringLiteral("licenseNotice"),
    QStringLiteral("advisoryIds"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedNodeRoles = {
    QStringLiteral("index"),
    QStringLiteral("nodeIndex"),
    QStringLiteral("parent"),
    QStringLiteral("depth"),
    QStringLiteral("path"),
    QStringLiteral("name"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("formatId"),
    QStringLiteral("description"),
    QStringLiteral("size"),
    QStringLiteral("sizeText"),
    QStringLiteral("linkTarget"),
    QStringLiteral("fileType"),
    QStringLiteral("sha256"),
    QStringLiteral("derived"),
    QStringLiteral("executable"),
    QStringLiteral("sourceOffset"),
    QStringLiteral("originalOffset"),
    QStringLiteral("provenance"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedAnalysisRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("path"),
    QStringLiteral("detail"),
    QStringLiteral("format"),
    QStringLiteral("arch"),
    QStringLiteral("size"),
    QStringLiteral("extra"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedComponentRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("name"),
    QStringLiteral("vendor"),
    QStringLiteral("componentType"),
    QStringLiteral("version"),
    QStringLiteral("versionConfidence"),
    QStringLiteral("identificationState"),
    QStringLiteral("confidence"),
    QStringLiteral("source"),
    QStringLiteral("evidence"),
    QStringLiteral("licenseNotice"),
    QStringLiteral("advisoryIds"),
    QStringLiteral("conflicts"),
    QStringLiteral("provenanceSummary"),
    QStringLiteral("evidenceIds"),
    QStringLiteral("sourcePaths"),
    QStringLiteral("search"),
};
const QStringList kResearchArtifactRoles = {
    QStringLiteral("index"),
    QStringLiteral("embeddedNodeIndex"),
    QStringLiteral("kind"),
    QStringLiteral("path"),
    QStringLiteral("formatKey"),
    QStringLiteral("size"),
    QStringLiteral("sizeText"),
    QStringLiteral("provenance"),
    QStringLiteral("sha256"),
    QStringLiteral("shaState"),
    QStringLiteral("physicalOffsetText"),
    QStringLiteral("derived"),
    QStringLiteral("executable"),
    QStringLiteral("confidence"),
    QStringLiteral("evidence"),
    QStringLiteral("search"),
};
const QStringList kResearchRangeRoles = {
    QStringLiteral("index"),
    QStringLiteral("space"),
    QStringLiteral("kind"),
    QStringLiteral("start"),
    QStringLiteral("startHex"),
    QStringLiteral("length"),
    QStringLiteral("lengthHex"),
    QStringLiteral("endHex"),
    QStringLiteral("label"),
    QStringLiteral("evidence"),
    QStringLiteral("artifactId"),
    QStringLiteral("provenance"),
    QStringLiteral("truncated"),
    QStringLiteral("overflow"),
    QStringLiteral("search"),
};
const QStringList kResearchBootRoles = {
    QStringLiteral("index"),
    QStringLiteral("rowKind"),
    QStringLiteral("id"),
    QStringLiteral("fromId"),
    QStringLiteral("toId"),
    QStringLiteral("name"),
    QStringLiteral("detail"),
    QStringLiteral("evidence"),
    QStringLiteral("resolved"),
    QStringLiteral("property"),
    QStringLiteral("formatKey"),
    QStringLiteral("architecture"),
    QStringLiteral("search"),
};
const QStringList kResearchDtRoles = {
    QStringLiteral("index"),
    QStringLiteral("treeIndex"),
    QStringLiteral("nodeIndex"),
    QStringLiteral("path"),
    QStringLiteral("name"),
    QStringLiteral("depth"),
    QStringLiteral("kind"),
    QStringLiteral("label"),
    QStringLiteral("compatible"),
    QStringLiteral("properties"),
    QStringLiteral("phandle"),
    QStringLiteral("search"),
};
const QStringList kResearchExecRoles = {
    QStringLiteral("index"),
    QStringLiteral("path"),
    QStringLiteral("format"),
    QStringLiteral("formatKey"),
    QStringLiteral("arch"),
    QStringLiteral("bits"),
    QStringLiteral("endianness"),
    QStringLiteral("entryPoint"),
    QStringLiteral("loadInfo"),
    QStringLiteral("ghidraLanguageHint"),
    QStringLiteral("ghidraCompilerHint"),
    QStringLiteral("segments"),
    QStringLiteral("sections"),
    QStringLiteral("imports"),
    QStringLiteral("exports"),
    QStringLiteral("abi"),
    QStringLiteral("compilerComment"),
    QStringLiteral("sha256"),
    QStringLiteral("search"),
};
const QStringList kCryptoRoles = {
    QStringLiteral("index"),
    QStringLiteral("source"),
    QStringLiteral("state"),
    QStringLiteral("stateLabel"),
    QStringLiteral("subject"),
    QStringLiteral("issuer"),
    QStringLiteral("sha256"),
    QStringLiteral("signatureValid"),
    QStringLiteral("chainTrusted"),
    QStringLiteral("validityOk"),
    QStringLiteral("errors"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kDependencyRoles = {
    QStringLiteral("index"),
    QStringLiteral("guid"),
    QStringLiteral("name"),
    QStringLiteral("fileTypeKey"),
    QStringLiteral("moduleRole"),
    QStringLiteral("depexState"),
    QStringLiteral("hasDepex"),
    QStringLiteral("depexValid"),
    QStringLiteral("depexComplete"),
    QStringLiteral("expressions"),
    QStringLiteral("resolved"),
    QStringLiteral("unresolved"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kUpdateRoles = {
    QStringLiteral("group"), // protections | microcode | modules
    QStringLiteral("change"),
    QStringLiteral("changeLabel"),
    QStringLiteral("name"),
    QStringLiteral("detail"),
    QStringLiteral("guid"),
};

const QStringList kSemanticRoles = {
    QStringLiteral("index"),
    QStringLiteral("componentId"),
    QStringLiteral("layer"),
    QStringLiteral("nodeType"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("changeClass"),
    QStringLiteral("confidence"),
    QStringLiteral("potentialFunctional"),
    QStringLiteral("requiresInvestigation"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("oldSize"),
    QStringLiteral("newSize"),
    QStringLiteral("oldStableKey"),
    QStringLiteral("newStableKey"),
    QStringLiteral("details"),
    QStringLiteral("search"),
};
const QStringList kGhidraBatchRoles = {
    QStringLiteral("index"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("format"),
    QStringLiteral("arch"),
    QStringLiteral("size"),
    QStringLiteral("selected"),
    QStringLiteral("state"),
    QStringLiteral("stateDetail"),
    QStringLiteral("functionCount"),
    QStringLiteral("cacheHit"),
    QStringLiteral("offset"),
};
const QStringList kGhidraBatchHistoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("time"),
    QStringLiteral("imageLabel"),
    QStringLiteral("profileName"),
    QStringLiteral("summary"),
    QStringLiteral("succeeded"),
    QStringLiteral("cached"),
    QStringLiteral("failed"),
    QStringLiteral("unsupported"),
    QStringLiteral("cancelled"),
    QStringLiteral("durationMs"),
    QStringLiteral("state"),
    QStringLiteral("detail"),
};
const QStringList kCrossProjectSearchRoles = {
    QStringLiteral("index"),
    QStringLiteral("projectId"),
    QStringLiteral("projectName"),
    QStringLiteral("projectPath"),
    QStringLiteral("imageSha"),
    QStringLiteral("shortSha"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("stableKey"),
    QStringLiteral("navTarget"),
    QStringLiteral("preview"),
};
const QStringList kKnowledgeRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("imageSha"),
    QStringLiteral("shortSha"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("stableKey"),
    QStringLiteral("navTarget"),
    QStringLiteral("preview"),
    QStringLiteral("createdAt"),
};

} // namespace

// ---------------------------------------------------------------------------
// Background job manager
// ---------------------------------------------------------------------------

class JobManager : public QObject {
    Q_OBJECT
public:
    struct Job {
        int id = 0;
        QString title;
        QString tag;
        QString state = QStringLiteral("running");
        int progress = 0;
        QString message;
        CancellationToken token;
        QFuture<void> future;
        std::function<void()> onSuccess;
        std::function<void(const QString &)> onError;
    };

    explicit JobManager(QObject *parent = nullptr)
        : QObject(parent) {}
    ~JobManager() override { shutdown(); }

    int start(const QString &title, const QString &tag,
              std::function<void(const CancellationToken &, const std::function<void(int, const QString &)> &)> work,
              std::function<void()> onSuccess, std::function<void(const QString &)> onError)
    {
        auto job = std::make_shared<Job>();
        job->id = nextId_++;
        job->title = title;
        job->tag = tag;
        job->message = tr("Running...");
        job->onSuccess = std::move(onSuccess);
        job->onError = std::move(onError);
        jobs_.insert(job->id, job);
        order_.append(job->id);
        QPointer<JobManager> self(this);
        job->future = QtConcurrent::run([job, work = std::move(work), self]() {
            QString err;
            bool cancelledFlag = false;
            try {
                work(job->token, [job, self](int pct, const QString &msg) {
                    if (!self)
                        return;
                    QMetaObject::invokeMethod(self, [self, job, pct, msg]() {
                        if (!self)
                            return;
                        job->progress = std::clamp(pct, 0, 100);
                        if (!msg.isEmpty())
                            job->message = msg;
                        emit self->jobsChanged(); }, Qt::QueuedConnection);
                });
            } catch (const Cancelled &) {
                cancelledFlag = true;
            } catch (const std::exception &e) {
                err = QString::fromUtf8(e.what());
            } catch (...) {
                err = QStringLiteral("Unknown worker failure");
            }
            if (!self)
                return;
            QMetaObject::invokeMethod(self, [self, job, cancelledFlag, err]() {
                if (self)
                    self->complete(job, cancelledFlag, err); }, Qt::QueuedConnection);
        });
        emit busyChanged(activeCount());
        emit jobsChanged();
        return job->id;
    }

    void cancel(int id)
    {
        const auto it = jobs_.find(id);
        if (it == jobs_.end())
            return;
        auto job = it.value();
        if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling")) {
            job->state = QStringLiteral("cancelling");
            job->token.cancel();
            emit jobsChanged();
        }
    }

    void cancelByTag(const QString &tag)
    {
        if (tag.isEmpty())
            return;
        QStringList ids;
        for (auto &job : jobs_) {
            if (job->tag == tag && (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling")))
                ids << QString::number(job->id);
        }
        for (const QString &id : ids)
            cancel(id.toInt());
    }

    void shutdown()
    {
        if (shuttingDown_)
            return;
        shuttingDown_ = true;
        std::vector<QFuture<void>> futures;
        for (auto &job : jobs_) {
            job->token.cancel();
            futures.push_back(job->future);
        }
        for (QFuture<void> &f : futures) {
            if (f.isRunning() || !f.isFinished())
                f.waitForFinished();
        }
        jobs_.clear();
        order_.clear();
    }

    [[nodiscard]] int activeCount() const
    {
        int count = 0;
        for (const auto &job : jobs_) {
            if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"))
                ++count;
        }
        return count;
    }

    [[nodiscard]] QVariantList snapshot(int maxCount = 48, const QString &filterText = QString(),
                                        const QString &filterState = QStringLiteral("all")) const
    {
        QVariantList out;
        const QString needle = filterText.trimmed();
        int listed = 0;
        for (auto it = order_.rbegin(); it != order_.rend() && listed < maxCount; ++it) {
            const auto jt = jobs_.find(*it);
            if (jt == jobs_.end())
                continue;
            const auto &job = jt.value();
            if (filterState == QStringLiteral("active")) {
                if (job->state != QStringLiteral("running") && job->state != QStringLiteral("cancelling"))
                    continue;
            } else if (filterState == QStringLiteral("finished")) {
                if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"))
                    continue;
            } else if (filterState != QStringLiteral("all") && !filterState.isEmpty() && job->state != filterState) {
                continue;
            }
            if (!needle.isEmpty() && !job->title.contains(needle, Qt::CaseInsensitive) &&
                !job->tag.contains(needle, Qt::CaseInsensitive) && !job->message.contains(needle, Qt::CaseInsensitive))
                continue;
            QVariantMap m;
            m.insert(QStringLiteral("id"), job->id);
            m.insert(QStringLiteral("title"), job->title);
            m.insert(QStringLiteral("tag"), job->tag);
            m.insert(QStringLiteral("state"), job->state);
            m.insert(QStringLiteral("cancellable"), job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"));
            m.insert(QStringLiteral("progress"), job->progress);
            m.insert(QStringLiteral("message"), job->message);
            out.append(m);
            ++listed;
        }
        return out;
    }

    [[nodiscard]] bool isCancelled(const QString &err) const { return err == QStringLiteral("__fs_cancelled__"); }

signals:
    void jobsChanged();
    void busyChanged(int activeCount);

private:
    void complete(const std::shared_ptr<Job> &job, bool cancelledFlag, const QString &err)
    {
        if (shuttingDown_)
            return;
        const auto it = jobs_.find(job->id);
        if (it == jobs_.end() || it.value() != job)
            return;
        const bool cancelled = cancelledFlag || job->token.cancelled() || job->state == QStringLiteral("cancelling");
        if (cancelled) {
            job->state = QStringLiteral("cancelled");
            job->message = tr("Cancelled");
        } else if (!err.isEmpty()) {
            job->state = QStringLiteral("failed");
            job->message = err.left(260);
        } else {
            job->state = QStringLiteral("done");
            job->progress = 100;
            job->message = tr("Completed");
        }
        emit busyChanged(activeCount());
        emit jobsChanged();
        // Callbacks may start new jobs; keep the job alive locally.
        if (cancelled) {
            if (job->onError)
                job->onError(QStringLiteral("__fs_cancelled__"));
        } else if (!err.isEmpty()) {
            if (job->onError)
                job->onError(err);
        } else if (job->onSuccess) {
            job->onSuccess();
        }
        // Bound job history.
        while (order_.size() > 128) {
            const int oldest = order_.first();
            const auto jt = jobs_.find(oldest);
            if (jt != jobs_.end() && (jt.value()->state == QStringLiteral("running") || jt.value()->state == QStringLiteral("cancelling")))
                break;
            order_.removeFirst();
            jobs_.remove(oldest);
        }
    }

    QHash<int, std::shared_ptr<Job>> jobs_;
    QList<int> order_;
    int nextId_ = 1;
    bool shuttingDown_ = false;
};

// ---------------------------------------------------------------------------
// AppController lifecycle and settings
// ---------------------------------------------------------------------------

AppController::AppController(QObject *parent)
    : QObject(parent)
{
    intelWorkspace_ = defaultIntelligenceWorkspace();
    intelInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                             {QStringLiteral("progress"), 0},
                             {QStringLiteral("message"), QString()},
                             {QStringLiteral("error"), QString()}};
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}};
    jobs_ = std::make_unique<JobManager>(nullptr);
    connect(jobs_.get(), &JobManager::jobsChanged, this, &AppController::jobsChanged);
    connect(jobs_.get(), &JobManager::busyChanged, this, [this](int count) {
        if (busyJobs_ == count)
            return;
        busyJobs_ = count;
        emit busyChanged();
    });

    rawDiffModel_ = new RecordListModel(kRawDiffRoles, this);
    structDiffModel_ = new RecordListModel(kStructDiffRoles, this);
    structDiffProxy_ = new SearchFilterProxy(this);
    structDiffProxy_->setSource(structDiffModel_);
    updateModel_ = new RecordListModel(kUpdateRoles, this);
    semanticModel_ = new RecordListModel(kSemanticRoles, this);
    semanticProxy_ = new SearchFilterProxy(this);
    semanticProxy_->setSource(semanticModel_);
    disasmModel_ = new RecordListModel(kDisasmRoles, this);
    ghidraCompareModel_ = new RecordListModel(kGhidraCompareRoles, this);
    ghidraCompareProxy_ = new SearchFilterProxy(this);
    ghidraCompareProxy_->setSource(ghidraCompareModel_);

    assistantModel_ = new RecordListModel(kAssistantMessageRoles, this);
    assistantEvidenceModel_ = new RecordListModel(kAssistantEvidenceRoles, this);
    projectImagesModel_ = new RecordListModel(kProjectImageRoles, this);
    projectBookmarksModel_ = new RecordListModel(kProjectBookmarkRoles, this);
    projectNotesModel_ = new RecordListModel(kProjectNoteRoles, this);
    projectGuidModel_ = new RecordListModel(kProjectGuidRoles, this);
    projectSearchesModel_ = new RecordListModel(kProjectSearchRoles, this);
    exportHistoryModel_ = new RecordListModel(kExportHistoryRoles, this);
    knowledgeModel_ = new RecordListModel(kKnowledgeRoles, this);
    crossProjectSearchModel_ = new RecordListModel(kCrossProjectSearchRoles, this);
    ghidraBatchModel_ = new RecordListModel(kGhidraBatchRoles, this);
    ghidraBatchHistoryModel_ = new RecordListModel(kGhidraBatchHistoryRoles, this);
    ghidraBatchProfiles_ = ghidraBatchProfilesFromSettings();
    refreshGhidraBatchModels();
    amlObjectsModel_ = new RecordListModel(kAmlObjectRoles, this);
    amlReferencesModel_ = new RecordListModel(kAmlReferenceRoles, this);
    amlObjectsProxy_ = new SearchFilterProxy(this);
    amlObjectsProxy_->setSource(amlObjectsModel_);
    securityInventoryModel_ = new RecordListModel(kSecurityInventoryRoles, this);
    securityInventoryProxy_ = new SearchFilterProxy(this);
    securityInventoryProxy_->setSource(securityInventoryModel_);
    componentInventoryModel_ = new RecordListModel(kComponentInventoryRoles, this);
    componentInventoryProxy_ = new SearchFilterProxy(this);
    componentInventoryProxy_->setSource(componentInventoryModel_);
    embeddedNodeModel_ = new RecordListModel(kEmbeddedNodeRoles, this);
    embeddedNodeProxy_ = new SearchFilterProxy(this);
    embeddedNodeProxy_->setSource(embeddedNodeModel_);
    embeddedAnalysisModel_ = new RecordListModel(kEmbeddedAnalysisRoles, this);
    embeddedAnalysisProxy_ = new SearchFilterProxy(this);
    embeddedAnalysisProxy_->setSource(embeddedAnalysisModel_);
    embeddedComponentsModel_ = new RecordListModel(kEmbeddedComponentRoles, this);
    researchArtifactModel_ = new RecordListModel(kResearchArtifactRoles, this);
    researchRangeModel_ = new RecordListModel(kResearchRangeRoles, this);
    researchBootModel_ = new RecordListModel(kResearchBootRoles, this);
    researchDeviceTreeModel_ = new RecordListModel(kResearchDtRoles, this);
    researchExecutableModel_ = new RecordListModel(kResearchExecRoles, this);
    cryptoModel_ = new RecordListModel(kCryptoRoles, this);
    dependencyModel_ = new RecordListModel(kDependencyRoles, this);

    loadSettings();
    refreshTheme();
    applyLanguageTranslator();
    if (QGuiApplication *gui = qobject_cast<QGuiApplication *>(QCoreApplication::instance())) {
        connect(gui, &QGuiApplication::paletteChanged, this, [this](const QPalette &) {
            if (themeMode_ == QStringLiteral("system")) {
                refreshTheme();
                emit themeChanged();
            }
        });
    }

    aiClient_ = new AiClient(this);
    connect(aiClient_, &AiClient::streamDelta, this, [this](const QString &delta) {
        ImageDocument *doc = activeDocument();
        if (streamingRow_ < 0)
            return;
        const QVariantMap rec = assistantModel_->recordAt(streamingRow_);
        const QString text = rec.value(QStringLiteral("text")).toString() + delta;
        assistantModel_->updateRecord(streamingRow_, QVariantMap{{QStringLiteral("text"), text}});
        if (doc && streamingRow_ < doc->chatHistory_.size())
            doc->chatHistory_[streamingRow_][QStringLiteral("text")] = text;
        else if (!doc && streamingRow_ < labChatHistory_.size())
            labChatHistory_[streamingRow_][QStringLiteral("text")] = text;
    });
    connect(aiClient_, &AiClient::finished, this, [this](const AiResponse &response) {
        aiBusy_ = false;
        emit aiBusyChanged();
        ImageDocument *doc = activeDocument();
        if (streamingRow_ >= 0) {
            QVariantMap rec = assistantModel_->recordAt(streamingRow_);
            if (response.ok) {
                rec.insert(QStringLiteral("text"), response.content);
                rec.insert(QStringLiteral("status"), QStringLiteral("done"));
                rec.insert(QStringLiteral("error"), QString());
                rec.insert(QStringLiteral("model"), response.model);
                rec.insert(QStringLiteral("durationText"),
                           trApp("%1 ms%2").arg(response.durationMs).arg(response.completionTokens >= 0 ? trApp(" | %1 completion tokens").arg(response.completionTokens) : QString()));
                QStringList invalidList;
                const QStringList valid = validateEvidenceReferences(response.content, pendingBundle_, &invalidList);
                rec.insert(QStringLiteral("evidenceValid"), valid);
                rec.insert(QStringLiteral("evidenceInvalid"), invalidList);
                aiLastStats_ = rec.value(QStringLiteral("durationText")).toString();
                aiLastError_.clear();
                recordTimeline(QStringLiteral("ai"), trApp("Local AI response received"),
                               trApp("%1 · %2 citation(s) valid · %3 invalid").arg(response.model).arg(valid.size()).arg(invalidList.size()));
                QList<QVariantMap> evidenceRows;
                for (const QString &id : valid) {
                    evidenceRows.append(QVariantMap{
                        {QStringLiteral("id"), id},
                        {QStringLiteral("title"), pendingBundle_.evidenceTitles.value(id, trApp("Unresolved evidence reference"))},
                        {QStringLiteral("valid"), true},
                        {QStringLiteral("kind"), pendingBundle_.evidenceTypes.value(id, QStringLiteral("context"))},
                        {QStringLiteral("confidence"), pendingBundle_.evidenceConfidences.value(id, QStringLiteral("unverified"))},
                        {QStringLiteral("preview"), pendingBundle_.evidencePreviews.value(id)},
                    });
                }
                for (const QString &id : invalidList) {
                    evidenceRows.append(QVariantMap{
                        {QStringLiteral("id"), id},
                        {QStringLiteral("title"), trApp("Citation not present in the supplied context")},
                        {QStringLiteral("valid"), false},
                        {QStringLiteral("kind"), QStringLiteral("invalid_citation")},
                        {QStringLiteral("confidence"), QStringLiteral("unverified")},
                        {QStringLiteral("preview"), trApp("The model cited an evidence ID that was not present in the supplied bounded context.")},
                    });
                }
                assistantEvidenceModel_->setRecords(evidenceRows);
                if (doc && aiSaveToProject_) {
                    if (ProjectStore *docStore = storeForDocument(doc)) {
                        QString err;
                        if (!docStore->addAiMessage(doc->sha256_, QStringLiteral("assistant"), response.content, response.model, &err))
                            showMessage(QStringLiteral("warning"), err);
                    }
                }
            } else {
                const QString state = response.cancelled ? QStringLiteral("cancelled") : QStringLiteral("error");
                rec.insert(QStringLiteral("status"), state);
                rec.insert(QStringLiteral("error"), response.error);
                rec.insert(QStringLiteral("durationText"), trApp("%1 ms").arg(response.durationMs));
                if (!response.content.isEmpty() && (rec.value(QStringLiteral("text")).toString().isEmpty() || response.content.size() > rec.value(QStringLiteral("text")).toString().size())) {
                    rec.insert(QStringLiteral("text"), response.content);
                    QStringList invalidList;
                    const QStringList valid = validateEvidenceReferences(response.content, pendingBundle_, &invalidList);
                    rec.insert(QStringLiteral("evidenceValid"), valid);
                    rec.insert(QStringLiteral("evidenceInvalid"), invalidList);
                }
                aiLastError_ = response.error;
                aiLastStats_.clear();
            }
            assistantModel_->updateRecord(streamingRow_, rec);
            if (doc && streamingRow_ < doc->chatHistory_.size()) {
                if (!response.ok)
                    doc->chatHistory_[streamingRow_][QStringLiteral("text")] = rec.value(QStringLiteral("text")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("status")] = rec.value(QStringLiteral("status")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("error")] = rec.value(QStringLiteral("error")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("durationText")] = rec.value(QStringLiteral("durationText")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceValid")] = rec.value(QStringLiteral("evidenceValid"));
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceInvalid")] = rec.value(QStringLiteral("evidenceInvalid"));
            } else if (!doc && streamingRow_ < labChatHistory_.size()) {
                labChatHistory_[streamingRow_][QStringLiteral("text")] = rec.value(QStringLiteral("text")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("status")] = rec.value(QStringLiteral("status")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("error")] = rec.value(QStringLiteral("error")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("durationText")] = rec.value(QStringLiteral("durationText")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("evidenceValid")] = rec.value(QStringLiteral("evidenceValid"));
                labChatHistory_[streamingRow_][QStringLiteral("evidenceInvalid")] = rec.value(QStringLiteral("evidenceInvalid"));
            }
        }
        streamingRow_ = -1;
        updateAssistantStatus();
        emit assistantChanged();
        updateInspector();
    });
    connect(aiClient_, &AiClient::modelsFetched, this, [this](const QStringList &models, const QString &error) {
        aiModels_.clear();
        for (const QString &m : models)
            aiModels_.append(m);
        if (!error.isEmpty()) {
            aiLastError_ = error;
        } else {
            aiLastError_.clear();
            if (aiModelName_.isEmpty() && !models.isEmpty()) {
                aiModelName_ = models.first();
                saveSetting(QStringLiteral("ai/model"), aiModelName_);
                emit aiSettingsChanged();
            }
        }
        emit aiModelsChanged();
        updateAssistantStatus();
        emit assistantChanged();
    });

    refreshProjectModels();
    refreshAmlModels();
    refreshSecurityInventoryModels();
    refreshComponentInventoryModels();
    refreshEmbeddedModels();
    refreshCryptoModels();
    refreshDependencyModels();
    updateAssistantStatus();
    updateInspector();
    checkGhidraInstallation();
    refreshManagedTools();
    initializeWorkspaceFeatures();
}

AppController::~AppController()
{
    if (jobs_)
        jobs_->shutdown();
    for (ImageDocument *doc : documents_) {
        if (doc)
            doc->closed = true;
    }
    documents_.clear();
}

void AppController::loadSettings()
{
    themeMode_ = settings_.value(QStringLiteral("ui/theme"), QStringLiteral("dark")).toString();
    if (themeMode_ != QStringLiteral("dark") && themeMode_ != QStringLiteral("light") && themeMode_ != QStringLiteral("system"))
        themeMode_ = QStringLiteral("dark");
    language_ = settings_.value(QStringLiteral("ui/language"), QStringLiteral("en")).toString();
    if (language_ != QStringLiteral("ro"))
        language_ = QStringLiteral("en");
    bytesPerRow_ = std::clamp(settings_.value(QStringLiteral("hex/bytesPerRow"), 16).toInt(), 4, 64);
    grouping_ = std::clamp(settings_.value(QStringLiteral("hex/grouping"), 1).toInt(), 1, 32);
    sidebarWidth_ = std::clamp(settings_.value(QStringLiteral("ui/sidebarWidth"), 214).toInt(), 176, 380);
    inspectorWidth_ = std::clamp(settings_.value(QStringLiteral("ui/inspectorWidth"), 342).toInt(), 260, 620);
    dockHeight_ = std::clamp(settings_.value(QStringLiteral("ui/dockHeight"), 164).toInt(), 72, 340);
    aiProvider_ = settings_.value(QStringLiteral("ai/provider"), QStringLiteral("ollama")).toString();
    if (aiProvider_ != QStringLiteral("ollama") && aiProvider_ != QStringLiteral("llamacpp"))
        aiProvider_ = QStringLiteral("ollama");
    aiEndpoint_ = settings_.value(QStringLiteral("ai/endpoint"), QStringLiteral("http://127.0.0.1:11434")).toString();
    aiModelName_ = settings_.value(QStringLiteral("ai/model"), QString()).toString();
    aiContextBudget_ = std::clamp(settings_.value(QStringLiteral("ai/contextBudget"), 4096).toInt(), 64, 32768);
    aiMaxTokens_ = std::clamp(settings_.value(QStringLiteral("ai/maxTokens"), 512).toInt(), 1, 8192);
    aiTimeoutMs_ = std::clamp(settings_.value(QStringLiteral("ai/timeoutMs"), 180000).toInt(), 1000, 600000);
    aiTemperature_ = std::clamp(settings_.value(QStringLiteral("ai/temperature"), 0.2).toDouble(), 0.0, 2.0);
    aiStreaming_ = settings_.value(QStringLiteral("ai/streaming"), true).toBool();
    aiSaveToProject_ = settings_.value(QStringLiteral("ai/saveToProject"), false).toBool();
    ghidraInstallDir_ = settings_.value(QStringLiteral("ghidra/installDir"), QString()).toString();
}

void AppController::saveSetting(const QString &key, const QVariant &value)
{
    settings_.setValue(key, value);
}

void AppController::refreshTheme()
{
    bool dark = themeMode_ == QStringLiteral("dark");
    if (themeMode_ == QStringLiteral("system")) {
        const QPalette pal = QGuiApplication::palette();
        dark = pal.color(QPalette::Window).lightness() < 128;
    }
    QVariantMap t;
    if (dark) {
        t.insert(QStringLiteral("dark"), true);
        t.insert(QStringLiteral("bg"), QStringLiteral("#0b1117"));
        t.insert(QStringLiteral("surface"), QStringLiteral("#101922"));
        t.insert(QStringLiteral("surface2"), QStringLiteral("#14202b"));
        t.insert(QStringLiteral("surface3"), QStringLiteral("#1a2835"));
        t.insert(QStringLiteral("border"), QStringLiteral("#223240"));
        t.insert(QStringLiteral("borderStrong"), QStringLiteral("#30465a"));
        t.insert(QStringLiteral("text"), QStringLiteral("#e6edf3"));
        t.insert(QStringLiteral("muted"), QStringLiteral("#8fa2b5"));
        t.insert(QStringLiteral("faint"), QStringLiteral("#5f7387"));
        t.insert(QStringLiteral("accent"), QStringLiteral("#f0a63a"));
        t.insert(QStringLiteral("accentText"), QStringLiteral("#1a1206"));
        t.insert(QStringLiteral("secondary"), QStringLiteral("#3cc8b4"));
        t.insert(QStringLiteral("success"), QStringLiteral("#4cc38a"));
        t.insert(QStringLiteral("warning"), QStringLiteral("#f0a63a"));
        t.insert(QStringLiteral("danger"), QStringLiteral("#ff6b6b"));
        t.insert(QStringLiteral("selection"), QStringLiteral("#1c3a4a"));
        t.insert(QStringLiteral("derived"), QStringLiteral("#b58cd8"));
    } else {
        t.insert(QStringLiteral("dark"), false);
        t.insert(QStringLiteral("bg"), QStringLiteral("#ece8df"));
        t.insert(QStringLiteral("surface"), QStringLiteral("#f8f5ee"));
        t.insert(QStringLiteral("surface2"), QStringLiteral("#f1ece1"));
        t.insert(QStringLiteral("surface3"), QStringLiteral("#e7e0d2"));
        t.insert(QStringLiteral("border"), QStringLiteral("#d0c7b6"));
        t.insert(QStringLiteral("borderStrong"), QStringLiteral("#b3a892"));
        t.insert(QStringLiteral("text"), QStringLiteral("#18232d"));
        t.insert(QStringLiteral("muted"), QStringLiteral("#556575"));
        t.insert(QStringLiteral("faint"), QStringLiteral("#7c8a97"));
        t.insert(QStringLiteral("accent"), QStringLiteral("#b45309"));
        t.insert(QStringLiteral("accentText"), QStringLiteral("#fffaf0"));
        t.insert(QStringLiteral("secondary"), QStringLiteral("#0f766e"));
        t.insert(QStringLiteral("success"), QStringLiteral("#15803d"));
        t.insert(QStringLiteral("warning"), QStringLiteral("#b45309"));
        t.insert(QStringLiteral("danger"), QStringLiteral("#b91c1c"));
        t.insert(QStringLiteral("selection"), QStringLiteral("#dbe9e6"));
        t.insert(QStringLiteral("derived"), QStringLiteral("#6d28d9"));
    }
    t.insert(QStringLiteral("monoFont"), QStringLiteral("DejaVu Sans Mono"));
    t.insert(QStringLiteral("uiFont"), QStringLiteral("DejaVu Sans"));
    theme_ = t;
}

void AppController::applyLanguageTranslator()
{
    if (translator_) {
        QCoreApplication::removeTranslator(translator_);
        translator_->deleteLater();
        translator_ = nullptr;
    }
    if (language_ == QStringLiteral("ro")) {
        auto *tr = new QTranslator(this);
        if (tr->load(QStringLiteral(":/i18n/firmwareScope_ro.qm"))) {
            QCoreApplication::installTranslator(tr);
            translator_ = tr;
        } else {
            delete tr;
        }
    }
}

void AppController::setThemeMode(const QString &mode)
{
    const QString m = mode.trimmed().toLower();
    if (m != QStringLiteral("dark") && m != QStringLiteral("light") && m != QStringLiteral("system"))
        return;
    if (themeMode_ == m)
        return;
    themeMode_ = m;
    saveSetting(QStringLiteral("ui/theme"), m);
    refreshTheme();
    emit themeModeChanged();
    emit themeChanged();
}

void AppController::setLanguage(const QString &language)
{
    const QString lang = language.trimmed().toLower() == QStringLiteral("ro") ? QStringLiteral("ro") : QStringLiteral("en");
    if (language_ == lang)
        return;
    language_ = lang;
    saveSetting(QStringLiteral("ui/language"), lang);
    applyLanguageTranslator();
    emit languageChanged();
    emit languageChangeRequested();
    updateAssistantStatus();
    updateInspector();
}

void AppController::setBytesPerRow(int value)
{
    const int v = std::clamp(value, 4, 64);
    if (v == bytesPerRow_)
        return;
    bytesPerRow_ = v;
    saveSetting(QStringLiteral("hex/bytesPerRow"), v);
    emit bytesPerRowChanged();
}

void AppController::setGrouping(int value)
{
    const int v = std::clamp(value, 1, 32);
    if (v == grouping_)
        return;
    grouping_ = v;
    saveSetting(QStringLiteral("hex/grouping"), v);
    emit groupingChanged();
}

void AppController::setSidebarWidth(int value)
{
    const int v = std::clamp(value, 176, 380);
    if (v == sidebarWidth_)
        return;
    sidebarWidth_ = v;
    saveSetting(QStringLiteral("ui/sidebarWidth"), v);
    emit layoutChanged();
}

void AppController::setInspectorWidth(int value)
{
    const int v = std::clamp(value, 260, 620);
    if (v == inspectorWidth_)
        return;
    inspectorWidth_ = v;
    saveSetting(QStringLiteral("ui/inspectorWidth"), v);
    emit layoutChanged();
}

void AppController::setDockHeight(int value)
{
    const int v = std::clamp(value, 72, 340);
    if (v == dockHeight_)
        return;
    dockHeight_ = v;
    saveSetting(QStringLiteral("ui/dockHeight"), v);
    emit layoutChanged();
}

QStringList AppController::layoutPresets() const
{
    const QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    QStringList names = map.keys();
    names.sort();
    return names;
}

void AppController::saveLayoutPreset(const QString &name)
{
    const QString trimmed = name.trimmed().left(40);
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Enter a layout preset name first."));
        return;
    }
    QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    if (map.size() >= 32 && !map.contains(trimmed)) {
        showMessage(QStringLiteral("warning"), trApp("Layout preset limit reached (32); remove one before adding another."));
        return;
    }
    map.insert(trimmed, QVariantMap{{QStringLiteral("sidebarWidth"), sidebarWidth_},
                                    {QStringLiteral("inspectorWidth"), inspectorWidth_},
                                    {QStringLiteral("dockHeight"), dockHeight_}});
    saveSetting(QStringLiteral("ui/layoutPresets"), map);
    emit layoutChanged();
    recordTimeline(QStringLiteral("layout"), trApp("Saved layout preset %1").arg(trimmed),
                   trApp("sidebar %1 px · inspector %2 px · dock %3 px").arg(sidebarWidth_).arg(inspectorWidth_).arg(dockHeight_));
}

void AppController::applyLayoutPreset(const QString &name)
{
    const QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    const auto it = map.constFind(name);
    if (it == map.constEnd()) {
        showMessage(QStringLiteral("info"), trApp("Layout preset '%1' was not found.").arg(name));
        return;
    }
    const QVariantMap values = it->toMap();
    sidebarWidth_ = std::clamp(values.value(QStringLiteral("sidebarWidth"), sidebarWidth_).toInt(), 176, 380);
    inspectorWidth_ = std::clamp(values.value(QStringLiteral("inspectorWidth"), inspectorWidth_).toInt(), 260, 620);
    dockHeight_ = std::clamp(values.value(QStringLiteral("dockHeight"), dockHeight_).toInt(), 72, 340);
    saveSetting(QStringLiteral("ui/sidebarWidth"), sidebarWidth_);
    saveSetting(QStringLiteral("ui/inspectorWidth"), inspectorWidth_);
    saveSetting(QStringLiteral("ui/dockHeight"), dockHeight_);
    emit layoutChanged();
    showMessage(QStringLiteral("info"), trApp("Applied layout preset '%1'.").arg(name));
}

void AppController::removeLayoutPreset(const QString &name)
{
    QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    if (!map.remove(name))
        return;
    saveSetting(QStringLiteral("ui/layoutPresets"), map);
    emit layoutChanged();
}

void AppController::resetLayout()
{
    sidebarWidth_ = 214;
    inspectorWidth_ = 342;
    dockHeight_ = 164;
    saveSetting(QStringLiteral("ui/sidebarWidth"), sidebarWidth_);
    saveSetting(QStringLiteral("ui/inspectorWidth"), inspectorWidth_);
    saveSetting(QStringLiteral("ui/dockHeight"), dockHeight_);
    emit layoutChanged();
}

// ---------------------------------------------------------------------------
// Image documents, tabs and loading
// ---------------------------------------------------------------------------

ImageDocument *AppController::documentAt(int index) const
{
    return (index >= 0 && index < static_cast<int>(documents_.size())) ? documents_[static_cast<size_t>(index)] : nullptr;
}

ImageDocument *AppController::documentForSize(int index) const
{
    return documentAt(index);
}

ImageDocument *AppController::activeDocument() const
{
    return documentAt(activeIndex_);
}

QString AppController::appVersion() const
{
    return QString::fromLatin1(kAppVersion);
}

QVariantList AppController::images() const
{
    QVariantList list;
    int idx = 0;
    for (ImageDocument *doc : documents_) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("name"), doc->name());
        m.insert(QStringLiteral("path"), doc->path());
        m.insert(QStringLiteral("sha256"), doc->sha256());
        m.insert(QStringLiteral("size"), doc->fileSize());
        m.insert(QStringLiteral("format"), doc->detectionDescription());
        m.insert(QStringLiteral("tabLabel"), doc->name().size() > 24 ? doc->name().left(21) + QStringLiteral("...") : doc->name());
        list.append(m);
    }
    return list;
}

void AppController::activateDocument(int index, bool force)
{
    const int oldIndex = activeIndex_;
    activeIndex_ = index;
    ImageDocument *doc = activeDocument();
    selectedAcpiIndex_ = selectedFindingIndex_ = selectedStringIndex_ = selectedSignatureIndex_ = -1;
    selectedAmlTableIndex_ = -1;
    acpiAslText_.clear();
    selectedGraphGuid_.clear();
    Q_UNUSED(oldIndex);
    if (doc) {
        doc->hexHighlightStart_ = kInvalidOffset;
        doc->hexHighlightLength_ = 0;
    }
    restoreChatForActiveDocument();
    if (doc) {
        hexSelStart_ = 0;
        hexSelLength_ = doc->fileSource_->size() > 0 ? 1 : 0;
        refreshHexInspection();
        refreshDocMarks(doc);
    } else {
        hexSelStart_ = hexSelLength_ = 0;
        hexInspection_.clear();
        emit hexInspectionChanged();
    }
    setHexSearchState({}, -1, QString());
    refreshAmlModels();
    refreshSecurityInventoryModels();
    refreshComponentInventoryModels();
    refreshEmbeddedModels();
    refreshCryptoModels();
    refreshDependencyModels();
    refreshGhidraBatchModels();
    updateAcpiAslText();
    emit acpiAslChanged();
    emit activeImageChanged();
    updateInspector();
    Q_UNUSED(force);
}

void AppController::setActiveImageIndex(int index)
{
    if (index < 0 || index >= static_cast<int>(documents_.size()) || index == activeIndex_)
        return;
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("Cancel or wait for the active local AI request before switching images."));
        return;
    }
    activateDocument(index, true);
}

void AppController::setActiveIndexInternal(int index)
{
    activateDocument(index, false);
}

void AppController::openImageDialog()
{
    const QStringList files = chooseOpenFiles(trApp("Open firmware or binary image"), QString(),
                                              trApp("Firmware and binary images (*.bin *.rom *.cap *.fd *.wph *.img *.efi *.exe *.dll *.elf *.so *.acpi *.dat);;All files (*)"));
    for (const QString &path : files)
        openImagePath(path);
}

bool AppController::openImagePath(const QString &path)
{
    const QFileInfo fi(path);
    if (path.trimmed().isEmpty() || !fi.exists() || !fi.isFile()) {
        showMessage(QStringLiteral("error"), trApp("Input is not an existing regular file: %1").arg(path));
        return false;
    }
    startLoadJob(fi.absoluteFilePath());
    return true;
}

void AppController::startLoadJob(const QString &path)
{
    struct LoadResult {
        std::shared_ptr<FileByteSource> source;
        std::shared_ptr<FirmwareImage> image;
        QString sha;
        AcpiScanResult acpi;
        StructureScanResult structures;
        std::vector<ExecutableRecord> records;
        std::vector<Finding> findings;
    };
    auto result = std::make_shared<LoadResult>();
    const QString fileName = QFileInfo(path).fileName();
    setStatusText(trApp("Opening %1...").arg(fileName));
    startJob(trApp("Open image: %1").arg(fileName), QStringLiteral("load"), [result, path, fileName](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(2, trApp("Opening and hashing %1...").arg(fileName));
                 auto source = FileByteSource::open(path);
                 result->source = source;
                 result->sha = sha256Hex(*source, token, [&](uint64_t done, uint64_t total) {
                     report(2 + static_cast<int>(13.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Computing SHA-256..."));
                 });
                 report(16, trApp("Parsing firmware structures..."));
                 result->image = parseFirmware(source, ParseOptions{}, token, [&](uint64_t done, uint64_t total) {
                     report(16 + static_cast<int>(28.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Parsing firmware structures..."));
                 });
                 report(46, trApp("Scanning ACPI tables..."));
                 result->acpi = scanAcpiInFirmware(*result->image, token, [&](uint64_t done, uint64_t total) {
                     report(46 + static_cast<int>(24.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning ACPI tables..."));
                 });
                 report(70, trApp("Scanning platform structure metadata..."));
                 result->structures = scanFirmwareStructures(*source, {}, token, [&](uint64_t done, uint64_t total) {
                     report(70 + static_cast<int>(10.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning platform structure metadata..."));
                 });
                 report(80, trApp("Discovering executable images..."));
                 result->records = collectExecutableRecords(*result->image, token);
                 std::vector<ExecutableInfo> infos;
                 for (const ExecutableRecord &rec : result->records)
                     infos.push_back(rec.info);
                 report(82, trApp("Building integrity and security review..."));
                 ReviewInputs ri;
                 ri.image = result->image.get();
                 ri.acpi = &result->acpi;
                 ri.executables = &infos;
                 result->findings = buildSecurityReview(ri);
                 report(100, trApp("Loaded")); }, [this, result, path]() {
                 if (!result->source || !result->image)
                     return;
                 auto *doc = new ImageDocument(nextDocId_++, path, result->source, result->image, result->sha, this);
                 doc->applyStructuresResult(result->structures);
                 std::vector<ExecutableInfo> infos;
                 for (const ExecutableRecord &rec : result->records)
                     infos.push_back(rec.info);
                 doc->replaceBaseline(result->acpi, infos, result->records, result->findings);
                 documents_.push_back(doc);
                 // Link to the active project image with the same verified hash, if present.
                 if (ProjectSession *activeSession = activeProjectSession(); activeSession && activeSession->store && activeSession->store->isOpen()) {
                     for (const ProjectImage &pi : cachedProjectImages_) {
                         if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                             doc->projectImageId = pi.id;
                             doc->projectSessionId = activeSession->id;
                             break;
                         }
                     }
                     refreshDocMarks(doc);
                     if (doc->projectImageId > 0)
                         indexDocumentKnowledge(doc, false);
                     refreshProjectTabs();
                 }
                 emit imagesChanged();
                 activateDocument(static_cast<int>(documents_.size()) - 1, true);
                 emit imagesChanged();
                 recordTimeline(QStringLiteral("image"), trApp("Opened %1").arg(doc->name()),
                                trApp("%1 · SHA-256 %2").arg(doc->detectionDescription(), doc->sha256_.left(16)));
                 setStatusText(trApp("Opened %1 (%2)").arg(doc->name(), doc->detectionDescription()));
                 showMessage(QStringLiteral("info"), trApp("Opened %1: %2, %3 node(s), %4 finding(s).").arg(doc->name(), doc->detectionDescription())
                                 .arg(doc->image_->stats.nodeCount).arg(doc->findings_.size())); }, [this, fileName](const QString &error) {
                 if (jobs_ && error == QStringLiteral("__fs_cancelled__")) {
                     setStatusText(trApp("Opening %1 cancelled.").arg(fileName));
                     return;
                 }
                 setStatusText(trApp("Failed to open %1.").arg(fileName));
                 showMessage(QStringLiteral("error"), trApp("Failed to open %1: %2").arg(fileName, error)); });
}

void AppController::closeImage(int index)
{
    ImageDocument *doc = documentAt(index);
    if (!doc)
        return;
    if (aiBusy_ && doc == activeDocument()) {
        showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before closing this image."));
        return;
    }
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    cancelJobsByTag(QStringLiteral("ghidra:%1").arg(doc->docId));
    doc->closed = true;
    const bool wasActive = index == activeIndex_;
    documents_.erase(documents_.begin() + index);
    // Comparison references are reset when any image closes to avoid stale indices.
    const bool compareAffected = (compareAIndex_ >= 0 || compareBIndex_ >= 0);
    compareAIndex_ = compareBIndex_ = -1;
    rawReady_ = structReady_ = false;
    rawResult_ = RawCompareResult{};
    structResult_ = StructuralCompareResult{};
    rawDiffModel_->clear();
    structDiffModel_->clear();
    rawSummary_.clear();
    structSummary_.clear();
    compareDetail_.clear();
    selectedRawRow_ = selectedStructRow_ = -1;
    rawSourceA_.reset();
    rawSourceB_.reset();
    if (compareAffected) {
        emit compareSelectionChanged();
        emit rawCompareChanged();
        emit structCompareChanged();
        emit compareDetailChanged();
    }
    int newActive = activeIndex_;
    if (documents_.empty())
        newActive = -1;
    else if (index < activeIndex_)
        newActive = activeIndex_ - 1;
    else if (index == activeIndex_)
        newActive = std::min(index, static_cast<int>(documents_.size()) - 1);
    activeIndex_ = newActive;
    emit imagesChanged();
    if (wasActive || documents_.empty()) {
        activateDocument(activeIndex_, true);
    } else {
        activeIndex_ = newActive;
    }
    doc->deleteLater();
}

void AppController::setStatusText(const QString &text)
{
    statusText_ = text;
    emit statusTextChanged();
}

void AppController::showMessage(const QString &level, const QString &text)
{
    messages_.append(QVariantMap{{QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))},
                                 {QStringLiteral("level"), level},
                                 {QStringLiteral("text"), text}});
    while (messages_.size() > 200)
        messages_.removeFirst();
    emit messagesChanged();
    setStatusText(text);
}

// ---------------------------------------------------------------------------
// Background job wrappers
// ---------------------------------------------------------------------------

void AppController::startJob(const QString &title, const QString &tag,
                             std::function<void(const CancellationToken &, const std::function<void(int, const QString &)> &)> work,
                             std::function<void()> onSuccess, std::function<void(const QString &)> onError)
{
    jobs_->start(title, tag, std::move(work), std::move(onSuccess), std::move(onError));
}

void AppController::cancelJobsByTag(const QString &tag)
{
    if (jobs_)
        jobs_->cancelByTag(tag);
}

QVariantList AppController::jobs() const
{
    return jobs_ ? jobs_->snapshot(48, jobFilterText_, jobFilterState_) : QVariantList{};
}

void AppController::setJobFilterText(const QString &text)
{
    const QString bounded = text.left(160);
    if (jobFilterText_ == bounded)
        return;
    jobFilterText_ = bounded;
    emit jobsChanged();
}

void AppController::setJobFilterState(const QString &state)
{
    const QString allowed = state == QStringLiteral("active") || state == QStringLiteral("finished") ||
                                    state == QStringLiteral("done") || state == QStringLiteral("failed") ||
                                    state == QStringLiteral("cancelled")
                                ? state
                                : QStringLiteral("all");
    if (jobFilterState_ == allowed)
        return;
    jobFilterState_ = allowed;
    emit jobsChanged();
}

void AppController::recordTimeline(const QString &category, const QString &title, const QString &detail)
{
    QVariantMap ev;
    ev.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    ev.insert(QStringLiteral("category"), category.left(32));
    ev.insert(QStringLiteral("title"), title.left(220));
    ev.insert(QStringLiteral("detail"), detail.left(500));
    ImageDocument *doc = activeDocument();
    ev.insert(QStringLiteral("image"), doc ? doc->name_ : QString());
    timeline_.prepend(ev);
    while (timeline_.size() > 200)
        timeline_.removeLast();
    emit timelineChanged();
}

void AppController::clearTimeline()
{
    timeline_.clear();
    emit timelineChanged();
}

void AppController::rebuildDocFindings(ImageDocument *doc)
{
    if (!doc || doc->closed || !doc->image_)
        return;
    std::vector<ExecutableInfo> infos;
    for (const ExecutableRecord &rec : doc->execRecords_)
        infos.push_back(rec.info);
    ReviewInputs ri;
    ri.image = doc->image_.get();
    ri.acpi = &doc->acpi_;
    ri.executables = &infos;
    if (doc->entropyReady && doc->entropy_.ok)
        ri.entropy = &doc->entropy_;
    doc->applyFindingsResult(buildSecurityReview(ri));
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Disassembly
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Ghidra comparison
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Inspector, selections and contextual actions
// ---------------------------------------------------------------------------

void AppController::setCurrentPage(const QString &page)
{
    if (page.trimmed().isEmpty())
        return;
    if (currentPage_ == page) {
        updateInspector();
        return;
    }
    currentPage_ = page;
    recordPageVisit(page);
    emit currentPageChanged();
    if (page == QStringLiteral("assistant"))
        updateAssistantStatus();
    if (page == QStringLiteral("relationships"))
        refreshRelationshipGraph();
    if (page == QStringLiteral("securityinventory")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->securityInventoryState_ == QStringLiteral("idle"))
            runSecurityInventory();
    }
    if (page == QStringLiteral("components")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->componentInventoryState_ == QStringLiteral("idle"))
            runComponentInventory();
    }
    if (page == QStringLiteral("embedded")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->embeddedState_ == QStringLiteral("idle"))
            runEmbeddedAnalysis();
    }
    if (page == QStringLiteral("layout")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->researchState_ == QStringLiteral("idle"))
            runEmbeddedResearch();
    }
    if (page == QStringLiteral("intelligence"))
        intelRefreshHistory();
    if (page == QStringLiteral("ghidra")) {
        refreshGhidraBatchModels();
        refreshGhidraProjects();
    }
    updateInspector();
}

void AppController::selectTreeNode(int nodeId)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    if (doc->treeModel_->node(nodeId) == nullptr)
        return;
    doc->treeModel_->selectNode(nodeId);
    attachHexSourceFromNode(doc, nodeId, false);
    updateInspector();
}

// ---------------------------------------------------------------------------
// Relationship graph workspace
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Hex workspace
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// On-demand analysis jobs
// ---------------------------------------------------------------------------

void AppController::runStrings()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->stringsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setStringsState(QStringLiteral("running"));
    doc->setStringsError(QString());
    auto result = std::make_shared<StringScanResult>();
    startJob(trApp("Extract strings"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = extractStrings(*source, StringOptions{4, 1024, 20000, true, true, true, true}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                            report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Scanning strings..."));
                                                                                                                                                        }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyStringsResult(*result);
                 if (ptr->projectImageId > 0)
                     indexDocumentKnowledge(ptr.data(), false);
                 showMessage(QStringLiteral("info"), trApp("String extraction completed: %1 candidate(s).").arg(ptr->strings_.totalFound)); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setStringsState(QStringLiteral("failed"));
                 ptr->setStringsError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runEntropy()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->entropyState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setEntropyState(QStringLiteral("running"));
    doc->setEntropyError(QString());
    auto result = std::make_shared<EntropyResult>();
    startJob(trApp("Entropy analysis"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = computeEntropy(*source, EntropyOptions{4096}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                             report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Computing window entropy..."));
                                                                                                                                                         }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyEntropyResult(*result, 4096);
                 rebuildDocFindings(ptr.data());
                 if (ptr->entropy_.ok)
                     showMessage(QStringLiteral("info"), trApp("Entropy analysis completed: mean %1, max %2 bits/byte over %3 windows.")
                                     .arg(ptr->entropy_.meanEntropy, 0, 'f', 3).arg(ptr->entropy_.maxEntropy, 0, 'f', 3).arg(ptr->entropy_.points.size()));
                 else
                     showMessage(QStringLiteral("error"), ptr->entropy_.error); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setEntropyState(QStringLiteral("failed"));
                 ptr->setEntropyError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runSignatures()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->signaturesState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setSignaturesState(QStringLiteral("running"));
    auto result = std::make_shared<SignatureScanResult>();
    startJob(trApp("Signature scan"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = scanSignatures(*source, SignatureOptions{5000}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                           report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Scanning signatures..."));
                                                                                                                                                       }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applySignaturesResult(*result);
                 showMessage(QStringLiteral("info"), trApp("Signature scan completed: %1 hit(s).").arg(ptr->signatures_.hits.size())); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setSignaturesState(QStringLiteral("failed"));
                 ptr->setAnalysisError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runStatistics()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->statsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setStatsState(QStringLiteral("running"));
    auto result = std::make_shared<StatisticsResult>();
    startJob(trApp("Byte statistics"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = computeStatistics(*source, StatisticsOptions{}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                            report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Computing byte statistics..."));
                                                                                                                                                        }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyStatisticsResult(*result);
                 showMessage(QStringLiteral("info"), trApp("Byte statistics completed: %1 duplicate block group(s).").arg(ptr->statistics_.duplicateGroups)); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setStatsState(QStringLiteral("failed"));
                 ptr->setAnalysisError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::refreshBaseline()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->findingsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setAcpiState(QStringLiteral("running"));
    doc->setExecutablesState(QStringLiteral("running"));
    doc->setFindingsState(QStringLiteral("running"));
    doc->setAnalysisError(QString());
    auto acpi = std::make_shared<AcpiScanResult>();
    auto records = std::make_shared<std::vector<ExecutableRecord>>();
    startJob(trApp("Refresh baseline review"), tag, [acpi, records, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Parsing firmware structures..."));
                 auto image = parseFirmware(source, ParseOptions{}, token);
                 report(35, trApp("Scanning ACPI tables..."));
                 *acpi = scanAcpiInFirmware(*image, token, [&](uint64_t done, uint64_t total) {
                     report(35 + static_cast<int>(45.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning ACPI tables..."));
                 });
                 report(80, trApp("Discovering executables..."));
                 *records = collectExecutableRecords(*image, token); }, [this, ptr, acpi, records]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyAcpiResult(*acpi);
                 ptr->applyExecutablesResult(*records);
                 rebuildDocFindings(ptr.data());
                 if (activeDocument() == ptr.data()) {
                     refreshAmlModels();
                     refreshSecurityInventoryModels();
                     refreshComponentInventoryModels();
                     updateAcpiAslText();
                     emit acpiAslChanged();
                 }
                 showMessage(QStringLiteral("info"), trApp("Baseline review refreshed: %1 ACPI table(s), %2 executable(s), %3 finding(s).")
                                 .arg(ptr->acpi_.tables.size()).arg(ptr->execRecords_.size()).arg(ptr->findings_.size())); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 const QString text = error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error;
                 ptr->setAcpiState(QStringLiteral("failed"));
                 ptr->setExecutablesState(QStringLiteral("failed"));
                 ptr->setFindingsState(QStringLiteral("failed"));
                 ptr->setAnalysisError(text); });
}

// ---------------------------------------------------------------------------
// Ghidra workflow
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Local AI assistant settings and context
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Project workspace
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Reports, manifests and graph export
// ---------------------------------------------------------------------------

void AppController::cancelJob(int id)
{
    if (jobs_)
        jobs_->cancel(id);
}

void AppController::goToHexOffset(qint64 offset, int length)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_ || doc->fileSource_->size() == 0)
        return;
    const uint64_t total = doc->fileSource_->size();
    const uint64_t start = std::min<uint64_t>(offset > 0 ? static_cast<uint64_t>(offset) : 0, total - 1);
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(length > 0 ? static_cast<uint64_t>(length) : 64, total - start));
    doc->setHexHighlight(start, take);
    hexSelStart_ = start;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(doc->fileSource_, trApp("Original image bytes (physical offsets)"), false, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(start, take);
}

} // namespace fs

#include "AppController.moc"
