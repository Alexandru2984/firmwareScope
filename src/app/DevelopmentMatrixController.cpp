#include "app/AppController.h"

#include "development/DevelopmentCapabilities.h"
#include "development/DevelopmentMatrix.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentWorkspace.h"

#include <QCoreApplication>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace fs {
namespace {

QString trAppM(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

void refreshMatrixLists(const QString &workspace, QVariantList &buildList, QVariantList &validationList)
{
    buildList.clear();
    validationList.clear();
    if (workspace.trimmed().isEmpty() || !QFileInfo::exists(developmentStorePath(workspace)))
        return;
    DevelopmentStore store;
    if (!store.openReadOnly(developmentStorePath(workspace), nullptr))
        return;
    for (const DevelopmentBuildMatrixRecord &r : store.listBuildMatrices(100, nullptr)) {
        const QJsonObject m = QJsonDocument::fromJson(r.matrixJson.toUtf8()).object();
        buildList.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("name"), r.name}, {QStringLiteral("state"), r.state}, {QStringLiteral("updatedAt"), r.updatedAt}, {QStringLiteral("summary"), m.value(QStringLiteral("summary")).toObject()}, {QStringLiteral("itemCount"), m.value(QStringLiteral("items")).toArray().size()}}.toVariantMap());
    }
    for (const DevelopmentValidationMatrixRecord &r : store.listValidationMatrices(100, nullptr)) {
        const QJsonObject m = QJsonDocument::fromJson(r.matrixJson.toUtf8()).object();
        validationList.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("name"), r.name}, {QStringLiteral("state"), r.state}, {QStringLiteral("buildMatrixId"), r.buildMatrixId}, {QStringLiteral("updatedAt"), r.updatedAt}, {QStringLiteral("summary"), m.value(QStringLiteral("summary")).toObject()}, {QStringLiteral("itemCount"), m.value(QStringLiteral("items")).toArray().size()}}.toVariantMap());
    }
    store.close();
}

} // namespace

void AppController::devRefreshArchitecture(const QString &edk2SourcePath)
{
    const QString ws = devWorkspace_;
    const QString edk2 = edk2SourcePath.trimmed();
    struct Result {
        bool ok = false;
        QString error;
        QJsonObject catalog;
        QJsonObject readiness;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("architecture"));
    devInfo_.insert(QStringLiteral("message"), trAppM("Inspecting local architecture capabilities, trusted toolchains, emulators and reference firmware (read-only)…"));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppM("Inspect architecture capabilities"), QStringLiteral("development"), [result, ws, edk2](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(20, trAppM("Probing architecture compilers, emulators and firmware paths…"));
                 const DevelopmentArchitectureCatalog catalog = inspectDevelopmentArchitectures(ws, token);
                 result->catalog = catalog.toJson();
                 result->readiness = inspectDevelopmentEdk2Readiness(edk2, token).toJson();
                 result->ok = catalog.ok;
                 report(90, trAppM("Loading recorded build and validation matrices…")); }, [this, result]() {
                 devArchCatalog_ = result->catalog.toVariantMap();
                 devArchitectures_ = result->catalog.value(QStringLiteral("architectures")).toArray().toVariantList();
                 devVirtualPlatforms_ = result->catalog.value(QStringLiteral("platforms")).toArray().toVariantList();
                 devEdk2Readiness_ = result->readiness.toVariantMap();
                 refreshMatrixLists(devWorkspace_, devBuildMatrices_, devValidationMatrices_);
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 devInfo_.insert(QStringLiteral("error"), QString());
                 devInfo_.insert(QStringLiteral("message"), result->ok
                                     ? trAppM("Architecture capability inspection complete. Static format support, toolchain availability, platform readiness and recorded verification are reported independently.")
                                     : trAppM("Architecture capability inspection did not complete."));
                 emit devArchitectureChanged();
                 emit devMatrixChanged();
                 emit devChanged(); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppM("Architecture capability inspection cancelled.") : error;
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 devInfo_.insert(QStringLiteral("error"), msg.left(500));
                 devInfo_.insert(QStringLiteral("message"), msg.left(500));
                 emit devChanged(); });
}

void AppController::devPlanBuildMatrix(const QString &name, const QString &itemsJson, int concurrency, bool allowCache)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppM("Open a development workspace before planning a build matrix."));
        return;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(itemsJson.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isArray()) {
        devInfo_.insert(QStringLiteral("error"), trAppM("Matrix item specification is not a valid JSON array: %1").arg(pe.errorString().left(200)));
        emit devChanged();
        showMessage(QStringLiteral("warning"), devInfo_.value(QStringLiteral("error")).toString());
        return;
    }
    QVector<QJsonObject> items;
    for (const QJsonValue &v : doc.array()) {
        if (v.isObject() && items.size() < 64)
            items.append(v.toObject());
    }
    QString err;
    const DevelopmentBuildMatrix matrix = planDevelopmentBuildMatrix(devWorkspace_, name, items, QString(), std::clamp(concurrency, 1, 4), allowCache, CancellationToken{}, &err);
    if (!err.isEmpty() && matrix.id.isEmpty()) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        devInfo_.insert(QStringLiteral("message"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devSelectedBuildMatrix_ = developmentBuildMatrixToJson(matrix).toVariantMap();
    devSelectedBuildMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentBuildMatrixMarkdown(matrix));
    refreshMatrixLists(devWorkspace_, devBuildMatrices_, devValidationMatrices_);
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppM("Planned build matrix %1: %2 item(s), ready %3, unavailable %4, unsupported %5. Unsupported/unavailable combinations are never executed.")
                                                   .arg(matrix.id.left(64))
                                                   .arg(matrix.items.size())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("ready")).toInt())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
    emit devMatrixChanged();
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devRunBuildMatrix(const QString &matrixId, int concurrency, bool allowCache)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppM("Open a development workspace and select a planned build matrix first."));
        return;
    }
    const QString ws = devWorkspace_;
    const QString id = matrixId.trimmed();
    const int conc = std::clamp(concurrency, 1, 4);
    struct Result {
        DevelopmentBuildMatrix matrix;
        QString error;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("matrix"));
    devInfo_.insert(QStringLiteral("message"), trAppM("Running bounded build matrix %1 with concurrency %2; ready items only, cancellation and failure isolation enabled…").arg(id.left(64)).arg(conc));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppM("Run build matrix"), QStringLiteral("development"), [result, ws, id, conc, allowCache](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { result->matrix = runDevelopmentBuildMatrix(ws, id, allowCache, conc, token, [&](const QString &message, int percent) { report(std::clamp(percent, 0, 100), message.left(200)); }, &result->error); }, [this, result]() {
                 const DevelopmentBuildMatrix &m = result->matrix;
                 devSelectedBuildMatrix_ = developmentBuildMatrixToJson(m).toVariantMap();
                 devSelectedBuildMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentBuildMatrixMarkdown(m));
                 refreshMatrixLists(devWorkspace_, devBuildMatrices_, devValidationMatrices_);
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 devInfo_.insert(QStringLiteral("error"), result->error.left(500));
                 devInfo_.insert(QStringLiteral("message"), trAppM("Build matrix %1 finished: state=%2, completed=%3, cacheHits=%4, unavailable=%5, unsupported=%6.")
                                                                     .arg(m.id.left(64), m.state)
                                                                     .arg(m.summary.value(QStringLiteral("completed")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("cacheHits")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
                 emit devMatrixChanged();
                 emit devChanged();
                 if (!m.id.isEmpty())
                     devSelectBuildMatrix(m.id);
                 showMessage(m.state == QStringLiteral("failed") || m.state == QStringLiteral("partial") ? QStringLiteral("warning") : QStringLiteral("success"),
                             devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppM("Build matrix cancelled; active build processes were cleaned and completed results preserved.") : error;
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 devInfo_.insert(QStringLiteral("error"), msg.left(500));
                 devInfo_.insert(QStringLiteral("message"), msg.left(500));
                 emit devChanged();
                 showMessage(QStringLiteral("warning"), msg.left(300)); });
}

void AppController::devSelectBuildMatrix(const QString &matrixId)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    if (!store.openReadOnly(developmentStorePath(devWorkspace_), nullptr))
        return;
    DevelopmentBuildMatrix matrix;
    if (loadDevelopmentBuildMatrix(store, matrixId.trimmed(), matrix, nullptr)) {
        devSelectedBuildMatrix_ = developmentBuildMatrixToJson(matrix).toVariantMap();
        devSelectedBuildMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentBuildMatrixMarkdown(matrix));
    }
    store.close();
    emit devMatrixChanged();
}

void AppController::devReadSelectedBuildMatrixSummary(const QString &matrixId)
{
    devSelectBuildMatrix(matrixId);
}

void AppController::devPlanValidationMatrix(const QString &name, const QString &itemsJson, const QString &buildMatrixId, int concurrency)
{
    if (devWorkspace_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppM("Open a development workspace before planning a validation matrix."));
        return;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(itemsJson.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isArray()) {
        devInfo_.insert(QStringLiteral("error"), trAppM("Validation matrix item specification is not a valid JSON array: %1").arg(pe.errorString().left(200)));
        emit devChanged();
        showMessage(QStringLiteral("warning"), devInfo_.value(QStringLiteral("error")).toString());
        return;
    }
    QVector<QJsonObject> items;
    for (const QJsonValue &v : doc.array()) {
        if (v.isObject() && items.size() < 64)
            items.append(v.toObject());
    }
    QString err;
    const DevelopmentValidationMatrix matrix = planDevelopmentValidationMatrix(devWorkspace_, name, items, buildMatrixId, std::clamp(concurrency, 1, 4), CancellationToken{}, &err);
    if (!err.isEmpty() && matrix.id.isEmpty()) {
        devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        devInfo_.insert(QStringLiteral("error"), err.left(500));
        emit devChanged();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devSelectedValidationMatrix_ = developmentValidationMatrixToJson(matrix).toVariantMap();
    devSelectedValidationMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentValidationMatrixMarkdown(matrix));
    refreshMatrixLists(devWorkspace_, devBuildMatrices_, devValidationMatrices_);
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    devInfo_.insert(QStringLiteral("error"), QString());
    devInfo_.insert(QStringLiteral("message"), trAppM("Planned validation matrix %1: %2 item(s), ready %3, unavailable %4, unsupported %5.")
                                                   .arg(matrix.id.left(64))
                                                   .arg(matrix.items.size())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("ready")).toInt())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                                                   .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
    emit devMatrixChanged();
    emit devChanged();
    showMessage(QStringLiteral("success"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devRunValidationMatrix(const QString &matrixId, int concurrency)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppM("Open a development workspace and select a planned validation matrix first."));
        return;
    }
    const QString ws = devWorkspace_;
    const QString id = matrixId.trimmed();
    const int conc = std::clamp(concurrency, 1, 4);
    struct Result {
        DevelopmentValidationMatrix matrix;
        QString error;
    };
    auto result = std::make_shared<Result>();
    devInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    devInfo_.insert(QStringLiteral("task"), QStringLiteral("validation-matrix"));
    devInfo_.insert(QStringLiteral("message"), trAppM("Running bounded isolated validation matrix %1 with concurrency %2; ready compatible items only…").arg(id.left(64)).arg(conc));
    devInfo_.insert(QStringLiteral("error"), QString());
    emit devChanged();
    startJob(trAppM("Run validation matrix"), QStringLiteral("development"), [result, ws, id, conc](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { result->matrix = runDevelopmentValidationMatrix(ws, id, conc, token, [&](const QString &message, int percent) { report(std::clamp(percent, 0, 100), message.left(200)); }, &result->error); }, [this, result]() {
                 const DevelopmentValidationMatrix &m = result->matrix;
                 devSelectedValidationMatrix_ = developmentValidationMatrixToJson(m).toVariantMap();
                 devSelectedValidationMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentValidationMatrixMarkdown(m));
                 refreshMatrixLists(devWorkspace_, devBuildMatrices_, devValidationMatrices_);
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 devInfo_.insert(QStringLiteral("error"), result->error.left(500));
                 devInfo_.insert(QStringLiteral("message"), trAppM("Validation matrix %1 finished: state=%2, passed=%3, completed=%4, unavailable=%5, unsupported=%6.")
                                                                     .arg(m.id.left(64), m.state)
                                                                     .arg(m.summary.value(QStringLiteral("passed")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("completed")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                                                                     .arg(m.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
                 emit devMatrixChanged();
                 emit devChanged();
                 if (!m.id.isEmpty())
                     devSelectValidationMatrix(m.id);
                 showMessage(m.state == QStringLiteral("failed") || m.state == QStringLiteral("partial") ? QStringLiteral("warning") : QStringLiteral("success"),
                             devInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppM("Validation matrix cancelled; owned QEMU processes were cleaned and completed results preserved.") : error;
                 devInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 devInfo_.insert(QStringLiteral("error"), msg.left(500));
                 devInfo_.insert(QStringLiteral("message"), msg.left(500));
                 emit devChanged();
                 showMessage(QStringLiteral("warning"), msg.left(300)); });
}

void AppController::devSelectValidationMatrix(const QString &matrixId)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    if (!store.openReadOnly(developmentStorePath(devWorkspace_), nullptr))
        return;
    DevelopmentValidationMatrix matrix;
    if (loadDevelopmentValidationMatrix(store, matrixId.trimmed(), matrix, nullptr)) {
        devSelectedValidationMatrix_ = developmentValidationMatrixToJson(matrix).toVariantMap();
        devSelectedValidationMatrix_.insert(QStringLiteral("markdown"), renderDevelopmentValidationMatrixMarkdown(matrix));
    }
    store.close();
    emit devMatrixChanged();
}

void AppController::devCompareBuildMatrix(const QString &matrixId)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    if (!store.openReadOnly(developmentStorePath(devWorkspace_), nullptr)) {
        showMessage(QStringLiteral("warning"), trAppM("Cannot open development workspace store for matrix comparison."));
        return;
    }
    DevelopmentBuildMatrix matrix;
    QString err;
    if (!loadDevelopmentBuildMatrix(store, matrixId.trimmed(), matrix, &err)) {
        store.close();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    const QJsonObject cmp = compareDevelopmentBuildMatrix(store, matrix, &err);
    store.close();
    if (!err.isEmpty()) {
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devMatrixComparison_ = cmp.toVariantMap();
    devInfo_.insert(QStringLiteral("message"), trAppM("Build matrix comparison generated: %1").arg(cmp.value(QStringLiteral("conclusion")).toString().left(300)));
    emit devMatrixChanged();
    emit devChanged();
    showMessage(QStringLiteral("info"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devCompareValidationMatrix(const QString &matrixId)
{
    if (devWorkspace_.isEmpty() || matrixId.trimmed().isEmpty())
        return;
    DevelopmentStore store;
    if (!store.openReadOnly(developmentStorePath(devWorkspace_), nullptr)) {
        showMessage(QStringLiteral("warning"), trAppM("Cannot open development workspace store for validation matrix comparison."));
        return;
    }
    DevelopmentValidationMatrix matrix;
    QString err;
    if (!loadDevelopmentValidationMatrix(store, matrixId.trimmed(), matrix, &err)) {
        store.close();
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    const QJsonObject cmp = compareDevelopmentValidationMatrix(store, matrix, &err);
    store.close();
    if (!err.isEmpty()) {
        showMessage(QStringLiteral("error"), err.left(300));
        return;
    }
    devMatrixComparison_ = cmp.toVariantMap();
    devInfo_.insert(QStringLiteral("message"), trAppM("Validation matrix comparison generated: %1").arg(cmp.value(QStringLiteral("conclusion")).toString().left(300)));
    emit devMatrixChanged();
    emit devChanged();
    showMessage(QStringLiteral("info"), devInfo_.value(QStringLiteral("message")).toString());
}

void AppController::devRecallArchitectureContext()
{
    askAssistant(QStringLiteral("architecture"));
}

} // namespace fs
