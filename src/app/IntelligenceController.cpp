#include "app/AppController.h"

#include "core/Version.h"
#include "intelligence/FirmwareIntelligenceService.h"
#include "intelligence/IntelligenceReport.h"
#include "intelligence/IntelligenceStore.h"
#include "reporting/Reporting.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>

#include <algorithm>

namespace fs {
namespace {

QString trAppI(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

bool isHex64Intel(const QString &s)
{
    if (s.size() != 64)
        return false;
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F')))
            return false;
    }
    return true;
}

QVariantMap intelSelectedMap(const FirmwareAnalysisResult &result)
{
    QVariantMap m = result.snapshot.toAnalyticalJson().toVariantMap();
    m.insert(QStringLiteral("cacheKey"), result.cacheKey);
    m.insert(QStringLiteral("cacheHit"), result.cacheHit);
    m.insert(QStringLiteral("sourcePath"), result.sourcePath);
    m.insert(QStringLiteral("analysisTimestamp"), result.analysisTimestamp);
    m.insert(QStringLiteral("analyticalDigest"), result.snapshot.analyticalDigest());
    return m;
}

QVariantMap intelComparisonMap(const FirmwareAnalysisResult &base, const FirmwareAnalysisResult &target,
                               const FirmwareComparisonResult &comparison, const QString &id)
{
    QVariantMap m = comparison.toAnalyticalJson().toVariantMap();
    m.insert(QStringLiteral("id"), id);
    m.insert(QStringLiteral("analyticalDigest"), comparison.analyticalDigest());
    m.insert(QStringLiteral("baselineName"), base.snapshot.imageName);
    m.insert(QStringLiteral("targetName"), target.snapshot.imageName);
    m.insert(QStringLiteral("baselineSha256"), base.snapshot.sha256);
    m.insert(QStringLiteral("targetSha256"), target.snapshot.sha256);
    m.insert(QStringLiteral("baselineCacheKey"), base.cacheKey);
    m.insert(QStringLiteral("targetCacheKey"), target.cacheKey);
    return m;
}

} // namespace

void AppController::setIntelWorkspace(const QString &dir)
{
    const QString normalized = dir.trimmed().isEmpty() ? QString() : QDir(dir.trimmed()).absolutePath();
    if (intelWorkspace_ == normalized)
        return;
    cancelJobsByTag(QStringLiteral("intelligence"));
    cancelJobsByTag(QStringLiteral("intelligence-preview"));
    ++intelGeneration_;
    ++intelPreviewGeneration_;
    intelWorkspace_ = normalized;
    intelSelected_ = {};
    intelComparison_ = {};
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}};
    intelSelectedResult_ = FirmwareAnalysisResult{};
    intelHasSelected_ = false;
    intelInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                             {QStringLiteral("progress"), 0},
                             {QStringLiteral("message"), trAppI("Select a firmware image to run bounded read-only static intelligence analysis into the project-local workspace.")},
                             {QStringLiteral("error"), QString()}};
    intelRefreshHistory();
    emit intelSelectedChanged();
    emit intelComparisonChanged();
    emit intelPreviewChanged();
    emit intelChanged();
}

void AppController::intelRefreshHistory()
{
    QString err;
    QVariantList analyses;
    const QVector<QJsonObject> rows = listIntelligenceHistory(intelWorkspace_, &err);
    for (const QJsonObject &o : rows)
        analyses.append(o.toVariantMap());
    intelAnalyses_ = analyses;
    QVariantList comparisons;
    const QVector<QJsonObject> comps = listIntelligenceComparisons(intelWorkspace_, &err);
    for (const QJsonObject &o : comps)
        comparisons.append(o.toVariantMap());
    intelComparisons_ = comparisons;
    emit intelHistoryChanged();
}

void AppController::intelAnalyze(const QString &path)
{
    const QString trimmed = path.trimmed();
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter or choose a firmware image path before analyzing."));
        return;
    }
    if (intelInfo_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        showMessage(QStringLiteral("warning"), trAppI("An intelligence analysis is already running. Wait for completion or cancel it before starting another."));
        return;
    }
    const QString ws = intelWorkspace_.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : intelWorkspace_;
    const int generation = ++intelGeneration_;
    struct Result {
        FirmwareAnalysisResult analysis;
    };
    auto result = std::make_shared<Result>();
    intelInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    intelInfo_.insert(QStringLiteral("progress"), 0);
    intelInfo_.insert(QStringLiteral("error"), QString());
    intelInfo_.insert(QStringLiteral("task"), QStringLiteral("analysis"));
    intelInfo_.insert(QStringLiteral("sourcePath"), trimmed);
    intelInfo_.insert(QStringLiteral("message"), trAppI("Ingesting firmware in read-only mode: hashing, format detection, recursive inspection, security rules and components…"));
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}};
    emit intelChanged();
    emit intelPreviewChanged();
    startJob(trAppI("Analyze firmware intelligence"), QStringLiteral("intelligence"), [result, trimmed, ws](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 FirmwareIntelligenceServiceOptions opts;
                 opts.workspaceDir = ws;
                 opts.scan.timeoutMs = 120000;
                 result->analysis = analyzeFirmwareIntelligence(trimmed, opts, token, [&](uint64_t done, uint64_t total) {
                     if (total > 0)
                         report(static_cast<int>((std::min<uint64_t>(done, total) * 100) / total), trAppI("Static analysis in progress…"));
                 }); }, [this, result, generation, trimmed]() {
                 if (generation != intelGeneration_)
                     return;
                 if (!result->analysis.ok) {
                     const bool cancelled = result->analysis.cancelled || result->analysis.error == QStringLiteral("__fs_cancelled__");
                     const QString message = cancelled ? trAppI("Intelligence analysis cancelled; temporary inventory was cleaned and no partial result replaced the selection.")
                                                       : trAppI("Intelligence analysis failed: %1").arg(result->analysis.error.left(500));
                     intelInfo_.insert(QStringLiteral("state"), cancelled ? QStringLiteral("cancelled") : QStringLiteral("failed"));
                     intelInfo_.insert(QStringLiteral("error"), cancelled ? QString() : result->analysis.error.left(500));
                     intelInfo_.insert(QStringLiteral("message"), message);
                     emit intelChanged();
                     showMessage(cancelled ? QStringLiteral("warning") : QStringLiteral("error"), message.left(400));
                     return;
                 }
                 intelSelectedResult_ = result->analysis;
                 intelHasSelected_ = true;
                 intelSelected_ = intelSelectedMap(intelSelectedResult_);
                 intelInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 intelInfo_.insert(QStringLiteral("progress"), 100);
                 intelInfo_.insert(QStringLiteral("error"), QString());
                 intelInfo_.insert(QStringLiteral("cacheHit"), result->analysis.cacheHit);
                 intelInfo_.insert(QStringLiteral("cacheKey"), result->analysis.cacheKey);
                 intelInfo_.insert(QStringLiteral("analyticalDigest"), intelSelectedResult_.snapshot.analyticalDigest());
                 const FirmwareAnalysisSnapshot &s = intelSelectedResult_.snapshot;
                 const QString msg = trAppI("Analysis complete: %1 finding(s), %2 component(s), %3 binary record(s), %4 inventory entries (%5 cache).").arg(s.findings.size()).arg(s.components.size()).arg(s.binaries.size()).arg(s.inventory.size()).arg(result->analysis.cacheHit ? trAppI("content-addressed cache hit") : trAppI("fresh execution"));
                 intelInfo_.insert(QStringLiteral("message"), msg);
                 emit intelSelectedChanged();
                 emit intelChanged();
                 intelRefreshHistory();
                 recordTimeline(QStringLiteral("intelligence"), trAppI("Firmware intelligence analysis"), msg);
                 showMessage(QStringLiteral("success"), msg.left(400)); }, [this, generation](const QString &error) {
                 if (generation != intelGeneration_)
                     return;
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppI("Intelligence analysis cancelled; temporary files were cleaned.")
                                                                                 : trAppI("Intelligence analysis failed: %1").arg(error.left(500));
                 intelInfo_.insert(QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed"));
                 intelInfo_.insert(QStringLiteral("error"), error.left(500));
                 intelInfo_.insert(QStringLiteral("message"), msg);
                 emit intelChanged();
                 showMessage(QStringLiteral("warning"), msg.left(400)); });
}

void AppController::intelChooseFirmware()
{
    const QString start = QFileInfo(intelSelectedResult_.sourcePath).absolutePath();
    const QString path = QFileDialog::getOpenFileName(nullptr, trAppI("Choose firmware image for static intelligence analysis"),
                                                      start.isEmpty() ? QDir::homePath() : start,
                                                      trAppI("Firmware / images (*.bin *.fd *.rom *.img *.cpio *.sqfs *.squashfs *.cramfs *.ext2 *.ext4 *.gz *.xz *.efi *.elf);;All files (*)"));
    if (!path.isEmpty())
        intelAnalyze(path);
}

void AppController::intelCancel()
{
    cancelJobsByTag(QStringLiteral("intelligence"));
    cancelJobsByTag(QStringLiteral("intelligence-preview"));
    if (intelInfo_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        intelInfo_.insert(QStringLiteral("message"), trAppI("Cancellation requested; active parsers check the token and clean owned temporary files before returning."));
        emit intelChanged();
    }
    if (intelPreview_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        intelPreview_.insert(QStringLiteral("state"), QStringLiteral("cancelled"));
        intelPreview_.insert(QStringLiteral("message"), trAppI("Preview cancelled."));
        emit intelPreviewChanged();
    }
}

void AppController::intelSelectAnalysis(const QString &keyOrSha)
{
    const QString key = keyOrSha.trimmed();
    if (key.isEmpty())
        return;
    FirmwareAnalysisResult loaded;
    QString err;
    bool ok = false;
    if (isHex64Intel(key)) {
        ok = loadIntelligenceAnalysisBySha(intelWorkspace_, key, &loaded, &err);
        if (!ok) {
            QString err2;
            ok = loadIntelligenceAnalysis(intelWorkspace_, key, &loaded, &err2);
            if (!ok)
                err = err2;
        }
    } else {
        ok = loadIntelligenceAnalysis(intelWorkspace_, key, &loaded, &err);
    }
    if (!ok) {
        showMessage(QStringLiteral("warning"), trAppI("Could not load stored analysis: %1").arg(err.left(300)));
        return;
    }
    intelSelectedResult_ = loaded;
    intelHasSelected_ = true;
    intelSelected_ = intelSelectedMap(intelSelectedResult_);
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}};
    intelInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    intelInfo_.insert(QStringLiteral("progress"), 100);
    intelInfo_.insert(QStringLiteral("error"), QString());
    intelInfo_.insert(QStringLiteral("cacheHit"), true);
    intelInfo_.insert(QStringLiteral("cacheKey"), loaded.cacheKey);
    intelInfo_.insert(QStringLiteral("sourcePath"), loaded.sourcePath);
    intelInfo_.insert(QStringLiteral("analyticalDigest"), loaded.snapshot.analyticalDigest());
    intelInfo_.insert(QStringLiteral("message"), trAppI("Loaded verified stored analysis %1 for %2.").arg(loaded.cacheKey.left(16), loaded.snapshot.imageName.left(160)));
    emit intelSelectedChanged();
    emit intelPreviewChanged();
    emit intelChanged();
}

void AppController::intelCompare(const QString &baseline, const QString &target)
{
    const QString baseArg = baseline.trimmed();
    const QString targetArg = target.trimmed();
    if (baseArg.isEmpty() || targetArg.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select both baseline and target firmware (stored analysis keys or image paths) before comparing."));
        return;
    }
    if (intelInfo_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        showMessage(QStringLiteral("warning"), trAppI("An intelligence job is already running. Wait for completion or cancel it before comparing."));
        return;
    }
    const QString ws = intelWorkspace_.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : intelWorkspace_;
    const int generation = ++intelGeneration_;
    struct Result {
        FirmwareAnalysisResult base;
        FirmwareAnalysisResult target;
        FirmwareComparisonResult comparison;
        QString comparisonId;
        QString error;
        bool cancelled = false;
    };
    auto result = std::make_shared<Result>();
    intelInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    intelInfo_.insert(QStringLiteral("progress"), 0);
    intelInfo_.insert(QStringLiteral("error"), QString());
    intelInfo_.insert(QStringLiteral("task"), QStringLiteral("comparison"));
    intelInfo_.insert(QStringLiteral("message"), trAppI("Preparing deterministic differential analysis over two firmware snapshots…"));
    emit intelChanged();
    startJob(trAppI("Compare firmware intelligence"), QStringLiteral("intelligence"), [result, baseArg, targetArg, ws](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 FirmwareIntelligenceServiceOptions opts;
                 opts.workspaceDir = ws;
                 opts.scan.timeoutMs = 120000;
                 auto resolve = [&](const QString &arg, int progressBase, const QString &label) -> bool {
                     token.throwIfCancelled();
                     if (QFileInfo::exists(arg)) {
                         FirmwareAnalysisResult r = analyzeFirmwareIntelligence(arg, opts, token, [&](uint64_t done, uint64_t total) {
                             if (total > 0)
                                 report(progressBase + static_cast<int>((std::min<uint64_t>(done, total) * 40) / total), trAppI("Analyzing %1…").arg(label));
                         });
                         if (!r.ok) {
                             result->cancelled = r.cancelled;
                             result->error = r.error;
                             return false;
                         }
                         if (label == QStringLiteral("baseline"))
                             result->base = std::move(r);
                         else
                             result->target = std::move(r);
                         return true;
                     }
                     if (isHex64Intel(arg)) {
                         FirmwareAnalysisResult r;
                         QString lerr;
                         if (!loadIntelligenceAnalysisBySha(ws, arg, &r, &lerr) && !loadIntelligenceAnalysis(ws, arg, &r, &lerr)) {
                             result->error = lerr.isEmpty() ? trAppI("Stored analysis was not found.") : lerr;
                             return false;
                         }
                         if (label == QStringLiteral("baseline"))
                             result->base = std::move(r);
                         else
                             result->target = std::move(r);
                         return true;
                     }
                     result->error = trAppI("Comparison selection '%1' is neither an existing image path nor a stored SHA-256/cache key.").arg(arg.left(200));
                     return false;
                 };
                 if (!resolve(baseArg, 2, QStringLiteral("baseline")) || !resolve(targetArg, 42, QStringLiteral("target")))
                     return;
                 token.throwIfCancelled();
                 report(86, trAppI("Computing deterministic differential evidence…"));
                 result->comparison = compareFirmwareIntelligenceResults(result->base, result->target, {}, token);
                 if (!result->comparison.ok) {
                     result->error = result->comparison.error;
                     return;
                 }
                 const QString digest = result->comparison.analyticalDigest();
                 result->comparisonId = QStringLiteral("cmp-%1-%2-%3")
                                            .arg(result->base.snapshot.sha256.left(12), result->target.snapshot.sha256.left(12), digest.left(8));
                 QString err;
                 IntelligenceStore store;
                 if (!store.open(intelligenceStorePath(ws), &err)) {
                     result->comparison.warnings.append(trAppI("Comparison persistence unavailable: %1").arg(err.left(200)));
                 } else if (!store.putComparison(result->comparisonId, result->comparison, result->base, result->target,
                                                 QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs), &err)) {
                     result->comparison.warnings.append(trAppI("Comparison persistence failed: %1").arg(err.left(200)));
                 }
                 report(100, trAppI("Comparison complete.")); }, [this, result, generation]() {
                 if (generation != intelGeneration_)
                     return;
                 if (!result->comparison.ok || !result->error.isEmpty()) {
                     const bool cancelled = result->cancelled || result->error == QStringLiteral("__fs_cancelled__");
                     const QString msg = cancelled ? trAppI("Firmware comparison cancelled; no partial comparison was recorded.")
                                                   : trAppI("Firmware comparison failed: %1").arg(result->error.left(500));
                     intelInfo_.insert(QStringLiteral("state"), cancelled ? QStringLiteral("cancelled") : QStringLiteral("failed"));
                     intelInfo_.insert(QStringLiteral("error"), cancelled ? QString() : result->error.left(500));
                     intelInfo_.insert(QStringLiteral("message"), msg);
                     emit intelChanged();
                     showMessage(cancelled ? QStringLiteral("warning") : QStringLiteral("error"), msg.left(400));
                     return;
                 }
                 intelComparison_ = intelComparisonMap(result->base, result->target, result->comparison, result->comparisonId);
                 intelInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 intelInfo_.insert(QStringLiteral("progress"), 100);
                 intelInfo_.insert(QStringLiteral("error"), QString());
                 const FirmwareComparisonSummary &sum = result->comparison.summary;
                 const QString msg = trAppI("Comparison %1 complete: files +%2/-%3/~%4; findings introduced %5, carried over %6, resolved %7.")
                                         .arg(result->comparisonId.left(64))
                                         .arg(sum.filesAdded).arg(sum.filesRemoved).arg(sum.filesModified)
                                         .arg(sum.findingsIntroduced).arg(sum.findingsCarriedOver).arg(sum.findingsResolved);
                 intelInfo_.insert(QStringLiteral("message"), msg);
                 emit intelComparisonChanged();
                 emit intelChanged();
                 intelRefreshHistory();
                 recordTimeline(QStringLiteral("intelligence"), trAppI("Firmware intelligence comparison"), msg);
                 showMessage(QStringLiteral("success"), msg.left(400)); }, [this, generation](const QString &error) {
                 if (generation != intelGeneration_)
                     return;
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppI("Firmware comparison cancelled.")
                                                                                 : trAppI("Firmware comparison failed: %1").arg(error.left(500));
                 intelInfo_.insert(QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed"));
                 intelInfo_.insert(QStringLiteral("error"), error.left(500));
                 intelInfo_.insert(QStringLiteral("message"), msg);
                 emit intelChanged();
                 showMessage(QStringLiteral("warning"), msg.left(400)); });
}

void AppController::intelPreviewNode(int nodeIndex)
{
    if (!intelHasSelected_ || intelSelectedResult_.sourcePath.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Run or select an intelligence analysis before previewing an artifact."));
        return;
    }
    if (nodeIndex < 0) {
        showMessage(QStringLiteral("warning"), trAppI("Select an embedded artifact row with a valid node index before previewing."));
        return;
    }
    const QString path = intelSelectedResult_.sourcePath;
    const QString sha = intelSelectedResult_.snapshot.sha256;
    const QString ws = intelWorkspace_.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : intelWorkspace_;
    cancelJobsByTag(QStringLiteral("intelligence-preview"));
    const int generation = ++intelPreviewGeneration_;
    struct Result {
        FirmwarePreviewResult preview;
    };
    auto result = std::make_shared<Result>();
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                {QStringLiteral("nodeIndex"), nodeIndex},
                                {QStringLiteral("message"), trAppI("Loading bounded read-only preview (content is never executed)…")},
                                {QStringLiteral("content"), QString()},
                                {QStringLiteral("summary"), QString()}};
    emit intelPreviewChanged();
    startJob(trAppI("Preview embedded artifact"), QStringLiteral("intelligence-preview"), [result, path, sha, nodeIndex, ws](const CancellationToken &token, const std::function<void(int, const QString &)> &) { result->preview = previewIntelligenceArtifact(path, sha, nodeIndex, 4096, ws, token); }, [this, result, generation, nodeIndex]() {
                 if (generation != intelPreviewGeneration_)
                     return;
                 if (!result->preview.ok) {
                     intelPreview_ = QVariantMap{{QStringLiteral("state"), result->preview.error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                                 {QStringLiteral("nodeIndex"), nodeIndex},
                                                 {QStringLiteral("error"), result->preview.error.left(400)},
                                                 {QStringLiteral("message"), result->preview.error.left(400)}};
                     emit intelPreviewChanged();
                     showMessage(QStringLiteral("warning"), trAppI("Preview unavailable: %1").arg(result->preview.error.left(300)));
                     return;
                 }
                 intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("done")},
                                             {QStringLiteral("nodeIndex"), nodeIndex},
                                             {QStringLiteral("summary"), result->preview.summary},
                                             {QStringLiteral("content"), result->preview.content},
                                             {QStringLiteral("isText"), result->preview.isText},
                                             {QStringLiteral("truncated"), result->preview.truncated}};
                 emit intelPreviewChanged(); }, [this, generation](const QString &error) {
                 if (generation != intelPreviewGeneration_)
                     return;
                 intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")},
                                             {QStringLiteral("error"), error.left(400)},
                                             {QStringLiteral("message"), error.left(400)}};
                 emit intelPreviewChanged();
                 showMessage(QStringLiteral("warning"), trAppI("Preview failed: %1").arg(error.left(300))); });
}

void AppController::intelExportReport(const QString &format, const QString &path, bool overwrite)
{
    if (!intelHasSelected_) {
        showMessage(QStringLiteral("warning"), trAppI("Select or run an intelligence analysis before exporting a report."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("html")) {
        showMessage(QStringLiteral("warning"), trAppI("Report format must be json or html."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter an output path for the report."));
        return;
    }
    IntelligenceReportOptions opts;
    const QByteArray bytes = fmt == QStringLiteral("html") ? renderFirmwareAnalysisReportHtml(intelSelectedResult_, opts)
                                                           : renderFirmwareAnalysisReportJson(intelSelectedResult_, opts);
    QString err;
    if (!writeReportFile(path.trimmed(), bytes, overwrite, &err)) {
        const QString msg = trAppI("Report export refused/failed: %1").arg(err.left(300));
        showMessage(QStringLiteral("error"), msg);
        return;
    }
    const QString msg = trAppI("Wrote %1 intelligence report (%2 bytes) to %3.").arg(fmt).arg(bytes.size()).arg(QFileInfo(path.trimmed()).absoluteFilePath());
    intelInfo_.insert(QStringLiteral("message"), msg);
    intelInfo_.insert(QStringLiteral("lastExport"), QFileInfo(path.trimmed()).absoluteFilePath());
    emit intelChanged();
    recordTimeline(QStringLiteral("intelligence"), trAppI("Export intelligence report"), msg);
    showMessage(QStringLiteral("success"), msg.left(400));
}

void AppController::intelExportSbom(const QString &format, const QString &path, bool overwrite)
{
    if (!intelHasSelected_) {
        showMessage(QStringLiteral("warning"), trAppI("Select or run an intelligence analysis before exporting an SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("spdx") && fmt != QStringLiteral("cyclonedx")) {
        showMessage(QStringLiteral("warning"), trAppI("SBOM format must be spdx or cyclonedx."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter an output path for the SBOM."));
        return;
    }
    QString err;
    const QByteArray bytes = buildFirmwareSbom(intelSelectedResult_.snapshot, fmt, SbomOptions{}, &err);
    if (bytes.isEmpty()) {
        showMessage(QStringLiteral("error"), trAppI("SBOM generation failed: %1").arg(err.left(300)));
        return;
    }
    if (!writeReportFile(path.trimmed(), bytes, overwrite, &err)) {
        showMessage(QStringLiteral("error"), trAppI("SBOM export refused/failed: %1").arg(err.left(300)));
        return;
    }
    const QString msg = trAppI("Wrote validated %1 SBOM (%2 bytes) to %3.").arg(fmt).arg(bytes.size()).arg(QFileInfo(path.trimmed()).absoluteFilePath());
    intelInfo_.insert(QStringLiteral("message"), msg);
    intelInfo_.insert(QStringLiteral("lastExport"), QFileInfo(path.trimmed()).absoluteFilePath());
    emit intelChanged();
    recordTimeline(QStringLiteral("intelligence"), trAppI("Export intelligence SBOM"), msg);
    showMessage(QStringLiteral("success"), msg.left(400));
}

QVariantList AppController::intelFilterFindings(const QString &severity, const QString &confidence,
                                                const QString &category, const QString &query) const
{
    QVariantList out;
    if (!intelHasSelected_)
        return out;
    const QString sev = severity.trimmed().toLower();
    const QString conf = confidence.trimmed().toLower();
    const QString cat = category.trimmed().toLower();
    const QString q = query.trimmed().toLower();
    for (const FirmwareFinding &f : intelSelectedResult_.snapshot.findings) {
        if (!sev.isEmpty() && f.severity != sev)
            continue;
        if (!conf.isEmpty() && f.confidence != conf)
            continue;
        if (!cat.isEmpty() && f.category != cat)
            continue;
        if (!q.isEmpty()) {
            const QString hay = (f.id + QLatin1Char(' ') + f.ruleId + QLatin1Char(' ') + f.title + QLatin1Char(' ') +
                                 f.category + QLatin1Char(' ') + f.affectedPath + QLatin1Char(' ') + f.explanation +
                                 QLatin1Char(' ') + f.remediation)
                                    .toLower();
            if (!hay.contains(q))
                continue;
        }
        out.append(f.toJson().toVariantMap());
    }
    return out;
}

} // namespace fs
