#include "app/AppController.h"

#include "core/Version.h"
#include "intelligence/FirmwareIntelligenceService.h"
#include "intelligence/FirmwareForensics.h"
#include "intelligence/FirmwareSemanticDiff.h"
#include "intelligence/GhidraIntelligence.h"
#include "intelligence/IntelligenceGraph.h"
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
    cancelJobsByTag(QStringLiteral("intelligence-ghidra"));
    cancelJobsByTag(QStringLiteral("intelligence-graph"));
    cancelJobsByTag(QStringLiteral("intelligence-forensics"));
    intelGhidraInfo_ = {};
    intelGhidraRuns_ = {};
    intelInvestigations_ = {};
    intelInvestigation_ = {};
    intelAnnotations_ = {};
    intelTimeline_ = {};
    intelGraph_ = {};
    intelGraphSelection_ = {};
    intelForensicsReport_ = {};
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
    emit intelGhidraChanged();
    emit intelForensicsChanged();
    emit intelGraphChanged();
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
    intelRefreshForensics();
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
    cancelJobsByTag(QStringLiteral("intelligence-ghidra"));
    cancelJobsByTag(QStringLiteral("intelligence-graph"));
    cancelJobsByTag(QStringLiteral("intelligence-forensics"));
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

void AppController::intelRefreshForensics()
{
    const QString ws = intelWorkspace_;
    QString err;
    QVariantList invs;
    const QVector<ForensicInvestigation> list = listIntelligenceInvestigations(ws, &err);
    if (!err.isEmpty())
        showMessage(QStringLiteral("warning"), err);
    for (const ForensicInvestigation &i : list)
        invs.append(i.toJson().toVariantMap());
    intelInvestigations_ = invs;
    QVariantList runs;
    const QVector<ForensicGhidraRun> storedRuns = listIntelligenceGhidraRuns(ws, QString(), QString(), &err);
    if (!err.isEmpty())
        showMessage(QStringLiteral("warning"), err);
    for (const ForensicGhidraRun &r : storedRuns) {
        QVariantMap m = r.toJson().toVariantMap();
        m.remove(QStringLiteral("projectDir"));
        m.remove(QStringLiteral("projectName"));
        m.remove(QStringLiteral("durationMs"));
        runs.append(m);
    }
    intelGhidraRuns_ = runs;
    emit intelForensicsChanged();
    emit intelGhidraChanged();
}

void AppController::intelCreateInvestigation(const QString &title, const QString &description)
{
    const QString t = title.trimmed();
    if (t.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter an investigation title before creating a forensic workspace."));
        return;
    }
    ForensicInvestigation inv;
    inv.title = t.left(240);
    inv.description = description.left(8192);
    QString err;
    if (!saveIntelligenceInvestigation(intelWorkspace_, &inv, &err)) {
        showMessage(QStringLiteral("error"), trAppI("Could not create investigation: %1").arg(err.left(300)));
        return;
    }
    intelForensicsReport_ = {};
    intelRefreshForensics();
    intelSelectInvestigation(inv.id);
    showMessage(QStringLiteral("success"), trAppI("Created forensic investigation '%1'.").arg(inv.title.left(120)));
}

void AppController::intelSelectInvestigation(const QString &id)
{
    const QString invId = id.trimmed();
    if (invId.isEmpty()) {
        intelInvestigation_ = {};
        intelAnnotations_ = {};
        intelTimeline_ = {};
        emit intelForensicsChanged();
        return;
    }
    ForensicInvestigation inv;
    QString err;
    if (!loadIntelligenceInvestigation(intelWorkspace_, invId, &inv, &err)) {
        showMessage(QStringLiteral("warning"), trAppI("Could not load investigation: %1").arg(err.left(300)));
        return;
    }
    intelInvestigation_ = inv.toJson().toVariantMap();
    QVariantList anns;
    const QVector<ForensicAnnotation> listAnns = listIntelligenceAnnotations(intelWorkspace_, invId, &err);
    if (!err.isEmpty())
        showMessage(QStringLiteral("warning"), err);
    for (const ForensicAnnotation &a : listAnns)
        anns.append(a.toJson().toVariantMap());
    intelAnnotations_ = anns;
    const ForensicTimelineRunResult tl = buildIntelligenceTimeline(intelWorkspace_, invId, ForensicTimelineOptions{}, CancellationToken{});
    intelTimeline_ = tl.ok ? tl.timeline.toJson().toVariantMap() : QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("warnings"), QStringList{tl.error}}};
    emit intelForensicsChanged();
}

void AppController::intelLinkSelectedEvidence()
{
    if (!intelHasSelected_) {
        showMessage(QStringLiteral("warning"), trAppI("Select or run an intelligence analysis before linking immutable evidence."));
        return;
    }
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    if (invId.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select or create a forensic investigation before linking evidence."));
        return;
    }
    QString err;
    if (!linkIntelligenceEvidence(intelWorkspace_, invId, intelSelectedResult_.cacheKey, intelSelectedResult_.snapshot.sha256,
                                  intelSelectedResult_.snapshot.imageName, QStringLiteral("firmware_evidence"), &err)) {
        showMessage(QStringLiteral("error"), trAppI("Could not link immutable evidence: %1").arg(err.left(300)));
        return;
    }
    intelSelectInvestigation(invId);
    intelRefreshForensics();
    showMessage(QStringLiteral("success"), trAppI("Linked verified immutable analysis snapshot %1 to the investigation.").arg(intelSelectedResult_.cacheKey.left(16)));
}

void AppController::intelUnlinkEvidence(const QString &cacheKey)
{
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    if (invId.isEmpty() || cacheKey.trimmed().isEmpty())
        return;
    QString err;
    if (!unlinkIntelligenceEvidence(intelWorkspace_, invId, cacheKey.trimmed(), &err)) {
        showMessage(QStringLiteral("warning"), trAppI("Could not unlink evidence: %1").arg(err.left(300)));
        return;
    }
    intelSelectInvestigation(invId);
    intelRefreshForensics();
}

void AppController::intelAddAnnotation(const QString &text, const QString &classification, const QString &targetType,
                                       const QString &targetId, const QString &targetPath, const QString &tagsCsv,
                                       const QString &eventTime)
{
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    if (invId.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select or create a forensic investigation before adding analyst annotations."));
        return;
    }
    if (text.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter annotation text (mutable analyst interpretation) before saving."));
        return;
    }
    ForensicAnnotation a;
    a.investigationId = invId;
    a.text = text;
    a.classification = classification.trimmed().isEmpty() ? QStringLiteral("note") : classification.trimmed().toLower();
    a.targetType = targetType.trimmed().isEmpty() ? QStringLiteral("investigation") : targetType.trimmed();
    a.targetId = targetId.trimmed();
    if (a.targetId.isEmpty() && a.targetType == QStringLiteral("investigation"))
        a.targetId = invId;
    a.targetPath = targetPath;
    a.author = QStringLiteral("analyst");
    a.eventTimestamp = eventTime.trimmed();
    for (const QString &tag : tagsCsv.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString t = tag.trimmed().left(64);
        if (!t.isEmpty() && a.tags.size() < 32 && !a.tags.contains(t))
            a.tags.append(t);
    }
    QString err;
    if (!saveIntelligenceAnnotation(intelWorkspace_, &a, &err)) {
        showMessage(QStringLiteral("warning"), trAppI("Annotation was not saved: %1").arg(err.left(300)));
        return;
    }
    intelSelectInvestigation(invId);
    intelRefreshForensics();
    intelForensicsReport_ = {};
    showMessage(QStringLiteral("success"), trAppI("Saved mutable analyst annotation %1.").arg(a.id.left(48)));
}

void AppController::intelRemoveAnnotation(const QString &id)
{
    QString err;
    if (!removeIntelligenceAnnotation(intelWorkspace_, id.trimmed(), &err)) {
        showMessage(QStringLiteral("warning"), trAppI("Could not remove annotation: %1").arg(err.left(300)));
        return;
    }
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    if (!invId.isEmpty())
        intelSelectInvestigation(invId);
    intelForensicsReport_ = {};
    showMessage(QStringLiteral("success"), trAppI("Removed mutable analyst annotation."));
}

void AppController::intelCheckGhidraEnvironment()
{
    const GhidraIntelligenceEnvironment env = checkGhidraIntelligenceEnvironment(ghidraInstallDir_);
    intelGhidraInfo_ = QVariantMap{{QStringLiteral("state"), env.state},
                                   {QStringLiteral("ok"), env.valid},
                                   {QStringLiteral("message"), env.valid ? trAppI("Ghidra %1 with Java %2 is available for optional isolated headless analysis.").arg(env.ghidraVersion, env.javaVersion)
                                                                         : trAppI("Ghidra integration is optional and currently %1: %2").arg(env.state, env.error)},
                                   {QStringLiteral("environment"), env.toJson().toVariantMap()}};
    emit intelGhidraChanged();
    showMessage(env.valid ? QStringLiteral("success") : QStringLiteral("warning"), intelGhidraInfo_.value(QStringLiteral("message")).toString().left(400));
}

void AppController::intelRunGhidra(const QString &moduleSelector)
{
    if (!intelHasSelected_) {
        showMessage(QStringLiteral("warning"), trAppI("Select or run an intelligence analysis before optional Ghidra analysis."));
        return;
    }
    if (intelSelectedResult_.sourcePath.trimmed().isEmpty() || !QFileInfo::exists(intelSelectedResult_.sourcePath)) {
        showMessage(QStringLiteral("warning"), trAppI("The original source image path is required to re-verify immutable snapshot evidence for Ghidra analysis."));
        return;
    }
    const QString selector = moduleSelector.trimmed();
    if (selector.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select or enter a UEFI executable module id, GUID or artifact path before running Ghidra."));
        return;
    }
    if (intelGhidraInfo_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        showMessage(QStringLiteral("warning"), trAppI("A Ghidra analysis job is already running. Wait or cancel it first."));
        return;
    }
    const QString ws = intelWorkspace_;
    const int generation = intelGeneration_;
    const FirmwareAnalysisSnapshot snapshot = intelSelectedResult_.snapshot;
    const QString sourcePath = intelSelectedResult_.sourcePath;
    const QString ghidraDir = ghidraInstallDir_;
    struct Result {
        GhidraIntelligenceResult result;
    };
    auto result = std::make_shared<Result>();
    intelGhidraInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                   {QStringLiteral("moduleSelector"), selector},
                                   {QStringLiteral("message"), trAppI("Running optional isolated Ghidra headless analysis over a verified UEFI module payload…")},
                                   {QStringLiteral("error"), QString()}};
    emit intelGhidraChanged();
    startJob(trAppI("Optional Ghidra module analysis"), QStringLiteral("intelligence-ghidra"), [result, snapshot, sourcePath, selector, ws, ghidraDir](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 GhidraIntelligenceOptions gopts;
                 gopts.workspaceDir = ws;
                 gopts.installDir = ghidraDir;
                 gopts.useCache = true;
                 result->result = runGhidraIntelligenceModule(snapshot, sourcePath, selector, gopts, token, [&](uint64_t done, uint64_t total) {
                     if (total > 0)
                         report(static_cast<int>((std::min<uint64_t>(done, total) * 100) / total), trAppI("Ghidra analysis in progress (bounded timeout/cancellation)…"));
                 }); }, [this, result, generation, selector]() {
                 if (generation != intelGeneration_)
                     return;
                 const GhidraIntelligenceResult &r = result->result;
                 QVariantMap runMap = r.run.toJson().toVariantMap();
                 runMap.remove(QStringLiteral("projectDir"));
                 runMap.remove(QStringLiteral("projectName"));
                 intelGhidraInfo_ = QVariantMap{{QStringLiteral("state"), r.run.state},
                                                {QStringLiteral("ok"), r.ok},
                                                {QStringLiteral("cancelled"), r.cancelled},
                                                {QStringLiteral("unavailable"), r.unavailable},
                                                {QStringLiteral("incompatible"), r.incompatible},
                                                {QStringLiteral("unsupported"), r.unsupported},
                                                {QStringLiteral("moduleSelector"), selector},
                                                {QStringLiteral("error"), r.error},
                                                {QStringLiteral("message"), r.ok ? trAppI("Ghidra run %1: %2 (tool interpretations only, not confirmed facts).").arg(r.run.id.left(48), r.run.state)
                                                                                : trAppI("Ghidra analysis did not complete (%1): %2").arg(r.run.state, r.error.left(300))},
                                                {QStringLiteral("environment"), r.environment.toJson().toVariantMap()},
                                                {QStringLiteral("run"), runMap},
                                                {QStringLiteral("provenance"), r.provenance.toVariantMap()}};
                 emit intelGhidraChanged();
                 intelRefreshForensics();
                 showMessage(r.ok ? QStringLiteral("success") : QStringLiteral("warning"), intelGhidraInfo_.value(QStringLiteral("message")).toString().left(400)); }, [this, generation](const QString &error) {
                 if (generation != intelGeneration_)
                     return;
                 intelGhidraInfo_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                                {QStringLiteral("ok"), false},
                                                {QStringLiteral("error"), error.left(500)},
                                                {QStringLiteral("message"), error == QStringLiteral("__fs_cancelled__") ? trAppI("Ghidra analysis cancelled.") : trAppI("Ghidra analysis failed: %1").arg(error.left(300))}};
                 emit intelGhidraChanged();
                 showMessage(QStringLiteral("warning"), intelGhidraInfo_.value(QStringLiteral("message")).toString().left(400)); });
}

void AppController::intelBuildGraph(bool includeAnnotations, const QString &query, const QString &kind,
                                    bool showInferred, int maxNodes)
{
    if (!intelHasSelected_ && intelInvestigation_.value(QStringLiteral("id")).toString().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select or run an intelligence analysis before building an intelligence graph."));
        return;
    }
    if (intelGraph_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        showMessage(QStringLiteral("warning"), trAppI("An intelligence graph job is already running. Wait or cancel it first."));
        return;
    }
    const QString ws = intelWorkspace_;
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    const QString target = intelHasSelected_ ? intelSelectedResult_.cacheKey : QString();
    const QString sha = intelHasSelected_ ? intelSelectedResult_.snapshot.sha256 : QString();
    const int nodes = std::clamp(maxNodes <= 0 ? 420 : maxNodes, 8, 2000);
    const int generation = intelGeneration_;
    struct Result {
        ForensicGraphRunResult graph;
    };
    auto result = std::make_shared<Result>();
    intelGraph_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                              {QStringLiteral("message"), trAppI("Building bounded deterministic relationship graph…")},
                              {QStringLiteral("error"), QString()},
                              {QStringLiteral("graph"), QVariantMap{}}};
    intelGraphSelection_ = {};
    emit intelGraphChanged();
    startJob(trAppI("Build intelligence relationship graph"), QStringLiteral("intelligence-graph"), [result, ws, invId, target, sha, includeAnnotations, query, kind, showInferred, nodes](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 const bool scoped = !invId.isEmpty() && target.isEmpty() && !sha.isEmpty();
                 if (scoped) {
                     result->graph = buildIntelligenceGraphForInvestigation(ws, invId, sha, includeAnnotations, query, kind, showInferred, nodes, token);
                 } else if (!target.isEmpty()) {
                     const bool withAnnotations = includeAnnotations || !invId.isEmpty();
                     result->graph = buildIntelligenceGraphForAnalysis(ws, target, withAnnotations, query, kind, showInferred, nodes, token);
                 } else {
                     result->graph = buildIntelligenceGraphForInvestigation(ws, invId, sha, includeAnnotations, query, kind, showInferred, nodes, token);
                 } }, [this, result, generation]() {
                 if (generation != intelGeneration_)
                     return;
                 const ForensicGraphRunResult &g = result->graph;
                 if (!g.ok) {
                     intelGraph_ = QVariantMap{{QStringLiteral("state"), g.cancelled ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                               {QStringLiteral("error"), g.error.left(500)},
                                               {QStringLiteral("message"), g.error.left(400)},
                                               {QStringLiteral("graph"), QVariantMap{}}};
                     emit intelGraphChanged();
                     showMessage(QStringLiteral("warning"), trAppI("Graph generation failed: %1").arg(g.error.left(300)));
                     return;
                 }
                 const QJsonObject graphJson = g.graph.toJson();
                 intelGraph_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("done")},
                                           {QStringLiteral("message"), trAppI("Bounded graph: %1 node(s), %2 edge(s)%3.").arg(g.graph.nodes.size()).arg(g.graph.edges.size()).arg(g.graph.truncated ? trAppI(" (truncated at configured bounds)") : QString())},
                                           {QStringLiteral("nodeCount"), static_cast<int>(g.graph.nodes.size())},
                                           {QStringLiteral("edgeCount"), static_cast<int>(g.graph.edges.size())},
                                           {QStringLiteral("truncated"), g.graph.truncated},
                                           {QStringLiteral("analyticalDigest"), g.graph.analyticalDigest()},
                                           {QStringLiteral("warnings"), g.graph.warnings},
                                           {QStringLiteral("limitations"), g.graph.limitations},
                                           {QStringLiteral("graph"), graphJson.toVariantMap()}};
                 emit intelGraphChanged();
                 showMessage(QStringLiteral("success"), intelGraph_.value(QStringLiteral("message")).toString().left(400)); }, [this, generation](const QString &error) {
                 if (generation != intelGeneration_)
                     return;
                 intelGraph_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                           {QStringLiteral("error"), error.left(500)},
                                           {QStringLiteral("message"), error.left(400)},
                                           {QStringLiteral("graph"), QVariantMap{}}};
                 emit intelGraphChanged();
                 showMessage(QStringLiteral("warning"), trAppI("Graph generation failed: %1").arg(error.left(300))); });
}

void AppController::intelSelectGraphNode(const QString &id)
{
    const QString nodeId = id.trimmed();
    if (nodeId.isEmpty()) {
        intelGraphSelection_ = {};
        emit intelGraphChanged();
        return;
    }
    const QVariantMap graph = intelGraph_.value(QStringLiteral("graph")).toMap();
    for (const QVariant &v : graph.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap n = v.toMap();
        if (n.value(QStringLiteral("id")).toString() == nodeId) {
            intelGraphSelection_ = n;
            emit intelGraphChanged();
            return;
        }
    }
}

void AppController::intelExportGraph(const QString &format, const QString &path, bool overwrite)
{
    if (intelGraph_.value(QStringLiteral("state")).toString() != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trAppI("Build an intelligence graph before exporting."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("dot")) {
        showMessage(QStringLiteral("warning"), trAppI("Graph export format must be json or dot."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter an output path for the graph export."));
        return;
    }
    const QJsonObject graphObj = QJsonObject::fromVariantMap(intelGraph_.value(QStringLiteral("graph")).toMap());
    const QByteArray bytes = fmt == QStringLiteral("dot")
                                 ? renderIntelligenceGraphDot(IntelligenceGraph::fromJson(graphObj)).toUtf8()
                                 : QJsonDocument(graphObj).toJson(QJsonDocument::Indented);
    QString err;
    if (!writeReportFile(path.trimmed(), bytes, overwrite, &err)) {
        showMessage(QStringLiteral("error"), trAppI("Graph export refused/failed: %1").arg(err.left(300)));
        return;
    }
    const QString msg = trAppI("Wrote %1 graph export (%2 bytes) to %3.").arg(fmt).arg(bytes.size()).arg(QFileInfo(path.trimmed()).absoluteFilePath());
    recordTimeline(QStringLiteral("intelligence"), trAppI("Export intelligence graph"), msg);
    showMessage(QStringLiteral("success"), msg.left(400));
}

void AppController::intelExportForensicReport(const QString &format, const QString &path, bool overwrite)
{
    const QString invId = intelInvestigation_.value(QStringLiteral("id")).toString();
    if (invId.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Select a forensic investigation before exporting a forensic report."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("html")) {
        showMessage(QStringLiteral("warning"), trAppI("Forensic report format must be json or html."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppI("Enter an output path for the forensic report."));
        return;
    }
    if (intelForensicsReport_.value(QStringLiteral("state")).toString() == QStringLiteral("running")) {
        showMessage(QStringLiteral("warning"), trAppI("A forensic report export is already running."));
        return;
    }
    const QString ws = intelWorkspace_;
    const QString outPath = path.trimmed();
    const int generation = intelGeneration_;
    struct Result {
        ForensicReportRunResult report;
        bool wrote = false;
        QString writeError;
    };
    auto result = std::make_shared<Result>();
    intelForensicsReport_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")},
                                        {QStringLiteral("format"), fmt},
                                        {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                                        {QStringLiteral("message"), trAppI("Rendering deterministic forensic report with immutable evidence, semantic diffs, graphs, Ghidra provenance and separate mutable annotations…")}};
    emit intelForensicsChanged();
    startJob(trAppI("Render forensic report"), QStringLiteral("intelligence-forensics"), [result, ws, invId, fmt, outPath, overwrite](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 ForensicReportOptions ropts;
                 result->report = renderIntelligenceForensicReport(ws, invId, fmt, ropts, token);
                 if (result->report.ok)
                     result->wrote = writeReportFile(outPath, result->report.bytes, overwrite, &result->writeError); }, [this, result, generation, fmt, outPath]() {
                 if (generation != intelGeneration_)
                     return;
                 if (!result->report.ok) {
                     const bool cancelled = result->report.cancelled;
                     intelForensicsReport_ = QVariantMap{{QStringLiteral("state"), cancelled ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                                         {QStringLiteral("format"), fmt},
                                                         {QStringLiteral("error"), result->report.error.left(500)},
                                                         {QStringLiteral("message"), cancelled ? trAppI("Forensic report generation cancelled.") : trAppI("Forensic report generation failed: %1").arg(result->report.error.left(300))}};
                     emit intelForensicsChanged();
                     showMessage(QStringLiteral("warning"), intelForensicsReport_.value(QStringLiteral("message")).toString().left(400));
                     return;
                 }
                 if (!result->wrote) {
                     intelForensicsReport_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")},
                                                         {QStringLiteral("format"), fmt},
                                                         {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                                                         {QStringLiteral("error"), result->writeError.left(500)},
                                                         {QStringLiteral("message"), trAppI("Forensic report export refused/failed: %1").arg(result->writeError.left(300))}};
                     emit intelForensicsChanged();
                     showMessage(QStringLiteral("error"), intelForensicsReport_.value(QStringLiteral("message")).toString().left(400));
                     return;
                 }
                 intelForensicsReport_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("done")},
                                                     {QStringLiteral("format"), fmt},
                                                     {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                                                     {QStringLiteral("bytes"), result->report.bytes.size()},
                                                     {QStringLiteral("analyticalDigest"), result->report.analyticalDigest},
                                                     {QStringLiteral("summary"), result->report.summary.toVariantMap()},
                                                     {QStringLiteral("message"), trAppI("Wrote deterministic forensic %1 report (%2 bytes) to %3.").arg(fmt).arg(result->report.bytes.size()).arg(QFileInfo(outPath).absoluteFilePath())}};
                 emit intelForensicsChanged();
                 recordTimeline(QStringLiteral("intelligence"), trAppI("Export forensic report"), intelForensicsReport_.value(QStringLiteral("message")).toString());
                 showMessage(QStringLiteral("success"), intelForensicsReport_.value(QStringLiteral("message")).toString().left(400)); }, [this, generation](const QString &error) {
                 if (generation != intelGeneration_)
                     return;
                 intelForensicsReport_ = QVariantMap{{QStringLiteral("state"), error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed")},
                                                     {QStringLiteral("error"), error.left(500)},
                                                     {QStringLiteral("message"), error.left(400)}};
                 emit intelForensicsChanged();
                 showMessage(QStringLiteral("warning"), error.left(400)); });
}

} // namespace fs
