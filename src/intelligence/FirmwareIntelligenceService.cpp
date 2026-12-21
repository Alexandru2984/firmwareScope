#include "intelligence/FirmwareIntelligenceService.h"

#include "core/FormatDetection.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "intelligence/FirmwareIngestion.h"
#include "intelligence/IntelligenceStore.h"
#include "intelligence/IntelligenceGraph.h"
#include "intelligence/FirmwareForensics.h"
#include "intelligence/FirmwareSemanticDiff.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QSet>
#include <QUuid>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <sys/types.h>
#include <unistd.h>

namespace fs {
namespace {

QString trIntelSvc(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

QString readBootId()
{
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromLatin1(f.readAll().trimmed());
}

QString readProcStartTicks(qint64 pid)
{
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    const QByteArray data = f.readAll();
    const qsizetype close = data.lastIndexOf(')');
    if (close < 0 || close + 2 >= data.size())
        return {};
    const QList<QByteArray> fields = data.mid(close + 2).split(' ');
    if (fields.size() <= 19)
        return {};
    return QString::fromLatin1(fields.at(19));
}

class LinkedDeadlineCancellation {
public:
    LinkedDeadlineCancellation(const CancellationToken &external, uint64_t timeoutMs)
        : external_(external)
    {
        if (timeoutMs == 0) {
            linked_ = external_;
            return;
        }
        start_ = std::chrono::steady_clock::now();
        deadline_ = start_ + std::chrono::milliseconds(timeoutMs);
        timeoutMs_ = timeoutMs;
        watcher_ = std::thread([this]() {
            while (!done_.load(std::memory_order_relaxed)) {
                if (external_.cancelled()) {
                    linked_.cancel();
                    return;
                }
                if (std::chrono::steady_clock::now() >= deadline_) {
                    timedOut_.store(true, std::memory_order_relaxed);
                    linked_.cancel();
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        });
    }

    ~LinkedDeadlineCancellation()
    {
        done_.store(true, std::memory_order_relaxed);
        if (watcher_.joinable())
            watcher_.join();
    }

    LinkedDeadlineCancellation(const LinkedDeadlineCancellation &) = delete;
    LinkedDeadlineCancellation &operator=(const LinkedDeadlineCancellation &) = delete;

    [[nodiscard]] CancellationToken token() const { return linked_; }
    [[nodiscard]] bool timedOut() const { return timedOut_.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t timeoutMs() const { return timeoutMs_; }

    void checkDeadline()
    {
        if (timeoutMs_ == 0)
            return;
        if (external_.cancelled())
            linked_.cancel();
        else if (std::chrono::steady_clock::now() >= deadline_) {
            timedOut_.store(true, std::memory_order_relaxed);
            linked_.cancel();
        }
    }

private:
    CancellationToken external_;
    CancellationToken linked_;
    std::atomic_bool done_{false};
    std::atomic_bool timedOut_{false};
    std::chrono::steady_clock::time_point start_{};
    std::chrono::steady_clock::time_point deadline_{};
    uint64_t timeoutMs_ = 0;
    std::thread watcher_;
};

struct ScratchDir {
    QString base;
    QString path;
    QString error;
    bool created = false;
    bool cleaned = false;

    bool create(const QString &workspace, QString *err)
    {
        base = QDir(workspace).filePath(QStringLiteral(".artifacts/scratch"));
        if (!QDir().mkpath(base)) {
            error = trIntelSvc("Cannot create project-local intelligence scratch directory: %1").arg(base);
            if (err)
                *err = error;
            return false;
        }
        const QFileInfo baseFi(base);
        if (baseFi.isSymLink() || !baseFi.isDir()) {
            error = trIntelSvc("Intelligence scratch base is a symbolic link or not a directory.");
            if (err)
                *err = error;
            return false;
        }
        // Best-effort safe stale recovery of our own marked directories older than one hour whose
        // recorded process identity is no longer active. Never touches unrelated directories.
        const QStringList stale = QDir(base).entryList(QStringList{QStringLiteral("intel-*")}, QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks);
        const QString boot = readBootId();
        for (const QString &name : stale) {
            const QString dirPath = QDir(base).filePath(name);
            const QFileInfo markerFi(QDir(dirPath).filePath(QStringLiteral(".firmwarescope-intelligence-scratch-owner.json")));
            if (!markerFi.exists() || markerFi.isSymLink() || !markerFi.isFile())
                continue;
            QFile mf(markerFi.absoluteFilePath());
            if (!mf.open(QIODevice::ReadOnly) || mf.size() > 4096)
                continue;
            const QJsonDocument md = QJsonDocument::fromJson(mf.readAll());
            mf.close();
            if (!md.isObject() || md.object().value(QStringLiteral("owner")).toString() != QString::fromLatin1(kIntelligenceScratchOwner))
                continue;
            const qint64 pid = static_cast<qint64>(md.object().value(QStringLiteral("pid")).toDouble(0));
            const QString ticks = md.object().value(QStringLiteral("startTicks")).toString();
            const QString markerBoot = md.object().value(QStringLiteral("bootId")).toString();
            if (pid <= 0 || ticks.isEmpty() || markerBoot.isEmpty())
                continue;
            const bool active = markerBoot == boot && QFileInfo::exists(QStringLiteral("/proc/%1").arg(pid)) && readProcStartTicks(pid) == ticks;
            if (active)
                continue;
            if (QFileInfo(dirPath).lastModified().secsTo(QDateTime::currentDateTimeUtc()) < 3600)
                continue;
            QDir(dirPath).removeRecursively();
        }
        const QString escaped = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMddHHmmss"));
        path = QDir(base).filePath(QStringLiteral("intel-%1-%2").arg(escaped, QString::fromLatin1(QUuid::createUuid().toByteArray().toHex().left(12))));
        if (!QDir().mkpath(path)) {
            error = trIntelSvc("Cannot create owned intelligence scratch directory.");
            if (err)
                *err = error;
            return false;
        }
        created = true;
        QFile marker(QDir(path).filePath(QStringLiteral(".firmwarescope-intelligence-scratch-owner.json")));
        if (marker.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            const QJsonObject mo{{QStringLiteral("owner"), QString::fromLatin1(kIntelligenceScratchOwner)},
                                 {QStringLiteral("pid"), static_cast<double>(::getpid())},
                                 {QStringLiteral("startTicks"), readProcStartTicks(::getpid())},
                                 {QStringLiteral("bootId"), boot},
                                 {QStringLiteral("createdAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
            marker.write(QJsonDocument(mo).toJson(QJsonDocument::Compact));
            marker.close();
        }
        return true;
    }

    bool cleanup(QString *cleanupError = nullptr)
    {
        if (!created || cleaned)
            return true;
        cleaned = true;
        if (!QDir(path).removeRecursively() || QFileInfo::exists(path)) {
            error = trIntelSvc("Failed to remove owned intelligence scratch directory: %1").arg(path);
            if (cleanupError)
                *cleanupError = error;
            return false;
        }
        return true;
    }

    ~ScratchDir()
    {
        if (created && !cleaned) {
            cleaned = true;
            QDir(path).removeRecursively();
        }
    }
};

bool ensureWorkspaceDirs(const QString &workspace, QString *error)
{
    const QFileInfo wfi(workspace);
    if (wfi.exists() && (wfi.isSymLink() || !wfi.isDir())) {
        if (error)
            *error = trIntelSvc("Intelligence workspace path is a symbolic link or not a directory.");
        return false;
    }
    if (!QDir().mkpath(workspace)) {
        if (error)
            *error = trIntelSvc("Cannot create intelligence workspace directory: %1").arg(workspace);
        return false;
    }
    const QString storeDir = QDir(workspace).filePath(QStringLiteral(".firmwareScope"));
    if (QFileInfo(storeDir).exists() && QFileInfo(storeDir).isSymLink()) {
        if (error)
            *error = trIntelSvc("Intelligence workspace metadata directory is a symbolic link.");
        return false;
    }
    if (!QDir().mkpath(storeDir)) {
        if (error)
            *error = trIntelSvc("Cannot create intelligence workspace metadata directory.");
        return false;
    }
    return true;
}

QString boundedFileSha256(const QString &path, uint64_t maxBytes)
{
    if (path.trimmed().isEmpty())
        return {};
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile() || static_cast<uint64_t>(fi.size()) > maxBytes)
        return QStringLiteral("unavailable");
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return QStringLiteral("unavailable");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!f.atEnd()) {
        const QByteArray chunk = f.read(256 * 1024);
        if (chunk.isEmpty() && f.error() != QFileDevice::NoError)
            return QStringLiteral("unavailable");
        hash.addData(chunk);
    }
    return QString::fromLatin1(hash.result().toHex());
}

QString makeCacheKey(const FirmwareScanConfig &config, const QString &customPackSha, const QString &advisorySha,
                     const QString &componentDbSha, const QString &imageSha256, uint64_t imageSize)
{
    QJsonObject key;
    key.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.intelligence.cache-key.v1"));
    key.insert(QStringLiteral("engineVersion"), QString::fromLatin1(kIntelligenceEngineVersion));
    key.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    key.insert(QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion));
    key.insert(QStringLiteral("builtinRules"), QStringLiteral("builtin-1.6.0-v2"));
    key.insert(QStringLiteral("imageSha256"), imageSha256);
    key.insert(QStringLiteral("imageSize"), static_cast<double>(imageSize));
    key.insert(QStringLiteral("scanConfig"), config.toJson());
    key.insert(QStringLiteral("customRulePackSha256"), customPackSha);
    key.insert(QStringLiteral("advisoryDatasetSha256"), advisorySha);
    key.insert(QStringLiteral("componentReferenceDbSha256"), componentDbSha);
    return intelligenceJsonDigest(key);
}

SecurityAuditOptions effectiveSecurityOptions(const FirmwareScanConfig &config, const SecurityAuditOptions &input)
{
    SecurityAuditOptions o = input;
    o.maxFindings = std::clamp(config.maxFindings, 1, 10000);
    o.maxTextFileBytes = std::clamp(config.maxTextFileBytes, 1024, 4 * 1024 * 1024);
    o.maxTextScanBytes = std::clamp(config.maxTextScanBytes, 4096, 64 * 1024 * 1024);
    o.includeHeuristics = config.includeHeuristics;
    if (o.enabledRules.isEmpty() && !config.enabledRules.isEmpty())
        o.enabledRules = config.enabledRules;
    if (o.disabledRules.isEmpty() && !config.disabledRules.isEmpty())
        o.disabledRules = config.disabledRules;
    return o;
}

} // namespace

QString defaultIntelligenceWorkspace()
{
    return QDir::current().absoluteFilePath(QStringLiteral(".artifacts/firmwarescope-intelligence"));
}

QString intelligenceStorePath(const QString &workspaceDir)
{
    const QString ws = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    return QDir(ws).filePath(QStringLiteral(".firmwareScope/intelligence.sqlite"));
}

FirmwareIntelligenceServiceOptions defaultIntelligenceServiceOptions()
{
    FirmwareIntelligenceServiceOptions o;
    o.workspaceDir = defaultIntelligenceWorkspace();
    return o;
}

FirmwareAnalysisResult analyzeFirmwareIntelligence(const QString &imagePath, const FirmwareIntelligenceServiceOptions &options,
                                                   const CancellationToken &token, const ProgressFn &progress)
{
    FirmwareAnalysisResult result;
    LinkedDeadlineCancellation deadline(token, options.scan.timeoutMs);
    const CancellationToken runToken = deadline.token();
    auto timeoutMessage = [&]() {
        return trIntelSvc("Analysis timed out after %1 ms (configured timeout budget).").arg(deadline.timeoutMs());
    };
    auto fail = [&](const QString &message, bool cancelled = false) {
        result.ok = false;
        result.cancelled = cancelled;
        result.error = message;
        return result;
    };
    try {
        CancellationToken earlyToken = token;
        earlyToken.throwIfCancelled();
        const QString workspace = options.workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(options.workspaceDir).absolutePath();
        QString err;
        if (!ensureWorkspaceDirs(workspace, &err))
            return fail(err);
        FirmwareScanConfig config = options.scan;
        SecurityRulePack customPack;
        if (!config.rulePackPath.trimmed().isEmpty()) {
            customPack = loadSecurityRulePackFile(config.rulePackPath, runToken, &err);
            if (!customPack.ok)
                return fail(err.isEmpty() ? trIntelSvc("Custom rule pack could not be loaded.") : err);
            config.rulePackSha256 = customPack.sha256;
        }
        const QString advisorySha = boundedFileSha256(config.advisoryDbPath, 16ULL * 1024 * 1024);
        const QString componentDbSha = boundedFileSha256(config.componentReferenceDbPath, 16ULL * 1024 * 1024);
        const SecurityAuditOptions secOpts = effectiveSecurityOptions(config, options.security);
        IntelligenceStore store;
        if (!store.open(intelligenceStorePath(workspace), &err))
            return fail(err);
        ScratchDir scratch;
        if (!scratch.create(workspace, &err))
            return fail(err);
        auto finishScratch = [&](FirmwareAnalysisSnapshot *snap) {
            QString cleanupErr;
            if (!scratch.cleanup(&cleanupErr) && snap && !cleanupErr.isEmpty()) {
                snap->warnings.append(trIntelSvc("Temporary snapshot directory cleanup failed: %1").arg(cleanupErr.left(240)));
                snap->errors.append(trIntelSvc("Temporary snapshot cleanup failed: %1").arg(cleanupErr.left(240)));
            }
        };
        if (progress)
            progress(1, 100);
        const QString absPath = QFileInfo(imagePath).absoluteFilePath();
        std::shared_ptr<FileByteSource> source;
        try {
            source = FileByteSource::open(absPath, scratch.path, runToken, config.maxInputBytes);
        } catch (const Cancelled &) {
            finishScratch(nullptr);
            if (deadline.timedOut())
                return fail(timeoutMessage());
            return fail(QStringLiteral("__fs_cancelled__"), true);
        } catch (const BinaryError &e) {
            finishScratch(nullptr);
            return fail(QString::fromUtf8(e.what()));
        }
        const uint64_t size = source->size();
        const QString sha = sha256Hex(*source, runToken, [&](uint64_t done, uint64_t total) {
            if (progress && total > 0)
                progress(static_cast<uint64_t>(std::clamp(2 + static_cast<int>((done * 6) / total), 0, 100)), 100);
        });
        const QString cacheKey = makeCacheKey(config, customPack.sha256, advisorySha, componentDbSha, sha, size);
        if (store.hasAnalysis(cacheKey)) {
            FirmwareAnalysisResult cached;
            QString readErr;
            if (store.getAnalysis(cacheKey, &cached, &readErr)) {
                cached.cacheHit = true;
                cached.cacheKey = cacheKey;
                cached.sourcePath = imagePath;
                source.reset();
                finishScratch(&cached.snapshot);
                if (progress)
                    progress(100, 100);
                return cached;
            }
            // Corrupted cache entry: do not trust it; recompute and note the issue in the new snapshot.
            result.snapshot.warnings.append(trIntelSvc("Stored cached analysis could not be used and was recomputed: %1").arg(readErr.left(200)));
        }
        if (progress)
            progress(9, 100);
        FirmwareAnalysisSnapshot snapshot;
        QString ingestError;
        bool ingestCancelled = false;
        {
            FirmwareIngestionResult ingested = ingestFirmwareSource(source, absPath, QFileInfo(absPath).fileName(), sha, config, secOpts,
                                                                    customPack, runToken, [&](uint64_t done, uint64_t total) {
                                                                        if (progress && total > 0)
                                                                            progress(static_cast<uint64_t>(std::clamp(10 + static_cast<int>((std::min<uint64_t>(done, total) * 86) / total), 0, 100)), 100);
                                                                    });
            ingestError = ingested.error;
            ingestCancelled = ingested.cancelled;
            if (ingested.ok)
                snapshot = std::move(ingested.snapshot);
            else if (!ingested.snapshot.warnings.isEmpty() || !ingested.snapshot.limitations.isEmpty())
                snapshot = std::move(ingested.snapshot);
        }
        source.reset();
        finishScratch(&snapshot);
        if (!ingestError.isEmpty() || snapshot.sha256.isEmpty()) {
            if (deadline.timedOut())
                return fail(timeoutMessage());
            if (ingestCancelled)
                return fail(QStringLiteral("__fs_cancelled__"), true);
            return fail(ingestError.isEmpty() ? trIntelSvc("Firmware ingestion failed.") : ingestError);
        }
        if (!result.snapshot.warnings.isEmpty()) {
            for (const QString &w : result.snapshot.warnings) {
                if (!snapshot.warnings.contains(w) && snapshot.warnings.size() < 128)
                    snapshot.warnings.append(w);
            }
        }
        result.ok = true;
        result.cancelled = false;
        result.error.clear();
        result.cacheHit = false;
        result.cacheKey = cacheKey;
        result.sourcePath = absPath;
        result.analysisTimestamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        result.snapshot = std::move(snapshot);
        const QString digest = result.snapshot.analyticalDigest();
        QString storeErr;
        if (!store.putAnalysis(result, digest, &storeErr)) {
            result.snapshot.errors.append(trIntelSvc("Intelligence persistence failed: %1").arg(storeErr.left(240)));
            result.error = storeErr;
        }
        if (progress)
            progress(100, 100);
        return result;
    } catch (const Cancelled &) {
        if (deadline.timedOut())
            return fail(timeoutMessage());
        return fail(QStringLiteral("__fs_cancelled__"), true);
    } catch (const BinaryError &e) {
        if (deadline.timedOut())
            return fail(timeoutMessage());
        return fail(QString::fromUtf8(e.what()));
    } catch (const std::exception &e) {
        if (deadline.timedOut())
            return fail(timeoutMessage());
        return fail(QString::fromUtf8(e.what()));
    }
}

QVector<QJsonObject> listIntelligenceHistory(const QString &workspaceDir, QString *error)
{
    const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    const QString storePath = intelligenceStorePath(workspace);
    if (!QFileInfo::exists(storePath)) {
        if (error)
            error->clear();
        return {};
    }
    IntelligenceStore store;
    if (!store.open(storePath, error))
        return {};
    return store.listAnalyses(100, error);
}

bool loadIntelligenceAnalysis(const QString &workspaceDir, const QString &cacheKey, FirmwareAnalysisResult *out, QString *error)
{
    const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    const QString storePath = intelligenceStorePath(workspace);
    if (!QFileInfo::exists(storePath)) {
        if (error)
            *error = trIntelSvc("Intelligence workspace store does not exist yet.");
        return false;
    }
    IntelligenceStore store;
    if (!store.open(storePath, error))
        return false;
    return store.getAnalysis(cacheKey, out, error);
}

bool loadIntelligenceAnalysisBySha(const QString &workspaceDir, const QString &sha256, FirmwareAnalysisResult *out, QString *error)
{
    const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    const QString storePath = intelligenceStorePath(workspace);
    if (!QFileInfo::exists(storePath)) {
        if (error)
            *error = trIntelSvc("Intelligence workspace store does not exist yet.");
        return false;
    }
    IntelligenceStore store;
    if (!store.open(storePath, error))
        return false;
    return store.getAnalysisBySha(sha256, out, error);
}

FirmwareComparisonRunResult compareFirmwareIntelligence(const QString &baselinePath, const QString &targetPath,
                                                        const FirmwareIntelligenceServiceOptions &options,
                                                        const CancellationToken &token, const ProgressFn &progress)
{
    FirmwareComparisonRunResult out;
    const QString workspace = options.workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(options.workspaceDir).absolutePath();
    out.baseline = analyzeFirmwareIntelligence(baselinePath, options, token, [&](uint64_t done, uint64_t total) {
        if (progress && total > 0)
            progress(static_cast<uint64_t>(std::clamp(static_cast<int>((std::min<uint64_t>(done, total) * 45) / total), 0, 100)), 100);
    });
    if (!out.baseline.ok) {
        out.cancelled = out.baseline.cancelled;
        out.error = out.baseline.error;
        return out;
    }
    token.throwIfCancelled();
    out.target = analyzeFirmwareIntelligence(targetPath, options, token, [&](uint64_t done, uint64_t total) {
        if (progress && total > 0)
            progress(static_cast<uint64_t>(std::clamp(45 + static_cast<int>((std::min<uint64_t>(done, total) * 45) / total), 0, 100)), 100);
    });
    if (!out.target.ok) {
        out.cancelled = out.target.cancelled;
        out.error = out.target.error;
        return out;
    }
    token.throwIfCancelled();
    out.comparison = compareFirmwareAnalysisSnapshots(out.baseline.snapshot, out.target.snapshot, {}, token);
    if (!out.comparison.ok) {
        out.error = out.comparison.error;
        return out;
    }
    const QString digest = out.comparison.analyticalDigest();
    out.comparisonId = QStringLiteral("cmp-%1-%2-%3")
                           .arg(out.baseline.snapshot.sha256.left(12), out.target.snapshot.sha256.left(12), digest.left(8));
    QString err;
    if (!ensureWorkspaceDirs(workspace, &err)) {
        out.comparison.warnings.append(trIntelSvc("Comparison persistence unavailable: %1").arg(err.left(200)));
    } else {
        IntelligenceStore store;
        if (!store.open(intelligenceStorePath(workspace), &err)) {
            out.comparison.warnings.append(trIntelSvc("Comparison persistence unavailable: %1").arg(err.left(200)));
        } else if (!store.putComparison(out.comparisonId, out.comparison, out.baseline, out.target,
                                        QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs), &err)) {
            out.comparison.warnings.append(trIntelSvc("Comparison persistence failed: %1").arg(err.left(200)));
        }
    }
    out.ok = true;
    if (progress)
        progress(100, 100);
    return out;
}

QVector<QJsonObject> listIntelligenceComparisons(const QString &workspaceDir, QString *error)
{
    const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    const QString storePath = intelligenceStorePath(workspace);
    if (!QFileInfo::exists(storePath)) {
        if (error)
            error->clear();
        return {};
    }
    IntelligenceStore store;
    if (!store.open(storePath, error))
        return {};
    return store.listComparisons(100, error);
}

bool loadIntelligenceComparison(const QString &workspaceDir, const QString &id, FirmwareComparisonResult *out, QString *error)
{
    const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
    const QString storePath = intelligenceStorePath(workspace);
    if (!QFileInfo::exists(storePath)) {
        if (error)
            *error = trIntelSvc("Intelligence workspace store does not exist yet.");
        return false;
    }
    IntelligenceStore store;
    if (!store.open(storePath, error))
        return false;
    return store.getComparison(id, out, error);
}

FirmwareComparisonResult compareFirmwareIntelligenceResults(const FirmwareAnalysisResult &baseline, const FirmwareAnalysisResult &target,
                                                            const FirmwareComparisonOptions &options, const CancellationToken &token)
{
    return compareFirmwareAnalysisSnapshots(baseline.snapshot, target.snapshot, options, token);
}

FirmwarePreviewResult previewIntelligenceArtifact(const QString &imagePath, const QString &expectedSha256, int nodeIndex,
                                                  int maxBytes, const QString &workspaceDir, const CancellationToken &token)
{
    FirmwarePreviewResult out;
    try {
        token.throwIfCancelled();
        const QString workspace = workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
        QString err;
        if (!ensureWorkspaceDirs(workspace, &err)) {
            out.error = err;
            return out;
        }
        if (nodeIndex < 0) {
            out.error = trIntelSvc("Preview is only available for embedded file/content nodes with a valid node index.");
            return out;
        }
        const int bound = std::clamp(maxBytes <= 0 ? 4096 : maxBytes, 256, 65536);
        ScratchDir scratch;
        if (!scratch.create(workspace, &err)) {
            out.error = err;
            return out;
        }
        std::shared_ptr<FileByteSource> source;
        try {
            source = FileByteSource::open(QFileInfo(imagePath).absoluteFilePath(), scratch.path, token, 512ULL * 1024 * 1024);
        } catch (const Cancelled &) {
            scratch.cleanup();
            out.error = QStringLiteral("__fs_cancelled__");
            return out;
        } catch (const BinaryError &e) {
            scratch.cleanup();
            out.error = QString::fromUtf8(e.what());
            return out;
        }
        const QString sha = sha256Hex(*source, token);
        if (!expectedSha256.trimmed().isEmpty() && sha.compare(expectedSha256.trimmed(), Qt::CaseInsensitive) != 0) {
            source.reset();
            scratch.cleanup();
            out.error = trIntelSvc("Source image SHA-256 no longer matches the selected analysis; refusing to preview changed content.");
            return out;
        }
        EmbeddedProbeOptions eopts;
        EmbeddedImageResult embedded = analyzeEmbeddedImage(source, eopts, token);
        if (!embedded.ok) {
            out.error = embedded.error.isEmpty() ? trIntelSvc("Embedded analysis failed for preview.") : embedded.error;
            source.reset();
            scratch.cleanup();
            return out;
        }
        if (nodeIndex >= embedded.nodes.size()) {
            out.error = trIntelSvc("Embedded node index is out of range for this image.");
            source.reset();
            scratch.cleanup();
            return out;
        }
        const EmbeddedNode &node = embedded.nodes.at(nodeIndex);
        const QString path = normalizeFirmwarePath(node.path.isEmpty() ? node.name : node.path);
        if (node.kind == EmbeddedNodeKind::Symlink || node.kind == EmbeddedNodeKind::Hardlink) {
            out.ok = true;
            out.isText = true;
            out.summary = trIntelSvc("Link preview for %1 (%2): kind=%3; target=%4; no content read.").arg(path, node.formatId, embeddedNodeKindKey(node.kind), node.linkTarget.left(400));
            out.content = node.linkTarget;
            source.reset();
            QString cleanupErr;
            if (!scratch.cleanup(&cleanupErr))
                out.summary += trIntelSvc(" WARNING: scratch cleanup failed: %1").arg(cleanupErr.left(160));
            return out;
        }
        if (!node.content || node.kind == EmbeddedNodeKind::Container || node.kind == EmbeddedNodeKind::Filesystem ||
            node.kind == EmbeddedNodeKind::Directory) {
            out.ok = true;
            out.isText = true;
            out.summary = trIntelSvc("Metadata-only preview for %1: kind=%2; format=%3; size=%4 bytes; sha256=%5; container/directory nodes have no inline file preview.")
                              .arg(path, embeddedNodeKindKey(node.kind), node.formatId)
                              .arg(node.size)
                              .arg(node.sha256.isEmpty() ? trIntelSvc("unavailable") : node.sha256);
            out.content = trIntelSvc("No file payload preview is available for this node type. Open the image in the main Hex/Firmware Explorer workspaces for structural navigation.");
            source.reset();
            QString cleanupErr;
            if (!scratch.cleanup(&cleanupErr))
                out.summary += trIntelSvc(" WARNING: scratch cleanup failed: %1").arg(cleanupErr.left(160));
            return out;
        }
        const uint64_t want = std::min<uint64_t>({node.size, static_cast<uint64_t>(bound), node.content->size});
        QString rerr;
        const QByteArray bytes = readEmbeddedNode(node, 0, want, &rerr, token, static_cast<uint64_t>(bound));
        if (!rerr.isEmpty()) {
            out.error = trIntelSvc("Could not read preview bytes within bounds: %1").arg(rerr.left(200));
            source.reset();
            scratch.cleanup();
            return out;
        }
        int printable = 0;
        bool hasNul = false;
        for (const char c : bytes) {
            const unsigned char u = static_cast<unsigned char>(c);
            if (u == 0)
                hasNul = true;
            if (u == '\n' || u == '\r' || u == '\t' || (u >= 0x20 && u < 0x7f))
                ++printable;
        }
        const bool textLike = !hasNul && !bytes.isEmpty() && (printable * 100 / bytes.size()) >= 85;
        out.isText = textLike;
        out.truncated = want < node.size;
        QString header = trIntelSvc("Preview of %1 (%2, %3; node %4; file size %5 bytes; SHA-256 %6; %7%8). Content is displayed read-only and never executed.")
                             .arg(path, embeddedNodeKindKey(node.kind), node.formatId)
                             .arg(nodeIndex)
                             .arg(node.size)
                             .arg(node.sha256.isEmpty() ? trIntelSvc("unavailable") : node.sha256,
                                  node.derived ? trIntelSvc("derived bytes: ") + node.provenance.left(200) : trIntelSvc("original/container-derived bytes per provenance"),
                                  out.truncated ? trIntelSvc("; preview truncated to first %1 bytes").arg(want) : QString());
        if (textLike) {
            QString text = QString::fromUtf8(bytes);
            QString sanitized;
            sanitized.reserve(text.size());
            for (const QChar c : text) {
                if (c == QLatin1Char('\n') || c == QLatin1Char('\r') || c == QLatin1Char('\t') || c.unicode() >= 0x20)
                    sanitized.append(c);
                else
                    sanitized.append(QLatin1Char('.'));
            }
            out.summary = header;
            out.content = sanitized;
        } else {
            QString hex;
            const qsizetype maxBytesShown = bytes.size();
            for (qsizetype off = 0; off < maxBytesShown; off += 16) {
                const QByteArray row = bytes.mid(off, 16);
                QString hexPart, asciiPart;
                for (int i = 0; i < 16; ++i) {
                    if (i < row.size()) {
                        const unsigned char u = static_cast<unsigned char>(row.at(i));
                        hexPart += QStringLiteral("%1 ").arg(u, 2, 16, QLatin1Char('0'));
                        asciiPart += (u >= 0x20 && u < 0x7f) ? QLatin1Char(static_cast<char>(u)) : QLatin1Char('.');
                    } else {
                        hexPart += QStringLiteral("   ");
                        asciiPart += QLatin1Char(' ');
                    }
                }
                hex += QStringLiteral("%1  %2 |%3|\n").arg(static_cast<qulonglong>(off), 8, 16, QLatin1Char('0')).arg(hexPart, asciiPart);
            }
            out.summary = header;
            out.content = hex;
        }
        source.reset();
        QString cleanupErr;
        if (!scratch.cleanup(&cleanupErr))
            out.summary += trIntelSvc(" WARNING: scratch cleanup failed: %1").arg(cleanupErr.left(160));
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = QString::fromUtf8(e.what());
        return out;
    }
}

namespace {

QString workspaceAbs(const QString &workspaceDir)
{
    return workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QDir(workspaceDir).absolutePath();
}

bool openStoreForWorkspace(const QString &workspace, IntelligenceStore &store, bool createIfMissing,
                           QString *error)
{
    const QString storePath = intelligenceStorePath(workspace);
    if (!createIfMissing && !QFileInfo::exists(storePath)) {
        if (error)
            *error = trIntelSvc("Intelligence workspace store does not exist yet.");
        return false;
    }
    if (createIfMissing) {
        QString err;
        if (!ensureWorkspaceDirs(workspace, &err)) {
            if (error)
                *error = err;
            return false;
        }
    }
    return store.open(storePath, error);
}

bool loadLinkedAnalyses(const QString &workspace, const QVector<ForensicEvidenceIdentity> &evidence,
                        QVector<FirmwareAnalysisResult> &out, QStringList &warnings, QString *error)
{
    out.clear();
    QSet<QString> seen;
    QString lastErr;
    for (const ForensicEvidenceIdentity &e : evidence) {
        FirmwareAnalysisResult r;
        QString err;
        bool loaded = false;
        if (!e.cacheKey.trimmed().isEmpty())
            loaded = loadIntelligenceAnalysis(workspace, e.cacheKey, &r, &err);
        if (!loaded && !e.sha256.trimmed().isEmpty()) {
            err.clear();
            loaded = loadIntelligenceAnalysisBySha(workspace, e.sha256, &r, &err);
        }
        if (!loaded) {
            lastErr = err;
            if (warnings.size() < 64)
                warnings.append(trIntelSvc("Linked immutable evidence '%1' could not be loaded: %2").arg(e.label.isEmpty() ? e.cacheKey.left(60) : e.label.left(120), err.left(200)));
            continue;
        }
        if (!e.sha256.trimmed().isEmpty() && r.snapshot.sha256.compare(e.sha256.trimmed(), Qt::CaseInsensitive) != 0) {
            if (warnings.size() < 64)
                warnings.append(trIntelSvc("Linked evidence SHA-256 no longer matches loaded snapshot for '%1'; entry skipped.").arg(e.label.left(120)));
            continue;
        }
        const QString key = r.snapshot.sha256 + QLatin1Char('|') + r.cacheKey;
        if (seen.contains(key))
            continue;
        seen.insert(key);
        out.append(std::move(r));
    }
    if (out.isEmpty() && !lastErr.isEmpty() && error)
        *error = lastErr;
    return true;
}

} // namespace

bool saveIntelligenceInvestigation(const QString &workspaceDir, ForensicInvestigation *investigation, QString *error)
{
    if (!investigation)
        return false;
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, true, error))
        return false;
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (investigation->id.trimmed().isEmpty()) {
        investigation->id = QStringLiteral("inv-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
        investigation->createdAt = now;
    } else if (investigation->createdAt.trimmed().isEmpty()) {
        ForensicInvestigation existing;
        QString ignore;
        if (store.getInvestigation(investigation->id, &existing, &ignore))
            investigation->createdAt = existing.createdAt;
        else
            investigation->createdAt = now;
    }
    investigation->updatedAt = now;
    QString idOut;
    if (!store.putInvestigation(*investigation, &idOut, error))
        return false;
    if (investigation->id.trimmed().isEmpty())
        investigation->id = idOut;
    return true;
}

bool loadIntelligenceInvestigation(const QString &workspaceDir, const QString &id, ForensicInvestigation *out, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error))
        return false;
    return store.getInvestigation(id, out, error);
}

QVector<ForensicInvestigation> listIntelligenceInvestigations(const QString &workspaceDir, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error)) {
        if (error && error->contains(QStringLiteral("does not exist yet")))
            error->clear();
        return {};
    }
    return store.listInvestigations(200, error);
}

bool linkIntelligenceEvidence(const QString &workspaceDir, const QString &investigationId, const QString &cacheKey,
                              const QString &sha256, const QString &label, const QString &role, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error))
        return false;
    ForensicEvidenceIdentity id;
    id.cacheKey = cacheKey.trimmed().left(256);
    id.sha256 = sha256.trimmed().toLower().left(64);
    id.label = label.trimmed().left(240);
    id.role = role.trimmed().isEmpty() ? QStringLiteral("firmware_evidence") : role.trimmed().left(80);
    return store.addInvestigationEvidence(investigationId, id, error);
}

bool unlinkIntelligenceEvidence(const QString &workspaceDir, const QString &investigationId, const QString &cacheKey, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error))
        return false;
    return store.removeInvestigationEvidence(investigationId, cacheKey, error);
}

bool saveIntelligenceAnnotation(const QString &workspaceDir, ForensicAnnotation *annotation, QString *error)
{
    if (!annotation)
        return false;
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, true, error))
        return false;
    if (!annotation->id.trimmed().isEmpty() && annotation->createdAt.trimmed().isEmpty()) {
        ForensicAnnotation existing;
        QString ignore;
        if (store.getAnnotation(annotation->id, &existing, &ignore))
            annotation->createdAt = existing.createdAt;
    }
    QString idOut;
    if (!store.putAnnotation(*annotation, &idOut, error))
        return false;
    if (annotation->id.trimmed().isEmpty())
        annotation->id = idOut;
    return true;
}

QVector<ForensicAnnotation> listIntelligenceAnnotations(const QString &workspaceDir, const QString &investigationId, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error)) {
        if (error && error->contains(QStringLiteral("does not exist yet")))
            error->clear();
        return {};
    }
    return store.listAnnotations(investigationId, 4000, error);
}

bool removeIntelligenceAnnotation(const QString &workspaceDir, const QString &id, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error))
        return false;
    return store.removeAnnotation(id, error);
}

QVector<ForensicGhidraRun> listIntelligenceGhidraRuns(const QString &workspaceDir, const QString &imageSha256,
                                                      const QString &snapshotDigest, QString *error)
{
    const QString ws = workspaceAbs(workspaceDir);
    IntelligenceStore store;
    if (!openStoreForWorkspace(ws, store, false, error)) {
        if (error && error->contains(QStringLiteral("does not exist yet")))
            error->clear();
        return {};
    }
    return store.listGhidraRuns(imageSha256, snapshotDigest, 500, error);
}

ForensicTimelineRunResult buildIntelligenceTimeline(const QString &workspaceDir, const QString &investigationId,
                                                    const ForensicTimelineOptions &options, const CancellationToken &token)
{
    ForensicTimelineRunResult out;
    out.timeline.limitations << trIntelSvc("Timeline events are derived only from parsed metadata values or explicit analyst-supplied dates; no timestamps are invented.");
    try {
        token.throwIfCancelled();
        const QString ws = workspaceAbs(workspaceDir);
        ForensicInvestigation inv;
        QString err;
        if (!loadIntelligenceInvestigation(ws, investigationId, &inv, &err)) {
            out.error = err.isEmpty() ? trIntelSvc("Investigation was not found.") : err;
            return out;
        }
        QVector<FirmwareAnalysisResult> analyses;
        loadLinkedAnalyses(ws, inv.evidence, analyses, out.timeline.warnings, &err);
        QVector<ForensicAnnotation> annotations = listIntelligenceAnnotations(ws, inv.id, &err);
        const int cap = std::clamp(options.maxEvents <= 0 ? 512 : options.maxEvents, 1, 4096);
        QSet<QString> metaSeen, analystSeen;
        auto merge = [&](const ForensicTimelineResult &part) {
            for (const QString &w : part.warnings) {
                if (out.timeline.warnings.size() < 128 && !out.timeline.warnings.contains(w))
                    out.timeline.warnings.append(w);
            }
            for (const QString &l : part.limitations) {
                if (out.timeline.limitations.size() < 64 && !out.timeline.limitations.contains(l))
                    out.timeline.limitations.append(l);
            }
            for (const ForensicTimelineEvent &e : part.metadataEvents) {
                if (out.timeline.metadataEvents.size() >= cap) {
                    out.timeline.truncated = true;
                    continue;
                }
                if (metaSeen.contains(e.id))
                    continue;
                metaSeen.insert(e.id);
                out.timeline.metadataEvents.append(e);
            }
            for (const ForensicTimelineEvent &e : part.analystEvents) {
                if (out.timeline.analystEvents.size() >= cap) {
                    out.timeline.truncated = true;
                    continue;
                }
                if (analystSeen.contains(e.id))
                    continue;
                analystSeen.insert(e.id);
                out.timeline.analystEvents.append(e);
            }
        };
        ForensicTimelineOptions partOpts;
        partOpts.maxEvents = cap;
        for (const FirmwareAnalysisResult &r : analyses) {
            token.throwIfCancelled();
            merge(buildForensicTimeline(r.snapshot, annotations, partOpts, token));
        }
        if (analyses.isEmpty()) {
            // Still surface analyst-supplied dates for annotations attached to an investigation
            // without linked immutable evidence; metadata events stay absent.
            merge(buildForensicTimeline(FirmwareAnalysisSnapshot{}, annotations, partOpts, token));
            if (out.timeline.limitations.size() < 64)
                out.timeline.limitations.append(trIntelSvc("No linked immutable evidence analyses are present; only explicitly attributed analyst-supplied date annotations could form events."));
        }
        auto cmp = [](const ForensicTimelineEvent &a, const ForensicTimelineEvent &b) {
            if (a.timestamp != b.timestamp)
                return a.timestamp < b.timestamp;
            if (a.timestampSource != b.timestampSource)
                return a.timestampSource < b.timestampSource;
            return a.id < b.id;
        };
        std::sort(out.timeline.metadataEvents.begin(), out.timeline.metadataEvents.end(), cmp);
        std::sort(out.timeline.analystEvents.begin(), out.timeline.analystEvents.end(), cmp);
        out.timeline.ok = true;
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trIntelSvc("Timeline construction failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

ForensicSemanticDiffRunResult compareFirmwareSemanticsIntelligence(const QString &baselineTarget, const QString &targetTarget,
                                                                   const FirmwareIntelligenceServiceOptions &options,
                                                                   const SemanticDiffOptions &semanticOptions,
                                                                   const CancellationToken &token, const ProgressFn &progress)
{
    ForensicSemanticDiffRunResult out;
    const FirmwareComparisonRunResult run = compareFirmwareIntelligence(baselineTarget, targetTarget, options, token, progress);
    if (!run.ok) {
        out.cancelled = run.cancelled;
        out.error = run.error;
        return out;
    }
    out.comparisonId = run.comparisonId;
    out.baseline = run.baseline;
    out.target = run.target;
    out.comparison = run.comparison;
    if (!run.comparison.semantic.isEmpty()) {
        out.semantic = SemanticDiffResult::fromJson(run.comparison.semantic);
    }
    if (out.semantic.schema.isEmpty() || out.semantic.baselineSha256.isEmpty()) {
        out.semantic = compareFirmwareSemantics(out.baseline.snapshot, out.target.snapshot, semanticOptions, token);
    }
    out.ok = out.semantic.ok;
    if (!out.ok)
        out.error = out.semantic.error.isEmpty() ? trIntelSvc("Semantic differential analysis failed.") : out.semantic.error;
    return out;
}

QByteArray renderIntelligenceGraphJson(const IntelligenceGraph &graph)
{
    return QJsonDocument(graph.toJson()).toJson(QJsonDocument::Indented);
}

namespace {

struct ResolvedGraphAnalysis {
    bool ok = false;
    bool cancelled = false;
    QString error;
    FirmwareAnalysisResult analysis;
};

ResolvedGraphAnalysis resolveGraphAnalysis(const QString &workspaceDir, const QString &target, const CancellationToken &token)
{
    ResolvedGraphAnalysis out;
    const QString ws = workspaceAbs(workspaceDir);
    const QString t = target.trimmed();
    if (t.isEmpty()) {
        out.error = trIntelSvc("An image path, SHA-256 or analysis cache key is required.");
        return out;
    }
    const QFileInfo fi(t);
    if (fi.exists()) {
        FirmwareIntelligenceServiceOptions opts;
        opts.workspaceDir = ws;
        FirmwareAnalysisResult r = analyzeFirmwareIntelligence(t, opts, token);
        if (!r.ok) {
            out.cancelled = r.cancelled;
            out.error = r.error;
            return out;
        }
        out.ok = true;
        out.analysis = std::move(r);
        return out;
    }
    QString e1, e2;
    if (QFileInfo(t).fileName().size() == 64 && loadIntelligenceAnalysisBySha(ws, t, &out.analysis, &e1)) {
        out.ok = true;
        return out;
    }
    if (loadIntelligenceAnalysis(ws, t, &out.analysis, &e2)) {
        out.ok = true;
        return out;
    }
    out.error = trIntelSvc("Image path '%1' does not exist and no stored analysis matches: %2").arg(t.left(200), e2.isEmpty() ? e1.left(200) : e2.left(200));
    return out;
}

} // namespace

ForensicGraphRunResult buildIntelligenceGraphForAnalysis(const QString &workspaceDir, const QString &target,
                                                         bool includeAnnotations, const QString &search, const QString &kind,
                                                         bool showInferred, int maxNodes, const CancellationToken &token)
{
    ForensicGraphRunResult out;
    try {
        token.throwIfCancelled();
        const QString ws = workspaceAbs(workspaceDir);
        ResolvedGraphAnalysis resolved = resolveGraphAnalysis(ws, target, token);
        if (!resolved.ok) {
            out.cancelled = resolved.cancelled;
            out.error = resolved.error;
            return out;
        }
        QVector<ForensicAnnotation> annotations;
        if (includeAnnotations) {
            QString err;
            annotations = listIntelligenceAnnotations(ws, QString(), &err);
        }
        IntelligenceGraphOptions gopts;
        if (maxNodes > 0)
            gopts.maxNodes = std::clamp(maxNodes, 8, 2000);
        IntelligenceGraph full = buildIntelligenceGraph(resolved.analysis.snapshot, annotations, gopts, token);
        out.graph = filterIntelligenceGraph(full, search, kind, showInferred, maxNodes > 0 ? maxNodes : gopts.maxNodes);
        out.graph.limitations = full.limitations;
        out.graph.warnings = full.warnings;
        if (full.truncated)
            out.graph.truncated = true;
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.cancelled = true;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trIntelSvc("Graph intelligence failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

ForensicGraphRunResult buildIntelligenceGraphForInvestigation(const QString &workspaceDir, const QString &investigationId,
                                                              const QString &sha256, bool includeAnnotations,
                                                              const QString &search, const QString &kind,
                                                              bool showInferred, int maxNodes, const CancellationToken &token)
{
    ForensicGraphRunResult out;
    try {
        token.throwIfCancelled();
        const QString ws = workspaceAbs(workspaceDir);
        ForensicInvestigation inv;
        QString err;
        if (!loadIntelligenceInvestigation(ws, investigationId, &inv, &err)) {
            out.error = err.isEmpty() ? trIntelSvc("Investigation was not found.") : err;
            return out;
        }
        QString selected = sha256.trimmed().toLower();
        if (selected.isEmpty()) {
            for (const ForensicEvidenceIdentity &e : inv.evidence) {
                if (!e.sha256.trimmed().isEmpty()) {
                    selected = e.sha256.trimmed().toLower();
                    break;
                }
            }
        }
        if (selected.isEmpty()) {
            out.error = trIntelSvc("Investigation has no linked evidence identity with a SHA-256.");
            return out;
        }
        QString selectedSha;
        for (const ForensicEvidenceIdentity &e : inv.evidence) {
            if (e.sha256.trimmed().compare(selected, Qt::CaseInsensitive) == 0 ||
                (!e.cacheKey.trimmed().isEmpty() && e.cacheKey.trimmed().compare(selected, Qt::CaseInsensitive) == 0)) {
                selectedSha = e.sha256.trimmed().toLower();
                break;
            }
        }
        if (selectedSha.isEmpty()) {
            out.error = trIntelSvc("Selected analysis SHA-256/cache key is not linked as immutable evidence in this investigation.");
            return out;
        }
        FirmwareAnalysisResult analysis;
        if (!loadIntelligenceAnalysisBySha(ws, selectedSha, &analysis, &err)) {
            out.error = err.isEmpty() ? trIntelSvc("Linked analysis could not be loaded.") : err;
            return out;
        }
        QVector<ForensicAnnotation> annotations;
        if (includeAnnotations) {
            QString aerr;
            annotations = listIntelligenceAnnotations(ws, inv.id, &aerr);
        }
        IntelligenceGraphOptions gopts;
        if (maxNodes > 0)
            gopts.maxNodes = std::clamp(maxNodes, 8, 2000);
        IntelligenceGraph full = buildIntelligenceGraph(analysis.snapshot, annotations, gopts, token);
        out.graph = filterIntelligenceGraph(full, search, kind, showInferred, maxNodes > 0 ? maxNodes : gopts.maxNodes);
        out.graph.limitations = full.limitations;
        out.graph.warnings = full.warnings;
        if (full.truncated)
            out.graph.truncated = true;
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.cancelled = true;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trIntelSvc("Graph intelligence failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

ForensicReportRunResult renderIntelligenceForensicReport(const QString &workspaceDir, const QString &investigationId,
                                                         const QString &format, const ForensicReportOptions &options,
                                                         const CancellationToken &token)
{
    ForensicReportRunResult out;
    const QString fmt = format.trimmed().isEmpty() ? QStringLiteral("json") : format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("html")) {
        out.error = trIntelSvc("Forensic report format must be json or html.");
        return out;
    }
    try {
        token.throwIfCancelled();
        const QString ws = workspaceAbs(workspaceDir);
        ForensicInvestigation inv;
        QString err;
        if (!loadIntelligenceInvestigation(ws, investigationId, &inv, &err)) {
            out.error = err.isEmpty() ? trIntelSvc("Investigation was not found.") : err;
            return out;
        }
        QStringList loadWarnings;
        QVector<FirmwareAnalysisResult> analyses;
        loadLinkedAnalyses(ws, inv.evidence, analyses, loadWarnings, &err);
        if (analyses.isEmpty() && !inv.evidence.isEmpty() && !err.isEmpty()) {
            out.error = err;
            return out;
        }
        QVector<ForensicAnnotation> annotations = listIntelligenceAnnotations(ws, inv.id, &err);
        if (!err.isEmpty() && err.contains(QStringLiteral("not open"), Qt::CaseInsensitive))
            return out;
        // Deterministic order before deriving graphs/report.
        std::sort(analyses.begin(), analyses.end(), [](const FirmwareAnalysisResult &a, const FirmwareAnalysisResult &b) {
            if (a.snapshot.sha256 != b.snapshot.sha256)
                return a.snapshot.sha256 < b.snapshot.sha256;
            return a.cacheKey < b.cacheKey;
        });
        QSet<QString> linkedSha;
        for (const FirmwareAnalysisResult &r : analyses)
            linkedSha.insert(r.snapshot.sha256.toLower());

        QVector<ForensicGhidraRun> ghidraRuns;
        QSet<QString> ghidraSeen;
        for (const FirmwareAnalysisResult &r : analyses) {
            token.throwIfCancelled();
            QString gerr;
            const QVector<ForensicGhidraRun> runs = listIntelligenceGhidraRuns(ws, r.snapshot.sha256, r.snapshot.analyticalDigest(), &gerr);
            for (const ForensicGhidraRun &run : runs) {
                if (ghidraRuns.size() >= 256)
                    break;
                if (ghidraSeen.contains(run.id))
                    continue;
                ghidraSeen.insert(run.id);
                ghidraRuns.append(run);
            }
        }

        QVector<FirmwareComparisonResult> comparisons;
        QVector<QJsonObject> semanticDiffs;
        QString cerr;
        const QVector<QJsonObject> comparisonRows = listIntelligenceComparisons(ws, &cerr);
        for (const QJsonObject &row : comparisonRows) {
            token.throwIfCancelled();
            if (comparisons.size() >= 64 || semanticDiffs.size() >= 64)
                break;
            const QString id = row.value(QStringLiteral("id")).toString();
            if (id.isEmpty())
                continue;
            const QString bSha = row.value(QStringLiteral("baselineSha256")).toString().toLower();
            const QString tSha = row.value(QStringLiteral("targetSha256")).toString().toLower();
            if (!linkedSha.contains(bSha) && !linkedSha.contains(tSha))
                continue;
            FirmwareComparisonResult cmp;
            QString cmpErr;
            if (!loadIntelligenceComparison(ws, id, &cmp, &cmpErr))
                continue;
            comparisons.append(cmp);
            if (!cmp.semantic.isEmpty())
                semanticDiffs.append(cmp.semantic);
        }

        QVector<QJsonObject> graphs;
        for (const FirmwareAnalysisResult &r : analyses) {
            token.throwIfCancelled();
            const IntelligenceGraph g = buildIntelligenceGraph(r.snapshot, {}, IntelligenceGraphOptions{}, token);
            graphs.append(g.toJson());
        }

        ForensicReportRequest req = buildForensicReportRequest(inv, analyses, annotations, ghidraRuns, comparisons, semanticDiffs);
        req.graphs = graphs;
        // Preserve load warnings in the report request via investigation metadata-free side channel:
        // they are surfaced in summary output below and not injected into immutable snapshot data.
        ForensicReportOptions ropts = options;
        QString rerr;
        const QJsonObject report = buildForensicReportJson(req, ropts, &rerr);
        if (report.isEmpty()) {
            out.error = rerr.isEmpty() ? trIntelSvc("Forensic report generation failed.") : rerr;
            return out;
        }
        if (fmt == QStringLiteral("html")) {
            out.bytes = renderForensicReportHtml(req, ropts, &rerr);
            if (out.bytes.isEmpty()) {
                out.error = rerr.isEmpty() ? trIntelSvc("Forensic HTML report generation failed.") : rerr;
                return out;
            }
        } else {
            out.bytes = QJsonDocument(report).toJson(QJsonDocument::Indented);
        }
        out.analyticalDigest = report.value(QStringLiteral("analyticalDigest")).toString();
        const QJsonObject analytical = report.value(QStringLiteral("analytical")).toObject();
        const QJsonObject derived = analytical.value(QStringLiteral("derivedIntelligence")).toObject();
        QJsonArray warningsArr;
        for (const QString &w : loadWarnings)
            warningsArr.append(w);
        out.summary = QJsonObject{{QStringLiteral("format"), fmt},
                                  {QStringLiteral("bytes"), static_cast<double>(out.bytes.size())},
                                  {QStringLiteral("analyticalDigest"), out.analyticalDigest},
                                  {QStringLiteral("evidenceCount"), static_cast<int>(analyses.size())},
                                  {QStringLiteral("moduleCount"), analytical.value(QStringLiteral("uefi")).toObject().value(QStringLiteral("modules")).toArray().size()},
                                  {QStringLiteral("annotationCount"), annotations.size()},
                                  {QStringLiteral("ghidraRunCount"), static_cast<int>(ghidraRuns.size())},
                                  {QStringLiteral("comparisonCount"), static_cast<int>(comparisons.size())},
                                  {QStringLiteral("semanticDiffCount"), semanticDiffs.size()},
                                  {QStringLiteral("graphCount"), graphs.size()},
                                  {QStringLiteral("warnings"), warningsArr}};
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        out.ok = false;
        out.cancelled = true;
        out.error = QStringLiteral("__fs_cancelled__");
        return out;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trIntelSvc("Forensic reporting failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

} // namespace fs
