// Bounded offline endurance workload for FirmwareScope workspace/search/backup/case workflows.
// Repeats open/close, metadata writes, read-only searches, temporary backup/verify/restore cycles
// and case template operations inside a private temporary workspace. Never uses firmware payloads,
// external tools, network access or privileged operations.

#include "binary/Binary.h"
#include "comparison/SemanticCompare.h"
#include "core/Cancellation.h"
#include "core/ProcessRunner.h"
#include "core/Version.h"
#include "firmware/FirmwareParser.h"
#include "forensics/CaseWorkflow.h"
#include "forensics/CaseTemplates.h"
#include "forensics/InteropExchange.h"
#include "projects/ProjectStore.h"
#include "research/CorpusIndex.h"
#include "workspace/DemoWorkspace.h"
#include "workspace/GlobalSearch.h"
#include "workspace/WorkspaceTools.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <sys/resource.h>
#include <thread>
#include <QThread>

using namespace fs;

namespace {

QString nowIso()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

double elapsedMs(const QElapsedTimer &t)
{
    return static_cast<double>(t.nsecsElapsed()) / 1000000.0;
}

quint64 procStatusKiB(const char *field)
{
    QFile f(QStringLiteral("/proc/self/status"));
    if (!f.open(QIODevice::ReadOnly))
        return 0;
    for (const QByteArray &raw : f.readAll().split('\n')) {
        const QByteArray line = raw.trimmed();
        if (line.startsWith(field)) {
            const QList<QByteArray> parts = line.simplified().split(' ');
            if (parts.size() >= 2)
                return parts.at(1).toULongLong();
        }
    }
    return 0;
}

int procThreads()
{
    return static_cast<int>(QDir(QStringLiteral("/proc/self/task")).entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden).size());
}

int procChildren()
{
    const QString path = QStringLiteral("/proc/self/task/%1/children").arg(::getpid());
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return 0;
    const QByteArray data = f.readAll().trimmed();
    if (data.isEmpty())
        return 0;
    return static_cast<int>(data.split(' ').size());
}

quint64 openFdCount()
{
    return static_cast<quint64>(QDir(QStringLiteral("/proc/self/fd")).entryList(QDir::AllEntries | QDir::System | QDir::NoDotAndDotDot | QDir::Hidden).size());
}

quint64 dirBytes(const QString &root)
{
    quint64 total = 0;
    QDirIterator it(root, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        total += static_cast<quint64>(it.fileInfo().size());
    }
    return total;
}

QByteArray uniqueObservation(int i)
{
    ExchangeProvenance p;
    p.sourceId = QStringLiteral("endurance-observation-%1").arg(i);
    p.sourceKind = QStringLiteral("synthetic_fixture");
    p.collectionMethod = QStringLiteral("deterministic_endurance_workload");
    p.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    p.synthetic = true;
    const QJsonObject payload{
        {QStringLiteral("observedAt"), QStringLiteral("2026-12-19T00:00:01.000Z")},
        {QStringLiteral("identity"), QJsonObject{{QStringLiteral("manufacturer"), QStringLiteral("EnduranceSyntheticCo")},
                                                 {QStringLiteral("productName"), QStringLiteral("EnduranceBoard-%1").arg(i)},
                                                 {QStringLiteral("boardProduct"), QStringLiteral("EB-%1").arg(i)},
                                                 {QStringLiteral("firmwareVendor"), QStringLiteral("EnduranceSyntheticFirmware")},
                                                 {QStringLiteral("firmwareVersion"), QStringLiteral("1.0.%1-test").arg(i)}}},
        {QStringLiteral("firmwareSha256"), QStringLiteral("%1").arg(i + 1, 64, 16, QLatin1Char('0'))},
        {QStringLiteral("cpu"), QJsonObject{{QStringLiteral("architecture"), QStringLiteral("x86_64")}, {QStringLiteral("logicalCount"), 2}}},
        {QStringLiteral("memory"), QJsonObject{{QStringLiteral("totalMiB"), 512}}},
    };
    const QJsonObject env = makeExchangeEnvelope(QStringLiteral("platform_inventory"), QStringLiteral("synthetic_fixture"),
                                                 QStringLiteral("endurance-observation-%1").arg(i), p, payload);
    return QJsonDocument(env).toJson(QJsonDocument::Compact);
}

double percentile(std::vector<double> values, double p)
{
    if (values.empty())
        return 0.0;
    std::sort(values.begin(), values.end());
    const double idx = std::clamp(p, 0.0, 1.0) * static_cast<double>(values.size() - 1);
    const size_t lo = static_cast<size_t>(idx);
    const size_t hi = std::min(values.size() - 1, lo + 1);
    const double frac = idx - static_cast<double>(lo);
    return values[lo] * (1.0 - frac) + values[hi] * frac;
}

QJsonObject statsObject(std::vector<double> values)
{
    if (values.empty())
        return {};
    std::sort(values.begin(), values.end());
    double sum = 0.0;
    for (double v : values)
        sum += v;
    return QJsonObject{{QStringLiteral("count"), static_cast<int>(values.size())},
                       {QStringLiteral("min"), values.front()},
                       {QStringLiteral("median"), percentile(values, 0.5)},
                       {QStringLiteral("p90"), percentile(values, 0.90)},
                       {QStringLiteral("max"), values.back()},
                       {QStringLiteral("mean"), sum / static_cast<double>(values.size())}};
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    int cycles = 40;
    bool cyclesExplicit = false;
    int durationSeconds = 0;
    int intervalMs = -1;
    QString profile;
    QString outputPath;
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QStringLiteral("--cycles") && i + 1 < argc) {
            cycles = std::clamp(QString::fromLocal8Bit(argv[++i]).toInt(), 1, 200000);
            cyclesExplicit = true;
        } else if (a == QStringLiteral("--seconds") && i + 1 < argc) {
            durationSeconds = std::clamp(QString::fromLocal8Bit(argv[++i]).toInt(), 1, 14400);
        } else if (a == QStringLiteral("--profile") && i + 1 < argc) {
            profile = QString::fromLocal8Bit(argv[++i]).toLower();
        } else if (a == QStringLiteral("--interval-ms") && i + 1 < argc) {
            intervalMs = std::clamp(QString::fromLocal8Bit(argv[++i]).toInt(), 0, 60000);
        } else if (a == QStringLiteral("--output") && i + 1 < argc) {
            outputPath = QString::fromLocal8Bit(argv[++i]);
        }
    }
    if (durationSeconds == 0 && !cyclesExplicit && !profile.isEmpty()) {
        if (profile == QStringLiteral("quick")) {
            durationSeconds = 120;
            if (intervalMs < 0)
                intervalMs = 50;
        } else if (profile == QStringLiteral("standard")) {
            durationSeconds = 1200;
            if (intervalMs < 0)
                intervalMs = 100;
        } else if (profile == QStringLiteral("extended")) {
            durationSeconds = 3600;
            if (intervalMs < 0)
                intervalMs = 250;
        } else {
            std::fprintf(stderr, "Unknown profile '%s' (quick|standard|extended).\n", profile.toUtf8().constData());
            return 2;
        }
    }
    if (intervalMs < 0)
        intervalMs = 0;
    const bool timedMode = durationSeconds > 0;
    if (timedMode && cyclesExplicit) {
        // --cycles with --seconds limits the loop to whichever bound is reached first.
    }
    const int backupPeriod = timedMode ? 100 : 2;
    const int healthPeriod = timedMode ? 50 : 5;
    const int reportPeriod = timedMode ? 10 : 1;
    const int bundlePeriod = timedMode ? 25 : 1;
    const int processCancelPeriod = timedMode ? 100 : 10;
    const int observationPeriod = timedMode ? 10 : 1;
    QTemporaryDir tempDir(QStringLiteral("/tmp/opencode/fs-endurance-XXXXXX"));
    if (!tempDir.isValid()) {
        std::fprintf(stderr, "Cannot create temporary endurance workspace.\n");
        return 2;
    }
    const QString base = tempDir.filePath(QStringLiteral("base"));
    const QJsonObject created = createSyntheticDemoWorkspace(base, nullptr);
    if (!created.value(QStringLiteral("ok")).toBool()) {
        std::fprintf(stderr, "Cannot create synthetic demo base workspace.\n");
        return 1;
    }
    const QString projectPath = created.value(QStringLiteral("projectPath")).toString();
    const QString corpusDir = created.value(QStringLiteral("corpusDir")).toString();
    const QString firmwareSha = created.value(QStringLiteral("firmwareSha256")).toString();
    const QString firmwarePath = created.value(QStringLiteral("firmwarePath")).toString();
    const QString projectPath2 = QDir(base).filePath(QStringLiteral("endurance-second.fsproj"));
    QString seedErr;

    // Seed representative metadata scale (bounded).
    const int observationsToAdd = 120;
    const int casesToAdd = 20;
    const int knowledgeToAdd = 150;
    {
        ProjectStore ps;
        if (!ps.open(projectPath, &seedErr)) {
            std::fprintf(stderr, "seed project open failed: %s\n", seedErr.toUtf8().constData());
            return 1;
        }
        const auto images = ps.images(&seedErr);
        if (images.isEmpty()) {
            std::fprintf(stderr, "seed project has no image\n");
            return 1;
        }
        for (int i = 0; i < knowledgeToAdd; ++i) {
            ProjectKnowledgeEntity e;
            e.imageSha = firmwareSha;
            e.kind = i % 3 == 0 ? QStringLiteral("module") : (i % 3 == 1 ? QStringLiteral("section") : QStringLiteral("string"));
            e.stableKey = QStringLiteral("endurance-entity-%1").arg(i);
            e.name = QStringLiteral("EnduranceEntity-%1").arg(i);
            e.searchText = QStringLiteral("Endurance synthetic searchable metadata cycle %1").arg(i);
            e.payloadJson = QStringLiteral("{}");
            if (!ps.upsertKnowledgeEntities({e}, &seedErr)) {
                std::fprintf(stderr, "seed knowledge failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
        }
        for (int c = 0; c < 8; ++c) {
            if (!ps.addNote(images.first().id, QStringLiteral("cycle-note-%1").arg(c), QStringLiteral("Endurance seed note %1").arg(c), &seedErr)) {
                std::fprintf(stderr, "seed note failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
        }
        ps.close();
    }
    {
        CorpusIndex corpus;
        if (!corpus.open(corpusDir, &seedErr)) {
            std::fprintf(stderr, "seed corpus open failed: %s\n", seedErr.toUtf8().constData());
            return 1;
        }
        for (int i = 0; i < observationsToAdd; ++i) {
            bool inserted = false;
            if (!corpus.importObservationBytes(uniqueObservation(i), &inserted, &seedErr) || !inserted) {
                std::fprintf(stderr, "seed observation failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
        }
        const auto tpl = investigationTemplateById(QStringLiteral("hardware-platform-check"));
        {
            CorpusAddOptions ca;
            ca.label = QStringLiteral("Synthetic demo endurance firmware");
            ca.manufacturer = QStringLiteral("SyntheticDemoCo");
            ca.deviceFamily = QStringLiteral("EnduranceSynthetic");
            ca.deviceModel = QStringLiteral("DemoBoard X1");
            ca.versionLabel = QStringLiteral("1.0-demo");
            ca.releaseDate = QStringLiteral("2026-12-19");
            ca.provenance = QStringLiteral("synthetic_fixture generated by FirmwareScope endurance workload");
            ca.includeUefi = true;
            ca.includeEmbedded = false;
            ca.includeComponents = false;
            ca.includeSecurity = true;
            ca.includeDependencies = true;
            bool fwInserted = false;
            if (!corpus.addFirmware(firmwarePath, ca, nullptr, &fwInserted, &seedErr)) {
                std::fprintf(stderr, "seed firmware index failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
        }
        for (int c = 0; c < casesToAdd; ++c) {
            InvestigationCaseRecord rec;
            rec.id = QStringLiteral("endurance-case-%1").arg(c);
            rec.title = QStringLiteral("Endurance investigation case %1").arg(c);
            rec.status = QStringLiteral("open");
            if (tpl && !applyInvestigationTemplateToCase(*tpl, rec, &seedErr)) {
                std::fprintf(stderr, "seed template failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
            if (!corpus.addInvestigationCase(rec, &seedErr)) {
                std::fprintf(stderr, "seed case failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
            CaseEvidenceRecord ev;
            ev.id = QStringLiteral("endurance-evidence-%1").arg(c);
            ev.caseId = rec.id;
            ev.kind = QStringLiteral("observation_summary");
            ev.domain = QStringLiteral("synthetic_fixture");
            ev.title = QStringLiteral("Endurance evidence %1").arg(c);
            ev.description = QStringLiteral("Endurance synthetic evidence description");
            ev.sha256 = created.value(QStringLiteral("observationSha256")).toString();
            ev.sourceRef = QStringLiteral("observation:") + ev.sha256;
            ev.availability = QStringLiteral("available");
            if (!corpus.addCaseEvidence(ev, &seedErr)) {
                std::fprintf(stderr, "seed evidence failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
            CaseHypothesisRecord hyp{QStringLiteral("endurance-hyp-%1").arg(c), rec.id, QStringLiteral("Endurance hypothesis %1").arg(c), QStringLiteral("Synthetic hypothesis statement for endurance case"), QStringLiteral("proposed"), QStringLiteral("2026-12-19T00:00:00.000Z"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}};
            if (!corpus.addCaseHypothesis(hyp, &seedErr) || !corpus.addCaseFinding(CaseFindingRecord{QStringLiteral("endurance-find-%1").arg(c), rec.id, hyp.id, QStringLiteral("Endurance finding %1").arg(c), QStringLiteral("Synthetic analyst finding statement"), QStringLiteral("analyst_authored"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}}, &seedErr) || !corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), hyp.id, ev.id, QStringLiteral("supporting"), QStringLiteral("Endurance link note"), {}, {}, {}, {}, {}}, &seedErr)) {
                std::fprintf(stderr, "seed case children failed: %s\n", seedErr.toUtf8().constData());
                return 1;
            }
        }
        corpus.close();
    }
    if (!QFile::copy(projectPath, projectPath2)) {
        std::fprintf(stderr, "Cannot create second project copy for switching workload.\n");
        return 1;
    }

    std::vector<double> cycleWall, openCloseMs, searchMs, backupMs, verifyMs, restoreMs, healthMs, caseMs;
    std::vector<double> staticParseMs, semanticCompareMs, reportMs, bundleMs, cancelProcessMs, observationMs;
    quint64 rssStart = 0;
    quint64 fdsStart = openFdCount();
    int threadsStart = procThreads();
    int childrenStart = procChildren();
    quint64 dbStart = 0;
    quint64 workspacePeak = 0;
    int backupCycles = 0;
    int healthCycles = 0;
    QString failure;
    int completedCycles = 0;
    QJsonArray cycleRecords;
    QElapsedTimer total;
    total.start();
    const int maxCycles = timedMode ? (cyclesExplicit ? cycles : 2000000) : cycles;
    quint64 maxFds = fdsStart;
    int maxThreads = threadsStart;
    int maxChildren = childrenStart;
    QJsonArray samples;
    qint64 nextSampleMs = 5000;
    for (int cycle = 0; cycle < maxCycles && failure.isEmpty(); ++cycle) {
        if (timedMode && cycle > 0 && total.elapsed() >= static_cast<qint64>(durationSeconds) * 1000)
            break;
        QElapsedTimer ct;
        ct.start();
        QElapsedTimer stage;
        stage.start();

        // Static firmware parsing + structural/semantic comparison on the synthetic demo image.
        {
            auto srcA = FileByteSource::open(firmwarePath);
            auto srcB = FileByteSource::open(firmwarePath);
            if (!srcA || !srcB) {
                failure = QStringLiteral("cycle %1 firmware source open: %2").arg(cycle).arg(srcA ? QStringLiteral("secondary source") : QStringLiteral("primary source"));
                break;
            }
            auto imgA = parseFirmware(srcA);
            auto imgB = parseFirmware(srcB);
            staticParseMs.push_back(elapsedMs(stage));
            if (!imgA || !imgB || !imgA->root || !imgB->root) {
                failure = QStringLiteral("cycle %1 static firmware parse failed").arg(cycle);
                break;
            }
            stage.restart();
            const StructuralCompareResult structural = compareStructures(*imgA, *imgB);
            SemanticComparisonInputs inputs;
            inputs.oldImage = imgA.get();
            inputs.newImage = imgB.get();
            inputs.structural = &structural;
            const SemanticComparisonResult semantic = compareSemantic(inputs);
            semanticCompareMs.push_back(elapsedMs(stage));
            if (!structural.ok || !semantic.ok) {
                failure = QStringLiteral("cycle %1 semantic comparison failed: %2").arg(cycle).arg(semantic.error);
                break;
            }
            if (cycle % reportPeriod == 0) {
                stage.restart();
                const QByteArray html = renderSemanticComparisonHtml(semantic, QStringLiteral("Endurance A"), QStringLiteral("Endurance B"));
                if (html.isEmpty() || !html.contains("<!DOCTYPE html>")) {
                    failure = QStringLiteral("cycle %1 semantic HTML preview failed").arg(cycle);
                    break;
                }
            }
        }

        // Project open/read-write + close, alternating two projects (multi-project switching).
        // Notes and saved searches are added then removed so long qualification runs remain bounded.
        const QString activeProject = cycle % 2 == 0 ? projectPath : projectPath2;
        stage.restart();
        {
            ProjectStore ps;
            if (!ps.open(activeProject, &seedErr)) {
                failure = QStringLiteral("cycle %1 project open: %2").arg(cycle).arg(seedErr);
                break;
            }
            const auto images = ps.images(&seedErr);
            if (images.isEmpty() || !ps.addNote(images.first().id, QStringLiteral("cycle-note-%1").arg(cycle), QStringLiteral("Endurance cycle note %1").arg(cycle), &seedErr) ||
                !ps.addSavedSearch(QStringLiteral("Endurance cycle search %1").arg(cycle), QStringLiteral("Synthetic"),
                                   QStringLiteral("knowledge"), &seedErr)) {
                failure = QStringLiteral("cycle %1 project edit: %2").arg(cycle).arg(seedErr);
                break;
            }
            const auto notes = ps.notes(images.first().id, &seedErr);
            const auto searches = ps.savedSearches(&seedErr);
            if (notes.isEmpty() || searches.isEmpty() || !ps.removeNote(notes.last().id, &seedErr) ||
                !ps.removeSavedSearch(searches.last().id, &seedErr)) {
                failure = QStringLiteral("cycle %1 bounded project cleanup failed: %2").arg(cycle).arg(seedErr);
                break;
            }
            ps.close();
        }
        openCloseMs.push_back(elapsedMs(stage));

        // Global search via read-only project open and corpus read-only open.
        stage.restart();
        {
            ProjectStore ro;
            if (!ro.openReadOnly(activeProject, &seedErr)) {
                failure = QStringLiteral("cycle %1 project readonly: %2").arg(cycle).arg(seedErr);
                break;
            }
            GlobalSearchQuery q;
            q.text = cycle % 2 == 0 ? QStringLiteral("Synthetic") : QStringLiteral("Endurance");
            q.scope = QStringLiteral("all");
            q.limit = 50;
            const QJsonObject found = searchWorkspace(&ro, corpusDir, q, &seedErr);
            ro.close();
            if (!found.value(QStringLiteral("ok")).toBool() || found.value(QStringLiteral("results")).toArray().isEmpty()) {
                failure = QStringLiteral("cycle %1 search: %2").arg(cycle).arg(seedErr.isEmpty() ? QStringLiteral("empty results") : seedErr);
                break;
            }
        }
        searchMs.push_back(elapsedMs(stage));

        // Case read/write, report preview, portable bundle verify and bounded observation import/delete.
        stage.restart();
        {
            CorpusIndex cs;
            if (!cs.open(corpusDir, &seedErr)) {
                failure = QStringLiteral("cycle %1 corpus open: %2").arg(cycle).arg(seedErr);
                break;
            }
            const auto tpl = investigationTemplateById(QStringLiteral("firmware-revision-review"));
            InvestigationCaseRecord c;
            c.id = QStringLiteral("cycle-case-%1").arg(cycle);
            c.title = QStringLiteral("Endurance cycle case %1").arg(cycle);
            c.status = QStringLiteral("open");
            if (tpl && !applyInvestigationTemplateToCase(*tpl, c, &seedErr)) {
                failure = QStringLiteral("cycle %1 template: %2").arg(cycle).arg(seedErr);
                break;
            }
            if (!cs.addInvestigationCase(c, &seedErr) || !cs.deleteInvestigationCase(c.id, &seedErr)) {
                failure = QStringLiteral("cycle %1 case write/delete: %2").arg(cycle).arg(seedErr);
                break;
            }
            const auto rows = cs.searchCaseRecords(QStringLiteral("Synthetic"), {}, 20, 0, &seedErr);
            if (rows.isEmpty() || !seedErr.isEmpty()) {
                failure = QStringLiteral("cycle %1 case search failed").arg(cycle);
                break;
            }
            if (cycle % reportPeriod == 0) {
                QElapsedTimer rt;
                rt.start();
                CaseReportOptions ro;
                ro.title = QStringLiteral("Endurance cycle report preview");
                ro.generatedAt = QStringLiteral("2026-12-19T00:00:00.000Z");
                const CaseReportResult report = generateCaseReport(cs, QStringLiteral("endurance-case-0"), ro);
                reportMs.push_back(elapsedMs(rt));
                if (!report.ok || report.markdown.isEmpty() || report.html.isEmpty()) {
                    failure = QStringLiteral("cycle %1 case report preview failed: %2").arg(cycle).arg(report.error);
                    break;
                }
            }
            if (cycle % bundlePeriod == 0) {
                QElapsedTimer bt;
                bt.start();
                CaseBundleExportOptions bo;
                bo.title = QStringLiteral("Endurance metadata-only bundle");
                bo.bundleId = QStringLiteral("endurance-bundle-%1").arg(cycle);
                bo.exportedAt = QStringLiteral("2026-12-19T00:00:00.000Z");
                bo.exportedBy = QStringLiteral("endurance-workload");
                bo.applyRedaction = false;
                QByteArray bundleBytes;
                CaseBundleVerification outVerification;
                QString berr;
                if (!exportCaseBundle(cs, QStringLiteral("endurance-case-0"), bo, bundleBytes, outVerification, &berr) || bundleBytes.isEmpty()) {
                    failure = QStringLiteral("cycle %1 case bundle export failed: %2").arg(cycle).arg(berr);
                    break;
                }
                const CaseBundleVerification verified = verifyCaseBundleBytes(bundleBytes, {}, &berr);
                bundleMs.push_back(elapsedMs(bt));
                if (!verified.ok || !verified.metadataOnly || verified.containsFirmwareBytes) {
                    failure = QStringLiteral("cycle %1 case bundle verification failed: %2").arg(cycle).arg(berr);
                    break;
                }
            }
            if (cycle % observationPeriod == 0) {
                QElapsedTimer ot;
                ot.start();
                const QByteArray obsBytes = uniqueObservation(200000 + cycle);
                const ExchangeDocument parsedObs = parseExchangeDocument(obsBytes);
                bool inserted = false;
                bool duplicateInserted = true;
                if (!parsedObs.ok || !cs.importObservationBytes(obsBytes, &inserted, &seedErr) || !inserted ||
                    !cs.importObservationBytes(obsBytes, &duplicateInserted, &seedErr) || duplicateInserted) {
                    failure = QStringLiteral("cycle %1 observation import/dedupe failed: %2").arg(cycle).arg(seedErr);
                    break;
                }
                const QByteArray exportedObs = cs.observationDocumentBytes(parsedObs.canonicalSha256, &seedErr);
                if (exportedObs.isEmpty() || !cs.deleteObservation(parsedObs.canonicalSha256, &seedErr)) {
                    failure = QStringLiteral("cycle %1 observation export/delete failed: %2").arg(cycle).arg(seedErr);
                    break;
                }
                observationMs.push_back(elapsedMs(ot));
            }
            cs.close();
        }
        caseMs.push_back(elapsedMs(stage));

        // External process cancellation every N cycles; only the owned process group is signalled.
        if (cycle % processCancelPeriod == 0) {
            stage.restart();
            CancellationToken token;
            std::thread canceller([&token]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                token.cancel();
            });
            const ChildProcessResult cancelled = runChildProcess(QStringLiteral("/bin/sleep"), {QStringLiteral("2")},
                                                                 tempDir.path(), {}, token, 5000);
            canceller.join();
            cancelProcessMs.push_back(elapsedMs(stage));
            if (!cancelled.cancelled || cancelled.normalExit) {
                failure = QStringLiteral("cycle %1 external process cancellation failed (started=%2 cancelled=%3 normal=%4)").arg(cycle).arg(cancelled.started).arg(cancelled.cancelled).arg(cancelled.normalExit);
                break;
            }
        }

        // Periodic metadata-only backup/verify/restore cycle with cleanup of generated copies.
        if (cycle % backupPeriod == 0) {
            const QString backupDir = tempDir.filePath(QStringLiteral("backup-%1").arg(cycle));
            const QString restoredDir = tempDir.filePath(QStringLiteral("restored-%1").arg(cycle));
            WorkspaceBackupOptions bo;
            bo.projectPath = projectPath;
            bo.corpusDir = corpusDir;
            bo.settings = QJsonObject{{QStringLiteral("ui/theme"), QStringLiteral("dark")}};
            stage.restart();
            const QJsonObject bk = createWorkspaceBackup(backupDir, bo, &seedErr);
            backupMs.push_back(elapsedMs(stage));
            if (!bk.value(QStringLiteral("ok")).toBool()) {
                failure = QStringLiteral("cycle %1 backup: %2").arg(cycle).arg(seedErr);
                break;
            }
            ++backupCycles;
            workspacePeak = std::max(workspacePeak, dirBytes(tempDir.path()));
            stage.restart();
            const QJsonObject ver = verifyWorkspaceBackup(backupDir, &seedErr);
            verifyMs.push_back(elapsedMs(stage));
            if (!ver.value(QStringLiteral("ok")).toBool() || !ver.value(QStringLiteral("valid")).toBool()) {
                failure = QStringLiteral("cycle %1 verify: %2").arg(cycle).arg(seedErr);
                break;
            }
            stage.restart();
            const QJsonObject res = restoreWorkspaceBackup(backupDir, restoredDir, &seedErr);
            restoreMs.push_back(elapsedMs(stage));
            if (!res.value(QStringLiteral("ok")).toBool()) {
                failure = QStringLiteral("cycle %1 restore: %2").arg(cycle).arg(seedErr);
                break;
            }
            workspacePeak = std::max(workspacePeak, dirBytes(tempDir.path()));
            // Cleanup generated copies only; base workspace remains intact.
            QDir(backupDir).removeRecursively();
            QDir(restoredDir).removeRecursively();
        }
        // Periodic read-only workspace health inspection.
        if (cycle % healthPeriod == 0) {
            stage.restart();
            const QJsonObject health = inspectWorkspaceHealth(projectPath, corpusDir, false, &seedErr);
            healthMs.push_back(elapsedMs(stage));
            if (!health.value(QStringLiteral("ok")).toBool() || !health.value(QStringLiteral("healthy")).toBool()) {
                failure = QStringLiteral("cycle %1 health: %2").arg(cycle).arg(seedErr);
                break;
            }
            ++healthCycles;
        }
        if (cycle == 0) {
            dbStart = dirBytes(base);
            rssStart = procStatusKiB("VmRSS:");
        }
        const quint64 curFds = openFdCount();
        const int curThreads = procThreads();
        const int curChildren = procChildren();
        maxFds = std::max(maxFds, curFds);
        maxThreads = std::max(maxThreads, curThreads);
        maxChildren = std::max(maxChildren, curChildren);
        if (total.elapsed() >= nextSampleMs || cycle == 0) {
            const quint64 curRss = procStatusKiB("VmRSS:");
            samples.append(QJsonObject{{QStringLiteral("tMs"), static_cast<double>(total.elapsed())},
                                       {QStringLiteral("cycle"), cycle},
                                       {QStringLiteral("rssKiB"), static_cast<double>(curRss)},
                                       {QStringLiteral("fds"), static_cast<double>(curFds)},
                                       {QStringLiteral("threads"), curThreads},
                                       {QStringLiteral("children"), curChildren},
                                       {QStringLiteral("tempBytes"), static_cast<double>(dirBytes(tempDir.path()))}});
            while (nextSampleMs <= total.elapsed())
                nextSampleMs += 5000;
        }
        const double cms = elapsedMs(ct);
        cycleWall.push_back(cms);
        if (cycle < 60 || cycle % 100 == 0)
            cycleRecords.append(QJsonObject{{QStringLiteral("cycle"), cycle}, {QStringLiteral("wallMs"), cms}, {QStringLiteral("rssKiB"), static_cast<double>(procStatusKiB("VmRSS:"))}, {QStringLiteral("fds"), static_cast<double>(curFds)}, {QStringLiteral("threads"), curThreads}, {QStringLiteral("children"), curChildren}});
        ++completedCycles;
        if (timedMode && intervalMs > 0 && total.elapsed() < static_cast<qint64>(durationSeconds) * 1000)
            QThread::msleep(static_cast<unsigned long>(intervalMs));
    }

    // Cancellation responsiveness on a pre-cancelled exchange import.
    double cancelledImportMs = 0.0;
    bool cancelledImportRejected = false;
    if (failure.isEmpty()) {
        QElapsedTimer ct;
        ct.start();
        CorpusIndex cs;
        if (!cs.open(corpusDir, &seedErr)) {
            failure = QStringLiteral("cancellation corpus open: %1").arg(seedErr);
        } else {
            CancellationToken cancel;
            cancel.cancel();
            bool inserted = false;
            const bool ok = cs.importObservationBytes(uniqueObservation(9999), &inserted, &seedErr, cancel);
            cancelledImportRejected = !ok && !inserted;
            cancelledImportMs = elapsedMs(ct);
            cs.close();
        }
    }
    const double wallMs = elapsedMs(total);
    // Base workspace retention and leftover staging/backup directories after bounded cleanup.
    QStringList leftovers;
    for (const QString &name : QDir(tempDir.path()).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot)) {
        if (name.startsWith(QStringLiteral("backup-")) || name.startsWith(QStringLiteral("restored-")) || name.contains(QStringLiteral(".tmp-")))
            leftovers.append(name);
    }
    const quint64 baseBytes = dirBytes(base);
    QJsonObject report{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.endurance-workload.v1")},
        {QStringLiteral("ok"), failure.isEmpty() && cancelledImportRejected},
        {QStringLiteral("error"), failure},
        {QStringLiteral("generatedAt"), nowIso()},
        {QStringLiteral("profile"), profile.isEmpty() ? (timedMode ? QStringLiteral("custom") : QStringLiteral("cycles")) : profile},
        {QStringLiteral("timedMode"), timedMode},
        {QStringLiteral("requestedSeconds"), durationSeconds},
        {QStringLiteral("intervalMs"), intervalMs},
        {QStringLiteral("requestedCycles"), cyclesExplicit || !timedMode ? cycles : 0},
        {QStringLiteral("completedCycles"), completedCycles},
        {QStringLiteral("seed"), QJsonObject{{QStringLiteral("observations"), observationsToAdd + 1}, {QStringLiteral("cases"), casesToAdd + 1}, {QStringLiteral("knowledgeEntities"), knowledgeToAdd}, {QStringLiteral("notes"), 8}, {QStringLiteral("projectBytes"), static_cast<double>(dbStart)}, {QStringLiteral("finalBaseBytes"), static_cast<double>(baseBytes)}, {QStringLiteral("baseGrowthBytes"), static_cast<double>(baseBytes >= dbStart ? baseBytes - dbStart : 0)}}},
        {QStringLiteral("summary"), QJsonObject{{QStringLiteral("totalWallMs"), wallMs},
                                                {QStringLiteral("cycleWallMs"), statsObject(cycleWall)},
                                                {QStringLiteral("openCloseMs"), statsObject(openCloseMs)},
                                                {QStringLiteral("globalSearchMs"), statsObject(searchMs)},
                                                {QStringLiteral("caseWriteDeleteSearchMs"), statsObject(caseMs)},
                                                {QStringLiteral("staticParseMs"), statsObject(staticParseMs)},
                                                {QStringLiteral("semanticCompareMs"), statsObject(semanticCompareMs)},
                                                {QStringLiteral("caseReportMs"), statsObject(reportMs)},
                                                {QStringLiteral("caseBundleMs"), statsObject(bundleMs)},
                                                {QStringLiteral("observationImportExportDeleteMs"), statsObject(observationMs)},
                                                {QStringLiteral("cancelProcessMs"), statsObject(cancelProcessMs)},
                                                {QStringLiteral("backupMs"), statsObject(backupMs)},
                                                {QStringLiteral("verifyMs"), statsObject(verifyMs)},
                                                {QStringLiteral("restoreMs"), statsObject(restoreMs)},
                                                {QStringLiteral("healthMs"), statsObject(healthMs)},
                                                {QStringLiteral("backupCycles"), backupCycles},
                                                {QStringLiteral("healthCycles"), healthCycles},
                                                {QStringLiteral("rssStartKiB"), static_cast<double>(rssStart)},
                                                {QStringLiteral("rssPeakKiB"), static_cast<double>(procStatusKiB("VmHWM:"))},
                                                {QStringLiteral("rssEndKiB"), static_cast<double>(procStatusKiB("VmRSS:"))},
                                                {QStringLiteral("fdsStart"), static_cast<double>(fdsStart)},
                                                {QStringLiteral("fdsEnd"), static_cast<double>(openFdCount())},
                                                {QStringLiteral("fdsPeak"), static_cast<double>(maxFds)},
                                                {QStringLiteral("threadsStart"), threadsStart},
                                                {QStringLiteral("threadsEnd"), procThreads()},
                                                {QStringLiteral("threadsPeak"), maxThreads},
                                                {QStringLiteral("childrenStart"), childrenStart},
                                                {QStringLiteral("childrenEnd"), procChildren()},
                                                {QStringLiteral("childrenPeak"), maxChildren},
                                                {QStringLiteral("queueDepthMax"), 0},
                                                {QStringLiteral("tempPeakBytes"), static_cast<double>(workspacePeak)},
                                                {QStringLiteral("tempRemainingBytes"), static_cast<double>(dirBytes(tempDir.path()))},
                                                {QStringLiteral("leftoverTempEntries"), QJsonArray::fromStringList(leftovers)},
                                                {QStringLiteral("cancelledImportMs"), cancelledImportMs},
                                                {QStringLiteral("cancelledImportRejected"), cancelledImportRejected}}},
        {QStringLiteral("samples"), samples},
        {QStringLiteral("cycles"), cycleRecords},
        {QStringLiteral("limitations"), QJsonArray{
                                            QStringLiteral("Bounded local in-process qualification workload; not a multi-day stability proof. Duration profiles exercise synthetic metadata and a small synthetic firmware volume with an interaction interval; they are not high-load throughput benchmarks."),
                                            QStringLiteral("Measures project switching, static parse/semantic comparison, corpus indexing/search, case report/bundle verification, observation import/export/delete, cancellation, backup/verify/restore and bounded resource sampling. Real QEMU/OVMF and Ghidra acceptance are run separately by run_qualification_endurance.py when requested; queueDepthMax is zero because these operations are synchronous."),
                                            QStringLiteral("Linux /proc metrics reflect this host and process only; base growth includes seeded corpus/case metadata and bounded SQLite freelist variance.")}},
        {QStringLiteral("tool"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}}},
    };
    const QByteArray json = QJsonDocument(report).toJson(QJsonDocument::Indented);
    if (!outputPath.isEmpty()) {
        QByteArray bytes = json;
        QFile f(outputPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate) || f.write(bytes) != bytes.size()) {
            std::fprintf(stderr, "Cannot write endurance output file.\n");
            return 5;
        }
    }
    std::fwrite(json.constData(), 1, static_cast<size_t>(json.size()), stdout);
    return report.value(QStringLiteral("ok")).toBool() ? 0 : 3;
}
