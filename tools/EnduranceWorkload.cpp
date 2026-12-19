// Bounded offline endurance workload for FirmwareScope workspace/search/backup/case workflows.
// Repeats open/close, metadata writes, read-only searches, temporary backup/verify/restore cycles
// and case template operations inside a private temporary workspace. Never uses firmware payloads,
// external tools, network access or privileged operations.

#include "core/Cancellation.h"
#include "core/Version.h"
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
#include <cstdio>
#include <sys/resource.h>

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
    QString outputPath;
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QStringLiteral("--cycles") && i + 1 < argc)
            cycles = std::clamp(QString::fromLocal8Bit(argv[++i]).toInt(), 1, 200);
        else if (a == QStringLiteral("--output") && i + 1 < argc)
            outputPath = QString::fromLocal8Bit(argv[++i]);
    }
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

    std::vector<double> cycleWall, openCloseMs, searchMs, backupMs, verifyMs, restoreMs, healthMs, caseMs;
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
    for (int cycle = 0; cycle < cycles && failure.isEmpty(); ++cycle) {
        QElapsedTimer ct;
        ct.start();
        QElapsedTimer stage;
        stage.start();
        // Project open/read-write + close (metadata edits and reopening).
        {
            ProjectStore ps;
            if (!ps.open(projectPath, &seedErr)) {
                failure = QStringLiteral("cycle %1 project open: %2").arg(cycle).arg(seedErr);
                break;
            }
            const auto images = ps.images(&seedErr);
            if (images.isEmpty() || !ps.addNote(images.first().id, QStringLiteral("cycle-note-%1").arg(cycle), QStringLiteral("Endurance cycle note %1").arg(cycle), &seedErr) || !ps.addSavedSearch(QStringLiteral("Endurance cycle search %1").arg(cycle), QStringLiteral("Synthetic"), QStringLiteral("knowledge"), &seedErr)) {
                failure = QStringLiteral("cycle %1 project edit: %2").arg(cycle).arg(seedErr);
                break;
            }
            ps.close();
        }
        openCloseMs.push_back(elapsedMs(stage));

        // Global search via read-only project open and corpus read-only open.
        stage.restart();
        {
            ProjectStore ro;
            if (!ro.openReadOnly(projectPath, &seedErr)) {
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

        // Case read/write with template and immediate temporary delete (bounded).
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
            cs.close();
        }
        caseMs.push_back(elapsedMs(stage));

        // Periodic metadata-only backup/verify/restore cycle with cleanup of generated copies.
        if (cycle % 2 == 0) {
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
        if (cycle % 5 == 0) {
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
        const double cms = elapsedMs(ct);
        cycleWall.push_back(cms);
        if (cycle < 60 || cycle % 10 == 0)
            cycleRecords.append(QJsonObject{{QStringLiteral("cycle"), cycle}, {QStringLiteral("wallMs"), cms}, {QStringLiteral("rssKiB"), static_cast<double>(procStatusKiB("VmRSS:"))}, {QStringLiteral("fds"), static_cast<double>(openFdCount())}, {QStringLiteral("threads"), procThreads()}});
        ++completedCycles;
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
        {QStringLiteral("requestedCycles"), cycles},
        {QStringLiteral("completedCycles"), completedCycles},
        {QStringLiteral("seed"), QJsonObject{{QStringLiteral("observations"), observationsToAdd + 1}, {QStringLiteral("cases"), casesToAdd + 1}, {QStringLiteral("knowledgeEntities"), knowledgeToAdd}, {QStringLiteral("notes"), 9}, {QStringLiteral("projectBytes"), static_cast<double>(dbStart)}, {QStringLiteral("finalBaseBytes"), static_cast<double>(baseBytes)}, {QStringLiteral("baseGrowthBytes"), static_cast<double>(baseBytes >= dbStart ? baseBytes - dbStart : 0)}}},
        {QStringLiteral("summary"), QJsonObject{{QStringLiteral("totalWallMs"), wallMs},
                                                {QStringLiteral("cycleWallMs"), statsObject(cycleWall)},
                                                {QStringLiteral("openCloseMs"), statsObject(openCloseMs)},
                                                {QStringLiteral("globalSearchMs"), statsObject(searchMs)},
                                                {QStringLiteral("caseWriteDeleteSearchMs"), statsObject(caseMs)},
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
                                                {QStringLiteral("threadsStart"), threadsStart},
                                                {QStringLiteral("threadsEnd"), procThreads()},
                                                {QStringLiteral("childrenStart"), childrenStart},
                                                {QStringLiteral("childrenEnd"), procChildren()},
                                                {QStringLiteral("tempPeakBytes"), static_cast<double>(workspacePeak)},
                                                {QStringLiteral("tempRemainingBytes"), static_cast<double>(dirBytes(tempDir.path()))},
                                                {QStringLiteral("leftoverTempEntries"), QJsonArray::fromStringList(leftovers)},
                                                {QStringLiteral("cancelledImportMs"), cancelledImportMs},
                                                {QStringLiteral("cancelledImportRejected"), cancelledImportRejected}}},
        {QStringLiteral("cycles"), cycleRecords},
        {QStringLiteral("limitations"), QJsonArray{
                                            QStringLiteral("Short bounded in-process metadata workload; not a multi-day stability proof and not a QEMU/lab endurance campaign."),
                                            QStringLiteral("Measures metadata open/close, search, case edits, backup/verify/restore and cancellation only on synthetic data; no real firmware payloads or external tools are executed."),
                                            QStringLiteral("Linux /proc metrics reflect this host and process only; RSS/DB growth includes expected additional note/query records created during cycles.")}},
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
