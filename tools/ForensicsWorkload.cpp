// Repeatable offline forensics workload benchmark for FirmwareScope 0.9.0.
// Generates synthetic metadata-only exchange documents, cases, reports, bundles and campaign
// records in a caller-provided temporary directory. Never executes firmware, touches devices or
// uses vendor material. Reports single-run local timings, CPU/RSS, SQLite growth and descriptor
// counts as observations rather than cross-host guarantees.

#include "forensics/CaseWorkflow.h"
#include "forensics/ChangeImpact.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "lab/LabCampaign.h"
#include "lab/LabEvidence.h"
#include "research/CorpusIndex.h"
#include "research/ResearchGraph.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>

#include <algorithm>
#include <cstdio>
#include <sys/resource.h>
#include <unistd.h>

using namespace fs;

namespace {

double elapsedMs(const QElapsedTimer &t)
{
    return static_cast<double>(t.nsecsElapsed()) / 1000000.0;
}

double processCpuMs()
{
    struct rusage ru {};
    if (::getrusage(RUSAGE_SELF, &ru) != 0)
        return 0.0;
    const auto toMs = [](const struct timeval &tv) { return static_cast<double>(tv.tv_sec) * 1000.0 + static_cast<double>(tv.tv_usec) / 1000.0; };
    return toMs(ru.ru_utime) + toMs(ru.ru_stime);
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

quint64 openFdCount()
{
    return static_cast<quint64>(QDir(QStringLiteral("/proc/self/fd")).entryList(QDir::AllEntries | QDir::System | QDir::NoDotAndDotDot).size());
}

quint64 directoryBytes(const QString &path)
{
    quint64 total = 0;
    QDirIterator it(path, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        total += static_cast<quint64>(it.fileInfo().size());
    }
    return total;
}

QByteArray hardwareDoc(int index, bool duplicateOfZero = false)
{
    const int n = duplicateOfZero ? 0 : index;
    ExchangeProvenance p;
    p.sourceId = QStringLiteral("workload-obs-%1").arg(n);
    p.sourceKind = QStringLiteral("synthetic_fixture");
    p.collectionMethod = QStringLiteral("deterministic_forensics_workload");
    p.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    p.synthetic = true;
    const QJsonObject payload{
        {QStringLiteral("observedAt"), QStringLiteral("2026-12-19T00:00:01.000Z")},
        {QStringLiteral("identity"), QJsonObject{{QStringLiteral("manufacturer"), QStringLiteral("SyntheticBoardCo")},
                                                 {QStringLiteral("productName"), QStringLiteral("WorkloadBoard-%1").arg(n)},
                                                 {QStringLiteral("boardProduct"), QStringLiteral("WB-%1").arg(n)},
                                                 {QStringLiteral("firmwareVendor"), QStringLiteral("SyntheticFirmware")},
                                                 {QStringLiteral("firmwareVersion"), QStringLiteral("9.9.%1-synthetic").arg(n)},
                                                 {QStringLiteral("firmwareRevision"), QStringLiteral("R%1").arg(n)}}},
        {QStringLiteral("firmwareSha256"), QStringLiteral("%1").arg(n + 1, 64, 16, QLatin1Char('0')).replace(QLatin1Char(' '), QLatin1Char('0'))},
        {QStringLiteral("cpu"), QJsonObject{{QStringLiteral("architecture"), QStringLiteral("x86_64")}, {QStringLiteral("model"), QStringLiteral("Synthetic CPU")}, {QStringLiteral("logicalCount"), 8}}},
        {QStringLiteral("memory"), QJsonObject{{QStringLiteral("totalMiB"), 32768}, {QStringLiteral("modules"), 2}}},
        {QStringLiteral("pciDevices"), QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("pci-00:02.0")}, {QStringLiteral("vendorId"), QStringLiteral("1af4")}, {QStringLiteral("deviceId"), QStringLiteral("1042")}, {QStringLiteral("classCode"), QStringLiteral("020000")}}}},
        {QStringLiteral("acpiTables"), QJsonArray{QJsonObject{{QStringLiteral("signature"), QStringLiteral("FACP")}, {QStringLiteral("length"), 244}, {QStringLiteral("checksumValid"), true}, {QStringLiteral("source"), QStringLiteral("synthetic_fixture")}},
                                                  QJsonObject{{QStringLiteral("signature"), QStringLiteral("MCFG")}, {QStringLiteral("length"), 60}, {QStringLiteral("checksumValid"), true}, {QStringLiteral("source"), QStringLiteral("synthetic_fixture")}}}},
        {QStringLiteral("smbiosStructures"), QJsonArray{QJsonObject{{QStringLiteral("type"), 0}, {QStringLiteral("typeName"), QStringLiteral("BIOS Information")}, {QStringLiteral("length"), 24}, {QStringLiteral("strings"), QJsonArray{QStringLiteral("SyntheticFirmware")}}},
                                                        QJsonObject{{QStringLiteral("type"), 1}, {QStringLiteral("typeName"), QStringLiteral("System Information")}, {QStringLiteral("length"), 27}, {QStringLiteral("strings"), QJsonArray{QStringLiteral("SyntheticBoardCo"), QStringLiteral("WorkloadBoard-%1").arg(n)}}}}},
        {QStringLiteral("powerThermal"), QJsonObject{{QStringLiteral("powerSources"), QJsonArray{QStringLiteral("ac")}}, {QStringLiteral("thermalZones"), 1}, {QStringLiteral("capabilitiesOnly"), true}}},
        {QStringLiteral("telemetryContext"), QJsonObject{{QStringLiteral("collector"), QStringLiteral("synthetic")}, {QStringLiteral("windowSeconds"), 60}}},
        {QStringLiteral("missingFields"), QJsonArray{QStringLiteral("storageDevices")}},
    };
    const QJsonObject envelope = makeExchangeEnvelope(QStringLiteral("platform_inventory"), QStringLiteral("synthetic_fixture"),
                                                      QStringLiteral("workload-obs-%1").arg(n), p, payload);
    return QJsonDocument(envelope).toJson(QJsonDocument::Compact);
}

QJsonObject syntheticSemantic()
{
    QJsonArray entries;
    for (int i = 0; i < 80; ++i) {
        const QString layer = i < 20 ? QStringLiteral("ffs_file") : (i < 40 ? QStringLiteral("executable") : (i < 60 ? QStringLiteral("section") : QStringLiteral("dependency_expression")));
        const QString change = i < 10 ? QStringLiteral("potential_functional_change") : (i < 55 ? QStringLiteral("modified") : QStringLiteral("metadata_only"));
        entries.append(QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c%1").arg(i)},
                                   {QStringLiteral("layer"), layer},
                                   {QStringLiteral("name"), QStringLiteral("Component%1").arg(i)},
                                   {QStringLiteral("guid"), QStringLiteral("00000000-0000-0000-0000-%1").arg(i + 1, 12, 16, QLatin1Char('0'))},
                                   {QStringLiteral("changeClass"), change},
                                   {QStringLiteral("confidence"), QStringLiteral("probable")},
                                   {QStringLiteral("potentialFunctionalChange"), i < 10},
                                   {QStringLiteral("requiresFurtherInvestigation"), i < 10},
                                   {QStringLiteral("oldHash"), QStringLiteral("aa")},
                                   {QStringLiteral("newHash"), QStringLiteral("bb")}});
    }
    QJsonArray tables;
    for (int i = 0; i < 10; ++i) {
        tables.append(QJsonObject{{QStringLiteral("signature"), i == 0 ? QStringLiteral("FACP") : QStringLiteral("TBL%1").arg(i, 2, 10, QLatin1Char('0'))},
                                  {QStringLiteral("oemTableId"), QStringLiteral("WORKLOAD")},
                                  {QStringLiteral("change"), i < 3 ? QStringLiteral("modified_payload") : QStringLiteral("unchanged")},
                                  {QStringLiteral("oldLength"), 244},
                                  {QStringLiteral("newLength"), 248},
                                  {QStringLiteral("methodsAdded"), i < 3 ? QJsonArray{QStringLiteral("_STA")} : QJsonArray{}},
                                  {QStringLiteral("methodsRemoved"), QJsonArray{}},
                                  {QStringLiteral("oldPayloadHash"), QStringLiteral("cc")},
                                  {QStringLiteral("newPayloadHash"), QStringLiteral("dd")}});
    }
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.semantic-comparison.v1")},
                       {QStringLiteral("ok"), true},
                       {QStringLiteral("entries"), entries},
                       {QStringLiteral("acpiTables"), tables},
                       {QStringLiteral("warnings"), QJsonArray{QStringLiteral("workload synthetic semantic comparison")}}};
}

LabCampaignManifest syntheticManifest()
{
    LabCampaignManifest m;
    m.id = QStringLiteral("workload-campaign");
    m.name = QStringLiteral("Synthetic workload campaign");
    m.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    m.baseProfile.id = QStringLiteral("workload-profile");
    m.baseProfile.name = QStringLiteral("Synthetic workload profile");
    m.baseProfile.firmwareCodePath = QStringLiteral("/tmp/synthetic-code.fd");
    m.baseProfile.firmwareVarsPath = QStringLiteral("/tmp/synthetic-vars.fd");
    m.baseProfile.firmwareCodeSha256 = QString(64, QLatin1Char('a'));
    m.baseProfile.firmwareVarsSha256 = QString(64, QLatin1Char('b'));
    m.baseProfile.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
    m.baseProfile.applicationPath = QStringLiteral("/tmp/synthetic-app.efi");
    m.baseProfile.applicationSha256 = QString(64, QLatin1Char('c'));
    m.baseProfile.applicationId = QStringLiteral("lab-observer-reference");
    m.baseProfile.expectedMarkers = {QStringLiteral("FSLAB:DONE:0")};
    m.variants = {LabCampaignVariant{QStringLiteral("reference"), QStringLiteral("reference"), QStringLiteral("q35"), QStringLiteral("tcg"), QStringLiteral("qemu64"), 1, 256, 2, 20000, true, QString()},
                  LabCampaignVariant{QStringLiteral("instrumented"), QStringLiteral("instrumented"), QStringLiteral("q35"), QStringLiteral("tcg"), QStringLiteral("qemu64"), 1, 256, 1, 20000, true, QString()}};
    m.maxConcurrency = 1;
    m.memoryBudgetMiB = 1024;
    m.timeoutBudgetMs = 120000;
    m.diskBudgetBytes = 268435456;
    return m;
}

QJsonObject runWorkload(const QString &workspace, QString *error)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.forensics-workload.v1")},
                    {QStringLiteral("generatedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                    {QStringLiteral("workspace"), workspace}};
    const int uniqueObservations = 300;
    const int duplicatePasses = 300;
    const int caseCount = 40;
    const int evidencePerCase = 4;
    const int platformPairs = 120;
    const int impactRuns = 60;
    const int reports = 12;
    const int bundles = 12;
    const quint64 fdBefore = openFdCount();
    const double cpuBefore = processCpuMs();

    QString err;
    CorpusIndex corpus;
    QElapsedTimer total;
    total.start();
    if (!corpus.createNew(workspace + QStringLiteral("/corpus"), &err)) {
        *error = err;
        return {};
    }
    const QByteArray sampleDoc = hardwareDoc(0);
    const ExchangeDocument parsed = parseExchangeDocument(sampleDoc);

    // 1. Exchange validation/import/dedupe.
    QElapsedTimer t;
    t.start();
    int parsedValid = 0;
    for (int i = 0; i < 200; ++i) {
        const ExchangeDocument d = parseExchangeDocument(i % 2 == 0 ? sampleDoc : hardwareDoc(i));
        if (d.ok)
            ++parsedValid;
    }
    out.insert(QStringLiteral("exchangeParse200Ms"), elapsedMs(t));

    t.restart();
    int inserted = 0, deduped = 0;
    for (int i = 0; i < uniqueObservations; ++i) {
        bool ins = false;
        if (!corpus.importObservationBytes(hardwareDoc(i), &ins, &err)) {
            *error = QStringLiteral("import unique %1: %2").arg(i).arg(err);
            return {};
        }
        if (ins)
            ++inserted;
    }
    out.insert(QStringLiteral("observationImportUniqueMs"), elapsedMs(t));
    out.insert(QStringLiteral("observationUniqueInserted"), inserted);

    t.restart();
    for (int pass = 0; pass < duplicatePasses; ++pass) {
        bool ins = false;
        if (!corpus.importObservationBytes(pass % 2 == 0 ? sampleDoc : hardwareDoc(pass, true), &ins, &err)) {
            *error = QStringLiteral("dedupe pass %1: %2").arg(pass).arg(err);
            return {};
        }
        if (!ins)
            ++deduped;
    }
    out.insert(QStringLiteral("observationDedupePassesMs"), elapsedMs(t));
    out.insert(QStringLiteral("observationDeduped"), deduped);

    t.restart();
    const auto allObs = corpus.observations({}, {}, {}, 1000, 0, &err);
    out.insert(QStringLiteral("observationQueryAllMs"), elapsedMs(t));
    out.insert(QStringLiteral("observationsStored"), allObs.size());
    const QString obsSha = parsed.ok ? parsed.canonicalSha256 : QString();

    // 2. Cases, evidence, hypotheses, findings and evidence links.
    t.restart();
    for (int i = 0; i < caseCount; ++i) {
        InvestigationCaseRecord c;
        c.id = QStringLiteral("case-work-%1").arg(i);
        c.title = QStringLiteral("Workload case %1").arg(i);
        c.description = QStringLiteral("Synthetic investigation case for offline workload measurement");
        c.status = QStringLiteral("active");
        c.createdAt = QStringLiteral("2026-12-19T00:00:00.%1Z").arg(i, 3, 10, QLatin1Char('0'));
        c.metadata = QJsonObject{{QStringLiteral("firmwareSha256List"), QJsonArray{QString(64, QLatin1Char('a'))}},
                                 {QStringLiteral("notes"), QJsonArray{QStringLiteral("Synthetic analyst note")}}};
        if (!corpus.addInvestigationCase(c, &err)) {
            *error = QStringLiteral("add case: %1").arg(err);
            return {};
        }
        for (int e = 0; e < evidencePerCase; ++e) {
            CaseEvidenceRecord ev;
            ev.id = QStringLiteral("ev-work-%1-%2").arg(i).arg(e);
            ev.caseId = c.id;
            ev.kind = e == 0 ? QStringLiteral("platform_inventory") : QStringLiteral("observation_summary");
            ev.domain = QStringLiteral("synthetic_fixture");
            ev.title = QStringLiteral("Synthetic evidence %1/%2").arg(i).arg(e);
            ev.description = QStringLiteral("Metadata-only synthetic evidence description");
            ev.sha256 = e == 0 ? obsSha : QStringLiteral("%1").arg(i * 10 + e + 1, 64, 16, QLatin1Char('0'));
            ev.sourceRef = e == 0 ? QStringLiteral("observation:") + obsSha : QStringLiteral("external:recorded-only");
            ev.availability = QStringLiteral("available");
            ev.createdAt = c.createdAt;
            if (!corpus.addCaseEvidence(ev, &err)) {
                *error = QStringLiteral("add evidence: %1").arg(err);
                return {};
            }
        }
        CaseHypothesisRecord hyp{QStringLiteral("hyp-work-%1").arg(i), c.id, QStringLiteral("Synthetic hypothesis %1").arg(i), QStringLiteral("A virtual observation may correlate with a firmware revision; causation is unproven."), QStringLiteral("proposed"), c.createdAt, c.createdAt, {}};
        if (!corpus.addCaseHypothesis(hyp, &err)) {
            *error = QStringLiteral("add hypothesis: %1").arg(err);
            return {};
        }
        CaseFindingRecord find{QStringLiteral("find-work-%1").arg(i), c.id, hyp.id, QStringLiteral("Analyst finding %1").arg(i), QStringLiteral("Observed structural differences do not establish behavior or vulnerability."), QStringLiteral("analyst_authored"), c.createdAt, {}};
        if (!corpus.addCaseFinding(find, &err)) {
            *error = QStringLiteral("add finding: %1").arg(err);
            return {};
        }
        for (int e = 0; e < evidencePerCase; ++e) {
            CaseEvidenceLinkRecord link{QStringLiteral("hypothesis"), hyp.id, QStringLiteral("ev-work-%1-%2").arg(i).arg(e),
                                        e < 2 ? QStringLiteral("supporting") : QStringLiteral("contextual"),
                                        QStringLiteral("Synthetic analyst interpretation link"), c.createdAt, QString(), QString(), QString(), QString()};
            if (!corpus.addCaseEvidenceLink(link, &err)) {
                *error = QStringLiteral("add link: %1").arg(err);
                return {};
            }
        }
    }
    out.insert(QStringLiteral("caseWritesMs"), elapsedMs(t));
    out.insert(QStringLiteral("casesCreated"), caseCount);
    out.insert(QStringLiteral("evidenceRecords"), caseCount * evidencePerCase);

    t.restart();
    int caseQueries = 0;
    for (int i = 0; i < 60; ++i) {
        const auto cases = corpus.investigationCases({}, {}, 50, 0, &err);
        caseQueries += cases.size();
    }
    const auto caseEvidence = corpus.caseEvidence(QStringLiteral("case-work-0"), &err);
    const auto caseLinks = corpus.caseEvidenceLinks(QStringLiteral("case-work-0"), {}, &err);
    out.insert(QStringLiteral("caseQuery60Ms"), elapsedMs(t));
    out.insert(QStringLiteral("caseQueryRows"), caseQueries);
    out.insert(QStringLiteral("case0EvidenceCount"), caseEvidence.size());
    out.insert(QStringLiteral("case0LinkCount"), caseLinks.size());

    // 3. Case full view and reports.
    t.restart();
    QJsonObject full;
    for (int i = 0; i < 12; ++i)
        full = buildCaseFullJson(corpus, QStringLiteral("case-work-%1").arg(i % caseCount), &err);
    out.insert(QStringLiteral("caseFullView12Ms"), elapsedMs(t));

    t.restart();
    int reportBytes = 0;
    for (int i = 0; i < reports; ++i) {
        CaseReportOptions ro;
        ro.title = QStringLiteral("Workload case report %1").arg(i);
        ro.generatedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
        const CaseReportResult report = generateCaseReport(corpus, QStringLiteral("case-work-%1").arg(i % caseCount), ro);
        if (!report.ok) {
            *error = report.error;
            return {};
        }
        reportBytes += report.markdown.size() + report.html.size();
    }
    out.insert(QStringLiteral("caseReportGenerationMs"), elapsedMs(t));
    out.insert(QStringLiteral("caseReportTotalBytes"), reportBytes);

    // 4. Platform comparisons.
    const PlatformSnapshot snapA = platformSnapshotFromExchange(parsed);
    PlatformSnapshot snapB = snapA;
    snapB.snapshotId = QStringLiteral("workload-obs-1");
    snapB.productName = QStringLiteral("WorkloadBoard-1");
    snapB.boardProduct = QStringLiteral("WB-1");
    snapB.firmwareSha256 = QString(64, QLatin1Char('b'));
    snapB.observationDomain = QStringLiteral("virtual_runtime_observation");
    t.restart();
    int comparedRows = 0;
    for (int i = 0; i < platformPairs; ++i) {
        const PlatformDiscrepancyReport cmp = comparePlatformEvidence(snapA, snapB);
        comparedRows += cmp.rows.size();
    }
    out.insert(QStringLiteral("platformComparePairsMs"), elapsedMs(t));
    out.insert(QStringLiteral("platformCompareRows"), comparedRows);

    // 5. Change impact.
    const QJsonObject semantic = syntheticSemantic();
    t.restart();
    int impactRows = 0;
    QJsonObject impactJson;
    for (int i = 0; i < impactRuns; ++i) {
        const FirmwareChangeImpact impact = buildFirmwareChangeImpact(semantic, QStringLiteral("old"), QStringLiteral("new"));
        if (!impact.ok) {
            *error = impact.error;
            return {};
        }
        impactRows += impact.totalRows;
        if (i == impactRuns - 1)
            impactJson = firmwareChangeImpactToJson(impact);
    }
    out.insert(QStringLiteral("changeImpactRunsMs"), elapsedMs(t));
    out.insert(QStringLiteral("changeImpactRows"), impactRows);

    // 6. Corpus research graph over imported observations/cases/campaigns.
    t.restart();
    ResearchGraphInputs gi;
    gi.corpus = &corpus;
    ResearchGraphOptions go;
    go.maxNodes = 500;
    go.maxEdges = 1200;
    const ResearchGraphResult graph = buildResearchKnowledgeGraph(gi, go);
    if (!graph.ok) {
        *error = QStringLiteral("graph: %1").arg(graph.error);
        return {};
    }
    out.insert(QStringLiteral("researchGraphMs"), elapsedMs(t));
    out.insert(QStringLiteral("graphNodes"), graph.nodes.size());
    out.insert(QStringLiteral("graphEdges"), graph.edges.size());

    // 7. Portable case bundle export (redaction + Ed25519 signature) and verification.
    const EvidenceSigningKeyPair kp = generateEphemeralTestKeyPair(&err);
    if (!kp.ok) {
        *error = QStringLiteral("ephemeral key: %1").arg(err);
        return {};
    }
    t.restart();
    int bundleBytesTotal = 0;
    QByteArray lastBundle;
    for (int i = 0; i < bundles; ++i) {
        CaseBundleExportOptions bo;
        bo.title = QStringLiteral("Workload portable bundle %1").arg(i);
        bo.exportedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
        bo.applyRedaction = true;
        bo.redactionPolicy.redactNotes = true;
        bo.signingPrivateKeyPem = kp.privateKeyPem;
        bo.signerId = QStringLiteral("ephemeral-workload-test");
        bo.signedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
        bo.changeImpact = impactJson;
        QByteArray bytes;
        CaseBundleVerification exportVer;
        if (!exportCaseBundle(corpus, QStringLiteral("case-work-%1").arg(i % caseCount), bo, bytes, exportVer, &err)) {
            *error = QStringLiteral("bundle export: %1").arg(err);
            return {};
        }
        bundleBytesTotal += bytes.size();
        lastBundle = bytes;
    }
    out.insert(QStringLiteral("bundleExportSignedRunsMs"), elapsedMs(t));
    out.insert(QStringLiteral("bundleExportBytesAverage"), static_cast<double>(bundleBytesTotal) / reports);

    t.restart();
    int verifiedBundles = 0;
    CaseBundleVerificationOptions vo;
    vo.trustedPublicKeySha256 = {kp.publicKeySha256};
    vo.requireTrustedSigner = true;
    for (int i = 0; i < 60; ++i) {
        const CaseBundleVerification v = verifyCaseBundleBytes(lastBundle, vo, &err);
        if (!v.ok || !v.verification.signatureValid || !v.verification.signerTrusted) {
            *error = QStringLiteral("bundle verify: %1").arg(err);
            return {};
        }
        ++verifiedBundles;
    }
    out.insert(QStringLiteral("bundleVerify60Ms"), elapsedMs(t));
    out.insert(QStringLiteral("bundleVerifiedRuns"), verifiedBundles);

    // 8. Campaign planning, cache round trips, regression and comparison.
    const LabCampaignManifest manifest = syntheticManifest();
    const QJsonObject estimate = estimateLabCampaignResources(manifest, &err);
    if (!estimate.value(QStringLiteral("ok")).toBool()) {
        *error = err;
        return {};
    }
    t.restart();
    for (int i = 0; i < 100; ++i)
        validateLabCampaignManifest(manifest, &err);
    out.insert(QStringLiteral("campaignValidate100Ms"), elapsedMs(t));

    const QString labWs = workspace + QStringLiteral("/lab-workspace");
    QDir().mkpath(labWs);
    LabExperimentProfile profile = manifest.baseProfile;
    const QString cacheKey = labExperimentCacheKey(profile, QStringLiteral("10.2.1"), QString(64, QLatin1Char('d')));
    LabExperimentResult expResult;
    expResult.ok = true;
    expResult.state = QStringLiteral("completed");
    expResult.experimentId = QStringLiteral("exp-workload-1");
    expResult.profileId = profile.id;
    expResult.profileName = profile.name;
    expResult.firmwareCodeSha256 = profile.firmwareCodeSha256;
    expResult.firmwareVarsSha256 = profile.firmwareVarsSha256;
    expResult.applicationSha256 = profile.applicationSha256;
    expResult.applicationId = profile.applicationId;
    expResult.qemuVersion = QStringLiteral("10.2.1");
    expResult.startedAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    expResult.finishedAt = QStringLiteral("2026-12-19T00:00:01.000Z");
    expResult.durationMs = 1000;
    expResult.serialBytes = 512;
    expResult.processCleanedUp = true;
    expResult.markersFound = {QStringLiteral("FSLAB:DONE:0")};
    expResult.trace = parseLabSerialTrace(QByteArrayLiteral("FSLAB:DONE:0\r\n"));
    LabCampaignItemResult summary;
    summary.experimentId = expResult.experimentId;
    summary.state = QStringLiteral("completed");
    summary.markersFound = expResult.markersFound;
    summary.executed = true;
    summary.executionMode = QStringLiteral("executed");
    t.restart();
    for (int i = 0; i < 40; ++i) {
        const QString key = labExperimentCacheKey(profile, QStringLiteral("10.2.1"), QString(64, QLatin1Char('d')));
        if (key != cacheKey || !writeLabExperimentCacheEntry(labWs, key, expResult, summary, QStringLiteral("10.2.1"), QString(64, QLatin1Char('d')), &err)) {
            *error = QStringLiteral("cache write: %1").arg(err);
            return {};
        }
        LabCampaignItemResult cached;
        QString rel;
        QJsonObject prov;
        if (!readLabExperimentCacheEntry(labWs, key, cached, rel, prov, &err)) {
            *error = QStringLiteral("cache read: %1").arg(err);
            return {};
        }
    }
    out.insert(QStringLiteral("campaignCacheWriteRead40Ms"), elapsedMs(t));

    LabCampaignResult regResult;
    regResult.campaignId = manifest.id;
    regResult.state = QStringLiteral("completed");
    for (int i = 0; i < 20; ++i) {
        LabCampaignItemResult item = summary;
        item.index = i;
        item.itemId = QStringLiteral("item-%1").arg(i);
        item.variantLabel = i % 2 == 0 ? QStringLiteral("reference") : QStringLiteral("instrumented");
        item.repeatIndex = i / 2;
        item.experimentId = QStringLiteral("exp-work-%1").arg(i);
        item.firmwareCodeSha256 = profile.firmwareCodeSha256;
        item.applicationSha256 = profile.applicationSha256;
        item.entryMode = QStringLiteral("direct_efi");
        item.durationMs = 1000 + i * 7;
        item.serialBytes = 500 + i;
        item.phases = {QStringLiteral("done")};
        item.smbiosStructureTypes = {QStringLiteral("System Information")};
        item.effectiveConfiguration = QJsonObject{{QStringLiteral("machine"), QStringLiteral("q35")}, {QStringLiteral("acceleration"), QStringLiteral("tcg")}, {QStringLiteral("cpuModel"), QStringLiteral("qemu64")}, {QStringLiteral("cpuCount"), 1}, {QStringLiteral("memoryMiB"), 256}};
        regResult.items.append(item);
    }
    regResult.completedExperiments = regResult.items.size();
    t.restart();
    int regressionComparisons = 0;
    for (int i = 0; i < 40; ++i) {
        const QJsonObject reg = analyzeLabCampaignRegression(manifest, regResult);
        regressionComparisons += reg.value(QStringLiteral("comparisons")).toArray().size();
        (void)compareLabCampaignResults(regResult, regResult);
    }
    out.insert(QStringLiteral("campaignRegressionCompare40Ms"), elapsedMs(t));
    out.insert(QStringLiteral("campaignRegressionComparisons"), regressionComparisons);

    // 9. Cancellation latency: pre-cancelled import and exchange validation must abort without
    // publishing partial corpus records.
    {
        CancellationToken cancelled;
        cancelled.cancel();
        QElapsedTimer ct;
        ct.start();
        const ExchangeDocument cdoc = parseExchangeDocument(hardwareDoc(uniqueObservations + 1), cancelled);
        out.insert(QStringLiteral("cancelledExchangeParseMs"), elapsedMs(ct));
        out.insert(QStringLiteral("cancelledExchangeRejected"), !cdoc.ok);
        ct.restart();
        bool cins = false;
        const bool cimported = corpus.importObservationBytes(hardwareDoc(uniqueObservations + 1), &cins, &err, cancelled);
        out.insert(QStringLiteral("cancelledImportMs"), elapsedMs(ct));
        out.insert(QStringLiteral("cancelledImportRejected"), !cimported && !cins);
    }

    // 10. Storage/descriptor accounting after close.
    const double cpuAfter = processCpuMs();
    corpus.close();
    const quint64 fdAfter = openFdCount();
    QFileInfo dbInfo(workspace + QStringLiteral("/corpus/corpus.sqlite"));
    if (!dbInfo.exists()) {
        // Locate the main database file by the deterministic corpus filename.
        const QFileInfoList dbs = QDir(workspace + QStringLiteral("/corpus")).entryInfoList({QStringLiteral("*.sqlite"), QStringLiteral("*.db")}, QDir::Files);
        if (!dbs.isEmpty())
            dbInfo = dbs.first();
    }
    out.insert(QStringLiteral("corpusDirectoryBytes"), static_cast<double>(directoryBytes(workspace + QStringLiteral("/corpus"))));
    out.insert(QStringLiteral("corpusDatabaseBytes"), dbInfo.exists() ? static_cast<double>(dbInfo.size()) : 0.0);
    out.insert(QStringLiteral("openFdsBefore"), static_cast<double>(fdBefore));
    out.insert(QStringLiteral("openFdsAfter"), static_cast<double>(fdAfter));
    out.insert(QStringLiteral("peakRssKiB"), static_cast<double>(procStatusKiB("VmHWM:")));
    out.insert(QStringLiteral("cpuMs"), std::max(0.0, cpuAfter - cpuBefore));
    out.insert(QStringLiteral("totalWallMs"), elapsedMs(total));
    out.insert(QStringLiteral("queuedExperimentDryRunAvailable"), true);
    out.insert(QStringLiteral("ok"), true);
    return out;
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QString workspace;
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QStringLiteral("--workspace") && i + 1 < argc)
            workspace = QString::fromLocal8Bit(argv[++i]);
    }
    QTemporaryDir tempDir;
    if (workspace.isEmpty()) {
        if (!tempDir.isValid()) {
            std::fprintf(stderr, "Cannot create temporary workload directory.\n");
            return 2;
        }
        workspace = tempDir.path();
    } else if (!QDir().mkpath(workspace)) {
        std::fprintf(stderr, "Cannot create workload directory.\n");
        return 2;
    }
    QString err;
    const QJsonObject result = runWorkload(workspace, &err);
    if (result.isEmpty()) {
        std::fprintf(stderr, "%s\n", err.toUtf8().constData());
        return 1;
    }
    std::printf("%s\n", QJsonDocument(result).toJson(QJsonDocument::Indented).constData());
    return 0;
}
