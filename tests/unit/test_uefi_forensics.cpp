#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "binary/Binary.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "intelligence/FirmwareComparison.h"
#include "intelligence/FirmwareForensics.h"
#include "intelligence/FirmwareIntelligenceService.h"
#include "intelligence/FirmwareSemanticDiff.h"
#include "intelligence/GhidraIntelligence.h"
#include "intelligence/IntelligenceGraph.h"
#include "intelligence/IntelligenceStore.h"
#include "intelligence/SecurityAnalysis.h"
#include "intelligence/UefiIntelligence.h"
#include "Fixtures.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTranslator>
#include <QUuid>

#include <sys/stat.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray readAllFile(const QString &path)
{
    QFile f(path);
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

void writeAllFile(const QString &path, const QByteArray &bytes)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    REQUIRE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    REQUIRE(f.write(bytes) == bytes.size());
    f.close();
}

bool scratchHasOwnedDirs(const QString &workspace)
{
    QDir d(QDir(workspace).filePath(QStringLiteral(".artifacts/scratch")));
    if (!d.exists())
        return false;
    return !d.entryList(QStringList{QStringLiteral("intel-*")}, QDir::Dirs | QDir::NoDotAndDotDot).isEmpty();
}

QByteArray makeDriverFile(const char *guid, const QString &name, const QByteArray &pe, const QByteArray &version,
                          const QByteArray &depex, bool includePe = true, bool includeDepex = true)
{
    QByteArray sections = makeUiSection(name);
    if (includePe)
        sections += makeSection(0x10, pe);
    if (!version.isEmpty())
        sections += makeSection(0x19, version);
    if (includeDepex)
        sections += makeSection(0x13, depex);
    return makeFfsFile(guid, 0x07, 0x00, sections);
}

QByteArray makeUefiFixture(bool target)
{
    const QByteArray pe = makePe64();
    const QByteArray depex = makeDepex({QByteArray(1, static_cast<char>(0x02)) + guidBytes("D2000000-2222-3333-4444-555555555555"),
                                        QByteArray(1, static_cast<char>(0x08))});
    QByteArray peChanged = pe;
    if (target && peChanged.size() > 8)
        peChanged[peChanged.size() - 1] = static_cast<char>(peChanged.at(peChanged.size() - 1) ^ 0x5a);
    QList<QByteArray> files;
    files.append(makeDriverFile("D1000000-1111-2222-3333-444444444444", QStringLiteral("Driver One"), peChanged,
                                target ? QByteArrayLiteral("OpenSSL 1.0.2u") : QByteArrayLiteral("OpenSSL 1.1.1w"), depex));
    const QByteArray te = makeTeImage();
    QByteArray teSections = makeUiSection(QStringLiteral("TE Module")) + makeSection(0x12, te);
    files.append(makeFfsFile("D4000000-4444-5555-6666-777777777777", 0x07, 0x00, teSections));
    if (target) {
        files.append(makeDriverFile("D3000000-3333-4444-5555-666666666666", QStringLiteral("New Driver"), pe,
                                    QByteArray(), depex));
    }
    return makeFirmwareVolume(files);
}

QString fakeGhidraBody(const QByteArray &json)
{
    const QString jsonText = QString::fromUtf8(json);
    return QStringLiteral("#!/bin/sh\n"
                          "out=\"\"\n"
                          "prev=\"\"\n"
                          "for a in \"$@\"; do\n"
                          "  if [ \"$prev\" = \"FirmwareScopeExport.java\" ]; then out=\"$a\"; fi\n"
                          "  prev=\"$a\"\n"
                          "done\n"
                          "if [ -z \"$out\" ]; then echo 'missing output path' >&2; exit 9; fi\n"
                          "cat > \"$out\" <<'FSEXPORT_JSON'\n") +
           jsonText + QStringLiteral("\nFSEXPORT_JSON\n"
                                     "echo 'fake headless analysis complete'\n"
                                     "exit 0\n");
}

bool makeFakeGhidra(const QString &dirPath, const QString &scriptBody, const QString &version = QStringLiteral("10.4.2-FAKE"))
{
    QDir dir(dirPath);
    if (!dir.mkpath(QStringLiteral("support")) || !dir.mkpath(QStringLiteral("Ghidra")))
        return false;
    if (!writeFile(dir.filePath(QStringLiteral("Ghidra/application.properties")), ("application.version=" + version + "\n").toUtf8()))
        return false;
    const QString scriptPath = dir.filePath(QStringLiteral("support/analyzeHeadless"));
    if (!writeFile(scriptPath, scriptBody.toUtf8()))
        return false;
    if (::chmod(QFile::encodeName(scriptPath).constData(), 0755) != 0)
        return false;
    writeFile(dir.filePath(QStringLiteral("ghidraRun")), "#!/bin/sh\nexit 0\n");
    ::chmod(QFile::encodeName(dir.filePath(QStringLiteral("ghidraRun"))).constData(), 0755);
    return true;
}

QByteArray ghidraExportWithPayloadSha(const QString &payloadSha)
{
    QJsonObject root = QJsonDocument::fromJson(QByteArrayLiteral(R"JSON({
  "schema": "firmwarescope.ghidra.export.v1",
  "generator": "FirmwareScopeExport.java",
  "program": {"name": "uefi.efi", "language": "x86:LE:64:default", "compiler": "windows", "executableFormat": "PE32+", "imageBase": "0x140000000", "entryPoint": "0x140001000"},
  "sections": [{"name": ".text", "start": "0x140001000", "end": "0x1400010ff", "initialized": true, "readable": true, "writable": false, "executable": true}],
  "functions": [
    {"name": "DriverEntry", "entry": "0x140001000", "signature": "int DriverEntry(void)", "callingConvention": "",
     "decompiled": "int DriverEntry(void)\n{\n  return 0;\n}\n",
     "parameters": [{"name": "param_1", "type": "int"}],
     "instructions": [{"address": "0x140001000", "mnemonic": "RET", "operands": "", "bytes": "c3"}],
     "basicBlocks": [{"start": "0x140001000", "end": "0x140001001", "successors": []}],
     "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false},
    {"name": "FUN_140001020", "entry": "0x140001020", "signature": "undefined FUN_140001020(void)", "callingConvention": "",
     "decompiled": "undefined FUN_140001020(void)\n{\n  return;\n}\n",
     "parameters": [],
     "instructions": [], "basicBlocks": [], "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false}
  ],
  "symbols": [{"name": "DriverEntry", "address": "0x140001000", "type": "Function", "namespace": "Global"}],
  "dataTypes": [{"name": "int", "path": "/int"}],
  "warnings": [],
  "errors": []
})JSON"))
                           .object();
    QJsonObject program = root.value(QStringLiteral("program")).toObject();
    program.insert(QStringLiteral("sha256"), payloadSha);
    root.insert(QStringLiteral("program"), program);
    return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

QByteArray readAllFixture(const QString &rel)
{
    return readAllFile(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/") + rel);
}

QByteArray makeCpioWithMtime()
{
    struct Entry {
        QByteArray name;
        quint32 mode;
        QByteArray data;
    };
    const QVector<Entry> entries = {
        {QByteArrayLiteral("./mtime.txt"), 0100644, QByteArrayLiteral("hello forensic timeline\n")},
        {QByteArrayLiteral("./etc"), 0040755, {}},
        {QByteArrayLiteral("./etc/config.conf"), 0100644, QByteArrayLiteral("boot=secure\n")},
    };
    QByteArray out;
    quint32 ino = 1;
    auto append = [&](const QByteArray &name, quint32 mode, const QByteArray &data, quint32 inode) {
        QByteArray n = name + QByteArray(1, '\0');
        QByteArray h = QByteArrayLiteral("070701");
        auto hx = [](quint64 v) { return QByteArray::number(v, 16).rightJustified(8, '0'); };
        h += hx(inode) + hx(mode) + hx(0) + hx(0) + hx(1) + hx(1700000000) + hx(static_cast<quint32>(data.size())) + hx(0) + hx(0) + hx(0) + hx(0) + hx(static_cast<quint32>(n.size())) + hx(0);
        out += h + n;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const Entry &e : entries)
        append(e.name, e.mode, e.data, ino++);
    append(QByteArrayLiteral("TRAILER!!!"), 0, {}, 0);
    return out;
}

} // namespace

TEST_CASE("UEFI intelligence exposes structured volumes, modules, sections, depex and boot projection", "[intelligence][uefi]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray imageBytes = makeUefiFixture(false);
    const QString imagePath = temp.filePath(QStringLiteral("uefi.fd"));
    writeAllFile(imagePath, imageBytes);

    auto src = FileByteSource::open(imagePath);
    const auto image = parseFirmware(src);
    REQUIRE(image);
    REQUIRE(image->root);
    const UefiIntelligence uefi = analyzeUefiIntelligence(*image, {}, {});
    INFO(uefi.error.toStdString());
    REQUIRE(uefi.ok);
    REQUIRE(uefi.isUefi);
    REQUIRE(uefi.volumeCount >= 1);
    REQUIRE(uefi.moduleCount >= 2);
    REQUIRE(uefi.peModuleCount >= 1);
    REQUIRE(uefi.teModuleCount >= 1);
    REQUIRE(uefi.depexModuleCount >= 1);
    REQUIRE(uefi.summary.contains(QStringLiteral("FFS module")));

    const UefiModuleRecord *driver = nullptr;
    const UefiModuleRecord *teModule = nullptr;
    for (const UefiModuleRecord &m : uefi.modules) {
        if (m.guid.compare(QStringLiteral("D1000000-1111-2222-3333-444444444444"), Qt::CaseInsensitive) == 0)
            driver = &m;
        if (m.guid.compare(QStringLiteral("D4000000-4444-5555-6666-777777777777"), Qt::CaseInsensitive) == 0)
            teModule = &m;
    }
    REQUIRE(driver != nullptr);
    REQUIRE(teModule != nullptr);
    REQUIRE(driver->role == QStringLiteral("dxe"));
    REQUIRE(driver->depexPresent);
    REQUIRE(driver->depexValid);
    REQUIRE((driver->sectionTypes.contains(QStringLiteral("pe32")) || driver->executableFormats.contains(QStringLiteral("pe32plus"))));
    REQUIRE(driver->securityState == QStringLiteral("no_signature_metadata_observed"));
    REQUIRE(driver->sha256.size() == 64);
    REQUIRE_FALSE(driver->sections.isEmpty());
    bool sawDepexSection = false;
    for (const UefiModuleSectionRecord &s : driver->sections) {
        if (s.sectionTypeKey == QStringLiteral("dxe-depex")) {
            sawDepexSection = true;
            REQUIRE(s.depexValid);
        }
    }
    REQUIRE(sawDepexSection);
    REQUIRE((teModule->sectionTypes.contains(QStringLiteral("te")) || teModule->executableFormats.contains(QStringLiteral("te"))));
    REQUIRE_FALSE(uefi.bootStages.isEmpty());
    bool legalSaw = false;
    for (const UefiBootStageRecord &st : uefi.bootStages) {
        if (st.key == QStringLiteral("dxe") && !st.moduleIds.isEmpty())
            legalSaw = true;
    }
    REQUIRE(legalSaw);

    // JSON round-trip is stable and preserves provenance/warnings.
    const QJsonObject json = uefi.toJson();
    REQUIRE(json.value(QStringLiteral("isUefi")).toBool());
    const UefiIntelligence round = UefiIntelligence::fromJson(json);
    REQUIRE(round.ok);
    REQUIRE(round.modules.size() == uefi.modules.size());
    REQUIRE(round.volumes.size() == uefi.volumes.size());
    REQUIRE(intelligenceJsonDigest(json) == intelligenceJsonDigest(round.toJson()));

    const UefiPayloadSelection payload = readUefiModulePayload(*image, driver->id, 1024 * 1024);
    REQUIRE(payload.ok);
    REQUIRE(payload.payload.startsWith(QByteArrayLiteral("MZ")));
    REQUIRE(payload.sha256.size() == 64);
    const QVector<QString> executableIds = uefiExecutableModuleIds(uefi);
    REQUIRE(executableIds.contains(driver->id));
    REQUIRE(executableIds.contains(teModule->id));
}

TEST_CASE("UEFI semantic differential classifies modules, findings and conservative security checks", "[intelligence][uefi][semantic]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString basePath = temp.filePath(QStringLiteral("base.fd"));
    const QString targetPath = temp.filePath(QStringLiteral("target.fd"));
    writeAllFile(basePath, makeUefiFixture(false));
    writeAllFile(targetPath, makeUefiFixture(true));

    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = temp.filePath(QStringLiteral("ws"));
    const FirmwareComparisonRunResult run = compareFirmwareIntelligence(basePath, targetPath, opts, CancellationToken{});
    INFO(run.error.toStdString());
    REQUIRE(run.ok);
    REQUIRE(run.comparison.ok);
    REQUIRE_FALSE(run.comparison.semantic.isEmpty());
    const SemanticDiffResult diff = SemanticDiffResult::fromJson(run.comparison.semantic);
    REQUIRE(diff.ok);
    REQUIRE(diff.schema == QStringLiteral("firmwarescope.semantic.intelligence-diff.v1"));
    REQUIRE(diff.baselineSha256 == run.baseline.snapshot.sha256);
    REQUIRE(diff.targetSha256 == run.target.snapshot.sha256);

    bool sawAddedModule = false;
    bool sawModifiedModule = false;
    for (const SemanticModuleChange &m : diff.moduleChanges) {
        if (m.guid.compare(QStringLiteral("D3000000-3333-4444-5555-666666666666"), Qt::CaseInsensitive) == 0) {
            REQUIRE(m.change == QStringLiteral("added"));
            REQUIRE(m.classification == QStringLiteral("structural_change"));
            sawAddedModule = true;
        }
        if (m.guid.compare(QStringLiteral("D1000000-1111-2222-3333-444444444444"), Qt::CaseInsensitive) == 0) {
            REQUIRE(m.change == QStringLiteral("modified"));
            REQUIRE(m.oldSha256 != m.newSha256);
            sawModifiedModule = true;
        }
    }
    REQUIRE(sawAddedModule);
    REQUIRE(sawModifiedModule);

    bool sawAddedCheck = false, sawVersionCheck = false, sawBootCheck = false;
    for (const SemanticSecurityCheck &c : diff.securityChecks) {
        if (c.ruleId == QStringLiteral("FSI-SEM-002"))
            sawAddedCheck = true;
        if (c.ruleId == QStringLiteral("FSI-SEM-004")) {
            sawVersionCheck = true;
            REQUIRE((c.explanation.contains(QStringLiteral("1.1.1w")) || c.explanation.contains(QStringLiteral("1.0.2u"))));
            REQUIRE(c.limitations.join(QStringLiteral(" ")).contains(QStringLiteral("not prove"), Qt::CaseInsensitive));
        }
        if (c.ruleId == QStringLiteral("FSI-SEM-001"))
            sawBootCheck = true;
        REQUIRE_FALSE(c.title.contains(QStringLiteral("compromised"), Qt::CaseInsensitive));
        REQUIRE_FALSE(c.limitations.isEmpty());
    }
    REQUIRE(sawAddedCheck);
    REQUIRE(sawVersionCheck);
    REQUIRE(sawBootCheck);

    // Component version regression appears in component changes with conservative classification.
    bool sawVersionComponent = false;
    for (const SemanticComponentChange &c : diff.componentChanges) {
        if (c.name.contains(QStringLiteral("openssl"), Qt::CaseInsensitive) || c.componentId == QStringLiteral("openssl")) {
            if (!c.oldVersion.isEmpty() && !c.newVersion.isEmpty() && c.oldVersion != c.newVersion) {
                sawVersionComponent = true;
                REQUIRE(c.classification == QStringLiteral("potential_security_regression"));
            }
        }
    }
    REQUIRE(sawVersionComponent);

    // Determinism: repeating comparison produces identical semantic payload/digest.
    const FirmwareComparisonRunResult run2 = compareFirmwareIntelligence(basePath, targetPath, opts, CancellationToken{});
    REQUIRE(run2.ok);
    REQUIRE(run2.comparison.semantic == run.comparison.semantic);
    REQUIRE(run2.comparison.analyticalDigest() == run.comparison.analyticalDigest());

    // Semantic diff is also produced when calling the snapshot API directly.
    const SemanticDiffResult direct = compareFirmwareSemantics(run.baseline.snapshot, run.target.snapshot);
    REQUIRE(direct.ok);
    REQUIRE(direct.summary.value(QStringLiteral("securityChecks")).toInt() == diff.summary.value(QStringLiteral("securityChecks")).toInt());
}

TEST_CASE("forensic workspace persists immutable evidence, mutable annotations, timeline and deterministic reports", "[intelligence][forensics]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString workspace = temp.filePath(QStringLiteral("ws"));
    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = workspace;
    const QString imagePath = temp.filePath(QStringLiteral("timeline.cpio"));
    writeAllFile(imagePath, makeCpioWithMtime());
    const FirmwareAnalysisResult analysis = analyzeFirmwareIntelligence(imagePath, opts, CancellationToken{});
    INFO(analysis.error.toStdString());
    REQUIRE(analysis.ok);

    ForensicInvestigation inv;
    inv.title = QStringLiteral("Timeline investigation");
    inv.description = QStringLiteral("Synthetic forensic workspace test");
    QString err;
    REQUIRE(saveIntelligenceInvestigation(workspace, &inv, &err));
    REQUIRE_FALSE(inv.id.isEmpty());
    REQUIRE(inv.createdAt.size() >= 10);

    REQUIRE(linkIntelligenceEvidence(workspace, inv.id, analysis.cacheKey, analysis.snapshot.sha256,
                                     QStringLiteral("Synthetic firmware evidence"), QStringLiteral("firmware_evidence"), &err));
    ForensicInvestigation loaded;
    REQUIRE(loadIntelligenceInvestigation(workspace, inv.id, &loaded, &err));
    REQUIRE(loaded.evidence.size() == 1);
    REQUIRE(loaded.evidence.front().sha256 == analysis.snapshot.sha256);
    REQUIRE(loaded.evidence.front().snapshotDigest == analysis.snapshot.analyticalDigest());

    // Wrong SHA-256 for an existing cache key is rejected rather than silently linked.
    ForensicInvestigation rejected;
    REQUIRE_FALSE(linkIntelligenceEvidence(workspace, inv.id, analysis.cacheKey, QString(64, QLatin1Char('0')), QString(), QString(), &err));

    ForensicAnnotation ann;
    ann.investigationId = inv.id;
    ann.targetType = QStringLiteral("artifact");
    ann.targetId = QStringLiteral("/mtime.txt");
    ann.targetPath = QStringLiteral("/mtime.txt");
    ann.classification = QStringLiteral("observation");
    ann.text = QStringLiteral("Filesystem mtime is mutable metadata; checked analyst note.");
    ann.author = QStringLiteral("analyst");
    ann.tags = QStringList{QStringLiteral("timeline"), QStringLiteral("metadata")};
    ann.eventTimestamp = QStringLiteral("2026-01-02T03:04:05Z");
    REQUIRE(saveIntelligenceAnnotation(workspace, &ann, &err));
    REQUIRE_FALSE(ann.id.isEmpty());
    const QVector<ForensicAnnotation> anns = listIntelligenceAnnotations(workspace, inv.id, &err);
    REQUIRE(anns.size() == 1);
    REQUIRE(anns.front().text == ann.text);
    REQUIRE(anns.front().eventTimestamp == QStringLiteral("2026-01-02T03:04:05Z"));

    // Timeline metadata events derive only from parsed metadata; annotation dates are separate.
    const ForensicTimelineRunResult tl = buildIntelligenceTimeline(workspace, inv.id, ForensicTimelineOptions{}, CancellationToken{});
    INFO(tl.error.toStdString());
    REQUIRE(tl.ok);
    REQUIRE(tl.timeline.ok);
    REQUIRE_FALSE(tl.timeline.metadataEvents.isEmpty());
    bool sawMtime = false;
    for (const ForensicTimelineEvent &e : tl.timeline.metadataEvents) {
        REQUIRE(e.origin == QStringLiteral("immutable_scan_metadata"));
        REQUIRE(e.timestampSource != QStringLiteral("analyst_supplied"));
        if (e.timestampSource == QStringLiteral("filesystem_mtime_metadata")) {
            sawMtime = true;
            INFO(e.timestamp.toStdString());
            REQUIRE(e.timestamp == QStringLiteral("2023-11-14T22:13:20Z"));
        }
    }
    REQUIRE(sawMtime);
    REQUIRE(tl.timeline.analystEvents.size() == 1);
    REQUIRE(tl.timeline.analystEvents.front().origin == QStringLiteral("analyst_annotation"));
    REQUIRE(tl.timeline.analystEvents.front().timestampSource == QStringLiteral("analyst_supplied"));
    REQUIRE(tl.timeline.analystEvents.front().timestamp == QStringLiteral("2026-01-02T03:04:05Z"));

    // No metadata timestamps => no invented events; analyst date still separate.
    ForensicInvestigation noTsInv;
    noTsInv.title = QStringLiteral("No timestamps");
    {
        const bool saved = saveIntelligenceInvestigation(workspace, &noTsInv, &err);
        INFO(err.toStdString());
        REQUIRE(saved);
    }
    ForensicAnnotation dated;
    dated.investigationId = noTsInv.id;
    dated.text = QStringLiteral("Analyst-supplied event date only.");
    dated.eventTimestamp = QStringLiteral("2025-05-06T07:08:09Z");
    REQUIRE(saveIntelligenceAnnotation(workspace, &dated, &err));
    const ForensicTimelineRunResult emptyTl = buildIntelligenceTimeline(workspace, noTsInv.id, ForensicTimelineOptions{}, CancellationToken{});
    REQUIRE(emptyTl.ok);
    REQUIRE(emptyTl.timeline.metadataEvents.isEmpty());
    REQUIRE(emptyTl.timeline.analystEvents.size() == 1);

    // Deterministic forensic report: immutable evidence digest stable across timestamps and
    // mutable annotations kept outside analyticalDigest.
    ForensicReportOptions ropts;
    ropts.timestamp = QStringLiteral("2026-12-21T00:00:00Z");
    const ForensicReportRunResult r1 = renderIntelligenceForensicReport(workspace, inv.id, QStringLiteral("json"), ropts, CancellationToken{});
    INFO(r1.error.toStdString());
    REQUIRE(r1.ok);
    ForensicReportOptions ropts2 = ropts;
    ropts2.timestamp = QStringLiteral("2026-12-22T00:00:00Z");
    const ForensicReportRunResult r2 = renderIntelligenceForensicReport(workspace, inv.id, QStringLiteral("json"), ropts2, CancellationToken{});
    REQUIRE(r2.ok);
    const QJsonObject rep1 = QJsonDocument::fromJson(r1.bytes).object();
    const QJsonObject rep2 = QJsonDocument::fromJson(r2.bytes).object();
    REQUIRE(rep1.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.forensics.report.v1"));
    REQUIRE(rep1.value(QStringLiteral("analyticalDigest")).toString() == rep2.value(QStringLiteral("analyticalDigest")).toString());
    REQUIRE(rep1.value(QStringLiteral("analytical")) == rep2.value(QStringLiteral("analytical")));
    REQUIRE(rep1.value(QStringLiteral("mutableAnnotations")).toObject().value(QStringLiteral("annotations")).toArray().size() == 1);
    REQUIRE_FALSE(rep1.value(QStringLiteral("analytical")).toObject().value(QStringLiteral("limitations")).toArray().isEmpty());
    REQUIRE_FALSE(rep1.value(QStringLiteral("analytical")).toObject().contains(QStringLiteral("annotations")));
    const QByteArray html = renderIntelligenceForensicReport(workspace, inv.id, QStringLiteral("html"), ropts, CancellationToken{}).bytes;
    REQUIRE(html.contains("<html"));
    REQUIRE(html.contains("Analyst annotations"));
    REQUIRE(html.contains("Analyst-supplied"));
    REQUIRE_FALSE(html.contains("<script"));

    REQUIRE(removeIntelligenceAnnotation(workspace, ann.id, &err));
    REQUIRE(listIntelligenceAnnotations(workspace, inv.id, &err).isEmpty());

    // Store schema v1->v2 migration preserves analyses/comparisons and adds forensic tables.
    const QString dbPath = intelligenceStorePath(workspace);
    const QString connName = QStringLiteral("intel-migrate-%1").arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connName);
        db.setDatabaseName(dbPath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("UPDATE meta SET value='1' WHERE key='schema_version'")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE analyst_annotations")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE ghidra_runs")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE investigation_evidence")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE investigations")));
        db.close();
    }
    QSqlDatabase::removeDatabase(connName);
    {
        IntelligenceStore migrated;
        REQUIRE(migrated.open(dbPath, &err));
        REQUIRE(migrated.schemaVersion() == 2);
        FirmwareAnalysisResult reloaded;
        REQUIRE(migrated.getAnalysis(analysis.cacheKey, &reloaded, &err));
        REQUIRE(reloaded.snapshot.sha256 == analysis.snapshot.sha256);
        REQUIRE(migrated.listInvestigations(10, &err).isEmpty());
        ForensicInvestigation postMigration;
        postMigration.title = QStringLiteral("Post-migration investigation");
        ForensicInvestigation loadedInv;
        REQUIRE(migrated.putInvestigation(postMigration, nullptr, &err));
        REQUIRE(migrated.listInvestigations(10, &err).size() == 1);
    }
}

TEST_CASE("bounded intelligence graph supports filtering, inferred distinction, DOT and truncation", "[intelligence][graph]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString imagePath = temp.filePath(QStringLiteral("uefi.fd"));
    writeAllFile(imagePath, makeUefiFixture(false));
    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = temp.filePath(QStringLiteral("ws"));
    const FirmwareAnalysisResult analysis = analyzeFirmwareIntelligence(imagePath, opts, CancellationToken{});
    REQUIRE(analysis.ok);

    QVector<ForensicAnnotation> anns;
    ForensicAnnotation a;
    a.id = QStringLiteral("ann-1");
    a.investigationId = QStringLiteral("inv-1");
    a.targetType = QStringLiteral("uefi_module");
    a.targetId = QStringLiteral("uefi-module:D1000000-1111-2222-3333-444444444444");
    a.classification = QStringLiteral("hypothesis");
    a.text = QStringLiteral("Driver may be part of boot flow");
    a.author = QStringLiteral("analyst");
    a.tags = QStringList{QStringLiteral("boot")};
    anns.append(a);

    const IntelligenceGraph graph = buildIntelligenceGraph(analysis.snapshot, anns, IntelligenceGraphOptions{}, CancellationToken{});
    REQUIRE(graph.sourceSnapshotDigest == analysis.snapshot.analyticalDigest());
    REQUIRE_FALSE(graph.nodes.isEmpty());
    REQUIRE_FALSE(graph.edges.isEmpty());
    REQUIRE_FALSE(graph.limitations.isEmpty());

    QSet<QString> kinds;
    bool sawFirmware = false, sawVolume = false, sawModule = false, sawSection = false, sawFinding = false, sawAnnotation = false;
    for (const IntelligenceGraphNode &n : graph.nodes) {
        kinds.insert(n.kind);
        if (n.kind == QStringLiteral("firmware"))
            sawFirmware = true;
        if (n.kind == QStringLiteral("firmware-volume"))
            sawVolume = true;
        if (n.kind == QStringLiteral("uefi-module"))
            sawModule = true;
        if (n.kind == QStringLiteral("section"))
            sawSection = true;
        if (n.kind == QStringLiteral("finding"))
            sawFinding = true;
        if (n.kind == QStringLiteral("annotation")) {
            sawAnnotation = true;
            REQUIRE_FALSE(n.confirmed);
            REQUIRE(n.provenance.contains(QStringLiteral("Mutable analyst annotation")));
        }
    }
    REQUIRE(sawFirmware);
    REQUIRE(sawVolume);
    REQUIRE(sawModule);
    REQUIRE(sawSection);
    REQUIRE(sawFinding);
    REQUIRE(sawAnnotation);

    const IntelligenceGraph filtered = filterIntelligenceGraph(graph, QStringLiteral("D1000000-1111-2222-3333-444444444444"), QString(), true, 420);
    REQUIRE_FALSE(filtered.nodes.isEmpty());
    REQUIRE(filtered.nodes.size() < graph.nodes.size());
    for (const IntelligenceGraphNode &n : filtered.nodes)
        REQUIRE((n.id + n.label + n.subtitle + n.provenance).toLower().contains(QStringLiteral("d1000000-1111-2222-3333-444444444444")));

    const IntelligenceGraph confirmedOnly = filterIntelligenceGraph(graph, QString(), QString(), false, 420);
    for (const IntelligenceGraphNode &n : confirmedOnly.nodes)
        REQUIRE(n.confirmed);
    for (const IntelligenceGraphEdge &e : confirmedOnly.edges)
        REQUIRE(e.confirmed);

    const IntelligenceGraph moduleOnly = filterIntelligenceGraph(graph, QString(), QStringLiteral("uefi-module"), true, 420);
    REQUIRE_FALSE(moduleOnly.nodes.isEmpty());
    for (const IntelligenceGraphNode &n : moduleOnly.nodes)
        REQUIRE(n.kind == QStringLiteral("uefi-module"));

    const IntelligenceGraph bounded = buildIntelligenceGraph(analysis.snapshot, anns, IntelligenceGraphOptions{12, 20, 2, 1, 4, 3, 2, 2, 1}, CancellationToken{});
    REQUIRE(bounded.nodes.size() <= 12);
    REQUIRE(bounded.edges.size() <= 20);
    REQUIRE(bounded.truncated);

    const QString dot = renderIntelligenceGraphDot(graph);
    REQUIRE(dot.startsWith(QStringLiteral("digraph FirmwareScopeIntelligence")));
    REQUIRE(dot.contains(QStringLiteral("annotation:")));
    REQUIRE(dot.contains(QStringLiteral("style=dashed")));
    const QByteArray json = renderIntelligenceGraphJson(graph);
    const IntelligenceGraph round = IntelligenceGraph::fromJson(QJsonDocument::fromJson(json).object());
    REQUIRE(round.nodes.size() == graph.nodes.size());
    REQUIRE(round.edges.size() == graph.edges.size());
    REQUIRE(round.analyticalDigest() == graph.analyticalDigest());
    REQUIRE(scratchHasOwnedDirs(opts.workspaceDir) == false);
}

TEST_CASE("Ghidra intelligence service handles fake headless, unavailable, incompatible, TE and hash drift", "[intelligence][ghidra]")
{
    if (QStandardPaths::findExecutable("java").isEmpty())
        SKIP("Java runtime not available; Ghidra intelligence tests require java for installation validation");

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray imageBytes = makeUefiFixture(false);
    const QString imagePath = temp.filePath(QStringLiteral("uefi.fd"));
    writeAllFile(imagePath, imageBytes);
    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = temp.filePath(QStringLiteral("ws"));
    const FirmwareAnalysisResult analysis = analyzeFirmwareIntelligence(imagePath, opts, CancellationToken{});
    REQUIRE(analysis.ok);
    const UefiIntelligence uefi = UefiIntelligence::fromJson(analysis.snapshot.uefi);
    REQUIRE(uefi.isUefi);
    const UefiModuleRecord *driver = nullptr;
    const UefiModuleRecord *teModule = nullptr;
    for (const UefiModuleRecord &m : uefi.modules) {
        if (m.guid.compare(QStringLiteral("D1000000-1111-2222-3333-444444444444"), Qt::CaseInsensitive) == 0)
            driver = &m;
        if (m.guid.compare(QStringLiteral("D4000000-4444-5555-6666-777777777777"), Qt::CaseInsensitive) == 0)
            teModule = &m;
    }
    REQUIRE(driver);
    REQUIRE(teModule);

    auto src = FileByteSource::open(imagePath);
    const auto image = parseFirmware(src);
    const UefiPayloadSelection sel = readUefiModulePayload(*image, driver->id, 4 * 1024 * 1024);
    REQUIRE(sel.ok);
    REQUIRE(sel.sha256.size() == 64);

    // Missing installation is reported gracefully without fabricating output.
    GhidraIntelligenceOptions gopts;
    gopts.workspaceDir = opts.workspaceDir;
    gopts.installDir = temp.filePath(QStringLiteral("does-not-exist"));
    const GhidraIntelligenceResult unavailable = runGhidraIntelligenceModule(analysis.snapshot, imagePath, driver->id, gopts, CancellationToken{});
    REQUIRE_FALSE(unavailable.ok);
    REQUIRE(unavailable.unavailable);
    REQUIRE(unavailable.run.state == QStringLiteral("unavailable")); // explicit path points to nonexistent dir
    REQUIRE_FALSE(listIntelligenceGhidraRuns(opts.workspaceDir, analysis.snapshot.sha256, analysis.snapshot.analyticalDigest()).isEmpty());

    // Auto-discovery with an empty environment on a machine without Ghidra is unavailable.
    const GhidraIntelligenceEnvironment env = checkGhidraIntelligenceEnvironment(QString());
    if (!env.valid) {
        REQUIRE((env.state == QStringLiteral("unavailable") || env.state == QStringLiteral("incompatible")));
        REQUIRE_FALSE(env.error.isEmpty());
    }

    // Incompatible old Ghidra version.
    const QString oldRoot = temp.filePath(QStringLiteral("old-ghidra"));
    REQUIRE(makeFakeGhidra(oldRoot, fakeGhidraBody(ghidraExportWithPayloadSha(sel.sha256)), QStringLiteral("9.2-FAKE")));
    gopts.installDir = oldRoot;
    const GhidraIntelligenceResult incompatible = runGhidraIntelligenceModule(analysis.snapshot, imagePath, driver->id, gopts, CancellationToken{});
    REQUIRE_FALSE(incompatible.ok);
    REQUIRE(incompatible.incompatible);
    REQUIRE(incompatible.run.state == QStringLiteral("incompatible"));
    REQUIRE(incompatible.error.contains(QStringLiteral("older"), Qt::CaseInsensitive));

    // Fake compatible installation completes with explicit provenance/interpretation separation.
    const QString fakeRoot = temp.filePath(QStringLiteral("fake-ghidra"));
    REQUIRE(makeFakeGhidra(fakeRoot, fakeGhidraBody(ghidraExportWithPayloadSha(sel.sha256))));
    gopts.installDir = fakeRoot;
    gopts.maxFunctions = 8;
    gopts.maxSymbols = 8;
    gopts.maxPseudocodeChars = 1024;
    gopts.analysisTimeoutSec = 20;
    gopts.timeoutMs = 20000;
    GhidraIntelligenceResult run = runGhidraIntelligenceModule(analysis.snapshot, imagePath, driver->id, gopts, CancellationToken{});
    INFO(run.error.toStdString());
    REQUIRE(run.ok);
    REQUIRE(run.run.state == QStringLiteral("completed"));
    REQUIRE(run.run.sourceHashVerified);
    REQUIRE(run.run.architectureMatch);
    REQUIRE(run.run.payloadSha256 == sel.sha256);
    REQUIRE(run.run.ghidraVersion == QStringLiteral("10.4.2-FAKE"));
    REQUIRE(run.run.resultJson.value(QStringLiteral("functions")).toArray().size() == 2);
    REQUIRE(run.run.resultJson.value(QStringLiteral("symbols")).toArray().size() == 1);
    const QJsonObject functions = run.run.resultJson;
    bool sawInferred = false, sawSymbolNamed = false;
    for (const QJsonValue &v : functions.value(QStringLiteral("functions")).toArray()) {
        const QJsonObject f = v.toObject();
        if (f.value(QStringLiteral("name")).toString() == QStringLiteral("FUN_140001020")) {
            sawInferred = true;
            REQUIRE(f.value(QStringLiteral("nameOrigin")).toString() == QStringLiteral("tool_inferred_function_name"));
        }
        if (f.value(QStringLiteral("name")).toString() == QStringLiteral("DriverEntry")) {
            sawSymbolNamed = true;
            REQUIRE(f.value(QStringLiteral("nameOrigin")).toString() == QStringLiteral("symbol_table_or_import_name"));
        }
        REQUIRE(f.value(QStringLiteral("pseudocodeOrigin")).toString() == QStringLiteral("ghidra_decompiler_output_not_source_code"));
        REQUIRE(f.value(QStringLiteral("pseudocode")).toString().size() <= 1024);
    }
    REQUIRE(sawInferred);
    REQUIRE(sawSymbolNamed);
    REQUIRE(run.provenance.value(QStringLiteral("interpretation")).toObject().contains(QStringLiteral("inferredFunctions")));
    REQUIRE_FALSE(run.provenance.value(QStringLiteral("limitations")).toArray().isEmpty());
    REQUIRE_FALSE(listIntelligenceGhidraRuns(opts.workspaceDir, analysis.snapshot.sha256, analysis.snapshot.analyticalDigest()).isEmpty());

    // Second run hits validated cache and records state=cached.
    const GhidraIntelligenceResult cached = runGhidraIntelligenceModule(analysis.snapshot, imagePath, driver->id, gopts, CancellationToken{});
    REQUIRE(cached.ok);
    REQUIRE(cached.run.cacheHit);
    REQUIRE(cached.run.state == QStringLiteral("cached"));

    // TE payload is rejected gracefully as unsupported.
    const GhidraIntelligenceResult teResult = runGhidraIntelligenceModule(analysis.snapshot, imagePath, teModule->id, gopts, CancellationToken{});
    REQUIRE_FALSE(teResult.ok);
    REQUIRE(teResult.unsupported);
    REQUIRE(teResult.run.state == QStringLiteral("unsupported"));
    REQUIRE(teResult.error.contains(QStringLiteral("TE"), Qt::CaseInsensitive));

    // Pre-cancelled analysis yields explicit cancellation and no fabricated result.
    CancellationToken cancel;
    cancel.cancel();
    const GhidraIntelligenceResult cancelled = runGhidraIntelligenceModule(analysis.snapshot, imagePath, driver->id, gopts, cancel);
    REQUIRE_FALSE(cancelled.ok);
    REQUIRE(cancelled.cancelled);

    // Source changed after snapshot => refuse external analysis (hash drift).
    QByteArray altered = imageBytes;
    altered[altered.size() - 1] = static_cast<char>(altered.at(altered.size() - 1) ^ 0xff);
    const QString alteredPath = temp.filePath(QStringLiteral("altered.fd"));
    writeAllFile(alteredPath, altered);
    const GhidraIntelligenceResult drift = runGhidraIntelligenceModule(analysis.snapshot, alteredPath, driver->id, gopts, CancellationToken{});
    REQUIRE_FALSE(drift.ok);
    REQUIRE(drift.run.state == QStringLiteral("failed"));
    REQUIRE(drift.error.contains(QStringLiteral("no longer matches"), Qt::CaseInsensitive));

    // Candidates list includes both executable modules with TE capability flag false.
    const QJsonArray candidates = ghidraIntelligenceCandidates(analysis.snapshot);
    REQUIRE(candidates.size() == 2);
    bool sawTeCandidate = false;
    for (const QJsonValue &v : candidates) {
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("moduleId")).toString() == teModule->id) {
            sawTeCandidate = true;
            REQUIRE_FALSE(c.value(QStringLiteral("supportedByGhidraAdapter")).toBool());
        }
    }
    REQUIRE(sawTeCandidate);

    // Forensic report includes Ghidra provenance separated from mutable annotations.
    ForensicInvestigation inv;
    inv.title = QStringLiteral("Ghidra investigation");
    QString err;
    {
        const bool saved = saveIntelligenceInvestigation(opts.workspaceDir, &inv, &err);
        INFO(err.toStdString());
        REQUIRE(saved);
    }
    REQUIRE(linkIntelligenceEvidence(opts.workspaceDir, inv.id, analysis.cacheKey, analysis.snapshot.sha256, QString(), QString(), &err));
    const ForensicReportRunResult report = renderIntelligenceForensicReport(opts.workspaceDir, inv.id, QStringLiteral("json"), ForensicReportOptions{{}, QString::fromLatin1(kIntelligenceReportVersion), 200}, CancellationToken{});
    REQUIRE(report.ok);
    const QJsonObject root = QJsonDocument::fromJson(report.bytes).object();
    const QJsonArray ghidraRuns = root.value(QStringLiteral("analytical")).toObject().value(QStringLiteral("derivedIntelligence")).toObject().value(QStringLiteral("ghidraRuns")).toArray();
    REQUIRE_FALSE(ghidraRuns.isEmpty());
    bool sawCompletedRun = false;
    for (const QJsonValue &v : ghidraRuns) {
        const QJsonObject r = v.toObject();
        REQUIRE_FALSE(r.contains(QStringLiteral("projectDir")));
        REQUIRE_FALSE(r.contains(QStringLiteral("projectName")));
        REQUIRE_FALSE(r.contains(QStringLiteral("createdAt")));
        REQUIRE_FALSE(r.contains(QStringLiteral("durationMs")));
        if (r.value(QStringLiteral("state")).toString() == QStringLiteral("completed") ||
            r.value(QStringLiteral("state")).toString() == QStringLiteral("cached"))
            sawCompletedRun = true;
    }
    REQUIRE(sawCompletedRun);
    REQUIRE_FALSE(scratchHasOwnedDirs(opts.workspaceDir));
}

namespace {

// Replaces the letters of every message, as a translation would, and keeps the %N markers.
class OpaqueTranslator : public QTranslator {
public:
    QString translate(const char *, const char *source, const char *, int) const override
    {
        QString text = QString::fromUtf8(source);
        for (QChar &c : text) {
            if (c.isLetter())
                c = QLatin1Char('x');
        }
        return text;
    }
    [[nodiscard]] bool isEmpty() const override { return false; }
};

struct TranslatedMessages {
    OpaqueTranslator translator;
    TranslatedMessages() { REQUIRE(QCoreApplication::installTranslator(&translator)); }
    ~TranslatedMessages() { QCoreApplication::removeTranslator(&translator); }
};

} // namespace

TEST_CASE("Ghidra states and stored records do not depend on the interface language", "[intelligence][ghidra][localization]")
{
    if (QStandardPaths::findExecutable("java").isEmpty())
        SKIP("Java runtime not available; Ghidra intelligence tests require java for installation validation");

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString imagePath = temp.filePath(QStringLiteral("uefi.fd"));
    writeAllFile(imagePath, makeUefiFixture(false));
    const TranslatedMessages translated;

    // A workspace without a store is empty, not broken.
    const QString workspace = temp.filePath(QStringLiteral("ws"));
    QString err = QStringLiteral("stale");
    REQUIRE(listIntelligenceInvestigations(workspace, &err).isEmpty());
    REQUIRE(err.isEmpty());
    REQUIRE(listIntelligenceGhidraRuns(workspace, QString(), QString(), &err).isEmpty());
    REQUIRE(err.isEmpty());

    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = workspace;
    const FirmwareAnalysisResult analysis = analyzeFirmwareIntelligence(imagePath, opts, CancellationToken{});
    REQUIRE(analysis.ok);
    QString moduleId;
    for (const UefiModuleRecord &m : UefiIntelligence::fromJson(analysis.snapshot.uefi).modules) {
        if (m.guid.compare(QStringLiteral("D1000000-1111-2222-3333-444444444444"), Qt::CaseInsensitive) == 0)
            moduleId = m.id;
    }
    REQUIRE_FALSE(moduleId.isEmpty());

    GhidraIntelligenceOptions gopts;
    gopts.workspaceDir = workspace;
    gopts.installDir = temp.filePath(QStringLiteral("does-not-exist"));
    REQUIRE(runGhidraIntelligenceModule(analysis.snapshot, imagePath, moduleId, gopts, CancellationToken{}).run.state == QStringLiteral("unavailable"));

    gopts.installDir = temp.filePath(QStringLiteral("slow-ghidra"));
    gopts.timeoutMs = 1000;
    REQUIRE(makeFakeGhidra(gopts.installDir, "#!/bin/sh\nsleep 30\nexit 0\n"));
    const GhidraIntelligenceResult slow = runGhidraIntelligenceModule(analysis.snapshot, imagePath, moduleId, gopts, CancellationToken{});
    REQUIRE(slow.timedOut);
    REQUIRE(slow.run.state == QStringLiteral("timed_out"));

    // A damaged record is reported, and the readable ones are still listed.
    const qsizetype stored = listIntelligenceGhidraRuns(workspace, QString(), QString(), &err).size();
    REQUIRE(err.isEmpty());
    REQUIRE(stored >= 2);
    const QString connection = QStringLiteral("damage-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connection);
        db.setDatabaseName(intelligenceStorePath(workspace));
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("UPDATE ghidra_runs SET result_json='{' WHERE rowid=(SELECT MIN(rowid) FROM ghidra_runs)")));
        db.close();
    }
    QSqlDatabase::removeDatabase(connection);
    REQUIRE(listIntelligenceGhidraRuns(workspace, QString(), QString(), &err).size() == stored - 1);
    REQUIRE_FALSE(err.isEmpty());
}

TEST_CASE("security rules include conservative UEFI signature-metadata observation", "[intelligence][uefi][security]")
{
    const QVector<FirmwareRuleInfo> rules = builtinIntelligenceSecurityRules();
    bool sawUefi = false, sawSemantic = false;
    for (const FirmwareRuleInfo &r : rules) {
        if (r.ruleId == QStringLiteral("FSI-UEFI-001")) {
            sawUefi = true;
            REQUIRE(r.category == QStringLiteral("unverifiable_artifacts"));
            REQUIRE(r.defaultSeverity == QStringLiteral("low"));
            REQUIRE(r.defaultConfidence == QStringLiteral("heuristic"));
            REQUIRE_FALSE(r.limitations.isEmpty());
        }
        if (r.ruleId.startsWith(QStringLiteral("FSI-SEM-")))
            sawSemantic = true;
    }
    REQUIRE(sawUefi);
    Q_UNUSED(sawSemantic);
    const QString fixtureDir = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR);
    const QByteArray cert = readAllFixture(QStringLiteral("crypto/leaf.pem"));
    REQUIRE_FALSE(cert.isEmpty());
    REQUIRE_FALSE(readAllFixture(QStringLiteral("crypto/root.pem")).isEmpty());
    REQUIRE(fixtureDir.size() > 0);
}
