#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "analysis/Analysis.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "knowledge/Knowledge.h"
#include "projects/ProjectStore.h"

#include "Fixtures.h"

#include <QByteArray>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QTemporaryDir>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray simpleFirmware()
{
    const QByteArray drv = makeFfsFile("A1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                       makeUiSection("Knowledge Driver") + makeSection(0x19, QByteArray("KNOWLEDGE-SEARCH-TOKEN")) + makeSection(0x10, makePe64()));
    const QByteArray peim = makeFfsFile("B2000000-1111-2222-3333-444444444444", 0x06, 0x00, QByteArray("PEIM PAYLOAD"));
    return makeFirmwareVolume({drv, peim});
}

} // namespace

TEST_CASE("project schema migrations store and search bounded knowledge entities", "[projects][knowledge]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString projectPath = temp.filePath(QStringLiteral("knowledge.fsproj"));
    const QString shaA = QString(64, QLatin1Char('a'));
    const QString shaB = QString(64, QLatin1Char('b'));

    // Direct v2 database migrates to v3 and gains knowledge tables.
    const QString v2Path = temp.filePath(QStringLiteral("v2.fsproj"));
    {
        ProjectStore old;
        QString err;
        REQUIRE(old.createDatabase(v2Path, 2, &err));
        REQUIRE(old.schemaVersion() == 2);
    }

    ProjectStore store;
    QString err;
    REQUIRE(store.createNew(projectPath, &err));
    REQUIRE(store.schemaVersion() == ProjectStore::kSchemaVersion);
    REQUIRE(store.schemaVersion() >= 3);
    qint64 imageId = 0;
    REQUIRE(store.addImage(temp.filePath(QStringLiteral("image.bin")), shaA, 4096, 1, QStringLiteral("Image A"), &err, &imageId));

    QVector<ProjectKnowledgeEntity> entities;
    {
        ProjectKnowledgeEntity e;
        e.imageSha = shaA;
        e.kind = QStringLiteral("module");
        e.stableKey = QStringLiteral("node-1");
        e.name = QStringLiteral("100%_done driver");
        e.searchText = QStringLiteral("module 100%_done driver offset 0x1000 DriverEntry");
        e.payloadJson = QStringLiteral("{\"navTarget\":\"node:node-1\",\"physicalOffset\":\"0x1000\"}");
        entities.push_back(e);
    }
    {
        ProjectKnowledgeEntity e;
        e.imageSha = shaA;
        e.kind = QStringLiteral("function");
        e.stableKey = QStringLiteral("fn-1");
        e.name = QStringLiteral("DriverEntry");
        e.searchText = QStringLiteral("function DriverEntry 0x180001000 decompiled");
        e.payloadJson = QStringLiteral("{\"navTarget\":\"offset:512:16\"}");
        entities.push_back(e);
    }
    {
        ProjectKnowledgeEntity e;
        e.imageSha = shaB;
        e.kind = QStringLiteral("module");
        e.stableKey = QStringLiteral("node-1");
        e.name = QStringLiteral("Other image module");
        e.searchText = QStringLiteral("other image alpha");
        e.payloadJson = QStringLiteral("{\"navTarget\":\"node:other\"}");
        entities.push_back(e);
    }
    REQUIRE(store.upsertKnowledgeEntities(entities, &err));

    ProjectKnowledgeQuery all;
    all.imageSha = shaA;
    const ProjectKnowledgePage page = store.searchKnowledge(all, &err);
    REQUIRE(err.isEmpty());
    REQUIRE(page.total == 2);
    REQUIRE(page.items.size() == 2);
    REQUIRE_FALSE(page.hasMore);
    REQUIRE(page.items[0].kind == QStringLiteral("function")); // ORDER BY kind, name, id

    ProjectKnowledgeQuery text;
    text.imageSha = shaA;
    text.text = QStringLiteral("decompiled");
    const ProjectKnowledgePage fnPage = store.searchKnowledge(text, &err);
    REQUIRE(fnPage.total == 1);
    REQUIRE(fnPage.items.front().kind == QStringLiteral("function"));
    REQUIRE(fnPage.items.front().stableKey == QStringLiteral("fn-1"));

    // LIKE metacharacters are escaped and match literally.
    ProjectKnowledgeQuery percent;
    percent.text = QStringLiteral("%");
    const ProjectKnowledgePage percentPage = store.searchKnowledge(percent, &err);
    REQUIRE(percentPage.total == 1);
    REQUIRE(percentPage.items.front().name.contains(QStringLiteral("100%_done")));

    ProjectKnowledgeQuery pagination;
    pagination.imageSha = shaA;
    pagination.limit = 1;
    pagination.offset = 1;
    const ProjectKnowledgePage second = store.searchKnowledge(pagination, &err);
    REQUIRE(second.total == 2);
    REQUIRE(second.items.size() == 1);
    REQUIRE(second.hasMore == false);
    REQUIRE(second.offset == 1);

    ProjectKnowledgeQuery kindOnly;
    kindOnly.kind = QStringLiteral("module");
    REQUIRE(store.searchKnowledge(kindOnly, &err).total == 2);
    REQUIRE(store.knowledgeCounts(shaA, &err).value(QStringLiteral("function")) == 1);
    REQUIRE(store.knowledgeCounts(shaA, &err).value(QStringLiteral("module")) == 1);
    REQUIRE(store.knowledgeCounts(QString(), &err).value(QStringLiteral("module")) == 2);

    // Invalid batch rejects atomically: the first valid row must not be committed.
    const int before = store.searchKnowledge(all, &err).total;
    QVector<ProjectKnowledgeEntity> badBatch;
    ProjectKnowledgeEntity good;
    good.imageSha = shaA;
    good.kind = QStringLiteral("symbol");
    good.stableKey = QStringLiteral("good-symbol");
    good.name = QStringLiteral("Good");
    badBatch.push_back(good);
    ProjectKnowledgeEntity bad;
    bad.imageSha = QStringLiteral("not-a-sha");
    bad.kind = QStringLiteral("symbol");
    bad.stableKey = QStringLiteral("bad");
    bad.name = QStringLiteral("Bad");
    badBatch.push_back(bad);
    REQUIRE_FALSE(store.upsertKnowledgeEntities(badBatch, &err));
    REQUIRE(err.contains(QStringLiteral("Knowledge entity"), Qt::CaseInsensitive));
    REQUIRE(store.searchKnowledge(all, &err).total == before);

    // Update existing entity via conflict on (image, kind, stable_key).
    good.name = QStringLiteral("Updated driver name");
    good.searchText = QStringLiteral("updated search token");
    good.payloadJson = QStringLiteral("{\"navTarget\":\"node:node-1\",\"updated\":true}");
    REQUIRE(store.upsertKnowledgeEntities({good}, &err));
    ProjectKnowledgeQuery updated;
    updated.text = QStringLiteral("updated search token");
    const ProjectKnowledgePage updatedPage = store.searchKnowledge(updated, &err);
    REQUIRE(updatedPage.total == 1);
    REQUIRE(updatedPage.items.front().name == QStringLiteral("Updated driver name"));

    // Analysis history is bounded and persistent.
    REQUIRE(store.addAnalysisHistory(shaA, QStringLiteral("strings"), QStringLiteral("done"),
                                     QStringLiteral("{\"count\":3}"), QStringLiteral("bounded extractor"), &err));
    REQUIRE_FALSE(store.addAnalysisHistory(shaA, QStringLiteral("bad"), QStringLiteral("done"),
                                           QStringLiteral("not-json"), QString(), &err));
    const auto history = store.analysisHistory(shaA, 10, &err);
    REQUIRE(history.size() == 1);
    REQUIRE(history.front().analysisKind == QStringLiteral("strings"));
    REQUIRE(history.front().detailsJson.contains(QStringLiteral("count")));

    REQUIRE(store.clearKnowledge(shaA, &err));
    REQUIRE(store.searchKnowledge(all, &err).total == 0);
    REQUIRE_FALSE(store.clearKnowledge(QString(), &err));

    // Reopen migrated v2 project and write knowledge entities.
    ProjectStore migrated;
    REQUIRE(migrated.open(v2Path, &err));
    REQUIRE(migrated.schemaVersion() == ProjectStore::kSchemaVersion);
    REQUIRE(migrated.upsertKnowledgeEntities(entities, &err));
    REQUIRE(migrated.searchKnowledge(all, &err).total == 2);
    migrated.close();
}

TEST_CASE("knowledge builder creates bounded navigable entities without binary payloads", "[knowledge][builder]")
{
    const QByteArray bytes = simpleFirmware();
    auto source = std::make_shared<VectorByteSource>(bytes, "knowledge-fw");
    auto image = parseFirmware(source);
    const QString sha = QString(64, QLatin1Char('d'));

    StringScanResult strings = extractStrings(*source);
    std::vector<ExecutableInfo> exes;
    for (const auto &fv : image->root->children) {
        for (const auto &child : fv->children) {
            for (const auto &sec : child->children) {
                if (sec->sectionType == 0x10) {
                    const Bytes payload = sec->source->read(sec->payloadOffset(), sec->payloadSize());
                    const ExecutableInfo info = inspectExecutable(payload);
                    if (info.valid)
                        exes.push_back(info);
                }
            }
        }
    }
    REQUIRE_FALSE(exes.empty());
    std::vector<Finding> findings;
    Finding f;
    f.id = QStringLiteral("F-0001");
    f.category = QStringLiteral("test");
    f.severity = QStringLiteral("low");
    f.confidence = QStringLiteral("heuristic");
    f.title = QStringLiteral("Knowledge finding");
    f.description = QStringLiteral("Synthetic finding description");
    f.evidence = QStringLiteral("Observed marker");
    f.source = QStringLiteral("test");
    f.offset = 0x40;
    f.length = 16;
    findings.push_back(f);

    GhidraAnalysisResult ghidra;
    ghidra.ok = true;
    ghidra.payloadSha256 = QString(64, QLatin1Char('e'));
    ghidra.imageSha256 = sha;
    ghidra.provenance = QStringLiteral("test provenance");
    ghidra.backend = QStringLiteral("ghidra-headless");
    ghidra.ghidraVersion = QStringLiteral("11.3.2-FAKE");
    GhidraFunction fn;
    fn.name = QStringLiteral("KnowledgeEntry");
    fn.entry = 0x180001000;
    fn.fileOffset = 0x200;
    fn.signature = QStringLiteral("int KnowledgeEntry(void)");
    fn.decompiled = QStringLiteral("int KnowledgeEntry(void) { return 1; }");
    fn.decompilationAvailable = true;
    fn.bodySize = 32;
    ghidra.functions.push_back(fn);
    GhidraSymbol sym;
    sym.name = QStringLiteral("KnowledgeSymbol");
    sym.address = 0x180001000;
    sym.fileOffset = 0x200;
    sym.type = QStringLiteral("Function");
    ghidra.symbols.push_back(sym);
    GhidraXRef xr;
    xr.from = 0x180001010;
    xr.to = 0x180001000;
    xr.fromOffset = 0x210;
    xr.toOffset = 0x200;
    xr.type = QStringLiteral("UNCONDITIONAL_CALL");
    ghidra.functions.front().xrefs.push_back(xr);

    KnowledgeBuildInput input;
    input.imageSha = sha;
    input.imageLabel = QStringLiteral("Synthetic Knowledge Image");
    input.image = image.get();
    input.executables = &exes;
    input.findings = &findings;
    input.strings = &strings;
    std::vector<GhidraAnalysisResult> analyses;
    analyses.push_back(ghidra);
    input.ghidraAnalyses = &analyses;

    const KnowledgeBuildResult built = buildKnowledgeEntities(input, 6000);
    INFO(built.error.toStdString());
    REQUIRE(built.ok);
    REQUIRE_FALSE(built.truncated);
    REQUIRE(built.nodeEntities >= 3);
    REQUIRE(built.stringEntities > 0);
    REQUIRE(built.findingEntities == 1);
    REQUIRE(built.analysisEntities >= 3);

    QSet<QString> kinds;
    bool artifactNav = false;
    bool nodeNav = false;
    bool functionNav = false;
    bool stringNav = false;
    bool findingNav = false;
    bool roleFound = false;
    int functionCount = 0;
    for (const ProjectKnowledgeEntity &e : built.entities) {
        kinds.insert(e.kind);
        REQUIRE(e.imageSha == sha);
        REQUIRE(e.stableKey.size() <= 512);
        REQUIRE(e.payloadJson.size() <= 16 * 1024);
        REQUIRE_FALSE(e.payloadJson.contains(QStringLiteral("KNOWLEDGE-SEARCH-TOKEN\n")));
        const QJsonObject p = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
        const QString nav = p.value(QStringLiteral("navTarget")).toString();
        if (e.kind == QStringLiteral("artifact") && nav == QStringLiteral("image:summary"))
            artifactNav = true;
        if (e.kind == QStringLiteral("module") && nav.startsWith(QStringLiteral("node:"))) {
            nodeNav = true;
            if (p.value(QStringLiteral("moduleRole")).toString() == QStringLiteral("dxe"))
                roleFound = true;
        }
        if (e.kind == QStringLiteral("function")) {
            ++functionCount;
            REQUIRE(p.value(QStringLiteral("interpretationNote")).toString().contains(QStringLiteral("interpretation")));
            functionNav = nav.startsWith(QStringLiteral("ghidra:function:"));
        }
        if (e.kind == QStringLiteral("string") && nav.startsWith(QStringLiteral("offset:")))
            stringNav = true;
        if (e.kind == QStringLiteral("finding") && nav == QStringLiteral("finding:F-0001"))
            findingNav = true;
    }
    REQUIRE(kinds.contains(QStringLiteral("artifact")));
    REQUIRE(kinds.contains(QStringLiteral("volume")));
    REQUIRE(kinds.contains(QStringLiteral("module")));
    REQUIRE(kinds.contains(QStringLiteral("section")));
    REQUIRE(kinds.contains(QStringLiteral("string")));
    REQUIRE(kinds.contains(QStringLiteral("finding")));
    REQUIRE(kinds.contains(QStringLiteral("architecture")));
    REQUIRE(kinds.contains(QStringLiteral("function")));
    REQUIRE(kinds.contains(QStringLiteral("symbol")));
    REQUIRE(kinds.contains(QStringLiteral("xref")));
    REQUIRE(artifactNav);
    REQUIRE(nodeNav);
    REQUIRE(functionNav);
    REQUIRE(stringNav);
    REQUIRE(findingNav);
    REQUIRE(roleFound);
    REQUIRE(functionCount == 1);

    // Bounded cap marks truncation rather than exceeding the requested entity count.
    KnowledgeBuildInput cappedInput = input;
    const KnowledgeBuildResult capped = buildKnowledgeEntities(cappedInput, 4);
    REQUIRE(capped.ok);
    REQUIRE(capped.entities.size() <= 4);
    REQUIRE(capped.truncated);

    // Store and search through a real project database.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    ProjectStore store;
    QString err;
    REQUIRE(store.createNew(temp.filePath(QStringLiteral("built.fsproj")), &err));
    REQUIRE(store.addImage(temp.filePath(QStringLiteral("image.bin")), sha, bytes.size(), 1, QStringLiteral("Built image"), &err));
    REQUIRE(storeKnowledgeEntities(store, built.entities, &err));
    REQUIRE(projectSupportsKnowledge(store));
    ProjectKnowledgeQuery q;
    q.imageSha = sha;
    q.text = QStringLiteral("KnowledgeEntry");
    q.kind = QStringLiteral("function");
    const ProjectKnowledgePage page = store.searchKnowledge(q, &err);
    REQUIRE(page.total == 1);
    REQUIRE(page.items.front().name == QStringLiteral("KnowledgeEntry"));
    REQUIRE(page.items.front().payloadJson.contains(QStringLiteral("ghidra-headless")));
    REQUIRE(store.addAnalysisHistory(sha, QStringLiteral("ghidra"), QStringLiteral("done"),
                                     QStringLiteral("{\"functions\":1}"), QStringLiteral("Ghidra headless import"), &err));
    REQUIRE(store.analysisHistory(sha, 10, &err).size() == 1);
}
