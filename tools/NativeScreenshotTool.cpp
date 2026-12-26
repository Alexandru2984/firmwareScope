// Native QML screenshot harness for qualification. Renders the real application QML offscreen
// using only synthetic/demo data and captures QQuickWindow::grabWindow() images. Never uses
// vendor firmware, network access, physical displays or privileged operations.

#include "app/AppController.h"
#include "app/Models.h"
#include "app/OfflineNetwork.h"
#include "app/HexView.h"
#include "app/SourceEditor.h"
#include "app/VisualItems.h"
#include "core/Version.h"
#include "fixtures/Fixtures.h"

#include <QApplication>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickWindow>
#include <QSet>
#include <QStringList>
#include <QTemporaryDir>
#include <QThread>
#include <QUrl>

#include <cstdio>
#include <memory>

using namespace fs;

namespace {
QStringList gQmlWarnings;
void messageHandler(QtMsgType type, const QMessageLogContext &, const QString &msg)
{
    if (msg.contains(QStringLiteral("qrc:/qml")) || msg.contains(QStringLiteral("TypeError")) || msg.contains(QStringLiteral("ReferenceError")) ||
        msg.contains(QStringLiteral("Unable to assign")) || msg.contains(QStringLiteral("Cannot assign")) || msg.contains(QStringLiteral("is not a type")) ||
        msg.contains(QStringLiteral("Polish loop")))
        gQmlWarnings.append(QStringLiteral("[%1] %2").arg(int(type)).arg(msg));
}

void pump(int ms = 120)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(2);
    }
}

bool waitFor(const std::function<bool()> &pred, int timeoutMs)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < timeoutMs) {
        if (pred())
            return true;
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(5);
    }
    return pred();
}

QByteArray syntheticAcpiFirmware()
{
    using namespace fs::test;
    QByteArray aml;
    const unsigned char amlBytes[] = {0x10, 0x1A, 0x5F, 'S', 'B', '_', 0x14, 0x09, '_', 'S', 'T', 'A', 0x00, 0x00,
                                      0x5B, 0x82, 0x05, 'D', 'E', 'V', '0', 0x00};
    aml.append(reinterpret_cast<const char *>(amlBytes), sizeof(amlBytes));
    const QByteArray dsdt = makeAcpiTable("DSDT", 2, aml, true, "FSTEST", "DSDT0001");
    const QByteArray payload = makeUiSection(QStringLiteral("Synthetic ACPI Demo Module")) + makeAcpiTable("FACP", 5, QByteArray(), true, "FSTEST", "FACP0001") +
                               makeMadt() + dsdt + makeSection(0x19, QByteArray("Synthetic ACPI qualification metadata"));
    const QByteArray file = makeFfsFile("A1000000-1111-2222-3333-444444444444", 0x07, 0x00, payload);
    return makeFirmwareVolume({file}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", true, 0x1000, nullptr, 0x180);
}

QByteArray syntheticPeFirmware(const QString &moduleName = QStringLiteral("Synthetic PE Demo Module"))
{
    using namespace fs::test;
    const QByteArray payload = makeUiSection(moduleName) + makeSection(0x10, makePe64()) +
                               makeSection(0x19, QByteArray("Synthetic executable metadata for Ghidra workspace screenshot"));
    const QByteArray file = makeFfsFile("B2000000-1111-2222-3333-444444444444", 0x07, 0x00, payload);
    return makeFirmwareVolume({file}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", true, 0x1000, nullptr, 0x180);
}

QString makeFakeGhidra(const QString &root)
{
    QDir().mkpath(root + QStringLiteral("/Ghidra"));
    QDir().mkpath(root + QStringLiteral("/support"));
    fs::test::writeFile(root + QStringLiteral("/Ghidra/application.properties"), QByteArray("application.version=10.4.2-FAKE\n"));
    const QByteArray exportJson = R"JSON({
  "schema": "firmwarescope.ghidra.export.v1",
  "generator": "FirmwareScopeExport.java",
  "program": {"name": "demo.efi", "language": "x86:LE:64:default", "compiler": "windows", "executableFormat": "PE32+", "imageBase": "0x180000000", "entryPoint": "0x180001000"},
  "sections": [{"name": ".text", "start": "0x180001000", "end": "0x180001fff", "initialized": true, "readable": true, "writable": false, "executable": true}],
  "functions": [
    {"name": "SyntheticDemoEntry", "entry": "0x180001000", "signature": "int SyntheticDemoEntry(void)", "callingConvention": "",
     "decompiled": "int SyntheticDemoEntry(void)\n{\n  return 0;\n}\n", "parameters": [],
     "instructions": [{"address": "0x180001000", "mnemonic": "RET", "operands": "", "bytes": "c3"}],
     "basicBlocks": [], "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false}
  ],
  "symbols": [{"name": "SyntheticDemoEntry", "address": "0x180001000", "type": "Function", "namespace": "Global"}],
  "dataTypes": [], "warnings": [], "errors": []
})JSON";
    const QByteArray script = QByteArrayLiteral("#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"FirmwareScopeExport.java\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nif [ -z \"$out\" ]; then exit 9; fi\ncat > \"$out\" <<'FSEXPORT_JSON'\n") + exportJson + QByteArrayLiteral("\nFSEXPORT_JSON\nexit 0\n");
    const QString scriptPath = root + QStringLiteral("/support/analyzeHeadless");
    fs::test::writeFile(scriptPath, script);
    QFile::setPermissions(scriptPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup |
                                          QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther);
    return root;
}

} // namespace

int main(int argc, char **argv)
{
    QString outputDir;
    QStringList viewportArgs;
    QStringList viewArgs;
    QStringList compareImages; // optional old and new image for the comparison views
    double scale = 1.0;
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QStringLiteral("--output") && i + 1 < argc)
            outputDir = QString::fromLocal8Bit(argv[++i]);
        else if (a == QStringLiteral("--viewports") && i + 1 < argc)
            viewportArgs = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char(','), Qt::SkipEmptyParts);
        else if (a == QStringLiteral("--views") && i + 1 < argc)
            viewArgs = QString::fromLocal8Bit(argv[++i]).split(QLatin1Char(','), Qt::SkipEmptyParts);
        else if (a == QStringLiteral("--compare") && i + 2 < argc)
            compareImages = {QString::fromLocal8Bit(argv[i + 1]), QString::fromLocal8Bit(argv[i + 2])}, i += 2;
        else if (a == QStringLiteral("--scale") && i + 1 < argc)
            scale = QString::fromLocal8Bit(argv[++i]).toDouble();
    }
    if (outputDir.isEmpty())
        outputDir = QStringLiteral("/tmp/opencode/screenshots-rc3");
    if (viewportArgs.isEmpty())
        viewportArgs = {QStringLiteral("1920x1080")};
    const QStringList allViews = {QStringLiteral("overview"), QStringLiteral("explorer"), QStringLiteral("hex"), QStringLiteral("acpi"),
                                  QStringLiteral("compare"), QStringLiteral("embedded"), QStringLiteral("ghidra"), QStringLiteral("research"),
                                  QStringLiteral("knowledge"), QStringLiteral("security"), QStringLiteral("laboratory"),
                                  QStringLiteral("investigation"), QStringLiteral("reports"), QStringLiteral("settings"),
                                  QStringLiteral("binary"), QStringLiteral("binary-functions"), QStringLiteral("binary-evolution"), QStringLiteral("binary-dependencies"),
                                  QStringLiteral("development"), QStringLiteral("development-source"), QStringLiteral("development-packages"),
                                  QStringLiteral("development-modules"), QStringLiteral("development-build"),
                                  QStringLiteral("architecture"), QStringLiteral("matrix"), QStringLiteral("matrix-validation"), QStringLiteral("matrix-compare"),
                                  QStringLiteral("intelligence"), QStringLiteral("intelligence-uefi"), QStringLiteral("intelligence-ghidra"),
                                  QStringLiteral("intelligence-forensics"), QStringLiteral("intelligence-graph")};
    if (viewArgs.isEmpty() || viewArgs.contains(QStringLiteral("all")))
        viewArgs = allViews;
    if (scale > 0.0 && !qEnvironmentVariableIsSet("QT_SCALE_FACTOR")) {
        qputenv("QT_SCALE_FACTOR", QString::number(scale, 'f', 2).toUtf8());
    }
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("FirmwareScopeQualification"));
    QCoreApplication::setApplicationName(QStringLiteral("FirmwareScopeScreenshots"));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(kAppVersion));
    qInstallMessageHandler(messageHandler);

    qmlRegisterUncreatableType<AppController>("FirmwareScope", 1, 0, "AppController", QStringLiteral("C++"));
    qmlRegisterUncreatableType<ImageDocument>("FirmwareScope", 1, 0, "ImageDocument", QStringLiteral("C++"));
    qmlRegisterUncreatableType<FirmwareTreeModel>("FirmwareScope", 1, 0, "FirmwareTreeModel", QStringLiteral("C++"));
    qmlRegisterUncreatableType<RecordListModel>("FirmwareScope", 1, 0, "RecordListModel", QStringLiteral("C++"));
    qmlRegisterUncreatableType<SearchFilterProxy>("FirmwareScope", 1, 0, "SearchFilterProxy", QStringLiteral("C++"));
    qmlRegisterType<HexView>("FirmwareScope", 1, 0, "HexView");
    qmlRegisterType<EntropyChart>("FirmwareScope", 1, 0, "EntropyChart");
    qmlRegisterType<DependencyGraphView>("FirmwareScope", 1, 0, "DependencyGraphView");
    qmlRegisterType<RelationshipGraphView>("FirmwareScope", 1, 0, "RelationshipGraphView");
    qmlRegisterType<SourceCodeHighlighter>("FirmwareScope", 1, 0, "SourceCodeHighlighter");

    AppController controller;
    OfflineNetworkAccessManagerFactory offlineNetwork;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&offlineNetwork);
    engine.rootContext()->setContextProperty(QStringLiteral("app"), &controller);
    engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        std::fprintf(stderr, "Cannot load QML engine.\n");
        return 2;
    }
    QQuickWindow *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
    if (!window) {
        std::fprintf(stderr, "Root QML object is not a window.\n");
        return 2;
    }
    QDir().mkpath(outputDir);
    QTemporaryDir scratch(QStringLiteral("/tmp/opencode/fs-shots-XXXXXX"));
    if (!scratch.isValid()) {
        std::fprintf(stderr, "Cannot create scratch workspace.\n");
        return 2;
    }
    const QString demoPath = scratch.filePath(QStringLiteral("synthetic-demo"));
    const QVariantMap demo = controller.onboardingCreateDemoAtPath(demoPath);
    if (!demo.value(QStringLiteral("opened")).toBool()) {
        std::fprintf(stderr, "Cannot open synthetic demo workspace: %s\n", qPrintable(demo.value(QStringLiteral("message")).toString()));
        return 2;
    }
    waitFor([&]() { return controller.activeDocument() != nullptr; }, 8000);
    pump(200);

    const QString acpiPath = scratch.filePath(QStringLiteral("synthetic-acpi.fv"));
    fs::test::writeFile(acpiPath, syntheticAcpiFirmware());
    const QString embeddedPath = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR "/embedded/fixture.sqfs");

    // Add a second synthetic image for ACPI and comparison screenshots.
    const int imagesBefore = controller.imageCount();
    controller.openImagePath(acpiPath);
    waitFor([&]() { return controller.imageCount() > imagesBefore && controller.activeDocument() != nullptr; }, 8000);
    const int acpiIndex = controller.activeImageIndex();
    controller.selectAcpiRow(0);
    pump(150);
    // Run structural and raw comparisons between the demo image and synthetic ACPI image.
    int compareOld = 0;
    int compareNew = acpiIndex;
    if (compareImages.size() == 2) {
        for (int *index : {&compareOld, &compareNew}) {
            const int before = controller.imageCount();
            controller.openImagePath(compareImages.takeFirst());
            waitFor([&]() { return controller.imageCount() > before; }, 10000);
            *index = controller.activeImageIndex();
        }
    }
    if (controller.imageCount() >= 2) {
        controller.setCompareAIndex(compareOld);
        controller.setCompareBIndex(compareNew);
        controller.runRawCompare();
        waitFor([&]() { return controller.rawCompareState() != QStringLiteral("running"); }, 10000);
        controller.runStructuralCompare();
        waitFor([&]() { return controller.structCompareState() != QStringLiteral("running"); }, 10000);
    }

    // Open embedded fixture for the Embedded screenshot.
    const int embBefore = controller.imageCount();
    controller.openImagePath(embeddedPath);
    waitFor([&]() { return controller.imageCount() > embBefore; }, 8000);
    const int embeddedIndex = controller.activeImageIndex();

    // Open a synthetic PE firmware for the populated Ghidra analysis workspace screenshot.
    const QString pePath = scratch.filePath(QStringLiteral("synthetic-pe.fv"));
    fs::test::writeFile(pePath, syntheticPeFirmware());
    const int peBefore = controller.imageCount();
    controller.openImagePath(pePath);
    waitFor([&]() { return controller.imageCount() > peBefore && controller.activeDocument() != nullptr; }, 8000);
    const int ghidraIndex = controller.activeImageIndex();
    pump(120);
    bool ghidraRan = false;
    const QString fakeGhidra = makeFakeGhidra(scratch.filePath(QStringLiteral("fake-ghidra")));
    controller.setGhidraInstallDir(fakeGhidra);
    controller.selectAllGhidraBatchModules(true);
    if (controller.property("ghidraBatchInfo").toMap().value(QStringLiteral("selectionCount")).toInt() >= 1) {
        controller.runGhidraBatchOnSelection();
        ghidraRan = waitFor([&]() {
            const QString state = controller.property("ghidraBatchInfo").toMap().value(QStringLiteral("state")).toString();
            return state == QStringLiteral("done");
        },
                            15000);
        pump(150);
    }
    controller.labSetWorkspace(scratch.filePath(QStringLiteral("lab-workspace")));
    pump(150);

    // 1.2.0 native Binary Research workspace: build a tiny synthetic research corpus so all
    // four workspace views render populated, real QML model data without vendor firmware.
    const QString corpusDir = scratch.filePath(QStringLiteral("screenshot-corpus"));
    const QString peBPath = scratch.filePath(QStringLiteral("synthetic-pe-b.fv"));
    fs::test::writeFile(peBPath, syntheticPeFirmware(QStringLiteral("Synthetic PE GUI Revision B Module")));
    bool binaryPopulated = false;
    bool developmentPopulated = false;
    {
        const QString devWs = scratch.filePath(QStringLiteral("screenshot-dev-project"));
        controller.devInitialize();
        controller.devCreateProject(devWs, QStringLiteral("minimal_console"), QStringLiteral("screenshot-project"),
                                    QStringLiteral("Original Screenshot Development Project"), QStringLiteral("X64"));
        const bool devOpened = waitFor([&]() {
            return controller.devWorkspace() == QDir(devWs).absolutePath() &&
                   controller.devInspection().value(QStringLiteral("ok")).toBool() &&
                   controller.devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                                       20000);
        if (devOpened) {
            controller.devOpenSourceFile(QStringLiteral("Application/MinimalConsole/MinimalConsole.c"));
            controller.devPreviewProject(QStringLiteral("minimal_console"), QStringLiteral("screenshot-project"),
                                         QStringLiteral("Original Screenshot Development Project"), QStringLiteral("X64"));
            developmentPopulated = controller.devSourceText().size() > 0 && !controller.devInspection().isEmpty();
        }
        pump(150);
    }
    if (controller.researchCreateCorpusAtPath(corpusDir)) {
        auto waitResearchIdle = [&](int timeoutMs) {
            return waitFor([&]() { return controller.researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, timeoutMs);
        };
        controller.researchAddFirmwareToPath(pePath, QStringLiteral("SyntheticVendor"), QStringLiteral("GuiDemo"), QStringLiteral("PE-A"),
                                             QStringLiteral("1.0"), QStringLiteral("2026-01-01"), QStringLiteral("synthetic screenshot fixture A"));
        waitResearchIdle(20000);
        controller.researchAddFirmwareToPath(peBPath, QStringLiteral("SyntheticVendor"), QStringLiteral("GuiDemo"), QStringLiteral("PE-B"),
                                             QStringLiteral("2.0"), QStringLiteral("2026-02-01"), QStringLiteral("synthetic screenshot fixture B"));
        waitResearchIdle(20000);
        controller.researchRunQuery(QStringLiteral("artifacts"), QString(), QStringLiteral("executable"), QString(), false);
        waitResearchIdle(20000);
        QString execSha;
        for (const QVariant &v : controller.researchQueryRows()) {
            const QVariantMap row = v.toMap();
            if (row.value(QStringLiteral("kind")).toString() == QStringLiteral("artifact") &&
                row.value(QStringLiteral("sha256")).toString().size() == 64) {
                execSha = row.value(QStringLiteral("sha256")).toString();
                break;
            }
        }
        const QStringList firmwareShas = [&]() {
            QStringList out;
            for (const QVariant &v : controller.researchFirmwares())
                out.append(v.toMap().value(QStringLiteral("sha256")).toString());
            return out;
        }();
        if (execSha.size() == 64) {
            controller.researchRunBinaryExact(execSha);
            waitResearchIdle(30000);
            controller.researchRunBinarySearch(execSha);
            waitResearchIdle(30000);
        }
        const QString elfFixture = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR "/embedded/elf-sample.bin");
        controller.researchRunFunctionCompare(elfFixture, elfFixture);
        waitResearchIdle(30000);
        controller.researchRunLineage();
        waitResearchIdle(30000);
        if (firmwareShas.size() >= 2) {
            controller.researchRunSbomDiff(firmwareShas.at(0), firmwareShas.at(1));
            waitResearchIdle(30000);
        }
        if (!firmwareShas.isEmpty()) {
            controller.researchRunDependencyResearch(firmwareShas.at(0));
            waitResearchIdle(30000);
        }
        binaryPopulated = !controller.researchFirmwares().isEmpty();
        pump(150);
    }

    QJsonArray captures;
    QStringList allWarnings;
    int failed = 0;
    bool intelPopulated = false;
    for (const QString &viewport : viewportArgs) {
        const QStringList wh = viewport.toLower().split(QLatin1Char('x'));
        if (wh.size() != 2)
            continue;
        int w = wh[0].toInt();
        int h = wh[1].toInt();
        if (w < 1024 || h < 680) {
            w = std::max(w, 1024);
            h = std::max(h, 680);
        }
        window->resize(w, h);
        pump(160);
        for (const QString &view : viewArgs) {
            QString page = view;
            if (view == QStringLiteral("overview"))
                page = QStringLiteral("overview");
            else if (view == QStringLiteral("explorer"))
                page = QStringLiteral("explorer");
            else if (view == QStringLiteral("hex"))
                page = QStringLiteral("hex");
            else if (view == QStringLiteral("acpi"))
                page = QStringLiteral("acpi");
            else if (view == QStringLiteral("compare") || view.startsWith(QStringLiteral("compare-")))
                page = QStringLiteral("compare");
            else if (view == QStringLiteral("embedded"))
                page = QStringLiteral("embedded");
            else if (view == QStringLiteral("ghidra"))
                page = QStringLiteral("ghidra");
            else if (view == QStringLiteral("research"))
                page = QStringLiteral("research");
            else if (view == QStringLiteral("knowledge"))
                page = QStringLiteral("knowledge");
            else if (view == QStringLiteral("security"))
                page = QStringLiteral("security");
            else if (view == QStringLiteral("laboratory"))
                page = QStringLiteral("laboratory");
            else if (view == QStringLiteral("investigation"))
                page = QStringLiteral("investigation");
            else if (view == QStringLiteral("reports"))
                page = QStringLiteral("reports");
            else if (view == QStringLiteral("settings"))
                page = QStringLiteral("settings");
            else if (view == QStringLiteral("binary") || view == QStringLiteral("binary-functions") ||
                     view == QStringLiteral("binary-evolution") || view == QStringLiteral("binary-dependencies"))
                page = QStringLiteral("binary");
            else if (view.startsWith(QStringLiteral("development")))
                page = QStringLiteral("development");
            else if (view == QStringLiteral("architecture"))
                page = QStringLiteral("architecture");
            else if (view == QStringLiteral("intelligence") || view.startsWith(QStringLiteral("intelligence-")))
                page = QStringLiteral("intelligence");
            else if (view.startsWith(QStringLiteral("matrix")))
                page = QStringLiteral("matrix");
            int desiredImage = 0;
            if (view == QStringLiteral("acpi") || view == QStringLiteral("compare"))
                desiredImage = acpiIndex;
            else if (view == QStringLiteral("embedded"))
                desiredImage = embeddedIndex;
            else if (view == QStringLiteral("ghidra"))
                desiredImage = ghidraIndex;
            gQmlWarnings.clear();
            if (desiredImage >= 0 && desiredImage < controller.imageCount() && controller.activeImageIndex() != desiredImage)
                controller.setActiveImageIndex(desiredImage);
            if (view == QStringLiteral("explorer")) {
                controller.selectTreeNode(0);
                pump(60);
            }
            if (view == QStringLiteral("binary"))
                controller.setResearchBinaryTab(0);
            else if (view == QStringLiteral("binary-functions"))
                controller.setResearchBinaryTab(1);
            else if (view == QStringLiteral("binary-evolution"))
                controller.setResearchBinaryTab(2);
            else if (view == QStringLiteral("binary-dependencies"))
                controller.setResearchBinaryTab(3);
            controller.setCurrentPage(page);
            pump(180);
            if (view == QStringLiteral("compare-structure") || view == QStringLiteral("compare-raw")) {
                if (QObject *comparePage = window->findChild<QObject *>(QStringLiteral("comparePage")))
                    comparePage->setProperty("view", view.mid(8));
                pump(120);
            }
            if (view == QStringLiteral("intelligence")) {
                if (!intelPopulated) {
                    const QString intelWs = QDir(outputDir).filePath(QStringLiteral(".intel-screenshot-workspace"));
                    controller.setIntelWorkspace(intelWs);
                    controller.intelAnalyze(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR "/embedded/fixture.sqfs"));
                    waitFor([&]() {
                        return controller.intelInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                               !controller.intelSelected().isEmpty();
                    },
                            20000);
                    intelPopulated = true;
                }
                pump(160);
            } else if (view.startsWith(QStringLiteral("intelligence-"))) {
                const QString intelWs = QDir(outputDir).filePath(QStringLiteral(".intel-screenshot-workspace"));
                controller.setIntelWorkspace(intelWs);
                controller.intelAnalyze(pePath);
                waitFor([&]() {
                    return controller.intelInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                           !controller.intelSelected().value(QStringLiteral("uefi")).toMap().isEmpty();
                },
                        20000);
                QObject *intelTabs = window->findChild<QObject *>(QStringLiteral("intelTabBar"));
                QString moduleId;
                for (const QVariant &v : controller.intelSelected().value(QStringLiteral("uefi")).toMap().value(QStringLiteral("modules")).toList()) {
                    const QVariantMap m = v.toMap();
                    if (!m.value(QStringLiteral("id")).toString().isEmpty()) {
                        moduleId = m.value(QStringLiteral("id")).toString();
                        break;
                    }
                }
                if (view == QStringLiteral("intelligence-uefi")) {
                    if (intelTabs)
                        intelTabs->setProperty("currentIndex", 5);
                } else if (view == QStringLiteral("intelligence-ghidra")) {
                    if (!moduleId.isEmpty()) {
                        controller.intelRunGhidra(moduleId);
                        waitFor([&]() {
                            const QString st = controller.intelGhidraInfo().value(QStringLiteral("state")).toString();
                            return st == QStringLiteral("completed") || st == QStringLiteral("cached") ||
                                   st == QStringLiteral("failed") || st == QStringLiteral("unsupported") ||
                                   st == QStringLiteral("unavailable") || st == QStringLiteral("incompatible");
                        },
                                20000);
                    }
                    if (intelTabs)
                        intelTabs->setProperty("currentIndex", 6);
                } else if (view == QStringLiteral("intelligence-forensics")) {
                    if (controller.intelInvestigations().isEmpty()) {
                        controller.intelCreateInvestigation(QStringLiteral("Screenshot forensic investigation"),
                                                            QStringLiteral("Synthetic qualification investigation over immutable UEFI analysis evidence."));
                    } else {
                        controller.intelSelectInvestigation(controller.intelInvestigations().first().toMap().value(QStringLiteral("id")).toString());
                    }
                    if (controller.intelInvestigation().value(QStringLiteral("evidence")).toList().isEmpty())
                        controller.intelLinkSelectedEvidence();
                    if (controller.intelAnnotations().isEmpty())
                        controller.intelAddAnnotation(QStringLiteral("Analyst hypothesis: review declared DXE module provenance and signing metadata; tool output remains interpretation."),
                                                      QStringLiteral("hypothesis"), QStringLiteral("uefi_module"), moduleId, QString(), QStringLiteral("boot,uefi"),
                                                      QStringLiteral("2026-01-02T03:04:05Z"));
                    if (intelTabs)
                        intelTabs->setProperty("currentIndex", 7);
                } else if (view == QStringLiteral("intelligence-graph")) {
                    controller.intelBuildGraph(true, QString(), QStringLiteral("all"), true, 120);
                    waitFor([&]() { return controller.intelGraph().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 20000);
                    if (intelTabs)
                        intelTabs->setProperty("currentIndex", 8);
                }
                pump(180);
            }
            if (view == QStringLiteral("architecture")) {
                controller.devRefreshArchitecture({});
                waitFor([&]() { return controller.devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") && !controller.devArchitectureCapabilities().isEmpty(); }, 15000);
                pump(120);
            }
            if (view.startsWith(QStringLiteral("matrix"))) {
                controller.devRefreshArchitecture({});
                waitFor([&]() { return controller.devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 15000);
                QObject *mtabs = window->findChild<QObject *>(QStringLiteral("matrixTabBar"));
                if (mtabs) {
                    if (view == QStringLiteral("matrix-validation"))
                        mtabs->setProperty("currentIndex", 1);
                    else if (view == QStringLiteral("matrix-compare"))
                        mtabs->setProperty("currentIndex", 2);
                    else
                        mtabs->setProperty("currentIndex", 0);
                }
                pump(140);
            }
            if (view.startsWith(QStringLiteral("development"))) {
                QObject *devTabs = window->findChild<QObject *>(QStringLiteral("devTabBar"));
                if (devTabs) {
                    int tabIdx = 0;
                    if (view == QStringLiteral("development-source"))
                        tabIdx = 1;
                    else if (view == QStringLiteral("development-packages"))
                        tabIdx = 2;
                    else if (view == QStringLiteral("development-modules"))
                        tabIdx = 3;
                    else if (view == QStringLiteral("development-build"))
                        tabIdx = 4;
                    devTabs->setProperty("currentIndex", tabIdx);
                }
                pump(140);
            }
            if (view == QStringLiteral("ghidra") && ghidraRan) {
                controller.selectGhidraFunctionRow(0);
                pump(100);
            }
            window->requestUpdate();
            pump(120);
            const QImage image = window->grabWindow();
            if (image.isNull() || image.width() < 100 || image.height() < 100) {
                ++failed;
                std::fprintf(stderr, "Empty screenshot for %s %s\n", qPrintable(view), qPrintable(viewport));
                continue;
            }
            const QString scaleTag = QString::number(scale, 'f', 2).replace(QLatin1Char('.'), QLatin1Char('p'));
            const QString fileName = QStringLiteral("%1-%2x%3-s%4.png").arg(view).arg(w).arg(h).arg(scaleTag);
            const QString path = QDir(outputDir).filePath(fileName);
            if (!image.save(path, "PNG")) {
                ++failed;
                continue;
            }
            QJsonArray warnings;
            for (const QString &wn : gQmlWarnings) {
                warnings.append(wn);
                allWarnings.append(view + QStringLiteral("@") + viewport + QStringLiteral(": ") + wn);
            }
            captures.append(QJsonObject{{QStringLiteral("file"), fileName},
                                        {QStringLiteral("view"), view},
                                        {QStringLiteral("page"), page},
                                        {QStringLiteral("viewportLogical"), QJsonArray{w, h}},
                                        {QStringLiteral("pixelSize"), QJsonArray{image.width(), image.height()}},
                                        {QStringLiteral("scaleFactorRequested"), scale},
                                        {QStringLiteral("windowDevicePixelRatio"), window->devicePixelRatio()},
                                        {QStringLiteral("sha256"), QString()},
                                        {QStringLiteral("pngBytes"), QFileInfo(path).size()},
                                        {QStringLiteral("qmlWarnings"), warnings}});
            // Replace placeholder hash with actual file hash.
            QJsonObject entry = captures.last().toObject();
            QFile f(path);
            if (f.open(QIODevice::ReadOnly)) {
                const QByteArray bytes = f.readAll();
                entry.insert(QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex()));
                captures[captures.size() - 1] = entry;
            }
        }
    }
    QJsonObject report{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.screenshot-capture.v1")},
        {QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion)},
        {QStringLiteral("platform"), QStringLiteral("offscreen")},
        {QStringLiteral("captureMethod"), QStringLiteral("native QQuickWindow::grabWindow() offscreen software renderer")},
        {QStringLiteral("dataProvenance"), QStringLiteral("FirmwareScope synthetic demo workspace, committed synthetic embedded/ACPI fixtures and deterministic fake Ghidra export; no vendor firmware or real hardware data")},
        {QStringLiteral("ghidraSyntheticRunCompleted"), ghidraRan},
        {QStringLiteral("binaryResearchPopulated"), binaryPopulated},
        {QStringLiteral("developmentPopulated"), developmentPopulated},
        {QStringLiteral("architectureCapabilityCount"), controller.devArchitectureCapabilities().size()},
        {QStringLiteral("virtualPlatformCount"), controller.devVirtualPlatforms().size()},
        {QStringLiteral("images"), controller.imageCount()},
        {QStringLiteral("captures"), captures},
        {QStringLiteral("failedCaptures"), failed},
        {QStringLiteral("qmlWarnings"), QJsonArray::fromStringList(allWarnings)},
        {QStringLiteral("ok"), failed == 0 && allWarnings.isEmpty()},
    };
    QFile out(QDir(outputDir).filePath(QStringLiteral("capture-%1x.json").arg(scale, 0, 'f', 2)));
    if (out.open(QIODevice::WriteOnly | QIODevice::Truncate))
        out.write(QJsonDocument(report).toJson(QJsonDocument::Indented));
    std::fprintf(stderr, "Captured %lld screenshots, %d failed, ghidraRan=%d, qmlWarnings=%lld\n",
                 static_cast<long long>(captures.size()), failed, int(ghidraRan), static_cast<long long>(allWarnings.size()));
    return failed == 0 && allWarnings.isEmpty() ? 0 : 1;
}
