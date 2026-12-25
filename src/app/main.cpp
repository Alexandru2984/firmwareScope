#include "cli/Cli.h"
#include "core/Version.h"
#ifdef FIRMWARESCOPE_GUI_ENABLED
#include "app/AppController.h"
#include "app/SourceEditor.h"
#include "app/HexView.h"
#include "app/Models.h"
#include "app/OfflineNetwork.h"
#include "app/VisualItems.h"
#endif

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#ifdef FIRMWARESCOPE_GUI_ENABLED
#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickWindow>
#include <QTimer>
#include <QtQml>
#endif

int main(int argc, char **argv)
{
    QStringList raw;
    for (int i = 1; i < argc; ++i)
        raw << QString::fromLocal8Bit(argv[i]);

#ifndef FIRMWARESCOPE_GUI_ENABLED
    Q_UNUSED(raw);
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QString::fromLatin1(fs::kAppOrganization));
    QCoreApplication::setApplicationName(QString::fromLatin1(fs::kAppName));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(fs::kAppVersion));
    return fs::runCli(argc, argv);
#else
    const QStringList cliCommands = {
        QStringLiteral("inspect"),
        QStringLiteral("hash"),
        QStringLiteral("strings"),
        QStringLiteral("entropy"),
        QStringLiteral("validate"),
        QStringLiteral("compare"),
        QStringLiteral("report"),
        QStringLiteral("doctor"),
        QStringLiteral("corpus"),
        QStringLiteral("research"),
        QStringLiteral("similar"),
        QStringLiteral("function-compare"),
        QStringLiteral("lineage"),
        QStringLiteral("fs-diff"),
        QStringLiteral("sbom-diff"),
        QStringLiteral("source-match"),
        QStringLiteral("graph"),
        QStringLiteral("dossier"),
        QStringLiteral("dev"),
        QStringLiteral("intel"),
        QStringLiteral("lab"),
        QStringLiteral("interop"),
        QStringLiteral("observation"),
        QStringLiteral("platform"),
        QStringLiteral("impact"),
        QStringLiteral("case"),
        QStringLiteral("campaign"),
        QStringLiteral("evidence"),
        QStringLiteral("workspace"),
        QStringLiteral("search"),
        QStringLiteral("help"),
        QStringLiteral("version"),
    };
    bool guiMode = true;
    QStringList startFiles;
    if (!raw.isEmpty()) {
        const QString first = raw.front();
        if (cliCommands.contains(first) || first == QStringLiteral("--help") || first == QStringLiteral("-h") || first == QStringLiteral("--version"))
            guiMode = false;
        else if (first.startsWith(QLatin1Char('-')))
            guiMode = false;
        else if (QFileInfo(first).exists())
            startFiles = raw;
        else
            guiMode = false; // Unknown command: let the CLI report a usage error instead of silently opening the GUI.
    }

    if (!guiMode) {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName(QString::fromLatin1(fs::kAppOrganization));
        QCoreApplication::setApplicationName(QString::fromLatin1(fs::kAppName));
        QCoreApplication::setApplicationVersion(QString::fromLatin1(fs::kAppVersion));
        return fs::runCli(argc, argv);
    }

    QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QString::fromLatin1(fs::kAppOrganization));
    QCoreApplication::setApplicationName(QString::fromLatin1(fs::kAppName));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(fs::kAppVersion));
    QGuiApplication::setApplicationDisplayName(QString::fromLatin1(fs::kAppName));
    QGuiApplication::setDesktopFileName(QStringLiteral("org.firmwarescope.FirmwareScope"));

    qmlRegisterUncreatableType<fs::AppController>("FirmwareScope", 1, 0, "AppController", QStringLiteral("Created in C++"));
    qmlRegisterUncreatableType<fs::ImageDocument>("FirmwareScope", 1, 0, "ImageDocument", QStringLiteral("Created in C++"));
    qmlRegisterUncreatableType<fs::FirmwareTreeModel>("FirmwareScope", 1, 0, "FirmwareTreeModel", QStringLiteral("Created in C++"));
    qmlRegisterUncreatableType<fs::RecordListModel>("FirmwareScope", 1, 0, "RecordListModel", QStringLiteral("Created in C++"));
    qmlRegisterUncreatableType<fs::SearchFilterProxy>("FirmwareScope", 1, 0, "SearchFilterProxy", QStringLiteral("Created in C++"));
    qmlRegisterType<fs::HexView>("FirmwareScope", 1, 0, "HexView");
    qmlRegisterType<fs::EntropyChart>("FirmwareScope", 1, 0, "EntropyChart");
    qmlRegisterType<fs::DependencyGraphView>("FirmwareScope", 1, 0, "DependencyGraphView");
    qmlRegisterType<fs::RelationshipGraphView>("FirmwareScope", 1, 0, "RelationshipGraphView");
    qmlRegisterType<fs::SourceCodeHighlighter>("FirmwareScope", 1, 0, "SourceCodeHighlighter");

    fs::AppController controller;
    fs::OfflineNetworkAccessManagerFactory offlineNetwork;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&offlineNetwork);
    engine.rootContext()->setContextProperty(QStringLiteral("app"), &controller);

    auto reload = [&engine]() -> bool {
        const auto roots = engine.rootObjects();
        for (QObject *root : roots)
            delete root;
        engine.clearComponentCache();
        engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
        return !engine.rootObjects().isEmpty();
    };
    QObject::connect(&controller, &fs::AppController::languageChangeRequested, &app, [&reload, &app]() {
        QTimer::singleShot(0, &app, [&reload]() {
            reload();
        });
    });

    if (!reload()) {
        qCritical("FirmwareScope: failed to load the QML interface.");
        return 2;
    }
    QTimer::singleShot(0, &app, [&controller, startFiles]() {
        for (const QString &path : startFiles)
            controller.openImagePath(QFileInfo(path).absoluteFilePath());
    });
    return app.exec();
#endif
}
