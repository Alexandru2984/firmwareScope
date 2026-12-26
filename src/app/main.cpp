#include "cli/Cli.h"
#include "core/Version.h"
#ifdef FIRMWARESCOPE_GUI_ENABLED
#include "app/AppController.h"
#include "app/MainWindow.h"
#include "app/OfflineNetwork.h"
#endif

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#ifdef FIRMWARESCOPE_GUI_ENABLED
#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QTimer>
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
    bool guiMode = true;
    QStringList startFiles;
    if (!raw.isEmpty()) {
        const QString first = raw.front();
        if (fs::cliCommandNames().contains(first) || first == QStringLiteral("help") || first == QStringLiteral("version") || first.startsWith(QLatin1Char('-')))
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

    fs::registerQmlTypes();

    fs::AppController controller;
    fs::OfflineNetworkAccessManagerFactory offlineNetwork;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&offlineNetwork);
    engine.rootContext()->setContextProperty(QStringLiteral("app"), &controller);

    QObject::connect(&controller, &fs::AppController::languageChangeRequested, &app, [&engine, &app]() {
        QTimer::singleShot(0, &app, [&engine]() {
            if (!fs::loadMainWindow(engine))
                qCritical("FirmwareScope: failed to reload the QML interface.");
        });
    });

    if (!fs::loadMainWindow(engine)) {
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
