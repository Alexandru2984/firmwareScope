#include "app/MainWindow.h"

#include "app/AppController.h"
#include "app/HexView.h"
#include "app/Models.h"
#include "app/SourceEditor.h"
#include "app/VisualItems.h"

#include <QQmlApplicationEngine>
#include <QtQml>

namespace fs {

void registerQmlTypes()
{
    const QString reason = QStringLiteral("Created in C++");
    qmlRegisterUncreatableType<AppController>("FirmwareScope", 1, 0, "AppController", reason);
    qmlRegisterUncreatableType<ImageDocument>("FirmwareScope", 1, 0, "ImageDocument", reason);
    qmlRegisterUncreatableType<FirmwareTreeModel>("FirmwareScope", 1, 0, "FirmwareTreeModel", reason);
    qmlRegisterUncreatableType<RecordListModel>("FirmwareScope", 1, 0, "RecordListModel", reason);
    qmlRegisterUncreatableType<SearchFilterProxy>("FirmwareScope", 1, 0, "SearchFilterProxy", reason);
    qmlRegisterType<HexView>("FirmwareScope", 1, 0, "HexView");
    qmlRegisterType<EntropyChart>("FirmwareScope", 1, 0, "EntropyChart");
    qmlRegisterType<DependencyGraphView>("FirmwareScope", 1, 0, "DependencyGraphView");
    qmlRegisterType<RelationshipGraphView>("FirmwareScope", 1, 0, "RelationshipGraphView");
    qmlRegisterType<SourceCodeHighlighter>("FirmwareScope", 1, 0, "SourceCodeHighlighter");
}

bool loadMainWindow(QQmlApplicationEngine &engine)
{
    const auto roots = engine.rootObjects();
    for (QObject *root : roots)
        delete root;
    engine.clearComponentCache();
    engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
    // Lists create the rows below the visible area in several steps when the engine has an incubation
    // controller. The JavaScript garbage collector can run between two steps and destroy a row that is
    // not finished. Without a controller each row is created in one step. The window installs its
    // controller while it loads.
    engine.setIncubationController(nullptr);
    return !engine.rootObjects().isEmpty();
}

} // namespace fs
