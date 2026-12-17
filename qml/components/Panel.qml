import QtQuick

Rectangle {
    id: root
    property bool accent: false
    property bool flat: false
    default property alias content: inner.data
    color: flat ? "transparent" : app.theme.surface
    radius: 6
    border.width: flat ? 0 : 1
    border.color: accent ? Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.45) : app.theme.border
    Item {
        id: inner
        anchors.fill: parent
        anchors.margins: 14
    }
}
