import QtQuick
import QtQuick.Controls

Rectangle {
    id: root
    property alias text: label.text
    property bool primary: false
    property bool danger: false
    property bool active: false
    property bool small: false
    property bool bordered: true
    readonly property bool hovered: mouseArea.containsMouse
    signal clicked()
    activeFocusOnTab: enabled
    Accessible.role: Accessible.Button
    Accessible.name: root.text
    Accessible.description: root.text
    Accessible.focusable: enabled
    Keys.onReturnPressed: if (enabled) root.clicked()
    Keys.onEnterPressed: if (enabled) root.clicked()
    Keys.onSpacePressed: if (enabled) root.clicked()
    implicitHeight: small ? 26 : 32
    implicitWidth: Math.max(small ? 52 : 72, label.implicitWidth + (small ? 18 : 26))
    radius: 4
    opacity: enabled ? 1.0 : 0.42
    color: {
        if (primary) return app.theme.accent
        if (danger) return Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.14)
        if (active) return app.theme.selection
        if (mouseArea.containsMouse && enabled) return app.theme.surface3
        return app.theme.surface2
    }
    border.width: bordered ? 1 : 0
    border.color: root.activeFocus ? app.theme.accent : primary ? app.theme.accent : danger ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.55) : active ? app.theme.secondary : app.theme.border
    Behavior on color { ColorAnimation { duration: 90 } }
    PlainText {
        id: label
        anchors.centerIn: parent
        color: root.primary ? app.theme.accentText : root.danger ? app.theme.danger : root.active ? app.theme.text : app.theme.text
        font.family: app.theme.uiFont
        font.pixelSize: root.small ? 11 : 12
        font.weight: root.primary || root.active ? Font.DemiBold : Font.Normal
        elide: Text.ElideRight
        maximumLineCount: 1
    }
    MouseArea {
        id: mouseArea
        anchors.fill: parent
        hoverEnabled: true
        enabled: root.enabled
        cursorShape: Qt.PointingHandCursor
        onPressed: root.forceActiveFocus()
        onClicked: root.clicked()
    }
}
