import QtQuick
import QtQuick.Layouts

Item {
    id: root
    property string eyebrow: ""
    property string title: ""
    property string subtitle: ""
    implicitHeight: 68
    height: 68
    ColumnLayout {
        anchors.fill: parent
        spacing: 2
        PlainText {
            visible: root.eyebrow.length > 0
            text: root.eyebrow.toUpperCase()
            color: app.theme.secondary
            font.family: app.theme.uiFont
            font.pixelSize: 10
            font.letterSpacing: 1.4
            font.weight: Font.DemiBold
        }
        PlainText {
            text: root.title
            color: app.theme.text
            font.family: app.theme.uiFont
            font.pixelSize: 23
            font.weight: Font.DemiBold
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
        PlainText {
            visible: root.subtitle.length > 0
            text: root.subtitle
            color: app.theme.muted
            font.family: app.theme.uiFont
            font.pixelSize: 12
            elide: Text.ElideRight
            Layout.fillWidth: true
        }
    }
}
