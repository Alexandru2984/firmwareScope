import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "."

Rectangle {
    id: root
    color: app.theme.surface
    border.width: 0
    property var insp: app.inspector
    property string kind: insp.kind || ""
    property string title: insp.title || ""
    property string subtitle: insp.subtitle || ""
    property string badge: insp.badge || ""
    property var fields: insp.fields || []
    property var actions: insp.actions || []
    property bool noteEditor: insp.noteEditor || false
    property string noteText: insp.noteText || ""
    property string noteHint: insp.noteHint || ""
    property color badgeColor: {
        var b = badge.toLowerCase()
        if (b == "high" || b == "invalid" || b == "mismatch" || b == "failed" || b == "unsupported" || b == "checksum mismatch" || b == "unresolved") return app.theme.danger
        if (b == "medium" || b == "warning") return app.theme.warning
        if (b == "valid" || b == "ok" || b == "done" || b == "confirmed" || b == "success" || b == "checksum valid" || b == "decompiled" || b == "resolved") return app.theme.success
        if (b == "probable" || b == "heuristic" || b == "cycle") return app.theme.accent
        return app.theme.secondary
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 10

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            PlainText {
                text: qsTr("INSPECTOR")
                color: app.theme.faint
                font.family: app.theme.monoFont
                font.pixelSize: 10
                font.letterSpacing: 1.3
            }
            Item { Layout.fillWidth: true }
            Rectangle {
                visible: root.badge.length > 0
                implicitWidth: badgeLabel.implicitWidth + 14
                implicitHeight: 20
                radius: 3
                color: Qt.rgba(root.badgeColor.r, root.badgeColor.g, root.badgeColor.b, 0.16)
                border.width: 1
                border.color: Qt.rgba(root.badgeColor.r, root.badgeColor.g, root.badgeColor.b, 0.45)
                PlainText {
                    id: badgeLabel
                    anchors.centerIn: parent
                    text: root.badge.toUpperCase()
                    color: root.badgeColor
                    font.family: app.theme.monoFont
                    font.pixelSize: 9
                    font.weight: Font.DemiBold
                }
            }
        }

        PlainText {
            Layout.fillWidth: true
            text: root.title.length > 0 ? root.title : qsTr("Nothing selected")
            color: app.theme.text
            font.family: app.theme.uiFont
            font.pixelSize: 17
            font.weight: Font.DemiBold
            wrapMode: Text.Wrap
            maximumLineCount: 3
            elide: Text.ElideRight
        }
        PlainText {
            Layout.fillWidth: true
            visible: root.subtitle.length > 0
            text: root.subtitle
            color: app.theme.muted
            font.family: app.theme.monoFont
            font.pixelSize: 11
            wrapMode: Text.Wrap
        }
        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }

        ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
                width: root.width - 34
                spacing: 11

                // Repeaters live inside plain positioners (not QtQuick.Layouts containers):
                // inspector fields/actions are replaced frequently, and dynamically
                // destroying layout-owned delegates triggered a Qt 6.4 layout crash.
                Column {
                    Layout.fillWidth: true
                    spacing: 11
                    Repeater {
                        model: root.fields
                        Column {
                            width: root.width - 34
                            spacing: 2
                            visible: (modelData.value !== undefined && ("" + modelData.value).length > 0)
                            PlainText {
                                text: ("" + modelData.name).toUpperCase()
                                color: app.theme.faint
                                font.family: app.theme.uiFont
                                font.pixelSize: 9
                                font.letterSpacing: 0.8
                                width: parent.width
                            }
                            PlainText {
                                width: parent.width
                                text: modelData.value !== undefined ? ("" + modelData.value) : ""
                                color: app.theme.text
                                font.family: app.theme.monoFont
                                font.pixelSize: 11
                                lineHeight: 1.25
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                textFormat: Text.PlainText
                            }
                        }
                    }
                }

                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border; visible: root.actions.length > 0 }
                Column {
                    Layout.fillWidth: true
                    spacing: 6
                    Repeater {
                        model: root.actions
                        TechButton {
                            width: parent.width
                            text: modelData.label
                            primary: modelData.primary === true
                            enabled: modelData.enabled !== false
                            small: false
                            onClicked: app.inspectorAction(modelData.id)
                        }
                    }
                }

                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border; visible: root.noteEditor }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    visible: root.noteEditor
                    PlainText {
                        text: qsTr("PROJECT NOTE")
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 9
                        font.letterSpacing: 0.8
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: root.noteHint
                        color: app.theme.muted
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        wrapMode: Text.Wrap
                    }
                    TextArea {
                        id: noteEdit
                        Layout.fillWidth: true
                        Layout.preferredHeight: 92
                        placeholderText: qsTr("Write a reproducible project-local note about this node...")
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 12
                        wrapMode: TextEdit.Wrap
                        background: Rectangle {
                            color: app.theme.surface2
                            border.width: 1
                            border.color: noteEdit.activeFocus ? app.theme.accent : app.theme.border
                            radius: 4
                        }
                        Component.onCompleted: text = app.inspector.noteText || ""
                    }
                    TechButton {
                        Layout.fillWidth: true
                        text: qsTr("Save note to project")
                        onClicked: app.saveInspectorNote(noteEdit.text)
                    }
                }
                PlainText {
                    Layout.fillWidth: true
                    visible: !root.noteEditor && root.noteHint.length > 820
                    text: root.noteHint
                    color: app.theme.muted
                    font.family: app.theme.uiFont
                    font.pixelSize: 0
                }
            }
        }
    }

    Connections {
        target: app
        function onInspectorChanged() {
            noteEdit.text = app.inspector.noteText || ""
        }
    }
}
