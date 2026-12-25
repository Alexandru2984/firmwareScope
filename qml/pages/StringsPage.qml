import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var summary: page.doc ? page.doc.stringsSummary : ({})

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("TEXT CANDIDATES")
        title: qsTr("Strings")
        subtitle: qsTr("Extraction of ASCII, valid printable UTF-8, UTF-16LE and UTF-16BE string candidates. Encoding labels are heuristic and extracted text is untrusted data.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: 58
            RowLayout {
                anchors.fill: parent; spacing: 8
                TechButton {
                    text: page.doc && page.doc.stringsState === "running" ? qsTr("Extracting strings…") : qsTr("Extract strings")
                    primary: true
                    enabled: !!page.doc && page.doc.stringsState !== "running"
                    onClicked: app.runStrings()
                }
                TextField {
                    id: filterField
                    Layout.fillWidth: true
                    Layout.minimumWidth: 180
                    placeholderText: qsTr("Filter extracted strings by text, encoding or offset…")
                    font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                    onTextChanged: if (page.doc) page.doc.stringsProxy.filterText = text
                    background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: filterField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                }
                PlainText {
                    text: page.doc ? qsTr("%1 shown / %2 found%3").arg(page.doc.stringsProxy.count).arg(page.doc.stringsSummary.totalFound || 0).arg(page.doc.stringsSummary.truncated ? qsTr(" · list capped") : "") : ""
                    color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10
                }
                TechButton { text: qsTr("Ask about selected string"); enabled: app.inspector.kind === "string"; onClicked: app.askAssistant("string") }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; spacing: 0
                Rectangle {
                    Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                    RowLayout { anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 10
                        PlainText { text: qsTr("OFFSET"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 96 }
                        PlainText { text: qsTr("ENCODING"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 84 }
                        PlainText { text: qsTr("BYTES"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 52; horizontalAlignment: Text.AlignRight }
                        PlainText { text: qsTr("TEXT (untrusted data — never executed)"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }
                ListView {
                    id: stringList
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true
                    model: page.doc ? page.doc.stringsProxy : null
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: stringList.width; height: 26
                        property bool selected: app.inspector.kind === "string" && app.inspector.sourceIndex === model.index
                        color: selected ? app.theme.selection : (strMouse.containsMouse ? app.theme.surface2 : (index % 2 === 0 ? "transparent" : Qt.rgba(app.theme.surface2.r, app.theme.surface2.g, app.theme.surface2.b, 0.38)))
                        MouseArea { id: strMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectStringRow(model.index) }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 10
                            PlainText { text: model.offset; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 96 }
                            PlainText { text: model.encoding; color: model.encoding === "ASCII" ? app.theme.muted : app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 84 }
                            PlainText { text: "" + model.length; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 52; horizontalAlignment: Text.AlignRight }
                            PlainText { text: model.text; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11; Layout.fillWidth: true; elide: Text.ElideRight; textFormat: Text.PlainText }
                        }
                    }
                }
                ColumnLayout {
                    visible: !page.doc || page.doc.stringsState !== "done" || page.doc.stringsProxy.count === 0
                    Layout.fillWidth: true; Layout.fillHeight: true
                    spacing: 8
                    Item { Layout.fillHeight: true }
                    PlainText {
                        Layout.alignment: Qt.AlignHCenter
                        text: !page.doc ? qsTr("No image open")
                              : page.doc.stringsState === "running" ? qsTr("Scanning for string candidates…")
                              : page.doc.stringsState === "failed" ? qsTr("String extraction failed")
                              : page.doc.stringsSummary.totalFound > 0 ? qsTr("No strings match the filter") : qsTr("No string candidates found")
                        color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold
                    }
                    PlainText {
                        Layout.preferredWidth: Math.min(640, page.width - 120); Layout.alignment: Qt.AlignHCenter
                        horizontalAlignment: Text.AlignHCenter
                        text: !page.doc ? qsTr("Open an image, then extract strings. Extraction scans the image bytes read-only and never executes embedded text.")
                              : page.doc.stringsState === "failed" ? page.doc.stringsError
                              : page.doc.stringsState === "done" && page.doc.stringsSummary.totalFound > 0 ? qsTr("Try a different filter. Encoding classification is heuristic: UTF-16 runs require alignment and printable code units, and irregular data may form apparent candidates.")
                              : qsTr("Minimum length 4 characters, maximum stored candidate length 2,048 characters, at most 50,000 candidates (30,000 shown in this table). Text is decoded only for display; NUL-terminated and UTF-16 candidates can include false positives from binary data.")
                        color: page.doc && page.doc.stringsState === "failed" ? app.theme.danger : app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                    }
                    TechButton {
                        Layout.alignment: Qt.AlignHCenter
                        visible: !page.doc || page.doc.stringsState !== "running"
                        text: page.doc && page.doc.stringsState === "done" ? qsTr("Re-run extraction") : qsTr("Extract strings")
                        primary: true
                        onClicked: app.runStrings()
                    }
                    Item { Layout.fillHeight: true }
                }
            }
        }
        PlainText {
            Layout.fillWidth: true
            text: qsTr("Strings are selected in the workspace and inspected in the right panel. Extracted text may contain hostile or misleading content: it is always displayed as plain text and never interpreted as commands, markup or instructions.")
            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
        }
    }
    Connections {
        target: app
        function onActiveImageChanged() { filterField.text = ""; if (page.doc) page.doc.stringsProxy.filterText = "" }
    }
}
