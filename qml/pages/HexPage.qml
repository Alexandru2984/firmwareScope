import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var searchModes: ["hex", "text", "utf16le"]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("HEXADECIMAL ANALYSIS")
        title: qsTr("Hex Viewer")
        subtitle: qsTr("Virtualized read-only rendering over the original image or a bounded derived/decoded stream. Click, drag or use the keyboard to select bytes.")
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
            implicitHeight: toolbarCol.implicitHeight + 26
            ColumnLayout {
                id: toolbarCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 8

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Rectangle {
                        implicitWidth: provText.implicitWidth + 16
                        implicitHeight: 22
                        radius: 3
                        color: hexView.derivedStream ? Qt.rgba(app.theme.derived.r, app.theme.derived.g, app.theme.derived.b, 0.18) : Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.14)
                        border.width: 1
                        border.color: hexView.derivedStream ? app.theme.derived : app.theme.secondary
                        PlainText {
                            id: provText
                            anchors.centerIn: parent
                            text: hexView.derivedStream ? qsTr("DERIVED / DECODED STREAM · LOGICAL OFFSETS") : qsTr("ORIGINAL IMAGE · PHYSICAL OFFSETS")
                            color: hexView.derivedStream ? app.theme.derived : app.theme.secondary
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            font.weight: Font.DemiBold
                            font.letterSpacing: 0.4
                        }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: hexView.provenance.length > 0 ? hexView.provenance : qsTr("No byte stream")
                        color: app.theme.muted
                        font.family: app.theme.monoFont
                        font.pixelSize: 10
                        elide: Text.ElideMiddle
                    }
                    PlainText { text: qsTr("Bytes / row"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    ComboBox {
                        id: bprCombo
                        Layout.preferredWidth: 64
                        model: [8, 16, 32]
                        currentIndex: app.bytesPerRow === 8 ? 0 : (app.bytesPerRow === 32 ? 2 : 1)
                        onActivated: app.bytesPerRow = model[index]
                    }
                    PlainText { text: qsTr("Group"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    ComboBox {
                        id: groupCombo
                        Layout.preferredWidth: 60
                        model: [1, 2, 4, 8, 16]
                        currentIndex: app.grouping === 1 ? 0 : app.grouping === 2 ? 1 : app.grouping === 4 ? 2 : app.grouping === 8 ? 3 : 4
                        onActivated: app.grouping = model[index]
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    TextField {
                        id: queryField
                        Layout.fillWidth: true
                        Layout.minimumWidth: 220
                        placeholderText: qsTr("Search bytes: 4D 5A ?? ?? 50 45  ·  or text in the selected encoding")
                        font.family: app.theme.monoFont
                        font.pixelSize: 12
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        onAccepted: app.searchHex(text, page.searchModes[modeCombo.currentIndex])
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: queryField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ComboBox {
                        id: modeCombo
                        Layout.preferredWidth: 180
                        model: [qsTr("Hex / wildcard pattern"), qsTr("Text (UTF-8)"), qsTr("Text (UTF-16LE)")]
                        currentIndex: 0
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                    }
                    TechButton { text: qsTr("Search"); primary: true; enabled: !!page.doc; onClicked: app.searchHex(queryField.text, page.searchModes[modeCombo.currentIndex]) }
                    TechButton { text: qsTr("Prev"); enabled: app.hexSearchHits.length > 0; onClicked: app.hexPrevHit() }
                    TechButton { text: qsTr("Next"); enabled: app.hexSearchHits.length > 0; onClicked: app.hexNextHit() }
                    TechButton { text: qsTr("Save query"); enabled: app.projectOpen && queryField.text.length > 0; onClicked: { app.searchHex(queryField.text, page.searchModes[modeCombo.currentIndex]); app.saveHexSearch() } }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    PlainText {
                        Layout.fillWidth: true
                        text: app.hexSearchStatus.length > 0 ? app.hexSearchStatus : qsTr("Searches are bounded to 2,000 hits. Wildcards: ?? = any byte, A? / ?F = nibble wildcards.")
                        color: app.hexSearchStatus.toLowerCase().indexOf("no match") >= 0 || app.hexSearchStatus.toLowerCase().indexOf("failed") >= 0 ? app.theme.warning : app.theme.muted
                        font.family: app.theme.monoFont
                        font.pixelSize: 10
                        elide: Text.ElideRight
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            PlainText { text: qsTr("OFFSET"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 92; horizontalAlignment: Text.AlignLeft }
            PlainText { text: qsTr("HEXADECIMAL BYTES"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true }
            PlainText { text: qsTr("ASCII"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 190; horizontalAlignment: Text.AlignRight }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true

            HexView {
                id: hexView
                anchors.left: parent.left; anchors.right: vbar.left; anchors.top: parent.top; anchors.bottom: parent.bottom
                anchors.margins: 1
                document: app.activeDocument
                bytesPerRow: app.bytesPerRow
                grouping: app.grouping
                backgroundColor: app.theme.surface
                gutterColor: app.theme.surface2
                textColor: app.theme.text
                mutedColor: app.theme.faint
                selectionColor: Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.22)
                nodeHighlightColor: Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.20)
                searchColor: Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.42)
                activeSearchColor: Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.78)
                onSelectionChanged: app.updateHexSelection(selectionStart, selectionLength)
                Component.onCompleted: forceActiveFocus()
            }

            ScrollBar {
                id: vbar
                anchors.right: parent.right; anchors.top: parent.top; anchors.bottom: parent.bottom
                orientation: Qt.Vertical
                policy: ScrollBar.AlwaysOn
                size: hexView.totalLines > 0 ? Math.min(1.0, hexView.visibleLines / hexView.totalLines) : 1.0
                position: hexView.totalLines > 0 ? Math.max(0, Math.min(1.0, hexView.scrollLine / Math.max(1, hexView.totalLines - hexView.visibleLines + 1))) : 0
                onPositionChanged: if (pressed) hexView.setScrollLine(position * Math.max(0, hexView.totalLines - hexView.visibleLines + 1))
            }

            // Empty state overlay
            ColumnLayout {
                visible: !page.doc
                anchors.centerIn: parent
                spacing: 8
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("No image loaded"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 19; font.weight: Font.DemiBold }
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("Open an image, or select a firmware node in Firmware Explorer, to inspect raw bytes here."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
                TechButton { Layout.alignment: Qt.AlignHCenter; text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            PlainText { text: qsTr("Click + drag: select bytes  ·  Shift+click/arrows: extend  ·  PgUp/PgDn: scroll  ·  Ctrl+A: all  ·  Ctrl+C: copy hex"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; Layout.fillWidth: true; elide: Text.ElideRight }
            PlainText { text: qsTr("Read-only · firmware bytes are never modified"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
        }
    }
}
