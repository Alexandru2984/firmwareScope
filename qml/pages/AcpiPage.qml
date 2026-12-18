import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var acpiSel: app.inspector.kind === "acpi" ? app.inspector : null

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("ACPI TABLE WORKSPACE")
        title: qsTr("ACPI Explorer")
        subtitle: qsTr("Offline, read-only recognition and validation of ACPI tables. AML payloads are listed as raw bytes only and are never interpreted or executed.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Summary strip
        Rectangle {
            Layout.fillWidth: true; Layout.preferredHeight: 58; radius: 5
            color: app.theme.surface; border.width: 1; border.color: app.theme.border
            RowLayout {
                anchors.fill: parent; anchors.leftMargin: 14; anchors.rightMargin: 14; spacing: 22
                ColumnLayout { spacing: 1
                    Text { text: qsTr("DETECTED TABLES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    Text { text: page.doc ? ("" + (page.doc.summary.acpiTableCount || 0)) : "0"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 19; font.weight: Font.DemiBold }
                }
                ColumnLayout { spacing: 1
                    Text { text: qsTr("RSDP"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    Text { text: page.doc ? (page.doc.summary.rsdpPresent ? (page.doc.acpiSummary.rsdpChecksumValid ? qsTr("found · checksum valid") : qsTr("found · checksum mismatch")) : qsTr("not found at offset 0")) : "-"; color: page.doc && page.doc.summary.rsdpPresent && page.doc.acpiSummary.rsdpChecksumValid ? app.theme.success : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 11 }
                }
                ColumnLayout { spacing: 1
                    Text { text: qsTr("SOURCE STREAM"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    Text { text: page.doc ? qsTr("Original image · %1 bytes scanned").arg(page.doc.acpiSummary.scannedBytes || 0) : "-"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 11 }
                }
                Item { Layout.fillWidth: true }
                TechButton { text: qsTr("Refresh baseline"); enabled: !!page.doc; onClicked: app.refreshBaseline() }
                TechButton { text: qsTr("Explain table"); enabled: page.acpiSel !== null; onClicked: app.askAssistant("acpi") }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 8

            // Table list
            Rectangle {
                Layout.preferredWidth: Math.min(500, page.width * 0.46)
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            Text { text: qsTr("VALIDATED ACPI TABLES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            Text { text: qsTr("OFFSET · LENGTH · CHECKSUM"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    ListView {
                        id: acpiList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true
                        model: page.doc ? page.doc.acpiModel : null
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: acpiList.width; height: 56
                            property bool selected: app.inspector.kind === "acpi" && app.inspector.sourceIndex === model.index
                            color: selected ? app.theme.selection : (acpiMouse.containsMouse ? app.theme.surface2 : "transparent")
                            Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                            MouseArea { id: acpiMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectAcpiRow(model.index) }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 8
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 1
                                    RowLayout { spacing: 6
                                        Text { text: model.signature; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 12; font.weight: Font.Bold }
                                        Text { text: model.summary; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight; Layout.fillWidth: true }
                                    }
                                    Text { Layout.fillWidth: true; text: (model.derived ? qsTr("%1 · logical %2 from physical anchor %3 · %4").arg(model.signature).arg(model.logicalOffset).arg(model.physicalOffset).arg(model.provenance) : qsTr("%1 · revision %2 · OEM %3%4").arg(model.offset).arg(model.revision).arg(model.oemId).arg(model.warnings.length > 0 ? qsTr(" · warning") : "")); color: model.warnings.length > 0 ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                }
                                ColumnLayout {
                                    spacing: 1
                                    Text { Layout.alignment: Qt.AlignRight; text: model.checksum === "valid" ? qsTr("checksum valid") : qsTr("checksum mismatch"); color: model.checksum === "valid" ? app.theme.success : app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                    Text { Layout.alignment: Qt.AlignRight; text: "" + model.length + " bytes"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                }
                            }
                        }
                    }
                    ColumnLayout {
                        visible: !page.doc || (page.doc.acpiModel.count === 0)
                        Layout.fillWidth: true; Layout.fillHeight: true
                        spacing: 8
                        anchors.leftMargin: 26; anchors.rightMargin: 26
                        Item { Layout.fillHeight: true }
                        Text { Layout.alignment: Qt.AlignHCenter; text: page.doc ? qsTr("No validated ACPI tables discovered") : qsTr("No image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                        Text { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: page.doc ? qsTr("Embedded scanning reports a table only when a recognized signature, in-bounds length, plausible revision/OEM fields and a valid checksum are present together. A signature-like byte sequence alone is never reported as a confirmed table. AML is never executed; RSDT/XSDT physical addresses are not dereferenced.") : qsTr("Open an image or import an ACPI table as a standalone file."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                        TechButton { Layout.alignment: Qt.AlignHCenter; visible: !page.doc; text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
                        Item { Layout.fillHeight: true }
                    }
                }
            }

            // Detail
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            Text { text: page.acpiSel ? qsTr("TABLE DETAIL · %1").arg(page.acpiSel.title) : qsTr("TABLE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                            Text { text: page.acpiSel ? "" + page.acpiSel.badge : ""; color: page.acpiSel && page.acpiSel.badge === "checksum valid" ? app.theme.success : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    Item {
                        Layout.fillWidth: true; Layout.fillHeight: true
                        ColumnLayout {
                            anchors.centerIn: parent; width: parent.width - 70; spacing: 9; visible: page.acpiSel === null
                            Text { Layout.alignment: Qt.AlignHCenter; text: qsTr("Select a table to inspect its decoded fields"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                            Text { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: qsTr("ACPI table discovery scans the original image and decoded/derived streams, preserving logical offsets, physical anchors and provenance. Embedded tables require recognized signatures, in-bounds lengths, plausible revision/OEM fields and valid checksums. DSDT/SSDT AML is never executed; static namespace candidates are heuristic byte-scan metadata, not a complete decompilation. RSDT/XSDT physical addresses are not dereferenced."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                        }
                        ScrollView {
                            anchors.fill: parent
                            visible: page.acpiSel !== null
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width - 12
                                x: 8; y: 8
                                spacing: 7
                                Repeater {
                                    model: page.acpiSel ? page.acpiSel.fields : []
                                    ColumnLayout {
                                        Layout.fillWidth: true; spacing: 1
                                        Text { text: ("" + modelData.name).toUpperCase(); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.8 }
                                        Text { Layout.fillWidth: true; text: "" + modelData.value; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                                        Rectangle { Layout.fillWidth: true; height: 1; color: Qt.rgba(app.theme.border.r, app.theme.border.g, app.theme.border.b, 0.45) }
                                    }
                                }
                                TechButton { Layout.fillWidth: true; text: qsTr("Explain this table with Assistant"); onClicked: app.askAssistant("acpi") }
                            }
                        }
                    }
                }
            }
        }
    }
}
