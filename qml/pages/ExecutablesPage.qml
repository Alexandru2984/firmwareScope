import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var detail: page.doc ? page.doc.executableDetail : ({})

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("STATIC EXECUTABLE ANALYSIS")
        title: qsTr("Executables")
        subtitle: qsTr("Static PE/COFF, UEFI TE and ELF header inspection. Firmware executables are not executed and are not assumed to behave like operating-system programs.")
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
            implicitHeight: 54
            RowLayout {
                anchors.fill: parent
                spacing: 8
                TextField {
                    id: search
                    Layout.preferredWidth: 320
                    placeholderText: qsTr("Filter executables by name, format, architecture or warning…")
                    font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                    onTextChanged: if (page.doc) page.doc.executableProxy.filterText = text
                    background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: search.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                }
                PlainText {
                    text: page.doc ? qsTr("%1 validated image(s)%2").arg(page.doc.executableProxy.count).arg(page.doc.executableProxy.count !== page.doc.executableModel.count ? qsTr(" of %1").arg(page.doc.executableModel.count) : "") : ""
                    color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10
                }
                Rectangle { width: 1; height: 20; color: app.theme.border }
                PlainText { Layout.fillWidth: true; text: page.doc && page.doc.executablesState === "running" ? qsTr("Refreshing executable discovery…") : (page.doc && page.doc.analysisError.length > 0 ? page.doc.analysisError : qsTr("Only structures validated by static header parsing are listed. Raw bytes remain available in Hex Viewer.")); color: page.doc && page.doc.analysisError.length > 0 ? app.theme.danger : app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                TechButton { text: qsTr("Refresh baseline"); enabled: !!page.doc; onClicked: app.refreshBaseline() }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 8

            // List
            Rectangle {
                Layout.preferredWidth: Math.min(460, page.width * 0.4)
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: qsTr("EXECUTABLE / CONTAINER"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            PlainText { text: qsTr("FORMAT · ARCH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; Layout.preferredWidth: 128; horizontalAlignment: Text.AlignRight }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    ListView {
                        id: exeList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true
                        model: page.doc ? page.doc.executableProxy : null
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: exeList.width; height: 46
                            property bool selected: page.doc && page.doc.selectedExecutableIndex === model.index
                            color: selected ? app.theme.selection : (exeMouse.containsMouse ? app.theme.surface2 : "transparent")
                            Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                            MouseArea { id: exeMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectExecutableRow(model.index) }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 6
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: model.name; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 12; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: qsTr("entry %1 · %2 section(s) · %3 import(s) · %4 export(s)%5").arg(model.entryPoint).arg(model.sections).arg(model.imports).arg(model.exports).arg(model.warnings.length > 0 ? qsTr(" · WARNINGS") : ""); color: model.warnings.length > 0 ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                }
                                ColumnLayout {
                                    Layout.preferredWidth: 128; spacing: 0
                                    PlainText { Layout.alignment: Qt.AlignRight; text: model.format; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                                    PlainText { Layout.alignment: Qt.AlignRight; text: model.arch + " · " + model.offset; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                }
                            }
                        }
                    }
                    ColumnLayout {
                        visible: !page.doc || (page.doc.executableModel.count === 0)
                        Layout.fillWidth: true; Layout.fillHeight: true
                        spacing: 8
                        anchors.leftMargin: 24; anchors.rightMargin: 24
                        Item { Layout.fillHeight: true }
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: page.doc ? qsTr("No validated executable images found") : qsTr("No image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: page.doc ? qsTr("PE32/PE32+, UEFI TE and ELF payloads in parsed sections (or an executable root image) are inspected statically. Unrecognized payloads remain available in Hex Viewer and manual disassembly. TE images are not forced through PE import/export directory semantics.") : qsTr("Open a firmware image to discover contained executable images."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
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
                            PlainText { text: page.detail.name !== undefined ? qsTr("EXECUTABLE DETAIL · %1").arg(page.detail.name) : qsTr("EXECUTABLE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                            PlainText { visible: page.detail.format !== undefined; text: page.detail.format !== undefined ? page.detail.format + " · " + page.detail.architecture + " · " + page.detail.bits + "-bit" : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    Item {
                        Layout.fillWidth: true; Layout.fillHeight: true
                        ColumnLayout {
                            anchors.centerIn: parent; width: parent.width - 70; spacing: 9; visible: page.doc && page.doc.selectedExecutableIndex < 0
                            PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("Select an executable to inspect"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: qsTr("Section tables, imports, exports, relocations, debug references, certificate-table status and warnings are shown here and in the Inspector. Certificate presence does not establish authenticity."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                        }
                        ScrollView {
                            anchors.fill: parent
                            visible: page.doc && page.doc.selectedExecutableIndex >= 0
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width - 12
                                x: 8; y: 8
                                spacing: 10
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 8
                                    TechButton { text: qsTr("Disassemble entry"); primary: true; onClicked: app.disassembleSelectedExecutable() }
                                    TechButton { text: qsTr("Analyze with Ghidra"); onClicked: app.runGhidraOnSelectedExecutable() }
                                    TechButton { text: qsTr("Explain with Assistant"); onClicked: app.askAssistant("executable") }
                                }
                                Rectangle {
                                    visible: page.detail.certificatePresent === true
                                    Layout.fillWidth: true; implicitHeight: certText.implicitHeight + 16; radius: 4
                                    color: Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.10); border.width: 1; border.color: Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.35)
                                    PlainText { id: certText; anchors.fill: parent; anchors.margins: 8; text: qsTr("Certificate table present — NOT signature-verified. FirmwareScope does not validate Authenticode signatures, certificate chains or platform trust anchors."); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                                }
                                Rectangle {
                                    visible: (page.detail.warnings || "").length > 0
                                    Layout.fillWidth: true; implicitHeight: warnText.implicitHeight + 16; radius: 4
                                    color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.10); border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.4)
                                    PlainText { id: warnText; anchors.fill: parent; anchors.margins: 8; text: qsTr("Parser warnings: %1").arg(page.detail.warnings || ""); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                                }
                                PlainText { text: qsTr("SECTION TABLE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                                Rectangle {
                                    Layout.fillWidth: true; Layout.preferredHeight: 26; color: app.theme.surface2; radius: 3
                                    RowLayout { anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                        PlainText { text: qsTr("NAME"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 92 }
                                        PlainText { text: qsTr("RVA"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 84 }
                                        PlainText { text: qsTr("RAW OFFSET"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 92 }
                                        PlainText { text: qsTr("RAW SIZE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 74 }
                                        PlainText { text: qsTr("CHARACTERISTICS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.fillWidth: true }
                                    }
                                }
                                Column {
                                    Layout.preferredWidth: 0
                                    Layout.fillWidth: true
                                    spacing: 10
                                    Repeater {
                                        model: page.detail.sections || []
                                        Rectangle {
                                            width: parent.width; height: 25; color: app.theme.bg; radius: 3; border.width: 1; border.color: app.theme.border
                                            RowLayout { anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                                PlainText { text: modelData.name; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 92; elide: Text.ElideRight }
                                                PlainText { text: modelData.virtualAddress; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 84 }
                                                PlainText { text: modelData.rawOffset; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 92 }
                                                PlainText { text: "" + modelData.rawSize; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 74 }
                                                PlainText { text: modelData.characteristics + (modelData.writable && modelData.executable ? qsTr("  ·  W+X observation") : ""); color: modelData.writable && modelData.executable ? app.theme.warning : app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 10
                                    ColumnLayout {
                                        Layout.fillWidth: true; spacing: 4
                                        PlainText { text: qsTr("IMPORTS (%1)").arg((page.detail.imports || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                                        Column {
                                            Layout.preferredWidth: 0
                                            Layout.fillWidth: true
                                            spacing: 4
                                            Repeater {
                                                model: (page.detail.imports || []).slice(0, 24)
                                                PlainText { width: parent.width; text: modelData.library + "!" + modelData.name; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                            }
                                        }
                                        PlainText { visible: (page.detail.imports || []).length === 0; text: qsTr("No import directory entries parsed (normal for UEFI TE images)."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap; Layout.fillWidth: true }
                                    }
                                    ColumnLayout {
                                        Layout.fillWidth: true; spacing: 4
                                        PlainText { text: qsTr("EXPORTS (%1)").arg((page.detail.exports || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                                        Column {
                                            Layout.preferredWidth: 0
                                            Layout.fillWidth: true
                                            spacing: 4
                                            Repeater {
                                                model: (page.detail.exports || []).slice(0, 24)
                                                PlainText { width: parent.width; text: modelData.name + "  #" + modelData.ordinal + "  " + modelData.rva; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                            }
                                        }
                                        PlainText { visible: (page.detail.exports || []).length === 0; text: qsTr("No exports parsed."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                                    }
                                }
                                PlainText { Layout.fillWidth: true; text: qsTr("Relocations: %1  ·  Debug entries: %2  ·  Entry offset: %3  ·  Image base: %4").arg(page.detail.relocations !== undefined ? (page.detail.relocations < 0 ? qsTr("none") : "" + page.detail.relocations) : "-").arg(page.detail.debugEntries || 0).arg(page.detail.entryPointOffset || "-").arg(page.detail.imageBase || "-"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            }
                        }
                    }
                }
            }
        }
    }
    Connections {
        target: app
        function onActiveImageChanged() { search.text = ""; if (page.doc) page.doc.executableProxy.filterText = "" }
    }
}
