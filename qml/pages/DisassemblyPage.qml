import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var summary: app.disasmSummary
    property var archLabels: ["Auto (from selected executable)", "x86-16", "x86-32", "x64", "ARM", "ARM Thumb", "AArch64"]
    property var archKeys: ["auto", "x86-16", "x86-32", "x64", "arm", "thumb", "arm64"]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("STATIC DISASSEMBLY")
        title: qsTr("Disassembly")
        subtitle: qsTr("Bounded linear disassembly with Capstone. No instructions are executed; no decompilation, reconstructed C or fabricated function boundaries are produced.")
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
            implicitHeight: ctrlCol.implicitHeight + 26
            ColumnLayout {
                id: ctrlCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 8
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText { text: qsTr("Architecture"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    ComboBox {
                        id: archCombo
                        Layout.preferredWidth: 208
                        model: page.archLabels
                        currentIndex: 0
                        font.family: app.theme.uiFont; font.pixelSize: 11
                    }
                    PlainText { text: qsTr("Offset in payload"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    TextField {
                        id: offsetField
                        Layout.preferredWidth: 82
                        text: "0x0"
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: offsetField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    PlainText { text: qsTr("Length (bytes)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    TextField {
                        id: lengthField
                        Layout.preferredWidth: 74
                        text: "384"
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: lengthField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    PlainText { text: qsTr("Base address"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    TextField {
                        id: baseField
                        Layout.preferredWidth: 112
                        text: "0x0"
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: baseField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    TechButton {
                        text: qsTr("Disassemble")
                        primary: true
                        onClicked: app.runDisassembly(page.archKeys[archCombo.currentIndex], offsetField.text, lengthField.text, baseField.text)
                    }
                    TechButton {
                        text: qsTr("Entry of selected executable")
                        onClicked: app.disassembleSelectedExecutable()
                        ToolTip.visible: hovered
                        ToolTip.text: qsTr("Uses the executable selected in the Executables workspace, with automatic architecture detection when reliable.")
                    }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText {
                        Layout.fillWidth: true
                        text: qsTr("Byte source: selected executable payload when one is selected; otherwise the whole active image. Length is clamped to 65,536 bytes and 4,096 instructions. Manual architecture choice is always authoritative for the selected bytes.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                    }
                    TechButton { small: true; text: qsTr("Explain disassembly"); enabled: app.disasmState === "done"; onClicked: app.askAssistant("disassembly") }
                }
            }
        }

        // Summary strip
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 42
            radius: 5
            color: app.theme.surface; border.width: 1
            border.color: app.disasmState === "failed" ? app.theme.danger : app.theme.border
            RowLayout {
                anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 14
                PlainText { text: qsTr("RESULT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                PlainText {
                    Layout.fillWidth: true
                    text: {
                        if (app.disasmState === "failed") return app.disasmError
                        if (app.disasmState !== "done") return qsTr("No disassembly range selected. Choose an executable or enter architecture, offset, length and base address, then press Disassemble.")
                        var w = page.summary.truncated ? qsTr(" · stopped early: %1").arg(page.summary.note || "") : ""
                        return qsTr("%1 · %2 · offset %3, %4 byte(s) → %5 instruction(s) (%6 bytes decoded) · base %7%8")
                            .arg(page.summary.arch || "").arg(page.summary.executable || "").arg(page.summary.rangeOffset || "").arg(page.summary.rangeLength || 0)
                            .arg(page.summary.instructionCount || 0).arg(page.summary.bytesConsumed || 0).arg(page.summary.baseAddress || "").arg(w)
                    }
                    color: app.disasmState === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight
                }
            }
        }

        // Table
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; spacing: 0
                Rectangle {
                    Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 10
                        PlainText { text: qsTr("ADDRESS"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 112 }
                        PlainText { text: qsTr("BYTES"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 204 }
                        PlainText { text: qsTr("MNEMONIC"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 86 }
                        PlainText { text: qsTr("OPERANDS"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true }
                        PlainText { text: qsTr("CONTROL FLOW"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 190 }
                        PlainText { text: qsTr("PAYLOAD OFFSET"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 98; horizontalAlignment: Text.AlignRight }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }
                ListView {
                    id: insnList
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true
                    model: app.disasmModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: insnList.width; height: 25
                        property bool selected: app.inspector.kind === "disassembly" && app.inspector.subtitle === model.address
                        color: selected ? app.theme.selection : (insnMouse.containsMouse ? app.theme.surface2 : (index % 2 === 0 ? "transparent" : Qt.rgba(app.theme.surface2.r, app.theme.surface2.g, app.theme.surface2.b, 0.38)))
                        MouseArea { id: insnMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectDisasmRow(model.index) }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 10
                            PlainText { text: model.address; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 11; Layout.preferredWidth: 112 }
                            PlainText { text: model.bytes; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 204; elide: Text.ElideRight }
                            PlainText { text: model.mnemonic; color: model.call || model.branch ? app.theme.accent : (model.annotation === "return" ? app.theme.derived : app.theme.text); font.family: app.theme.monoFont; font.pixelSize: 11; font.weight: Font.DemiBold; Layout.preferredWidth: 86; elide: Text.ElideRight }
                            PlainText { text: model.operands; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11; Layout.fillWidth: true; elide: Text.ElideRight }
                            PlainText { text: model.target.length > 0 ? model.target : model.annotation; color: model.indirect ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 190; elide: Text.ElideRight }
                            PlainText { text: model.offset; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 98; horizontalAlignment: Text.AlignRight }
                        }
                    }
                }
                ColumnLayout {
                    visible: app.disasmModel.count === 0
                    Layout.fillWidth: true; Layout.fillHeight: true
                    spacing: 8
                    Item { Layout.fillHeight: true }
                    PlainText { Layout.alignment: Qt.AlignHCenter; text: app.disasmState === "failed" ? qsTr("Disassembly could not be completed") : qsTr("No instructions to display"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.preferredWidth: Math.min(640, page.width - 120); Layout.alignment: Qt.AlignHCenter
                        horizontalAlignment: Text.AlignHCenter
                        text: app.disasmState === "failed" ? app.disasmError : qsTr("Select an executable in the Executables workspace and press “Entry of selected executable”, or enter a byte range manually. Capstone support in this build: %1.").arg("x86-16, x86-32, x64, ARM, Thumb, AArch64 (subject to linked Capstone)")
                        color: app.disasmState === "failed" ? app.theme.danger : app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                    }
                    TechButton { Layout.alignment: Qt.AlignHCenter; text: qsTr("Open Executables workspace"); onClicked: app.currentPage = "executables" }
                    Item { Layout.fillHeight: true }
                }
            }
        }
        PlainText {
            Layout.fillWidth: true
            text: qsTr("Select an instruction to inspect bytes and operands in the Inspector, view its raw bytes in Hex Viewer, or explain the range with the grounded local Assistant. Relative and absolute targets are reported where Capstone resolves them; indirect branches are marked.")
            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
        }
    }
}
