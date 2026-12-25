import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var acpiSel: app.inspector.kind === "acpi" ? app.inspector : null
    property int detailTab: 0
    property var amlInfo: app.amlInfo || ({})

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("ACPI / AML WORKSPACE")
        title: qsTr("ACPI Explorer")
        subtitle: qsTr("Offline, read-only discovery and validation of ACPI tables, optional ACPICA iasl disassembly and bounded static AML metadata. AML is never executed, physical table addresses are never dereferenced and external-tool interpretation is kept distinct from internal heuristics.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Summary strip: Flow wraps metrics/actions at narrower desktop widths instead of
        // squeezing or overlapping the table workspace underneath.
        Rectangle {
            Layout.fillWidth: true; implicitHeight: summaryFlow.implicitHeight + 18; radius: 5
            color: app.theme.surface; border.width: 1; border.color: app.theme.border
            Flow {
                id: summaryFlow
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                anchors.leftMargin: 10; anchors.rightMargin: 10; anchors.topMargin: 9
                spacing: 12
                Column { spacing: 1
                    PlainText { text: qsTr("DETECTED TABLES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    PlainText { text: page.doc ? ("" + (page.doc.summary.acpiTableCount || 0)) : "0"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 19; font.weight: Font.DemiBold }
                }
                Column { spacing: 1
                    PlainText { text: qsTr("RSDP"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    PlainText { text: page.doc ? (page.doc.summary.rsdpPresent ? (page.doc.acpiSummary.rsdpChecksumValid ? qsTr("found · checksum valid") : qsTr("found · checksum mismatch")) : qsTr("not found at offset 0")) : "-"; color: page.doc && page.doc.summary.rsdpPresent && page.doc.acpiSummary.rsdpChecksumValid ? app.theme.success : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 11 }
                }
                Column { spacing: 1
                    PlainText { text: qsTr("ACPICA / AML STATE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    PlainText {
                        text: page.doc ? qsTr("%1 · %2").arg(page.doc.amlState || "idle").arg((page.amlInfo.backend || "not run")) : "-"
                        color: page.doc && page.doc.amlState === "failed" ? app.theme.danger : page.amlInfo.usedExternal ? app.theme.success : app.theme.muted
                        font.family: app.theme.monoFont; font.pixelSize: 10
                    }
                }
                TechButton { text: qsTr("Analyze ACPICA / AML"); primary: true; enabled: !!page.doc && (page.doc.amlState !== "running") && (page.doc.summary.acpiTableCount || 0) > 0; onClicked: { page.detailTab = 1; app.analyzeAcpiAml(true) } }
                TechButton { text: qsTr("Heuristic only"); enabled: !!page.doc && page.doc.amlState !== "running" && (page.doc.summary.acpiTableCount || 0) > 0; onClicked: { page.detailTab = 1; app.analyzeAcpiAml(false) } }
                TechButton { small: true; text: qsTr("Cancel"); danger: true; visible: page.doc && page.doc.amlState === "running"; onClicked: app.cancelAcpiAmlAnalysis() }
                TechButton { small: true; text: qsTr("Refresh baseline"); enabled: !!page.doc; onClicked: app.refreshBaseline() }
                TechButton { small: true; text: qsTr("Explain table"); enabled: page.acpiSel !== null; onClicked: app.askAssistant("acpi") }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 8

            // Table list
            Rectangle {
                Layout.preferredWidth: Math.min(470, page.width * 0.42)
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: qsTr("VALIDATED ACPI TABLES · click to select"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                            PlainText { visible: page.width > 1100; text: qsTr("OFFSET · LENGTH · CHECKSUM"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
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
                            MouseArea { id: acpiMouse; anchors.fill: parent; hoverEnabled: true; onClicked: { app.selectAcpiRow(model.index); page.detailTab = 0 } }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 8
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 1
                                    RowLayout { spacing: 6
                                        PlainText { text: model.signature; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 12; font.weight: Font.Bold }
                                        PlainText { text: model.summary; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight; Layout.fillWidth: true }
                                    }
                                    PlainText { Layout.fillWidth: true; text: (model.derived ? qsTr("%1 · logical %2 from physical anchor %3 · %4").arg(model.signature).arg(model.logicalOffset).arg(model.physicalOffset).arg(model.provenance) : qsTr("%1 · revision %2 · OEM %3%4").arg(model.offset).arg(model.revision).arg(model.oemId).arg(model.warnings.length > 0 ? qsTr(" · warning") : "")); color: model.warnings.length > 0 ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                }
                                ColumnLayout {
                                    spacing: 1
                                    PlainText { Layout.alignment: Qt.AlignRight; text: model.checksum === "valid" ? qsTr("checksum valid") : qsTr("checksum mismatch"); color: model.checksum === "valid" ? app.theme.success : app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                    PlainText { Layout.alignment: Qt.AlignRight; text: "" + model.length + " bytes"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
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
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: page.doc ? qsTr("No validated ACPI tables discovered") : qsTr("No image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: page.doc ? qsTr("Embedded scanning reports a table only when a recognized signature, in-bounds length, plausible revision/OEM fields and a valid checksum are present together. AML is never executed; physical RSDT/XSDT addresses are not dereferenced.") : qsTr("Open an image to discover ACPI tables."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                        TechButton { Layout.alignment: Qt.AlignHCenter; visible: !page.doc; text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
                        Item { Layout.fillHeight: true }
                    }
                }
            }

            // Detail / ACPICA / namespace / references
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 30; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 6
                            PlainText { visible: page.width > 1100; text: page.acpiSel ? qsTr("TABLE DETAIL · %1").arg(page.acpiSel.title) : qsTr("TABLE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                            Item { Layout.fillWidth: true; visible: page.width <= 1100 }
                            TechButton { small: true; text: qsTr("Fields"); active: page.detailTab === 0; onClicked: page.detailTab = 0 }
                            TechButton { small: true; text: qsTr("ASL"); active: page.detailTab === 1; onClicked: page.detailTab = 1 }
                            TechButton { small: true; text: qsTr("Namespace (%1)").arg(app.amlObjectsModel.count); active: page.detailTab === 2; onClicked: page.detailTab = 2 }
                            TechButton { small: true; text: qsTr("References (%1)").arg(app.amlReferencesModel.count); active: page.detailTab === 3; onClicked: page.detailTab = 3 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 44
                        color: app.theme.bg; border.width: 0
                        ColumnLayout {
                            anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 2
                            Item { Layout.fillHeight: true }
                            PlainText {
                                Layout.fillWidth: true
                                text: {
                                    if (page.doc && page.doc.amlState === "running") return qsTr("Running ACPICA/AML analysis in a bounded background job…")
                                    if ((page.amlInfo.error || "").length > 0) return qsTr("AML error: %1").arg(page.amlInfo.error)
                                    if ((page.amlInfo.summary || "").length > 0) return page.amlInfo.summary
                                    return qsTr("No AML analysis yet. “Analyze ACPICA / AML” uses an installed official iasl executable when available and falls back to bounded internal heuristic metadata; “Heuristic only” never invokes an external tool.")
                                }
                                color: page.amlInfo.usedExternal ? app.theme.success : app.theme.muted
                                font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight
                            }
                            PlainText {
                                visible: (page.amlInfo.iaslVersion || "").length > 0
                                Layout.fillWidth: true
                                text: qsTr("ACPICA iasl %1 · %2 · SHA-256 %3").arg(page.amlInfo.iaslVersion || "").arg(page.amlInfo.iaslPath || "").arg((page.amlInfo.iaslSha256 || "").substring(0, 16))
                                color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle
                            }
                            Item { Layout.fillHeight: true }
                        }
                    }
                    StackLayout {
                        Layout.fillWidth: true; Layout.fillHeight: true
                        currentIndex: page.detailTab

                        // 0: table fields
                        Item {
                            ColumnLayout {
                                anchors.fill: parent; anchors.margins: 8; spacing: 6
                                PlainText { visible: page.acpiSel === null; Layout.fillWidth: true; text: qsTr("Select a validated ACPI table to inspect its decoded fields, original offsets, checksum/OEM metadata, ASL disassembly and namespace objects."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                                ScrollView {
                                    visible: page.acpiSel !== null
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    clip: true; contentWidth: availableWidth
                                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                    // Positioner-owned field rows update safely when a different ACPI table is selected.
                                    Column {
                                        width: parent.width - 8
                                        spacing: 6
                                        Repeater {
                                            model: page.acpiSel ? page.acpiSel.fields : []
                                            Column {
                                                width: parent.width
                                                spacing: 1
                                                PlainText { width: parent.width; text: ("" + modelData.name).toUpperCase(); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.8 }
                                                PlainText { width: parent.width; text: "" + modelData.value; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                                                Rectangle { width: parent.width; height: 1; color: Qt.rgba(app.theme.border.r, app.theme.border.g, app.theme.border.b, 0.45) }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // 1: ASL disassembly text (plain untrusted text)
                        Item {
                            ColumnLayout {
                                anchors.fill: parent; anchors.margins: 8; spacing: 4
                                PlainText { Layout.fillWidth: true; text: qsTr("Disassembled ASL is external-tool interpretation rendered as plain text. It is never executed or applied to hardware. Mixed-listing offsets are relative to the AML payload when available."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                ScrollView {
                                    id: aslScroll
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    clip: true
                                    ScrollBar.horizontal.policy: ScrollBar.AsNeeded
                                    ScrollBar.vertical.policy: ScrollBar.AsNeeded
                                    TextArea {
                                        id: aslArea
                                        readOnly: true
                                        text: app.acpiAslText || ""
                                        textFormat: Text.PlainText
                                        wrapMode: TextEdit.NoWrap
                                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                                        background: Rectangle { color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 3 }
                                    }
                                }
                            }
                        }

                        // 2: Namespace objects
                        Item {
                            ColumnLayout {
                                anchors.fill: parent; anchors.margins: 8; spacing: 5
                                TextField {
                                    Layout.fillWidth: true
                                    placeholderText: qsTr("Search ACPI namespace objects by name, kind, table, detail, confidence…")
                                    text: app.amlQuery
                                    onTextEdited: app.amlQuery = text
                                    font.family: app.theme.monoFont; font.pixelSize: 10
                                    color: app.theme.text; placeholderTextColor: app.theme.faint
                                    background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                                }
                                PlainText { Layout.fillWidth: true; text: app.amlObjectsProxy.count === 0 ? (app.amlObjectsModel.count === 0 ? qsTr("No namespace objects loaded. Run ACPICA/AML analysis to populate the namespace from iasl disassembly or bounded internal heuristic candidates.") : qsTr("No namespace objects match the filter.")) : qsTr("%1 of %2 namespace objects shown (bounded model; selected table rows highlight in ASL when supported).").arg(app.amlObjectsProxy.count).arg(app.amlObjectsModel.count); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                ListView {
                                    id: nsList
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    clip: true
                                    model: app.amlObjectsProxy
                                    spacing: 2
                                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                    delegate: Rectangle {
                                        width: nsList.width; height: 40; radius: 3
                                        color: nsMouse.containsMouse ? app.theme.surface2 : app.theme.bg
                                        border.width: 1; border.color: page.acpiSel && page.acpiSel.sourceIndex === model.tableIndex ? Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.35) : app.theme.border
                                        MouseArea { id: nsMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectAmlTable(model.tableIndex) }
                                        RowLayout {
                                            anchors.fill: parent; anchors.leftMargin: 7; anchors.rightMargin: 7; spacing: 7
                                            PlainText { text: model.kind; color: model.kind === "Method" ? app.theme.secondary : model.kind === "Device" ? app.theme.success : model.powerRelated ? app.theme.warning : app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 110; elide: Text.ElideRight }
                                            ColumnLayout { Layout.fillWidth: true; spacing: 0
                                                PlainText { Layout.fillWidth: true; text: model.name; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideMiddle }
                                                PlainText { Layout.fillWidth: true; text: (model.tableSignature || "") + " #" + model.tableIndex + " · AML+0x" + (model.offset || "0").replace("0x", "") + (model.offsetApproximate ? "~" : "") + " · " + (model.detail || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            PlainText { text: (model.confidence || "") + (model.powerRelated ? " · power" : "") + (model.securityRelated ? " · security" : ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.maximumWidth: 160; elide: Text.ElideRight }
                                        }
                                    }
                                }
                            }
                        }

                        // 3: Cross references / power / security inventory
                        Item {
                            ColumnLayout {
                                anchors.fill: parent; anchors.margins: 8; spacing: 5
                                PlainText { Layout.fillWidth: true; text: qsTr("RESOLVED AND AMBIGUOUS NAMESPACE REFERENCES (first 5,000 shown) · power: %1 object(s) · security-related: %2 object(s)").arg(page.amlInfo.powerCount || 0).arg(page.amlInfo.securityCount || 0); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                ListView {
                                    id: refList
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    clip: true
                                    model: app.amlReferencesModel
                                    spacing: 2
                                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                    delegate: Rectangle {
                                        width: refList.width; height: 26; radius: 3
                                        color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                        RowLayout {
                                            anchors.fill: parent; anchors.leftMargin: 7; anchors.rightMargin: 7; spacing: 8
                                            PlainText { text: model.resolved ? "→" : "?"; color: model.resolved ? app.theme.success : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 10 }
                                            PlainText { Layout.fillWidth: true; text: model.from + "  →  " + model.to; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle }
                                            PlainText { text: model.kind + " · tables " + model.fromTable + "→" + model.toTable + (model.resolved ? "" : " · unresolved/ambiguous"); color: model.resolved ? app.theme.muted : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight; Layout.maximumWidth: 250 }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
