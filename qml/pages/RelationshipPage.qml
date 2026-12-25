import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var graph: app.relationshipGraph
    property var summary: app.relationshipSummary
    property var selection: app.relationshipSelection
    property var kindLabels: [qsTr("All nodes"), qsTr("Firmware volumes"), qsTr("FFS files/modules"), qsTr("Sections"), qsTr("Executables"), qsTr("Compressed/decoded layers"), qsTr("Module GUIDs"), qsTr("Imported/exported symbols"), qsTr("Ghidra functions"), qsTr("ACPI tables"), qsTr("Annotations"), qsTr("Revision matches"), qsTr("Truncation markers")]
    property var kindKeys: ["all", "firmware-volume", "file", "section", "executable", "compressed-section", "module-guid", "imported-symbol", "ghidra-function", "acpi-table", "annotation", "acpi-group", "more"]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("EVIDENCE RELATIONSHIP EXPLORER")
        title: qsTr("Relationship Graph")
        subtitle: qsTr("Progressive, bounded native graph of firmware volumes, files, nested compressed layers, module GUID duplicates, executable symbols, imported Ghidra functions, ACPI tables, revision counterparts and user annotations. Solid edges are confirmed structural evidence; dashed edges are inferred or tool interpretations. No execution, signature verification or vendor guess is implied.")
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
            implicitHeight: controls.implicitHeight + 22
            ColumnLayout {
                id: controls
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                anchors.margins: 10
                spacing: 8
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    TextField {
                        id: searchField
                        Layout.preferredWidth: 290
                        placeholderText: qsTr("Search nodes by label, GUID, kind, provenance…")
                        text: app.relationshipSearch
                        font.family: app.theme.monoFont; font.pixelSize: 11
                        color: app.theme.text; placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: searchField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        onTextEdited: app.relationshipSearch = text
                    }
                    ComboBox {
                        id: kindBox
                        Layout.preferredWidth: 190
                        model: page.kindLabels
                        currentIndex: Math.max(0, page.kindKeys.indexOf(app.relationshipFilterKind))
                        onActivated: app.relationshipFilterKind = page.kindKeys[index]
                        font.family: app.theme.uiFont; font.pixelSize: 11
                    }
                    TechButton {
                        small: true
                        text: app.relationshipShowInferred ? qsTr("Inferred: shown") : qsTr("Inferred: hidden")
                        active: app.relationshipShowInferred
                        onClicked: app.relationshipShowInferred = !app.relationshipShowInferred
                    }
                    TechButton { small: true; text: qsTr("Expand/collapse selected"); enabled: app.relationshipSelection.id !== undefined; onClicked: app.toggleRelationshipNode(app.relationshipSelection.id || "") }
                    TechButton { small: true; text: qsTr("Fit view"); onClicked: graphView.fitView() }
                    TechButton { small: true; text: qsTr("Reset graph"); onClicked: app.resetRelationshipGraph() }
                    Item { Layout.fillWidth: true }
                    TechButton { small: true; text: qsTr("Refresh"); onClicked: app.refreshRelationshipGraph() }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 14
                    PlainText { text: app.relationshipStatus; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.fillWidth: true; elide: Text.ElideRight }
                    PlainText { text: qsTr("Wheel: zoom · Drag: pan · Click: select · Double-click: expand/collapse"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 8

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: app.theme.bg
                border.width: 1; border.color: app.theme.border; radius: 6; clip: true

                RelationshipGraphView {
                    id: graphView
                    anchors.fill: parent
                    anchors.margins: 1
                    graph: page.graph
                    selectedId: app.relationshipSelection.id || ""
                    highlightText: app.relationshipSearch
                    filterKind: app.relationshipFilterKind
                    showInferred: app.relationshipShowInferred
                    backgroundColor: app.theme.bg
                    textColor: app.theme.text
                    onNodeSelected: function(id) { app.selectRelationshipNode(id) }
                    onNodeActivated: function(id) { app.expandRelationshipNode(id) }
                }

                ColumnLayout {
                    visible: (page.graph.nodeCount || 0) === 0
                    anchors.centerIn: parent
                    width: Math.min(620, parent.width - 80)
                    spacing: 9
                    PlainText { Layout.alignment: Qt.AlignHCenter; text: app.imageCount > 0 ? qsTr("No relationship nodes available") : qsTr("No firmware image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: app.imageCount > 0 ? qsTr("Open a parsed firmware image and press Refresh. Graph generation is bounded and expands progressively from the root image node.") : qsTr("Open a firmware image to explore its evidence relationships. Firmware bytes are never executed or modified."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                }

                Rectangle {
                    anchors.left: parent.left; anchors.bottom: parent.bottom; anchors.margins: 10
                    visible: (page.graph.nodeCount || 0) > 0
                    width: legendFlow.implicitWidth + 18; height: 28; radius: 4
                    color: Qt.rgba(app.theme.surface.r, app.theme.surface.g, app.theme.surface.b, 0.92)
                    border.width: 1; border.color: app.theme.border
                    RowLayout {
                        id: legendFlow
                        anchors.centerIn: parent; spacing: 10
                        Rectangle { width: 16; height: 2; color: app.theme.secondary }
                        PlainText { text: qsTr("confirmed evidence"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        Rectangle { width: 16; height: 2; color: app.theme.warning }
                        PlainText { text: qsTr("inferred / tool interpretation"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        Rectangle { width: 2; height: 12; color: app.theme.secondary }
                        PlainText { text: qsTr("selected"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    }
                }
            }

            Rectangle {
                Layout.preferredWidth: 360
                Layout.fillHeight: true
                color: app.theme.surface
                border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 7

                    PlainText { text: qsTr("NODE DETAILS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true
                        text: app.relationshipSelection.id !== undefined && app.relationshipSelection.id.length > 0
                              ? (app.relationshipSelection.label || app.relationshipSelection.id)
                              : qsTr("Select a node in the graph or textual list")
                        color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 14; font.weight: Font.DemiBold; wrapMode: Text.Wrap
                    }
                    PlainText {
                        visible: app.relationshipSelection.id !== undefined && app.relationshipSelection.id.length > 0
                        Layout.fillWidth: true
                        text: app.relationshipSelection.id !== undefined
                              ? qsTr("%1 · %2\nConfidence: %3 · %4")
                                .arg(app.relationshipSelection.kind || "")
                                .arg(app.relationshipSelection.subtitle || "")
                                .arg(app.relationshipSelection.confidence || "")
                                .arg(app.relationshipSelection.confirmed ? qsTr("confirmed relationship/evidence") : qsTr("inferred or tool interpretation"))
                              : qsTr("Provenance, offsets and connected edges appear here. All firmware-derived strings are shown as plain text.")
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                    }
                    Rectangle {
                        visible: app.relationshipSelection.id !== undefined && app.relationshipSelection.id.length > 0
                        Layout.fillWidth: true
                        implicitHeight: provText.implicitHeight + 14
                        color: app.theme.surface2; radius: 4; border.width: 1; border.color: app.theme.border
                        PlainText { id: provText; anchors.fill: parent; anchors.margins: 7; text: app.relationshipSelection.provenance || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }
                    PlainText { visible: app.relationshipSelection.id !== undefined && (app.relationshipSelection.physicalOffset || "").length > 0; Layout.fillWidth: true; text: qsTr("physical %1 · logical %2 · source %3").arg(app.relationshipSelection.physicalOffset || "").arg(app.relationshipSelection.logicalOffset || "").arg(app.relationshipSelection.sourceKind || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    PlainText { visible: app.relationshipSelection.id !== undefined && (app.relationshipSelection.annotationText || "").length > 0; Layout.fillWidth: true; text: qsTr("Annotation: %1").arg(app.relationshipSelection.annotationText || ""); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    RowLayout {
                        visible: app.relationshipSelection.id !== undefined
                        Layout.fillWidth: true; spacing: 6
                        TechButton { small: true; text: qsTr("Tree / source"); onClicked: app.navigateRelationshipNodeToSource() }
                        TechButton { small: true; text: qsTr("Hex bytes"); onClicked: app.navigateRelationshipNodeToHex() }
                        TechButton { small: true; text: qsTr("Explain"); onClicked: app.explainRelationshipNode() }
                    }
                    PlainText { text: qsTr("CONNECTED EDGES (%1)").arg(app.relationshipSelection.edges ? app.relationshipSelection.edges.length : 0); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    ListView {
                        Layout.fillWidth: true
                        Layout.preferredHeight: Math.min(110, Math.max(28, count * 26))
                        clip: true
                        model: app.relationshipSelection.edges || []
                        delegate: PlainText {
                            width: ListView.view.width
                            height: 26
                            text: (modelData.confirmed ? "● " : "◌ ") + (modelData.kind || "") + " · " + (modelData.label || "") + " · " + (modelData.confidence || "")
                            color: modelData.confirmed ? app.theme.secondary : app.theme.warning
                            font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight
                        }
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("ACCESSIBLE TEXT LIST (%1 visible)").arg(app.relationshipList.length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    ListView {
                        id: textList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: app.relationshipList
                        spacing: 2
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: textList.width
                            height: 38
                            radius: 3
                            color: app.relationshipSelection.id === modelData.id ? app.theme.selection : (rowMouse.containsMouse ? app.theme.surface2 : "transparent")
                            border.width: 1
                            border.color: app.relationshipSelection.id === modelData.id ? app.theme.accent : "transparent"
                            MouseArea {
                                id: rowMouse
                                anchors.fill: parent
                                hoverEnabled: true
                                onClicked: app.selectRelationshipNode(modelData.id)
                                onDoubleClicked: app.expandRelationshipNode(modelData.id)
                            }
                            ColumnLayout {
                                anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 0
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 5
                                    PlainText { text: modelData.confirmed ? "●" : "◌"; color: modelData.confirmed ? app.theme.secondary : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    PlainText { Layout.fillWidth: true; text: modelData.label || modelData.id; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                                    PlainText { text: modelData.kind || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                }
                                PlainText { Layout.fillWidth: true; text: (modelData.subtitle || "") + " · " + (modelData.confidence || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                        }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Text list mirrors graph nodes for keyboard/screen-reader access. Double-click or expand/collapse loads bounded children progressively; truncation is always explicit."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                }
            }
        }
    }
}
