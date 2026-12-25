import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var graph: page.doc ? page.doc.dependencyGraph : ({})
    property var filterLabels: [qsTr("All nodes"), qsTr("Resolved modules"), qsTr("Unresolved references"), qsTr("Cycle members")]
    property var filterKeys: ["all", "resolved", "unresolved", "cycles"]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("STATIC MODULE RELATIONSHIPS")
        title: qsTr("Dependency Graph")
        subtitle: qsTr("GUID relationships parsed statically from DXE/MM dependency expressions. Edges are confirmed explicit GUID references when a matching file exists; unresolved references stay visibly unresolved.")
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
            implicitHeight: graphTop.implicitHeight + 26
            ColumnLayout {
                id: graphTop
                anchors.fill: parent; spacing: 7
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    TextField {
                        id: search
                        Layout.preferredWidth: 280
                        placeholderText: qsTr("Highlight node by name or GUID…")
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: search.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ComboBox {
                        Layout.preferredWidth: 170
                        model: page.filterLabels
                        currentIndex: 0
                        onActivated: graphView.filterMode = page.filterKeys[index]
                        font.family: app.theme.uiFont; font.pixelSize: 11
                    }
                    TechButton { text: qsTr("Fit view"); onClicked: graphView.fitView() }
                    TechButton { text: qsTr("Export SVG…"); enabled: (page.graph.nodeCount || 0) > 0; onClicked: app.exportDependencyGraph("svg") }
                    TechButton { text: qsTr("Export JSON…"); enabled: (page.graph.nodeCount || 0) > 0; onClicked: app.exportDependencyGraph("json") }
                    Item { Layout.fillWidth: true }
                    TechButton { text: qsTr("Analyze dependencies"); enabled: !!page.doc && app.dependencyInfo.state !== "running"; onClicked: app.runDependencyAnalysis() }
                    TechButton { text: qsTr("Cancel dependencies"); danger: true; visible: app.dependencyInfo.state === "running"; onClicked: app.cancelDependencyAnalysis() }
                    TechButton { text: qsTr("Explain selected node"); enabled: app.inspector.kind === "graph"; onClicked: app.askAssistant("graph") }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 16
                    PlainText { text: page.doc ? qsTr("%1 GUID node(s)").arg(page.graph.nodeCount || 0) : qsTr("No image"); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { text: page.doc ? qsTr("%1 reference edge(s)").arg(page.graph.edgeCount || 0) : ""; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { text: page.doc ? qsTr("%1 unresolved").arg(page.graph.unresolvedCount || 0) : ""; color: (page.graph.unresolvedCount || 0) > 0 ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { text: page.doc ? qsTr("%1 in cycles").arg(page.graph.cycleCount || 0) : ""; color: (page.graph.cycleCount || 0) > 0 ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { visible: page.graph.truncated === true; text: qsTr("Graph limited to 500 nodes (truncated)"); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    Item { Layout.fillWidth: true }
                    PlainText { text: qsTr("Wheel: zoom · Drag: pan · Click: select node (inspector)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                }
                PlainText {
                    visible: (app.dependencyInfo.summary || "").length > 0
                    Layout.fillWidth: true
                    text: app.dependencyInfo.summary || ""
                    color: (app.dependencyInfo.cycleCount || 0) > 0 ? app.theme.warning : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.bg
            border.width: 1; border.color: app.theme.border; radius: 6; clip: true

            DependencyGraphView {
                id: graphView
                anchors.fill: parent
                anchors.margins: 1
                graph: page.graph
                selectedGuid: app.inspector.graphGuid || ""
                highlightText: search.text
                filterMode: "all"
                backgroundColor: app.theme.bg
                textColor: app.theme.text
                onNodeSelected: function(guid) { app.selectGraphNode(guid) }
            }

            // Empty state
            ColumnLayout {
                visible: !page.doc || (page.graph.nodeCount || 0) === 0
                anchors.centerIn: parent
                width: Math.min(680, parent.width - 80)
                spacing: 9
                PlainText { Layout.alignment: Qt.AlignHCenter; text: page.doc ? qsTr("No GUID dependency relationships available") : qsTr("No image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 19; font.weight: Font.DemiBold }
                PlainText {
                    Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                    text: page.doc ? qsTr("The graph is built from parsed DXE (0x13) and MM (0x1C) dependency-expression sections whose GUID references decode statically. PEI dependency expressions use a different grammar and are shown as unsupported raw sections rather than guessed. File order inside a firmware volume is never used to infer execution order. A sparse or empty graph can be normal for images without DXE/MM depex sections.")
                        : qsTr("Open a firmware image to build its static dependency-expression graph. Only explicit GUID references are shown; no execution ordering is inferred.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                }
                TechButton { Layout.alignment: Qt.AlignHCenter; visible: !page.doc; text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
                TechButton { Layout.alignment: Qt.AlignHCenter; visible: !!page.doc; text: qsTr("Open Firmware Explorer"); onClicked: app.currentPage = "explorer" }
            }

            // Legend
            Rectangle {
                visible: (page.graph.nodeCount || 0) > 0
                anchors.left: parent.left; anchors.bottom: parent.bottom; anchors.margins: 10
                implicitWidth: legendRow.implicitWidth + 18; implicitHeight: 28
                radius: 4; color: Qt.rgba(app.theme.surface.r, app.theme.surface.g, app.theme.surface.b, 0.92); border.width: 1; border.color: app.theme.border
                RowLayout {
                    id: legendRow
                    anchors.centerIn: parent; spacing: 10
                    Rectangle { width: 11; height: 11; radius: 2; color: app.theme.surface2; border.width: 1; border.color: "#335a66" }
                    PlainText { text: qsTr("resolved"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    Rectangle { width: 11; height: 11; radius: 2; color: "#3a2a16"; border.width: 1; border.color: app.theme.accent }
                    PlainText { text: qsTr("unresolved"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    Rectangle { width: 11; height: 11; radius: 2; color: "#3a1d20"; border.width: 1; border.color: app.theme.danger }
                    PlainText { text: qsTr("cycle member"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    Rectangle { width: 4; height: 11; radius: 1; color: app.theme.secondary }
                    PlainText { text: qsTr("selected"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                }
            }
        }
        PlainText {
            Layout.fillWidth: true
            text: qsTr("Edges: explicit GUID references in static dependency expressions. A confirmed edge means a referenced GUID matches a parsed file GUID in this image; it is not a runtime dependency proof, and cycles are reported as structural observations only.")
            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
        }
    }
}
