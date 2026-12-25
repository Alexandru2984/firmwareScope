import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: root
    objectName: "intelGraphTab"
    property var graphInfo: app.intelGraph || ({})
    property var graph: graphInfo.graph || ({})
    property var selection: app.intelGraphSelection || ({})
    property var selectedAnalysis: app.intelSelected || ({})
    property var investigation: app.intelInvestigation || ({})
    property string query: ""
    property string kind: "all"
    property bool includeAnnotations: false
    property bool showInferred: true
    property int maxNodes: 420
    property string exportFormat: "json"
    property string exportPath: ""
    property bool exportOverwrite: false
    property var kindKeys: ["all", "firmware", "firmware-volume", "uefi-module", "section", "executable", "file", "dependency-guid", "component", "certificate", "finding", "evidence", "vendor-structure", "annotation"]

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function nodeList() {
        var list = (root.graph.nodes || [])
        var out = []
        for (var i = 0; i < list.length && i < 160; ++i) out.push(list[i])
        return out
    }

    function metadataText(value) {
        try { return JSON.stringify(value || {}) } catch (e) { return "" }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 5
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: graphNote.implicitHeight + 10
            color: Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.08)
            border.width: 1; border.color: Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.3); radius: 4
            PlainText {
                id: graphNote
                anchors.fill: parent; anchors.margins: 5
                text: qsTr("Bounded navigable relationship graph over immutable analysis evidence. Solid edges are confirmed structural metadata relationships; dashed edges are analyst annotations or interpretations. Bounded node/edge caps prevent unbounded generation and report truncation. Connectivity does not prove runtime loading, dispatch, trust or compromise.")
                color: app.theme.accent; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap
            }
        }
        RowLayout {
            Layout.fillWidth: true; spacing: 5
            TextField { Layout.preferredWidth: 240; objectName: "intelGraphQueryField"; text: root.query; placeholderText: qsTr("Search/filter nodes (label, GUID, path, provenance)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.query = text }
            ComboBox { Layout.preferredWidth: 160; model: root.kindKeys; onActivated: root.kind = currentText }
            CheckBox { text: qsTr("Include analyst annotations"); checked: root.includeAnnotations; onToggled: root.includeAnnotations = checked }
            CheckBox { text: qsTr("Show inferred/annotations"); checked: root.showInferred; onToggled: root.showInferred = checked }
            TextField { Layout.preferredWidth: 70; text: "" + root.maxNodes; placeholderText: qsTr("max nodes"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: { var v = parseInt(text); if (!isNaN(v) && v >= 8 && v <= 2000) root.maxNodes = v } }
            TechButton { objectName: "intelGraphBuildButton"; text: qsTr("Build graph"); primary: true; small: true; enabled: (root.graphInfo.state || "") !== "running" && ((root.selectedAnalysis.sha256 || "").length > 0 || (root.investigation.id || "").length > 0); onClicked: app.intelBuildGraph(root.includeAnnotations, root.query, root.kind, root.showInferred, root.maxNodes) }
            TechButton { text: qsTr("Fit view"); small: true; onClicked: graphView.fitView() }
            TechButton { text: qsTr("Cancel"); danger: true; small: true; enabled: (root.graphInfo.state || "") === "running"; onClicked: app.intelCancel() }
        }
        PlainText { Layout.fillWidth: true; text: root.graphInfo.message || qsTr("Build a bounded graph for the selected analysis or forensic investigation evidence. Search/filter runs on the deterministic graph model; zoom/pan/selection are available in the native rendered view."); color: (root.graphInfo.state || "") === "done" ? app.theme.success : ((root.graphInfo.state || "") === "failed" ? app.theme.warning : app.theme.muted); font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
        RowLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 7
            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true
                color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                RelationshipGraphView {
                    id: graphView
                    anchors.fill: parent; anchors.margins: 1
                    graph: root.graph
                    selectedId: root.selection.id || ""
                    highlightText: root.query
                    filterKind: root.kind
                    showInferred: root.showInferred
                    backgroundColor: app.theme.bg
                    textColor: app.theme.text
                    onNodeSelected: function(id) { app.intelSelectGraphNode(id) }
                }
                PlainText {
                    anchors.centerIn: parent
                    visible: (root.graphInfo.state || "") !== "done"
                    text: root.graphInfo.message || qsTr("No intelligence graph built yet. Select a stored analysis or investigation and choose Build graph.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                    width: Math.min(560, parent.width - 60); horizontalAlignment: Text.AlignHCenter
                }
            }
            Rectangle {
                Layout.preferredWidth: 340; Layout.fillHeight: true
                color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 7; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width; spacing: 4
                        PlainText { text: qsTr("GRAPH MODEL & SELECTION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; text: qsTr("Nodes %1 · edges %2 · truncated %3").arg(root.graphInfo.nodeCount || 0).arg(root.graphInfo.edgeCount || 0).arg(root.graphInfo.truncated ? qsTr("yes") : qsTr("no")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        PlainText { Layout.fillWidth: true; visible: (root.graphInfo.analyticalDigest || "").length > 0; text: qsTr("Graph digest %1").arg(root.graphInfo.analyticalDigest || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("SELECTED NODE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; visible: (root.selection.id || "").length === 0; text: qsTr("Click a node in the graph or choose a row from the bounded node list to navigate and inspect structural evidence, provenance and confidence."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 2; visible: (root.selection.id || "").length > 0
                            PlainText { Layout.fillWidth: true; text: root.selection.label || root.selection.id || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("kind %1 · confidence %2 · %3").arg(root.selection.kind || "").arg(root.selection.confidence || "").arg(root.selection.confirmed ? qsTr("confirmed structural/analyst-flagged") : qsTr("inferred/interpretation")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: root.selection.subtitle || ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("provenance: %1").arg(root.selection.provenance || ""); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; visible: (root.selection.path || "").length > 0; text: qsTr("path: %1").arg(root.selection.path || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                            PlainText { Layout.fillWidth: true; text: qsTr("metadata: %1").arg(root.clip(root.metadataText(root.selection.metadata), 700)); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("EXPORT GRAPH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        RowLayout {
                            Layout.fillWidth: true; spacing: 4
                            ComboBox { Layout.preferredWidth: 80; model: ["json", "dot"]; onActivated: root.exportFormat = currentText }
                            TextField { Layout.fillWidth: true; text: root.exportPath; placeholderText: qsTr("Graph output path"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.exportPath = text }
                        }
                        RowLayout {
                            spacing: 4
                            CheckBox { text: qsTr("Allow overwrite"); checked: root.exportOverwrite; onToggled: root.exportOverwrite = checked }
                            TechButton { objectName: "intelGraphExportButton"; text: qsTr("Export graph"); small: true; enabled: root.exportPath.trim().length > 0 && (root.graphInfo.state || "") === "done"; onClicked: app.intelExportGraph(root.exportFormat, root.exportPath, root.exportOverwrite) }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("NODE LIST (BOUNDED %1)").arg(root.nodeList().length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: root.nodeList()
                            Rectangle {
                                Layout.fillWidth: true; implicitHeight: nodeRow.implicitHeight + 6; radius: 2
                                color: (root.selection.id || "") === (modelData.id || "") ? app.theme.selection : app.theme.surface
                                border.width: 1; border.color: app.theme.border
                                RowLayout {
                                    id: nodeRow
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 3; spacing: 4
                                    PlainText { Layout.fillWidth: true; text: (modelData.kind || "") + " · " + (modelData.label || "") + (modelData.confirmed === false ? " (inferred/annotation)" : ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    TechButton { text: qsTr("Select"); small: true; onClicked: app.intelSelectGraphNode(modelData.id || "") }
                                }
                            }
                        }
                        Repeater { model: (root.graphInfo.limitations || []).slice(0, 12); PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                        Repeater { model: (root.graphInfo.warnings || []).slice(0, 12); PlainText { Layout.fillWidth: true; text: qsTr("Warning: %1").arg(modelData); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                    }
                }
            }
        }
    }
}
