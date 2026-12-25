import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    objectName: "intelligencePage"

    property var info: app.intelInfo || ({})
    property var selected: app.intelSelected || ({})
    property var comparison: app.intelComparison || ({})
    property var preview: app.intelPreview || ({})
    property string workspaceText: app.intelWorkspace || ""
    property string analyzePath: ""
    property string selectedFindingId: ""
    property string sevFilter: ""
    property string confFilter: ""
    property string catFilter: ""
    property string findingQuery: ""
    property string artifactQuery: ""
    property int selectedNodeIndex: -1
    property string baselineKey: ""
    property string targetKey: ""
    property string reportFormat: "json"
    property string reportPath: ""
    property bool reportOverwrite: false
    property string sbomFormat: "spdx"
    property string sbomPath: ""
    property bool sbomOverwrite: false

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function fmt4(value) {
        var n = Number(value)
        return isNaN(n) ? "0.0000" : n.toFixed(4)
    }

    function stateColor(state) {
        if (state === "failed" || state === "error") return app.theme.danger
        if (state === "cancelled" || state === "running" || state === "partial") return app.theme.warning
        if (state === "done" || state === "supported") return app.theme.success
        return app.theme.muted
    }

    function severityColor(severity) {
        if (severity === "high") return app.theme.danger
        if (severity === "medium") return app.theme.warning
        if (severity === "low") return app.theme.accent
        return app.theme.muted
    }

    function filteredFindings() {
        var dependency = app.intelSelected
        return app.intelFilterFindings(page.sevFilter, page.confFilter, page.catFilter, page.findingQuery)
    }

    function filteredArtifacts() {
        var list = (page.selected.artifacts || [])
        var q = page.artifactQuery.trim().toLowerCase()
        var out = []
        for (var i = 0; i < list.length && out.length < 2000; ++i) {
            var a = list[i]
            if (q.length > 0) {
                var hay = ((a.path || "") + " " + (a.name || "") + " " + (a.kind || "") + " " + (a.fileType || "")).toLowerCase()
                if (hay.indexOf(q) < 0) continue
            }
            out.push(a)
        }
        return out
    }

    function filteredInventory() {
        var list = (page.selected.inventory || [])
        var q = page.artifactQuery.trim().toLowerCase()
        var out = []
        for (var i = 0; i < list.length && out.length < 2000; ++i) {
            var e = list[i]
            if (q.length > 0) {
                var hay = ((e.path || "") + " " + (e.category || "") + " " + (e.className || "")).toLowerCase()
                if (hay.indexOf(q) < 0) continue
            }
            out.push(e)
        }
        return out
    }

    Component.onCompleted: {
        app.intelRefreshHistory()
    }

    Connections {
        target: app
        function onIntelComparisonChanged() {
            if ((app.intelComparison || {}).id !== undefined)
                page.baselineKey = (app.intelComparison || {}).baselineCacheKey || ""
            if ((app.intelComparison || {}).id !== undefined)
                page.targetKey = (app.intelComparison || {}).targetCacheKey || ""
        }
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("OFFLINE EVIDENCE-DRIVEN FIRMWARE INTELLIGENCE")
        title: qsTr("Firmware Intelligence")
        subtitle: qsTr("Bounded read-only ingestion, recursive inspection, architecture-aware binary intelligence, evidence-backed static security findings, SBOM and differential comparison. Absence of findings never establishes that a firmware image is secure; unsupported formats are reported explicitly.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 6

        Rectangle {
            Layout.fillWidth: true
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            implicitHeight: controlsCol.implicitHeight + 16
            ColumnLayout {
                id: controlsCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 8
                spacing: 5
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 5
                    PlainText { text: qsTr("Workspace"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TextField {
                        Layout.preferredWidth: 310
                        objectName: "intelWorkspaceField"
                        text: page.workspaceText
                        placeholderText: qsTr("Project-local disk-backed workspace directory")
                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                        onTextEdited: page.workspaceText = text
                        onAccepted: app.intelWorkspace = page.workspaceText
                    }
                    TechButton { text: qsTr("Set workspace"); small: true; onClicked: app.intelWorkspace = page.workspaceText }
                    PlainText { Layout.fillWidth: true; text: qsTr("Active: %1").arg(page.clip(app.intelWorkspace || "", 100)); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 5
                    TextField {
                        Layout.fillWidth: true
                        objectName: "intelPathField"
                        text: page.analyzePath
                        placeholderText: qsTr("Firmware image path (regular file; symlinks/non-regular files refused)")
                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                        onTextEdited: page.analyzePath = text
                        onAccepted: { if (text.length > 0) app.intelAnalyze(text) }
                    }
                    TechButton { objectName: "intelChooseButton"; text: qsTr("Choose image…"); small: true; onClicked: app.intelChooseFirmware() }
                    TechButton { objectName: "intelAnalyzeButton"; text: qsTr("Analyze"); primary: true; small: true; enabled: page.analyzePath.trim().length > 0 && (page.info.state || "") !== "running"; onClicked: app.intelAnalyze(page.analyzePath) }
                    TechButton { objectName: "intelCancelButton"; text: qsTr("Cancel"); danger: true; small: true; enabled: (page.info.state || "") === "running"; onClicked: app.intelCancel() }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    PlainText { Layout.fillWidth: true; text: (page.info.message || qsTr("Select a firmware image to begin static intelligence analysis.")); color: page.stateColor(page.info.state || "idle"); font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    ProgressBar { Layout.preferredWidth: 160; from: 0; to: 100; value: page.info.progress || 0 }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 8
                spacing: 5

                TabBar {
                    id: intelTabs
                    objectName: "intelTabBar"
                    Layout.fillWidth: true
                    spacing: 2
                    TabButton { objectName: "intelTabDashboard"; text: qsTr("Firmware Dashboard"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabExplorer"; text: qsTr("Explorer & Previews"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabFindings"; text: qsTr("Security Findings"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabComparison"; text: qsTr("Firmware Comparison"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabJobs"; text: qsTr("Analysis Jobs & Reports"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabUefi"; text: qsTr("UEFI Modules"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabGhidra"; text: qsTr("Ghidra RE"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabForensics"; text: qsTr("Forensics"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "intelTabGraph"; text: qsTr("Relationship Graph"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                }

                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    currentIndex: intelTabs.currentIndex

                    // ------------------------------------------------------------
                    // Dashboard
                    // ------------------------------------------------------------
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            spacing: 6
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6
                                TechButton { text: qsTr("Refresh history"); small: true; onClicked: app.intelRefreshHistory() }
                                TechButton { text: qsTr("Open in Virtual Lab"); small: true; onClicked: app.currentPage = "laboratory" }
                                TechButton { text: qsTr("Development Studio"); small: true; onClicked: app.currentPage = "development" }
                                PlainText { Layout.fillWidth: true; text: qsTr("Stored analyses: %1 · stored comparisons: %2").arg((app.intelAnalyses || []).length).arg((app.intelComparisons || []).length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                spacing: 8
                                Rectangle {
                                    Layout.preferredWidth: 360
                                    Layout.fillHeight: true
                                    color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ColumnLayout {
                                        anchors.fill: parent; anchors.margins: 8; spacing: 4
                                        PlainText { text: qsTr("IMPORTED FIRMWARE ANALYSES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                        PlainText { Layout.fillWidth: true; visible: (app.intelAnalyses || []).length === 0; text: qsTr("No stored firmware analyses in this workspace yet. Choose a firmware image and run Analyze."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        ListView {
                                            Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 4
                                            model: app.intelAnalyses || []
                                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                            delegate: Rectangle {
                                                width: ListView.view.width; implicitHeight: rowCol.implicitHeight + 12; radius: 4
                                                color: (page.selected.cacheKey || "") === (modelData.cacheKey || "") ? app.theme.selection : app.theme.surface
                                                border.width: 1; border.color: app.theme.border
                                                ColumnLayout {
                                                    id: rowCol
                                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                                    spacing: 2
                                                    PlainText { Layout.fillWidth: true; text: (modelData.imageName || "") + " · " + (modelData.formatKey || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                                    PlainText { Layout.fillWidth: true; text: page.clip(modelData.sha256 || "", 24) + "… · " + (modelData.architecture || "unknown") + " · " + (modelData.imageSize || 0) + " B"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Components %1 · findings %2 · status %3").arg(modelData.componentCount || 0).arg(modelData.findingsCount || 0).arg(modelData.supportStatus || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                    RowLayout {
                                                        spacing: 4
                                                        TechButton { text: qsTr("Select"); small: true; onClicked: app.intelSelectAnalysis(modelData.cacheKey || "") }
                                                        TechButton { text: qsTr("Preview findings"); small: true; onClicked: { app.intelSelectAnalysis(modelData.cacheKey || ""); intelTabs.currentIndex = 2 } }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ScrollView {
                                        anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                        ColumnLayout {
                                            width: parent.width; spacing: 5
                                            PlainText { text: qsTr("SELECTED FIRMWARE INTELLIGENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                            PlainText { Layout.fillWidth: true; visible: (page.selected.sha256 || "").length === 0; text: qsTr("No firmware analysis selected. Choose an image above or select a stored analysis from history."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                            ColumnLayout {
                                                Layout.fillWidth: true; spacing: 4; visible: (page.selected.sha256 || "").length > 0
                                                PlainText { Layout.fillWidth: true; text: (page.selected.imageName || "") + " · " + (page.selected.formatLabel || page.selected.formatKey || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 13; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("SHA-256: %1 · %2 bytes").arg(page.clip(page.selected.sha256 || "", 64)).arg(page.selected.imageSize || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Format: %1 [%2] · detection confidence %3 · support: %4").arg(page.clip(page.selected.formatKey || "", 48)).arg(page.clip(page.selected.formatLabel || "", 64)).arg(page.selected.formatConfidence || "").arg(page.selected.supportStatus || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Architectures: %1 · nodes %2 · files %3 · filesystems %4 · executables %5 · binaries %6").arg(((page.selected.architectures || []).join(", ")) || qsTr("not determined")).arg(page.selected.nodeCount || 0).arg(page.selected.fileCount || 0).arg(page.selected.filesystemCount || 0).arg(page.selected.executableCount || 0).arg((page.selected.binaries || []).length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Entropy mean %1 / max %2 bits/byte · high-entropy windows %3 · decompressed bytes %4").arg(page.fmt4(page.selected.entropyMean)).arg(page.fmt4(page.selected.entropyMax)).arg(page.selected.highEntropyWindows || 0).arg(page.selected.decompressedBytes || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Components: %1 (reference DB %2) · offline advisory matches: %3 · security ruleset %4").arg((page.selected.components || []).length).arg(page.selected.componentReferenceDbVersion || "unknown").arg((page.selected.advisories || []).length).arg(page.selected.rulesetVersion || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                                PlainText { text: qsTr("SECURITY FINDINGS SUMMARY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Total %1 · high %2 · medium %3 · low %4 · info %5 · confirmed %6 · probable %7 · heuristic %8").arg((page.selected.findings || []).length).arg(((page.selected.findingSummary || {}).bySeverity || {}).high || 0).arg(((page.selected.findingSummary || {}).bySeverity || {}).medium || 0).arg(((page.selected.findingSummary || {}).bySeverity || {}).low || 0).arg(((page.selected.findingSummary || {}).bySeverity || {}).info || 0).arg(((page.selected.findingSummary || {}).byConfidence || {}).confirmed || 0).arg(((page.selected.findingSummary || {}).byConfidence || {}).probable || 0).arg(((page.selected.findingSummary || {}).byConfidence || {}).heuristic || 0); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                Rectangle { Layout.fillWidth: true; color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.10); border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.45); radius: 4; implicitHeight: disclaimerText.implicitHeight + 12
                                                    PlainText { id: disclaimerText; anchors.fill: parent; anchors.margins: 6; text: qsTr("Static evidence only. No firmware, script or binary was executed, extracted or booted. Absence of findings does not establish that this firmware image is secure, vulnerability-free or compliant; review limitations and verify findings independently."); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                }
                                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                                PlainText { text: qsTr("BINARY INTELLIGENCE (%1)").arg((page.selected.binaries || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                                PlainText { Layout.fillWidth: true; visible: (page.selected.binaries || []).length === 0; text: qsTr("No executable images were inspected in this firmware."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                                Repeater {
                                                    model: (page.selected.binaries || []).slice(0, 32)
                                                    Rectangle { Layout.fillWidth: true; implicitHeight: bcol.implicitHeight + 10; radius: 4; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                                        ColumnLayout { id: bcol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6; spacing: 2
                                                            PlainText { Layout.fillWidth: true; text: (modelData.path || "") + " · " + (modelData.format || "") + " · " + (modelData.architecture || "") + " · " + (modelData.bits || 0) + "-bit " + (modelData.endianness || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                                            PlainText { Layout.fillWidth: true; text: qsTr("entry 0x%1 · PIE %2 · dynamic %3 · stripped %4 · build-id %5 · magic %6").arg((modelData.entryPoint || "0x0")).arg(modelData.isPie ? "yes" : "no").arg(modelData.isDynamic ? "yes" : "no").arg(modelData.strippedForSymbols ? "yes" : "no").arg(page.clip(modelData.buildId || "", 40)).arg(page.clip(modelData.magicHex || "", 16)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; visible: (modelData.embeddedStrings || []).length > 0; text: qsTr("Embedded strings (bounded): %1").arg((modelData.embeddedStrings || []).slice(0, 4).join(" | ")); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; text: qsTr("sections %1 · segments %2 · imports %3 · exports %4 · needed %5").arg((modelData.sections || []).length).arg((modelData.segments || []).length).arg(modelData.importedSymbolCount || 0).arg(modelData.exportedSymbolCount || 0).arg((modelData.neededLibraries || []).join(", ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; text: qsTr("Hardening: %1").arg((modelData.hardening || []).map(function(h) { return h.id + "=" + h.status }).join(" · ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; visible: modelData.fileEntropyComputed === true; text: qsTr("Sampled file entropy: %1 bits/byte (%2 sampled bytes; statistical observation only)").arg(page.fmt4(modelData.fileEntropy || 0)).arg(modelData.fileEntropySampledBytes || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; visible: (modelData.sections || []).some(function(s) { return s.entropyComputed === true }); text: qsTr("Section entropy: %1").arg((modelData.sections || []).filter(function(s) { return s.entropyComputed === true }).slice(0, 6).map(function(s) { return (s.name || "?") + "=" + page.fmt4(s.entropy || 0) }).join(" · ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                        }
                                                    }
                                                }
                                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                                PlainText { text: qsTr("LIMITATIONS AND WARNINGS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                                Repeater { model: (page.selected.errors || []); PlainText { Layout.fillWidth: true; text: qsTr("Error: %1").arg(modelData); color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap } }
                                                Repeater { model: (page.selected.warnings || []); PlainText { Layout.fillWidth: true; text: qsTr("Warning: %1").arg(modelData); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap } }
                                                Repeater { model: (page.selected.limitations || []); PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap } }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Analytical digest: %1").arg(page.selected.analyticalDigest || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ------------------------------------------------------------
                    // Explorer & previews
                    // ------------------------------------------------------------
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            spacing: 5
                            RowLayout {
                                Layout.fillWidth: true; spacing: 5
                                TextField { Layout.fillWidth: true; text: page.artifactQuery; placeholderText: qsTr("Filter artifact or inventory paths and kinds"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; onTextEdited: page.artifactQuery = text }
                                PlainText { text: qsTr("Artifacts %1 · inventory %2").arg((page.selected.artifacts || []).length).arg((page.selected.inventory || []).length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                            }
                            RowLayout {
                                Layout.fillWidth: true; Layout.fillHeight: true; spacing: 7
                                Rectangle {
                                    Layout.preferredWidth: 460; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ColumnLayout { anchors.fill: parent; anchors.margins: 7; spacing: 4
                                        PlainText { text: qsTr("ARTIFACT TREE (BOUNDED)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                        ListView {
                                            Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                                            model: page.filteredArtifacts()
                                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                            delegate: Rectangle {
                                                width: ListView.view.width; implicitHeight: artRow.implicitHeight + 8; radius: 3
                                                color: page.selectedNodeIndex === (modelData.index || -1) ? app.theme.selection : app.theme.surface
                                                border.width: 1; border.color: app.theme.border
                                                RowLayout { id: artRow; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 4; spacing: 4
                                                    PlainText { text: (modelData.kind || "?") + " · " + (modelData.path || modelData.name || ""); Layout.fillWidth: true; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                    PlainText { text: (modelData.size || 0) + " B"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                                    TechButton { text: qsTr("Select"); small: true; onClicked: { page.selectedNodeIndex = modelData.index || -1; page.preview = { state: "idle" } } }
                                                }
                                            }
                                        }
                                        PlainText { Layout.fillWidth: true; visible: (page.selected.artifacts || []).length === 0; text: qsTr("No artifact tree is loaded. Run or select an analysis."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ScrollView { anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                        ColumnLayout { width: parent.width; spacing: 5
                                            PlainText { text: qsTr("SAFE ARTIFACT PREVIEW"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                            RowLayout { Layout.fillWidth: true; spacing: 5
                                                PlainText { Layout.fillWidth: true; text: page.selectedNodeIndex >= 0 ? qsTr("Selected node #%1").arg(page.selectedNodeIndex) : qsTr("Select an artifact row, then request a bounded preview."); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                TechButton { text: qsTr("Preview selected node"); small: true; enabled: page.selectedNodeIndex >= 0 && (page.preview.state || "") !== "running"; onClicked: app.intelPreviewNode(page.selectedNodeIndex) }
                                            }
                                            PlainText { Layout.fillWidth: true; text: (page.preview.summary || page.preview.message || qsTr("Previews are bounded, read-only and never execute content. Binary content is shown as a hex dump; changing source bytes are refused by SHA-256 verification.")); color: page.stateColor(page.preview.state || "idle"); font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                            Rectangle { Layout.fillWidth: true; color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; implicitHeight: Math.max(120, Math.min(480, previewText.implicitHeight + 16))
                                                TextArea { id: previewText; anchors.fill: parent; anchors.margins: 8; readOnly: true; selectByMouse: true; text: page.preview.content || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: TextEdit.WrapAnywhere; textFormat: TextEdit.PlainText; background: null }
                                            }
                                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                            PlainText { text: qsTr("NORMALIZED FILESYSTEM INVENTORY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                            ListView {
                                                Layout.fillWidth: true; height: Math.min(260, Math.max(60, (page.filteredInventory().length) * 24)); clip: true; spacing: 2
                                                model: page.filteredInventory()
                                                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                                delegate: Rectangle { width: ListView.view.width; height: 22; radius: 2; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                                    RowLayout { anchors.fill: parent; anchors.margins: 3; spacing: 5
                                                        PlainText { Layout.fillWidth: true; text: (modelData.path || "") + " · " + (modelData.className || "") + "/" + (modelData.category || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                        PlainText { text: (modelData.mode || "0000") + " · " + (modelData.size || 0) + " B"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                                        PlainText { text: page.clip(modelData.sha256 || "", 12); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                                    }
                                                }
                                            }
                                            PlainText { Layout.fillWidth: true; visible: (page.selected.inventory || []).length === 0; text: qsTr("No normalized filesystem inventory is available for this image."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ------------------------------------------------------------
                    // Findings
                    // ------------------------------------------------------------
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            spacing: 5
                            RowLayout {
                                Layout.fillWidth: true; spacing: 5
                                TextField { Layout.preferredWidth: 130; text: page.findingQuery; placeholderText: qsTr("Search findings"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; onTextEdited: page.findingQuery = text }
                                ComboBox { Layout.preferredWidth: 120; model: ["", "high", "medium", "low", "info"]; currentIndex: page.sevFilter === "" ? 0 : (page.sevFilter === "high" ? 1 : page.sevFilter === "medium" ? 2 : page.sevFilter === "low" ? 3 : 4); onActivated: page.sevFilter = currentText }
                                ComboBox { Layout.preferredWidth: 130; model: ["", "confirmed", "probable", "heuristic"]; currentIndex: page.confFilter === "" ? 0 : (page.confFilter === "confirmed" ? 1 : page.confFilter === "probable" ? 2 : 3); onActivated: page.confFilter = currentText }
                                TextField { Layout.preferredWidth: 170; text: page.catFilter; placeholderText: qsTr("Category e.g. credentials"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; onTextEdited: page.catFilter = text }
                                PlainText { Layout.fillWidth: true; text: qsTr("%1 shown of %2").arg(page.filteredFindings().length).arg((page.selected.findings || []).length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Severity and confidence explain the certainty and potential impact of static evidence only. Credential values and private-key bodies are redacted from evidence; matched text is not proof of exploitability or runtime use."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            RowLayout {
                                Layout.fillWidth: true; Layout.fillHeight: true; spacing: 7
                                Rectangle {
                                    Layout.preferredWidth: 450; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ListView {
                                        anchors.fill: parent; anchors.margins: 6; clip: true; spacing: 3
                                        model: page.filteredFindings()
                                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                        delegate: Rectangle {
                                            width: ListView.view.width; implicitHeight: fRow.implicitHeight + 10; radius: 4
                                            color: page.selectedFindingId === (modelData.id || "") ? app.theme.selection : app.theme.surface
                                            border.width: 1; border.color: app.theme.border
                                            ColumnLayout { id: fRow; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6; spacing: 2
                                                RowLayout { spacing: 5
                                                    Rectangle { implicitWidth: sevTxt.implicitWidth + 10; implicitHeight: 16; radius: 3; color: Qt.rgba(page.severityColor(modelData.severity).r, page.severityColor(modelData.severity).g, page.severityColor(modelData.severity).b, 0.15); border.width: 1; border.color: page.severityColor(modelData.severity)
                                                        PlainText { id: sevTxt; anchors.centerIn: parent; text: modelData.severity || ""; color: page.severityColor(modelData.severity); font.family: app.theme.monoFont; font.pixelSize: 7; font.weight: Font.DemiBold }
                                                    }
                                                    PlainText { text: (modelData.confidence || "") + " · " + (modelData.ruleId || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                                    PlainText { Layout.fillWidth: true; text: modelData.id || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; horizontalAlignment: Text.AlignRight; elide: Text.ElideRight }
                                                }
                                                PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: (modelData.category || "") + " · " + (modelData.affectedPath || "(no path)"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                TechButton { text: qsTr("Show evidence & remediation"); small: true; onClicked: page.selectedFindingId = modelData.id || "" }
                                            }
                                        }
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                    ScrollView { anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                        ColumnLayout { width: parent.width; spacing: 5
                                            PlainText { text: qsTr("FINDING EVIDENCE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                            Repeater {
                                                model: (page.selected.findings || []).filter(function(f) { return (f.id || "") === page.selectedFindingId })
                                                ColumnLayout {
                                                    Layout.fillWidth: true; spacing: 4
                                                    PlainText { Layout.fillWidth: true; text: (modelData.title || "") + " (" + (modelData.severity || "") + " / " + (modelData.confidence || "") + ")"; color: page.severityColor(modelData.severity); font.family: app.theme.uiFont; font.pixelSize: 12; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Stable id %1 · rule %2 · category %3 · affected %4").arg(modelData.id || "").arg(modelData.ruleId || "").arg(modelData.category || "").arg(modelData.affectedPath || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Severity meaning: %1").arg(modelData.severityExplanation || ""); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Confidence meaning: %1").arg(modelData.confidenceExplanation || ""); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: modelData.explanation || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Remediation: %1").arg(modelData.remediation || ""); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: qsTr("Limitations: %1").arg((modelData.limitations || []).join(" ")); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                                    PlainText { text: qsTr("EVIDENCE REFERENCES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                                    Repeater {
                                                        model: modelData.evidence || []
                                                        Rectangle { Layout.fillWidth: true; implicitHeight: evCol.implicitHeight + 10; radius: 3; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                                            ColumnLayout { id: evCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                                                PlainText { Layout.fillWidth: true; text: (modelData.kind || "evidence") + " · " + (modelData.path || "") + " · offset " + (modelData.offset || "0x0") + " · len " + (modelData.length || 0); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                                PlainText { Layout.fillWidth: true; visible: (modelData.sha256 || "").length > 0; text: "SHA-256 " + (modelData.sha256 || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 7; elide: Text.ElideMiddle }
                                                                PlainText { Layout.fillWidth: true; text: (modelData.detail || "") + " [" + (modelData.confidence || "") + "]"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                                PlainText { Layout.fillWidth: true; visible: (modelData.provenance || "").length > 0; text: qsTr("Provenance: %1").arg(page.clip(modelData.provenance || "", 240)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            PlainText { Layout.fillWidth: true; visible: page.selectedFindingId.length === 0; text: qsTr("Select a finding to inspect its stable identifier, severity explanation, remediation guidance, limitations and structured evidence offsets/hashes."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ------------------------------------------------------------
                    // Comparison
                    // ------------------------------------------------------------
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            spacing: 5
                            RowLayout {
                                Layout.fillWidth: true; spacing: 5
                                PlainText { text: qsTr("Baseline"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                ComboBox { Layout.preferredWidth: 300; model: (app.intelAnalyses || []).map(function(a) { return (a.cacheKey || "") + " | " + (a.imageName || "") + " | " + (a.sha256 || "").substring(0, 12) }); onActivated: page.baselineKey = ((app.intelAnalyses || [])[currentIndex] || {}).cacheKey || "" }
                                PlainText { text: qsTr("Target"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                ComboBox { Layout.preferredWidth: 300; model: (app.intelAnalyses || []).map(function(a) { return (a.cacheKey || "") + " | " + (a.imageName || "") + " | " + (a.sha256 || "").substring(0, 12) }); onActivated: page.targetKey = ((app.intelAnalyses || [])[currentIndex] || {}).cacheKey || "" }
                                TechButton { text: qsTr("Compare selected"); primary: true; small: true; enabled: page.baselineKey.length > 0 && page.targetKey.length > 0 && (page.info.state || "") !== "running"; onClicked: app.intelCompare(page.baselineKey, page.targetKey) }
                            }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 5
                                TextField { Layout.fillWidth: true; text: page.baselineKey; placeholderText: qsTr("Baseline image path or stored SHA/cache key"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: page.baselineKey = text }
                                TextField { Layout.fillWidth: true; text: page.targetKey; placeholderText: qsTr("Target image path or stored SHA/cache key"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: page.targetKey = text }
                                TechButton { text: qsTr("Refresh stored analyses"); small: true; onClicked: app.intelRefreshHistory() }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Comparison over deterministic snapshots: added/removed/modified files, binary metadata/hardening changes, component versions, configuration hashes, certificates, startup scripts and finding deltas. Introduced findings are newly observed static findings, not proof of exploitability or security regression; binary changes alone are not classified as regressions."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            Rectangle {
                                Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                ScrollView { anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                    ColumnLayout { width: parent.width; spacing: 5
                                        PlainText { Layout.fillWidth: true; visible: (page.comparison.id || "").length === 0; text: qsTr("No comparison selected. Choose baseline and target from history or enter image paths/stored keys, then compare."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        ColumnLayout {
                                            Layout.fillWidth: true; spacing: 4; visible: (page.comparison.id || "").length > 0
                                            PlainText { Layout.fillWidth: true; text: qsTr("Comparison %1").arg(page.comparison.id || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                            PlainText { Layout.fillWidth: true; text: qsTr("Baseline %1 (%2) → Target %3 (%4)").arg(page.comparison.baselineName || "").arg(page.clip(page.comparison.baselineSha256 || "", 16)).arg(page.comparison.targetName || "").arg(page.clip(page.comparison.targetSha256 || "", 16)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            PlainText { Layout.fillWidth: true; text: qsTr("Files +%1 -%2 ~%3 metadata-only %4 unchanged %5 (mode %6, exec-bit %7) · binaries +%8 -%9 ~%10 · components +%11 -%12 version %13 state %14").arg(((page.comparison.summary || {}).filesAdded || 0)).arg(((page.comparison.summary || {}).filesRemoved || 0)).arg(((page.comparison.summary || {}).filesModified || 0)).arg(((page.comparison.summary || {}).filesMetadataOnly || 0)).arg(((page.comparison.summary || {}).filesUnchanged || 0)).arg(((page.comparison.summary || {}).modeChanges || 0)).arg(((page.comparison.summary || {}).executableBitChanges || 0)).arg(((page.comparison.summary || {}).binaryAdded || 0)).arg(((page.comparison.summary || {}).binaryRemoved || 0)).arg(((page.comparison.summary || {}).binaryModified || 0)).arg(((page.comparison.summary || {}).componentAdded || 0)).arg(((page.comparison.summary || {}).componentRemoved || 0)).arg(((page.comparison.summary || {}).componentVersionChanged || 0)).arg(((page.comparison.summary || {}).componentStateChanged || 0)); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            PlainText { Layout.fillWidth: true; text: qsTr("Configs +%1 -%2 ~%3 · certificates +%4 -%5 ~%6 · startup +%7 -%8 ~%9 · findings introduced %10 / carried over %11 / resolved %12").arg(((page.comparison.summary || {}).configAdded || 0)).arg(((page.comparison.summary || {}).configRemoved || 0)).arg(((page.comparison.summary || {}).configModified || 0)).arg(((page.comparison.summary || {}).certificateAdded || 0)).arg(((page.comparison.summary || {}).certificateRemoved || 0)).arg(((page.comparison.summary || {}).certificateChanged || 0)).arg(((page.comparison.summary || {}).startupAdded || 0)).arg(((page.comparison.summary || {}).startupRemoved || 0)).arg(((page.comparison.summary || {}).startupModified || 0)).arg(((page.comparison.summary || {}).findingsIntroduced || 0)).arg(((page.comparison.summary || {}).findingsCarriedOver || 0)).arg(((page.comparison.summary || {}).findingsResolved || 0)); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                            PlainText { text: qsTr("SECURITY FINDING DELTAS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                            Repeater { model: page.comparison.findings || []; Rectangle { Layout.fillWidth: true; implicitHeight: cfd.implicitHeight + 10; radius: 3; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                                ColumnLayout { id: cfd; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                                    PlainText { Layout.fillWidth: true; text: (modelData.change || "") + " · " + (modelData.severity || "") + " · " + (modelData.confidence || "") + " · " + (modelData.ruleId || "") + " · " + (modelData.findingId || ""); color: page.severityColor(modelData.severity); font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: (modelData.title || "") + " — " + (modelData.path || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; text: page.clip(modelData.explanation || "", 500); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                    PlainText { Layout.fillWidth: true; visible: (modelData.evidence || []).length > 0; text: (modelData.evidence || []).join(" | "); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                }
                                            } }
                                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                            PlainText { text: qsTr("SEMANTIC DIFFERENTIAL INTELLIGENCE (UEFI / BOOT / METADATA / CONSERVATIVE CHECKS)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                            PlainText { Layout.fillWidth: true; visible: Object.keys(page.comparison.semantic || {}).length === 0; text: qsTr("No semantic differential payload is attached to this comparison."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            ColumnLayout {
                                                id: semCol
                                                Layout.fillWidth: true; spacing: 3; visible: Object.keys(page.comparison.semantic || {}).length > 0
                                                property var sem: page.comparison.semantic || ({})
                                                property var semSummary: semCol.sem.summary || ({})
                                                PlainText { Layout.fillWidth: true; text: qsTr("Modules +%1 -%2 ~%3 · volumes changed %4 · boot stages %5 · dependencies %6 · executables %7 · configs %8 · certificates %9 · components %10 · findings introduced %11 resolved %12 · review checks %13 · uncertain %14%15").arg((semCol.semSummary.modulesAdded || 0)).arg((semCol.semSummary.modulesRemoved || 0)).arg((semCol.semSummary.modulesModified || 0)).arg((semCol.semSummary.volumesChanged || 0)).arg((semCol.semSummary.bootStageChanges || 0)).arg((semCol.semSummary.dependencyChanges || 0)).arg((semCol.semSummary.executableChanges || 0)).arg((semCol.semSummary.configChanges || 0)).arg((semCol.semSummary.certificateChanges || 0)).arg((semCol.semSummary.componentChanges || 0)).arg((semCol.semSummary.findingsIntroduced || 0)).arg((semCol.semSummary.findingsResolved || 0)).arg((semCol.semSummary.securityChecks || 0)).arg((semCol.semSummary.uncertainMatches || 0)).arg(semCol.sem.truncated ? qsTr(" · truncated at configured bounds") : ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; text: qsTr("Classifications distinguish structural changes, conservative potential security regression review prompts and uncertain heuristic matches. They are not proof of vulnerability, compromise, maliciousness, security regression or equivalence; missing findings/differences do not establish security."); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                                PlainText { text: qsTr("CONSERVATIVE SECURITY REVIEW CHECKS (%1)").arg((semCol.sem.securityChecks || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                                Repeater {
                                                    model: semCol.sem.securityChecks || []
                                                    Rectangle { Layout.fillWidth: true; implicitHeight: semChk.implicitHeight + 10; radius: 3; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                                        ColumnLayout { id: semChk; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                                            PlainText { Layout.fillWidth: true; text: (modelData.ruleId || "") + " · " + (modelData.severity || "") + " · " + (modelData.confidence || "") + " · " + (modelData.title || ""); color: page.severityColor(modelData.severity || "low"); font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; text: (modelData.explanation || "") + (modelData.affectedPath ? " — " + modelData.affectedPath : "") + (modelData.affectedModuleId ? " [" + modelData.affectedModuleId + "]" : ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; text: qsTr("Review guidance: %1").arg(modelData.recommendation || ""); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                            PlainText { Layout.fillWidth: true; text: qsTr("Limitations: %1").arg((modelData.limitations || []).join(" ")); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                        }
                                                    }
                                                }
                                                PlainText { text: qsTr("UEFI MODULE SEMANTIC CHANGES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                                Repeater { model: (semCol.sem.moduleChanges || []).slice(0, 80); PlainText { Layout.fillWidth: true; text: (modelData.change || "") + " · " + (modelData.name || "") + " · " + (modelData.guid || "") + " · role " + (modelData.role || "") + " · " + (modelData.classification || "") + " (" + (modelData.confidence || "") + ") · " + ((modelData.details || []).join("; ")); color: modelData.classification === "potential_security_regression" ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                PlainText { text: qsTr("BOOT-STAGE, DEPENDENCY, VOLUME & EXECUTABLE CHANGES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                                Repeater { model: semCol.sem.bootStageChanges || []; PlainText { Layout.fillWidth: true; text: "boot stage " + (modelData.key || "") + " " + (modelData.change || "") + " · added [" + ((modelData.addedModuleIds || []).join(", ")) + "] removed [" + ((modelData.removedModuleIds || []).join(", ")) + "] · " + (modelData.classification || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: (semCol.sem.volumeChanges || []).slice(0, 40); PlainText { Layout.fillWidth: true; text: "volume " + (modelData.change || "") + " · " + (modelData.name || "") + " · " + (modelData.guid || "") + " · " + ((modelData.details || []).join("; ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: (semCol.sem.dependencyChanges || []).slice(0, 80); PlainText { Layout.fillWidth: true; text: "dependency " + (modelData.change || "") + " · " + (modelData.kind || "") + " · " + (modelData.fromModuleId || "") + " -> " + (modelData.toModuleId || modelData.targetGuid || "") + " · " + (modelData.limitation || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: (semCol.sem.executableChanges || []).slice(0, 80); PlainText { Layout.fillWidth: true; text: "executable " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + (modelData.classification || "") + " · hardening removed [" + ((modelData.hardeningRemoved || []).join(", ")) + "] · " + ((modelData.metadataChanges || []).join("; ")); color: modelData.classification === "potential_security_regression" ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                PlainText { text: qsTr("COMPONENT, CONFIG, CERTIFICATE, FINDING & UNCERTAIN MATCHES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                                Repeater { model: semCol.sem.componentChanges || []; PlainText { Layout.fillWidth: true; text: "component " + (modelData.change || "") + " · " + (modelData.name || modelData.componentId || "") + " · " + (modelData.oldVersion || "unknown") + " -> " + (modelData.newVersion || "unknown") + " · " + (modelData.classification || "") + " · " + ((modelData.details || []).join("; ")); color: modelData.classification === "potential_security_regression" ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: semCol.sem.configChanges || []; PlainText { Layout.fillWidth: true; text: "config " + (modelData.change || "") + " · " + (modelData.path || "") + (modelData.bootRelated ? " [boot/security-relevant path heuristic]" : "") + (modelData.bootRelated ? " · " + (modelData.classification || "") : "") + " · " + (modelData.summary || ""); color: modelData.bootRelated ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: semCol.sem.certificateChanges || []; PlainText { Layout.fillWidth: true; text: "certificate " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + (modelData.oldSubject || "") + " -> " + (modelData.newSubject || "") + " · " + ((modelData.details || []).join("; ")) + " [trust/signature not verified]"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: semCol.sem.findingChanges || []; PlainText { Layout.fillWidth: true; text: "finding " + (modelData.change || "") + " · " + (modelData.ruleId || "") + " · " + (modelData.severity || "") + " · " + (modelData.title || "") + " — " + (modelData.path || "") + " · " + (modelData.classification || ""); color: modelData.classification === "potential_security_regression" ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: semCol.sem.uncertainMatches || []; PlainText { Layout.fillWidth: true; text: "uncertain match (" + (modelData.kind || "") + ", " + (modelData.confidence || "") + "): " + (modelData.description || "") + " — " + ((modelData.limitations || []).join(" ")); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                                Repeater { model: semCol.sem.limitations || []; PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            }
                                            PlainText { text: qsTr("FILESYSTEM CHANGES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                            Repeater { model: (page.comparison.files || []).slice(0, 200); PlainText { Layout.fillWidth: true; text: (modelData.change || "") + " · " + (modelData.path || "") + " · " + (modelData.category || "") + " · " + (modelData.summary || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                            PlainText { text: qsTr("BINARY, COMPONENT, CONFIG, CERTIFICATE & STARTUP CHANGES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                            Repeater { model: page.comparison.binaries || []; PlainText { Layout.fillWidth: true; text: "binary " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + ((modelData.metadataChanges || []).join("; ")) + " · hardening " + ((modelData.hardeningChanges || []).join("; ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Repeater { model: page.comparison.components || []; PlainText { Layout.fillWidth: true; text: "component " + (modelData.change || "") + " · " + (modelData.name || modelData.componentId || "") + " · " + (modelData.oldVersion || "unknown") + " -> " + (modelData.newVersion || "unknown") + " · " + ((modelData.details || []).join("; ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Repeater { model: page.comparison.configs || []; PlainText { Layout.fillWidth: true; text: "config " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + (modelData.summary || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Repeater { model: page.comparison.certificates || []; PlainText { Layout.fillWidth: true; text: "certificate " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + (modelData.oldSubject || "") + " -> " + (modelData.newSubject || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Repeater { model: page.comparison.startupServices || []; PlainText { Layout.fillWidth: true; text: "startup " + (modelData.change || "") + " · " + (modelData.path || "") + " · " + ((modelData.details || []).join("; ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                            Repeater { model: page.comparison.limitations || []; PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ------------------------------------------------------------
                    // Jobs & reports
                    // ------------------------------------------------------------
                    Item {
                        RowLayout {
                            anchors.fill: parent; spacing: 7
                            Rectangle {
                                Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                ScrollView { anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                    ColumnLayout { width: parent.width; spacing: 5
                                        PlainText { text: qsTr("ANALYSIS JOB STATUS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                        PlainText { Layout.fillWidth: true; text: qsTr("State: %1 · progress %2% · task %3").arg(page.clip(page.info.state || "idle", 24)).arg(page.info.progress || 0).arg(page.clip(page.info.task || "none", 32)); color: page.stateColor(page.info.state || "idle"); font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: page.info.message || ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (page.info.error || "").length > 0; text: qsTr("Error: %1").arg(page.info.error || ""); color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (page.info.cacheKey || "").length > 0; text: qsTr("Last analysis cache key %1 · cache %2 · digest %3").arg(page.info.cacheKey || "").arg(page.info.cacheHit ? qsTr("hit") : qsTr("miss")).arg(page.selected.analyticalDigest || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("All heavy operations run asynchronously with a single active intelligence job, cancellation token, input/decompression/text/binary budgets, 120 s timeout budget, SHA-256 verified content-addressed cache and project-local disk-backed temporary snapshot directories cleaned on success, failure, cancellation and timeout."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                        PlainText { text: qsTr("RECENT JOB HISTORY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        Repeater { model: (app.jobs || []).slice(0, 12); PlainText { Layout.fillWidth: true; text: (modelData.state || "") + " · " + (modelData.title || "") + " · " + (modelData.progress || 0) + "% · " + page.clip(modelData.message || "", 160); color: modelData.state === "failed" ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                        PlainText { text: qsTr("REPORT AND SBOM EXPORT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        RowLayout { Layout.fillWidth: true; spacing: 5
                                            ComboBox { Layout.preferredWidth: 100; model: ["json", "html"]; onActivated: page.reportFormat = currentText }
                                            TextField { Layout.fillWidth: true; text: page.reportPath; placeholderText: qsTr("Report output path (never overwritten unless allowed)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: page.reportPath = text }
                                            CheckBox { text: qsTr("Allow overwrite"); checked: page.reportOverwrite; onToggled: page.reportOverwrite = checked }
                                            TechButton { text: qsTr("Export report"); small: true; enabled: page.reportPath.trim().length > 0 && (page.selected.sha256 || "").length > 0; onClicked: app.intelExportReport(page.reportFormat, page.reportPath, page.reportOverwrite) }
                                        }
                                        RowLayout { Layout.fillWidth: true; spacing: 5
                                            ComboBox { Layout.preferredWidth: 110; model: ["spdx", "cyclonedx"]; onActivated: page.sbomFormat = currentText }
                                            TextField { Layout.fillWidth: true; text: page.sbomPath; placeholderText: qsTr("SBOM output path (validated SPDX 2.3 / CycloneDX 1.5)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: page.sbomPath = text }
                                            CheckBox { text: qsTr("Allow overwrite"); checked: page.sbomOverwrite; onToggled: page.sbomOverwrite = checked }
                                            TechButton { text: qsTr("Export SBOM"); small: true; enabled: page.sbomPath.trim().length > 0 && (page.selected.sha256 || "").length > 0; onClicked: app.intelExportSbom(page.sbomFormat, page.sbomPath, page.sbomOverwrite) }
                                        }
                                        PlainText { Layout.fillWidth: true; text: qsTr("Reports separate deterministic analytical data (with analyticalDigest) from volatile execution metadata (timestamps, original path, cache flag). SBOM export never invents unknown versions; validation is structural self-validation, not official external schema certification."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                    }
                                }
                            }
                            Rectangle {
                                Layout.preferredWidth: 360; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                                ScrollView { anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                    ColumnLayout { width: parent.width; spacing: 5
                                        PlainText { text: qsTr("SCAN CONFIGURATION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        PlainText { Layout.fillWidth: true; text: qsTr("max nodes %1 · max depth %2 · max files %3 · max findings %4").arg(((page.selected.scanConfig || {}).maxNodes || 0)).arg(((page.selected.scanConfig || {}).maxDepth || 0)).arg(((page.selected.scanConfig || {}).maxFiles || 0)).arg(((page.selected.scanConfig || {}).maxFindings || 0)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("max input %1 B · single decompressed %2 B · total %3 B · ratio %4 · timeout %5 ms").arg(((page.selected.scanConfig || {}).maxInputBytes || 0)).arg(((page.selected.scanConfig || {}).maxSingleDecompressedBytes || 0)).arg(((page.selected.scanConfig || {}).maxTotalDecompressedBytes || 0)).arg(((page.selected.scanConfig || {}).maxDecompressionRatio || 0)).arg(((page.selected.scanConfig || {}).timeoutMs || 0)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("Ruleset: %1 · digest %2").arg(page.selected.rulesetVersion || "").arg(page.selected.rulesetDigest || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("Component DB: %1 · advisory dataset: %2 · custom rule pack: %3").arg(page.selected.componentReferenceDbVersion || "builtin").arg(((page.selected.scanConfig || {}).advisoryDbPath || qsTr("not configured"))).arg(((page.selected.scanConfig || {}).rulePackPath || qsTr("none"))); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                        PlainText { text: qsTr("ENABLED RULES (%1)").arg((page.selected.enabledRuleIds || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        PlainText { Layout.fillWidth: true; text: (page.selected.enabledRuleIds || []).join(", "); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                        PlainText { text: qsTr("STORED COMPARISONS (%1)").arg((app.intelComparisons || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        Repeater { model: app.intelComparisons || []; PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.baselineName || "") + " -> " + (modelData.targetName || "") + " · +" + (modelData.findingsIntroduced || 0) + "/-" + (modelData.findingsResolved || 0) + " findings"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                                    }
                                }
                            }
                        }
                    }
                    IntelligenceUefiTab {
                        onGhidraRequested: function(moduleId) {
                            app.intelRunGhidra(moduleId)
                            intelTabs.currentIndex = 6
                        }
                    }
                    IntelligenceGhidraTab { objectName: "intelGhidraTabItem" }
                    IntelligenceForensicsTab { objectName: "intelForensicsTabItem" }
                    IntelligenceGraphTab { objectName: "intelGraphTabItem" }

                }
            }
        }
    }
}
