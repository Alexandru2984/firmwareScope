import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property string timelineFilter: ""

    function filteredTimeline() {
        var src = app.timelineEvents || []
        var needle = page.timelineFilter.trim().toLowerCase()
        var out = []
        for (var i = 0; i < src.length && out.length < 40; ++i) {
            if (needle.length === 0 ||
                (src[i].title || "").toLowerCase().indexOf(needle) >= 0 ||
                (src[i].detail || "").toLowerCase().indexOf(needle) >= 0 ||
                (src[i].category || "").toLowerCase().indexOf(needle) >= 0)
                out.push(src[i])
        }
        return out
    }

    function statKey(i) {
        var keys = [qsTr("Firmware volumes"), qsTr("FFS files"), qsTr("Sections"), qsTr("Decoded payload"),
                    qsTr("Validated executables"), qsTr("ACPI tables"), qsTr("Findings"), qsTr("Average entropy")]
        return keys[i] || ""
    }
    function statValue(i) {
        if (!page.doc) return ""
        var s = page.doc.summary || ({})
        if (i === 0) return "" + (s.firmwareVolumeCount || 0)
        if (i === 1) return "" + (s.fileCount || 0)
        if (i === 2) return "" + (s.sectionCount || 0)
        if (i === 3) return s.decompressedText || "0 B"
        if (i === 4) return "" + (s.executableCount || 0)
        if (i === 5) return "" + (s.acpiTableCount || 0)
        if (i === 6) return "" + (s.findingCount || 0)
        return (s.entropyMean || 0).toFixed(2)
    }
    function statSub(i) {
        if (!page.doc) return ""
        var s = page.doc.summary || ({})
        if (i === 0) return qsTr("Parsed UEFI volumes")
        if (i === 1) return qsTr("Across matched volumes")
        if (i === 2) return qsTr("%1 unsupported").arg(s.unsupportedSectionCount || 0)
        if (i === 3) return qsTr("Bounded decompressed bytes")
        if (i === 4) return qsTr("PE32/PE32+, TE, ELF")
        if (i === 5) return qsTr("Signature + checksum validated")
        if (i === 6) return qsTr("%1 high · %2 medium").arg(s.findingsHigh || 0).arg(s.findingsMedium || 0)
        return qsTr("bits/byte (window based)")
    }
    function statColor(i) {
        if (!page.doc) return app.theme.text
        var s = page.doc.summary || ({})
        if (i === 0) return app.theme.secondary
        if (i === 3) return app.theme.derived
        if (i === 6) return (s.findingsHigh || 0) > 0 ? app.theme.danger : app.theme.accent
        return app.theme.text
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("ANALYSIS WORKSPACE")
        title: qsTr("Overview")
        subtitle: qsTr("Offline, read-only firmware exploration and evidence-based review. Every value below comes from the open image and its analysis results.")
    }

    ScrollView {
        id: scroll
        anchors.top: header.bottom
        anchors.topMargin: 8
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        clip: true
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        contentWidth: availableWidth

        ColumnLayout {
            width: scroll.availableWidth - 10
            spacing: 14

            // Empty state
            Panel {
                visible: !page.doc
                Layout.fillWidth: true
                Layout.preferredHeight: 330
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 24
                    spacing: 14
                    Rectangle {
                        width: 62; height: 62; radius: 8
                        color: app.theme.surface2; border.width: 1; border.color: app.theme.accent
                        PlainText { anchors.centerIn: parent; text: "0x"; color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 23; font.weight: Font.Bold }
                    }
                    PlainText { text: qsTr("No firmware image is open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 22; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.maximumWidth: 690
                        text: qsTr("Open a raw firmware image, UEFI firmware volume, capsule, executable or ACPI table. FirmwareScope parses it read-only in the background, computes its SHA-256, discovers validated structures and builds an evidence-based integrity review.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 13; wrapMode: Text.Wrap
                    }
                    RowLayout {
                        spacing: 10
                        TechButton { text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
                        PlainText { text: qsTr("or run: firmwareScope inspect image.bin --json"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 11 }
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    RowLayout {
                        spacing: 24
                        Repeater {
                            model: [
                                { k: qsTr("NEVER FLASHES"), v: qsTr("No SPI, /dev/mem, NVRAM or block-device access") },
                                { k: qsTr("NEVER EXECUTES"), v: qsTr("Imported modules, AML and strings stay data") },
                                { k: qsTr("NEVER UPLOADS"), v: qsTr("Offline by default; only an explicit loopback AI request") }
                            ]
                            ColumnLayout {
                                spacing: 2
                                PlainText { text: modelData.k; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.DemiBold }
                                PlainText { Layout.maximumWidth: 230; text: modelData.v; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                            }
                        }
                    }
                }
            }

            // Active image
            Panel {
                visible: !!page.doc
                accent: true
                Layout.fillWidth: true
                implicitHeight: activeCol.implicitHeight + 28
                ColumnLayout {
                    id: activeCol
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 10
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10
                        Rectangle {
                            Layout.preferredWidth: 46; Layout.preferredHeight: 46; radius: 6
                            color: app.theme.surface2; border.width: 1; border.color: app.theme.secondary
                            PlainText { anchors.centerIn: parent; text: "FW"; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 14; font.weight: Font.Bold }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            PlainText { text: page.doc ? page.doc.name : ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 20; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.fillWidth: true }
                            PlainText { text: page.doc ? qsTr("%1 · detection confidence: %2 · parser %3").arg(page.doc.detectionDescription).arg(page.doc.detectionConfidence).arg(page.doc.parserVersion) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 11; elide: Text.ElideRight; Layout.fillWidth: true }
                        }
                        TechButton { text: qsTr("Open Explorer"); primary: true; onClicked: app.currentPage = "explorer" }
                        TechButton { text: qsTr("Hex view"); onClicked: app.currentPage = "hex" }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: page.doc ? page.doc.sha256 : ""
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 11
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: page.doc ? page.doc.detectionEvidence : ""
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                    }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 8
                        TechButton { text: qsTr("Extract selected node…"); enabled: app.inspector.kind === "node"; onClicked: app.inspectorAction("extract_full") }
                        TechButton { text: qsTr("Refresh baseline review"); onClicked: app.refreshBaseline() }
                        TechButton { text: qsTr("Security Review"); onClicked: app.currentPage = "security" }
                        TechButton { text: qsTr("Explain overview"); onClicked: app.askAssistant("summary") }
                    }
                }
            }

            GridLayout {
                visible: !!page.doc
                Layout.fillWidth: true
                columns: 4
                columnSpacing: 10
                rowSpacing: 10
                Repeater {
                    model: 8
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 200
                        Layout.preferredHeight: 82
                        radius: 5
                        color: app.theme.surface2
                        border.width: 1
                        border.color: app.theme.border
                        Rectangle { x: 0; y: 10; width: 2; height: parent.height - 20; color: page.statColor(index) }
                        ColumnLayout {
                            anchors.fill: parent; anchors.leftMargin: 15; anchors.rightMargin: 10; anchors.topMargin: 10; spacing: 1
                            PlainText { text: page.statKey(index).toUpperCase(); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; Layout.fillWidth: true; elide: Text.ElideRight }
                            PlainText { text: page.statValue(index); color: page.statColor(index); font.family: app.theme.monoFont; font.pixelSize: 23; font.weight: Font.DemiBold }
                            PlainText { text: page.statSub(index); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; Layout.fillWidth: true; elide: Text.ElideRight }
                        }
                    }
                }
            }

            // On-demand analysis + quick links
            Panel {
                visible: !!page.doc
                Layout.fillWidth: true
                implicitHeight: quickCol.implicitHeight + 28
                ColumnLayout {
                    id: quickCol
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 9
                    RowLayout {
                        PlainText { text: qsTr("ANALYSIS WORKSPACES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        Item { Layout.fillWidth: true }
                        PlainText { text: qsTr("Runs in background workers; results are actual image data"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 8
                        TechButton { text: page.doc && page.doc.stringsState === "running" ? qsTr("Extracting strings…") : qsTr("Extract strings"); enabled: !page.doc ? false : page.doc.stringsState !== "running"; onClicked: { app.runStrings(); app.currentPage = "strings" } }
                        TechButton { text: page.doc && page.doc.entropyState === "running" ? qsTr("Computing entropy…") : qsTr("Compute entropy"); enabled: !page.doc ? false : page.doc.entropyState !== "running"; onClicked: { app.runEntropy(); app.currentPage = "entropy" } }
                        TechButton { text: page.doc && page.doc.signaturesState === "running" ? qsTr("Scanning signatures…") : qsTr("Scan signatures"); enabled: !page.doc ? false : page.doc.signaturesState !== "running"; onClicked: { app.runSignatures(); app.currentPage = "security" } }
                        TechButton { text: page.doc && page.doc.statsState === "running" ? qsTr("Computing statistics…") : qsTr("Byte statistics"); enabled: !page.doc ? false : page.doc.statsState !== "running"; onClicked: { app.runStatistics(); app.currentPage = "security" } }
                    }
                    RowLayout {
                        spacing: 8
                        PlainText { text: page.doc ? (page.doc.analysisError.length > 0 ? qsTr("Last analysis error: %1").arg(page.doc.analysisError) : qsTr("Baseline review complete. Further heavy analyses run only when requested.")) : ""; color: page.doc && page.doc.analysisError.length > 0 ? app.theme.danger : app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; Layout.fillWidth: true; wrapMode: Text.Wrap }
                    }
                }
            }

            // Project workspace
            Panel {
                Layout.fillWidth: true
                implicitHeight: projCol.implicitHeight + 28
                ColumnLayout {
                    id: projCol
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 9
                    RowLayout {
                        Layout.fillWidth: true
                        PlainText { text: qsTr("PROJECT WORKSPACE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        Item { Layout.fillWidth: true }
                        PlainText { text: app.projectOpen ? app.projectPath : qsTr("Local SQLite project (optional)"); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideMiddle; Layout.maximumWidth: 420 }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: app.projectOpen
                              ? qsTr("%1 image(s) · %2 bookmark(s) · %3 note(s) · %4 GUID label(s) · schema v%5. Firmware files are referenced by path and SHA-256, not copied into the database.").arg(app.projectImagesModel.count).arg(app.projectBookmarksModel.count).arg(app.projectNotesModel.count).arg(app.projectGuidModel.count).arg(app.projectInfo.schemaVersion || 0)
                              : qsTr("Create or open a project to persist image references, bookmarks, notes, user GUID labels, saved searches, export history and — explicitly — AI conversations. Projects are never overwritten silently.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                    }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 8
                        TechButton { text: qsTr("New project…"); primary: !app.projectOpen; onClicked: app.newProjectDialog() }
                        TechButton { text: qsTr("Open project…"); onClicked: app.openProjectDialog() }
                        TechButton { text: qsTr("Add active image"); enabled: app.projectOpen && app.imageCount > 0; onClicked: app.addActiveImageToProject() }
                        TechButton { text: qsTr("Export manifest…"); enabled: app.projectOpen; onClicked: app.exportManifestDialog() }
                        TechButton { text: qsTr("Import manifest…"); onClicked: app.importManifestDialog() }
                        TechButton { text: qsTr("Backup database…"); enabled: app.projectOpen; onClicked: app.backupProjectDialog() }
                        TechButton { text: qsTr("Restore backup…"); onClicked: app.restoreBackupDialog() }
                        TechButton { text: qsTr("Prune caches"); enabled: app.projectOpen; onClicked: app.pruneProjectCaches() }
                        TechButton { text: qsTr("Close project"); enabled: app.projectOpen; onClicked: app.closeProject() }
                    }
                    PlainText { visible: app.projectStatusText.length > 0; Layout.fillWidth: true; text: app.projectStatusText; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap }

                    // Project images
                    ListView {
                        visible: app.projectOpen && app.projectImagesModel.count > 0
                        Layout.fillWidth: true
                        Layout.preferredHeight: Math.min(190, count * 44 + 4)
                        clip: true
                        model: app.projectImagesModel
                        spacing: 3
                        delegate: Rectangle {
                            width: ListView.view.width
                            height: 42
                            radius: 4
                            color: app.theme.surface2
                            border.width: 1
                            border.color: app.theme.border
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 8; spacing: 8
                                Rectangle {
                                    width: 7; height: 7; radius: 4
                                    color: model.status === "ok" || model.status === "relinked" ? app.theme.success : model.status === "modified" ? app.theme.warning : model.status === "missing" ? app.theme.danger : app.theme.faint
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { text: model.label + "  ·  " + model.shortSha + "…"; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 12; elide: Text.ElideRight; Layout.fillWidth: true }
                                    PlainText { text: model.path + "  ·  " + model.status; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                }
                                TechButton { small: true; text: qsTr("Verify"); onClicked: app.verifyProjectImage(model.index) }
                                TechButton { small: true; text: qsTr("Relink…"); onClicked: app.relinkProjectImage(model.index) }
                                TechButton { small: true; text: qsTr("Remove"); danger: true; onClicked: app.removeProjectImage(model.index) }
                            }
                        }
                    }
                    // Notes / bookmarks excerpt
                    RowLayout {
                        visible: app.projectOpen && (app.projectBookmarksModel.count > 0 || app.projectNotesModel.count > 0)
                        Layout.fillWidth: true
                        Layout.alignment: Qt.AlignTop
                        spacing: 10
                        Panel {
                            Layout.fillWidth: true; flat: true; accent: false
                            implicitHeight: bookCol.implicitHeight + 20
                            ColumnLayout {
                                id: bookCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 4
                                PlainText { text: qsTr("BOOKMARKS (%1)").arg(app.projectBookmarksModel.count); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: app.projectBookmarksModel.count > 0 ? qsTr("%1 bookmark(s) stored. Select nodes in Firmware Explorer to add or remove bookmarks.").arg(app.projectBookmarksModel.count) : ""
                                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                                }
                            }
                        }
                        Panel {
                            Layout.fillWidth: true; flat: true
                            implicitHeight: noteCol.implicitHeight + 20
                            ColumnLayout {
                                id: noteCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 4
                                PlainText { text: qsTr("NOTES (%1)").arg(app.projectNotesModel.count); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: app.projectNotesModel.count > 0 ? qsTr("%1 project-local note(s) stored. Use the Inspector note editor on a firmware node to add notes.").arg(app.projectNotesModel.count) : ""
                                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                                }
                            }
                        }
                    }
                }
            }

            // Investigation timeline (session-local, evidence metadata only)
            Panel {
                Layout.fillWidth: true
                implicitHeight: timelineCol.implicitHeight + 28
                ColumnLayout {
                    id: timelineCol
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        PlainText { text: qsTr("INVESTIGATION TIMELINE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; text: app.timelineEvents.length > 0 ? qsTr("%1 session event(s), newest first").arg(app.timelineEvents.length) : qsTr("No events recorded yet"); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                        TextField {
                            Layout.preferredWidth: 220
                            placeholderText: qsTr("Filter timeline…")
                            text: page.timelineFilter
                            onTextEdited: page.timelineFilter = text
                            font.family: app.theme.monoFont; font.pixelSize: 10
                            color: app.theme.text; placeholderTextColor: app.theme.faint
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                        }
                        TechButton { small: true; text: qsTr("Clear"); enabled: app.timelineEvents.length > 0; onClicked: app.clearTimeline() }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Timeline entries record session actions (opens, analyses, comparisons, annotations, exports, saved searches, project changes and AI responses). They are workspace history, not firmware evidence, and are not persisted to project manifests."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    PlainText { visible: page.filteredTimeline().length === 0; Layout.fillWidth: true; text: app.timelineEvents.length === 0 ? qsTr("Open an image, compare revisions or annotate evidence to populate the timeline.") : qsTr("No timeline entries match the filter."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    // Timeline rows update as session events/filters change; use a positioner
                    // rather than a layout-owned Repeater (Qt 6.4 layout-engine safety).
                    Column {
                        Layout.preferredWidth: 0
                        Layout.fillWidth: true
                        spacing: 2
                        Repeater {
                            model: page.filteredTimeline()
                            Rectangle {
                                width: parent.width
                                height: 30; radius: 3
                                color: app.theme.surface2
                                border.width: 1; border.color: app.theme.border
                                RowLayout {
                                    anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                    PlainText { text: modelData.time || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 58 }
                                    PlainText { text: (modelData.category || "").toUpperCase(); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 74; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.maximumWidth: 340; text: (modelData.detail || "") + ((modelData.image || "").length > 0 ? " · " + modelData.image : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle }
                                }
                            }
                        }
                    }
                }
            }

            // Scope and limitations
            Panel {
                Layout.fillWidth: true
                implicitHeight: limitsCol.implicitHeight + 28
                ColumnLayout {
                    id: limitsCol
                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 6
                    PlainText { text: qsTr("SCOPE AND HONEST LIMITATIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true
                        text: qsTr("• Parsing is defensive and offline; FirmwareScope never flashes, patches, executes or uploads firmware. • Signatures and trust chains are not verified: a present certificate table is only reported as present. • UEFI standard compression, Tiano-compatible compression and LZMA-F86 are recognized but not decoded in this version; LZMA GUID-defined sections are decoded with bounded liblzma limits. • ACPI AML is not decoded or executed. • High entropy may reflect compression, media data or randomness and is not proof of encryption. • Structural and heuristic observations are not vulnerability findings or a security certification.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap; lineHeight: 1.25
                    }
                }
            }
        }
    }
}
