import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    objectName: "developmentPage"

    property var info: app.devInfo || ({})
    property var inspection: app.devInspection || ({})
    property var selectedBuild: app.devSelectedBuild || ({})
    property var artifactInspection: app.devArtifactInspection || ({})
    property var validationResult: app.devValidationResult || ({})
    property var comparison: app.devComparison || ({})
    property var preview: app.devPreview || ({})
    property var files: (inspection.files !== undefined && inspection.files !== null) ? inspection.files : []

    property string workspaceText: app.devWorkspace || ""
    property string createDir: ""
    property string createTemplate: "minimal_console"
    property string createProjectId: "fsdev-project"
    property string createProjectName: "FirmwareScope Original Development Project"
    property string createArchitecture: "X64"
    property string fileFilter: ""
    property string newFilePath: "Application/NewFile.c"

    // Editor buffer state.
    property string loadedPath: ""
    property bool bufferDirty: false
    property bool loadingEditor: true
    property string findText: ""
    property string replaceText: ""
    property string gotoLineText: "1"
    property string sourceSearchQuery: ""

    // Toolchain registration and build profile forms.
    property string toolExplicitDir: ""
    property string toolEdk2Source: ""
    property string toolId: "local-tools"
    property string toolName: "Registered local toolchain"
    property string profileId: "debug"
    property string profileName: "Debug X64 controlled build"
    property string profileToolchainId: ""
    property string profileBackend: "trusted_local_freestanding_uefi"
    property string profileTarget: "DEBUG"
    property string profileOptimization: "-O0"
    property bool profileReproducible: true
    property int profileTimeoutMs: 120000
    property bool profileDebugInfo: false

    // Validation profile form.
    property string valProfileId: "console-pass"
    property string valProfileName: "Deterministic console validation"
    property string valProfileMarkers: "FSDEV:DONE:0"
    property string valProfileSerial: ""
    property string valProfileCompletion: "FSDEV:DONE:0"
    property int valProfileTimeoutMs: 20000
    property string selectedValidationProfile: ""

    // History comparison, artifact, corpus and case evidence forms.
    property string compareLeftBuild: ""
    property string compareRightBuild: ""
    property string compareLeftValidation: ""
    property string compareRightValidation: ""
    property string corpusDir: ""
    property string caseId: ""
    property string caseEvidenceKind: "build"
    property string caseEvidenceTitle: "Development Studio evidence"
    property string exportFormat: "json"
    property string exportPath: ""
    property bool exportOverwrite: false
    property string authReason: "Owner authorizes controlled original development build execution"

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function descriptorEntries() {
        var d = (inspection && inspection.descriptors) ? inspection.descriptors : ({})
        var out = []
        for (var k in d) {
            if (Object.prototype.hasOwnProperty.call(d, k))
                out.push({ path: k, d: d[k] || ({}) })
        }
        out.sort(function(a, b) { return a.path < b.path ? -1 : (a.path > b.path ? 1 : 0) })
        return out
    }

    function nodeEntries() {
        var g = (inspection && inspection.dependencyGraph) ? inspection.dependencyGraph : ({})
        var n = g.nodes ? g.nodes : []
        var out = []
        for (var i = 0; i < n.length; ++i)
            out.push(n[i])
        return out
    }

    function edgeEntries() {
        var g = (inspection && inspection.dependencyGraph) ? inspection.dependencyGraph : ({})
        var e = g.edges ? g.edges : []
        var out = []
        for (var i = 0; i < e.length; ++i)
            out.push(e[i])
        return out
    }

    function selectedBuildDiagnostics() {
        if (selectedBuild && selectedBuild.diagnostics)
            return selectedBuild.diagnostics
        return []
    }

    function workspaceDiagnostics() {
        if (inspection && inspection.diagnostics)
            return inspection.diagnostics
        return []
    }

    function selectedBuildArtifacts() {
        if (!selectedBuild) return []
        if (selectedBuild.storedArtifacts && selectedBuild.storedArtifacts.length > 0)
            return selectedBuild.storedArtifacts
        if (selectedBuild.artifacts) return selectedBuild.artifacts
        return []
    }

    function toolchainIds() {
        var out = []
        var ts = app.devToolchains || []
        for (var i = 0; i < ts.length; ++i)
            out.push(ts[i].id)
        return out
    }

    function buildIds() {
        var out = []
        var bs = app.devBuilds || []
        for (var i = 0; i < bs.length; ++i)
            out.push(bs[i].id)
        return out
    }

    function validationIds() {
        var out = []
        var vs = app.devValidations || []
        for (var i = 0; i < vs.length; ++i)
            out.push(vs[i].id)
        return out
    }

    function artifactEntries() {
        var out = []
        var b = selectedBuild || {}
        var arts = selectedBuildArtifacts()
        for (var i = 0; i < arts.length; ++i) {
            var a = arts[i]
            out.push({ id: a.id || "", kind: a.kind || "", relativePath: a.relativePath || a.path || "",
                       sha256: a.sha256 || "", size: a.size || 0 })
        }
        return out
    }

    function syncEditorFromApp() {
        page.loadingEditor = true
        editor.text = app.devSourceText || ""
        editor.cursorPosition = 0
        editor.select(0, 0)
        page.loadedPath = app.devSourcePath || ""
        page.bufferDirty = false
        app.devSetSourceModified(false)
        page.loadingEditor = false
    }

    function forceSyncEditor() {
        page.syncEditorFromApp()
    }

    function gotoLine(lineNumber) {
        var n = parseInt(lineNumber)
        if (!(n > 0))
            n = 1
        var text = editor.text || ""
        var pos = 0
        var line = 1
        while (line < n && pos < text.length) {
            var next = text.indexOf("\n", pos)
            if (next < 0) { pos = text.length; break }
            pos = next + 1
            ++line
        }
        editor.cursorPosition = pos
        editor.select(pos, pos)
        editor.forceActiveFocus()
    }

    function findInEditor(forward) {
        var needle = page.findText
        if (!needle || needle.length === 0)
            return false
        var hay = editor.text || ""
        var start = forward ? editor.selectionEnd : editor.selectionStart
        var idx = forward ? hay.indexOf(needle, start) : hay.lastIndexOf(needle, Math.max(0, start - needle.length - 1))
        if (idx < 0) {
            idx = forward ? hay.indexOf(needle, 0) : hay.lastIndexOf(needle, hay.length)
        }
        if (idx < 0)
            return false
        editor.select(idx, idx + needle.length)
        editor.forceActiveFocus()
        return true
    }

    function replaceCurrent() {
        var needle = page.findText
        if (!needle || needle.length === 0)
            return false
        if (editor.selectedText !== needle) {
            if (!page.findInEditor(true))
                return false
        }
        var start = editor.selectionStart
        var end = editor.selectionEnd
        editor.remove(start, end)
        editor.insert(start, page.replaceText)
        editor.select(start, start + page.replaceText.length)
        return true
    }

    function replaceAllInEditor() {
        var needle = page.findText
        if (!needle || needle.length === 0)
            return 0
        var count = 0
        var guard = 0
        while (page.replaceCurrent() && guard < 2000) {
            ++count
            ++guard
            if (!page.findInEditor(true))
                break
        }
        return count
    }

    function refreshDefaults() {
        if (app.devWorkspace && app.devWorkspace.length > 0 && page.workspaceText.length === 0)
            page.workspaceText = app.devWorkspace
        if (app.devWorkspace && page.createDir.length === 0)
            page.createDir = app.devWorkspace
        if (page.profileToolchainId.length === 0 && (app.devToolchains || []).length > 0)
            page.profileToolchainId = app.devToolchains[0].id || ""
        if (page.selectedValidationProfile.length === 0 && (app.devValidationProfiles || []).length > 0)
            page.selectedValidationProfile = app.devValidationProfiles[0].id || ""
        var bs = app.devBuilds || []
        if (page.compareLeftBuild.length === 0 && bs.length > 0)
            page.compareLeftBuild = bs[0].id || ""
        if (page.compareRightBuild.length === 0 && bs.length > 1)
            page.compareRightBuild = bs[1].id || ""
        if (page.compareRightBuild.length === 0 && bs.length === 1)
            page.compareRightBuild = bs[0].id || ""
        var vs = app.devValidations || []
        if (page.compareLeftValidation.length === 0 && vs.length > 0)
            page.compareLeftValidation = vs[0].id || ""
        if (page.compareRightValidation.length === 0 && vs.length > 1)
            page.compareRightValidation = vs[1].id || ""
    }

    Component.onCompleted: {
        app.devInitialize()
        page.refreshDefaults()
        page.syncEditorFromApp()
    }

    Connections {
        target: app
        function onDevChanged() {
            page.refreshDefaults()
        }
        function onDevSourceChanged() {
            if (app.devSourcePath !== page.loadedPath) {
                page.syncEditorFromApp()
            } else if (!page.bufferDirty || editor.text === app.devSourceText) {
                page.syncEditorFromApp()
            }
        }
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("EDK II FIRMWARE DEVELOPMENT STUDIO")
        title: qsTr("Development Studio")
        subtitle: qsTr("Original benign EDK II-structured projects, bounded descriptor inspection, native source editing, explicitly authorized controlled local builds and isolated QEMU/OVMF validation. Source is never executed by opening, inspecting or editing it; no flashing, raw devices, arbitrary shell scripts or proprietary source reconstruction.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Workspace + trust bar
        Rectangle {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            height: topCol.implicitHeight + 20
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            ColumnLayout {
                id: topCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 10
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 8
                    PlainText { text: qsTr("WORKSPACE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    TextField {
                        id: workspaceField
                        objectName: "devWorkspaceField"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 120
                        text: page.workspaceText
                        placeholderText: qsTr("Existing development workspace directory")
                        font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        onEditingFinished: page.workspaceText = text
                    }
                    TechButton { objectName: "devOpenButton"; text: qsTr("Open workspace"); primary: true; small: true; enabled: page.workspaceText.length > 0 && page.info.state !== "running"; onClicked: app.devOpenWorkspace(page.workspaceText) }
                    TechButton { objectName: "devRefreshButton"; text: qsTr("Refresh"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.info.state !== "running"; onClicked: app.devRefreshWorkspace() }
                    TechButton { objectName: "devCloseButton"; text: qsTr("Close"); small: true; enabled: (app.devWorkspace || "").length > 0; onClicked: app.devCloseWorkspace() }
                    TechButton { objectName: "devAiContextButton"; text: qsTr("AI development context"); small: true; enabled: !app.aiBusy && page.info.state !== "running"; onClicked: app.askAssistant("development") }
                    TechButton { objectName: "devToArchitectureButton"; text: qsTr("Architecture Explorer"); small: true; onClicked: app.currentPage = "architecture" }
                    TechButton { objectName: "devToMatrixButton"; text: qsTr("Build Matrix"); small: true; onClicked: app.currentPage = "matrix" }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 6
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        text: page.info.message ? page.info.message : qsTr("Open or create an original development workspace to inspect EDK II descriptors, edit source, run controlled builds and validate artifacts.")
                        color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                        font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                    }
                    TechButton { objectName: "devCancelButton"; text: qsTr("Cancel"); danger: true; small: true; enabled: page.info.state === "running"; onClicked: app.devCancel() }
                }
                PlainText {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    visible: (app.devWorkspace || "").length > 0
                    text: qsTr("Project: %1 · template: %2 · architecture: %3 · trust: %4 · controlled builds: %5 · revision: %6 · source digest: %7 · schema v%8")
                        .arg(page.clip(page.info.projectName || "", 80))
                        .arg(page.clip(page.info.templateId || "", 60))
                        .arg(page.clip(page.info.architecture || "", 16))
                        .arg(page.clip(page.info.trustClass || "", 60))
                        .arg(page.info.buildAuthorized ? qsTr("AUTHORIZED (explicit)") : qsTr("not authorized"))
                        .arg(page.clip(page.info.revisionLabel || "", 40))
                        .arg(page.clip(page.info.sourceDigest || "", 20))
                        .arg(page.info.storeSchemaVersion || 0)
                    color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
                PlainText {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    visible: (page.info.error || "").length > 0
                    text: qsTr("Error: %1").arg(page.clip(page.info.error || "", 320))
                    color: app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumWidth: 0
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 10
                spacing: 6

                TabBar {
                    id: devTabs
                    objectName: "devTabBar"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    clip: true
                    spacing: 2
                    TabButton { objectName: "devTabProjects"; text: qsTr("Projects"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabSource"; text: qsTr("Source"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabPackages"; text: qsTr("Packages"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabModules"; text: qsTr("Modules"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabBuild"; text: qsTr("Build"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabDiagnostics"; text: qsTr("Diagnostics"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabArtifacts"; text: qsTr("Artifacts"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabValidation"; text: qsTr("Validation"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                    TabButton { objectName: "devTabHistory"; text: qsTr("History"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 12; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 3; rightPadding: 3 }
                }

                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.minimumWidth: 0
                    currentIndex: devTabs.currentIndex

                    // ---------------------------------------------------------
                    // Tab 0: Projects and toolchains
                    ScrollView {
                        clip: true
                        contentWidth: availableWidth
                        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout {
                            width: parent.width
                            spacing: 8
                            PlainText { text: qsTr("ORIGINAL BENIGN PROJECT TEMPLATES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            RowLayout {
                                Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                ComboBox {
                                    id: templateCombo
                                    objectName: "devTemplateCombo"
                                    Layout.preferredWidth: 200
                                    model: {
                                        var out = []
                                        var ts = app.devTemplates || []
                                        for (var i = 0; i < ts.length; ++i) out.push(ts[i].id)
                                        return out
                                    }
                                    currentIndex: {
                                        var ts = app.devTemplates || []
                                        for (var i = 0; i < ts.length; ++i) if (ts[i].id === page.createTemplate) return i
                                        return 0
                                    }
                                    onActivated: {
                                        var ts = app.devTemplates || []
                                        if (index >= 0 && index < ts.length) page.createTemplate = ts[index].id
                                    }
                                    font.family: app.theme.monoFont; font.pixelSize: 9
                                }
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 80; text: page.createDir; placeholderText: qsTr("New project workspace directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.createDir = text }
                                TextField { Layout.preferredWidth: 130; text: page.createProjectId; placeholderText: qsTr("Project id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.createProjectId = text }
                                TextField { Layout.preferredWidth: 220; text: page.createProjectName; placeholderText: qsTr("Project name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.createProjectName = text }
                                TextField { Layout.preferredWidth: 60; text: page.createArchitecture; placeholderText: qsTr("X64"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.createArchitecture = text }
                            }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 6
                                TechButton { objectName: "devPreviewButton"; text: qsTr("Preview files"); small: true; enabled: page.createDir.length > 0 && page.createTemplate.length > 0; onClicked: app.devPreviewProject(page.createTemplate, page.createProjectId, page.createProjectName, page.createArchitecture) }
                                TechButton { objectName: "devCreateButton"; text: qsTr("Create original project"); primary: true; small: true; enabled: page.createDir.length > 0 && page.createTemplate.length > 0 && page.createProjectId.length > 0 && page.createProjectName.length > 0; onClicked: app.devCreateProject(page.createDir, page.createTemplate, page.createProjectId, page.createProjectName, page.createArchitecture) }
                                PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("Creation is atomic, refuses overwrite/traversal/symlinks, builds start unauthorized and no build script is executed."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            }
                            Rectangle {
                                Layout.fillWidth: true; visible: (page.preview.files || []).length > 0; implicitHeight: previewCol.implicitHeight + 16; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                ColumnLayout { id: previewCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 8; spacing: 2
                                    PlainText { text: qsTr("Template preview: %1 file(s), default buildAuthorized=%2").arg((page.preview.files || []).length).arg(page.preview.buildAuthorized ? qsTr("yes") : qsTr("no")); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    Repeater { model: page.preview.files || []; PlainText { text: "  " + (modelData.path || modelData); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 } }
                                }
                            }
                            PlainText { Layout.fillWidth: true; text: page.createTemplate.length > 0 ? qsTr("Selected template: %1 · %2").arg(page.createTemplate).arg(page.clip((app.devTemplates || []).filter(function(t) { return t.id === page.createTemplate })[0] ? (app.devTemplates || []).filter(function(t) { return t.id === page.createTemplate })[0].description || "" : "", 240)) : ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }

                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("TRUST BOUNDARY & CONTROLLED BUILD AUTHORIZATION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText {
                                Layout.fillWidth: true
                                text: page.info.trustDescription ? page.info.trustDescription : qsTr("Original repository templates are benign, self-contained source projects. Imported or unknown source can be inspected read-only but cannot be built until it is explicitly authorized by its owner and remains separated from proprietary firmware analysis.")
                                color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            RowLayout {
                                Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 120; text: page.authReason; placeholderText: qsTr("Explicit owner authorization reason (required)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.authReason = text }
                                TechButton { objectName: "devAuthorizeButton"; text: qsTr("Authorize controlled builds"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.authReason.trim().length > 0; onClicked: app.devAuthorizeBuild(true, page.authReason) }
                                TechButton { objectName: "devDeauthorizeButton"; text: qsTr("Remove authorization"); danger: true; small: true; enabled: page.info.buildAuthorized === true; onClicked: app.devAuthorizeBuild(false, "Owner removes controlled build authorization for this workspace") }
                            }

                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("REGISTERED LOCAL TOOLCHAINS (NO INSTALLATION, NO SYSTEM CHANGES)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            RowLayout {
                                Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 90; text: page.toolExplicitDir; placeholderText: qsTr("Optional explicit tool directory (empty = PATH discovery)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolExplicitDir = text }
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 90; text: page.toolEdk2Source; placeholderText: qsTr("Optional local EDK II source tree path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolEdk2Source = text }
                                TechButton { objectName: "devInspectToolsButton"; text: qsTr("Inspect tools"); small: true; enabled: page.info.state !== "running"; onClicked: app.devInspectToolchains(page.toolExplicitDir, page.toolEdk2Source) }
                            }
                            RowLayout {
                                Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TextField { Layout.preferredWidth: 130; text: page.toolId; placeholderText: qsTr("Toolchain id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolId = text }
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 100; text: page.toolName; placeholderText: qsTr("Toolchain display name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolName = text }
                                TechButton { objectName: "devRegisterToolchainButton"; text: qsTr("Register trusted local toolchain"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.toolId.length > 0 && page.toolName.length > 0 && page.info.state !== "running"; onClicked: app.devRegisterToolchain(page.toolId, page.toolName, page.toolExplicitDir, page.toolEdk2Source) }
                            }
                            PlainText {
                                Layout.fillWidth: true
                                visible: Object.keys(app.devToolInspection || ({})).length > 0
                                text: qsTr("Discovery inspection: local freestanding UEFI build ready=%1 · EDK II BaseTools build ready=%2 · state=%3 · missing for local=%4 · missing for EDK II=%5")
                                    .arg((app.devToolInspection || {}).localUefiBuildReady ? qsTr("yes") : qsTr("no"))
                                    .arg((app.devToolInspection || {}).edk2BuildReady ? qsTr("yes") : qsTr("no"))
                                    .arg(((app.devToolInspection || {}).compatibilityState) || "")
                                    .arg((((app.devToolInspection || {}).missingForLocalUefiBuild) || []).join(", "))
                                    .arg((((app.devToolInspection || {}).missingForEdk2Build) || []).join(", "))
                                color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            Column {
                                Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 4
                                Repeater {
                                    model: app.devToolchains || []
                                    Rectangle {
                                        width: parent.width; height: 44; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            ColumnLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 1
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · " + (modelData.kind || "") + " · validated " + page.clip(modelData.validatedAt || "", 19); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: "localUefiBuildReady=" + (modelData.localUefiBuildReady ? "yes" : "no") + " · edk2BuildReady=" + (modelData.edk2BuildReady ? "yes" : "no") + " · " + page.clip(modelData.sourceRoot || "", 80); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            TechButton { text: qsTr("Validate hashes"); small: true; enabled: page.info.state !== "running"; onClicked: app.devValidateToolchain(modelData.id || "") }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 1: Native source editor
                    RowLayout {
                        Layout.fillWidth: true; Layout.fillHeight: true; Layout.minimumWidth: 0; spacing: 8
                        Rectangle {
                            Layout.preferredWidth: Math.min(260, Math.max(200, page.width * 0.22))
                            Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                            ColumnLayout { anchors.fill: parent; anchors.margins: 7; spacing: 5
                                PlainText { text: qsTr("WORKSPACE FILES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                TextField { objectName: "devFileFilterField"; Layout.fillWidth: true; text: page.fileFilter; placeholderText: qsTr("Filter files"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.fileFilter = text }
                                ListView {
                                    id: fileList
                                    objectName: "devFileList"
                                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                                    model: page.files
                                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                    delegate: Rectangle {
                                        property bool matches: page.fileFilter.length === 0 || (modelData.path || "").toLowerCase().indexOf(page.fileFilter.toLowerCase()) >= 0
                                        visible: matches
                                        width: fileList.width; height: visible ? 38 : 0; radius: 3
                                        color: app.devSourcePath === modelData.path ? app.theme.selection : (fileMouse.containsMouse ? app.theme.surface3 : app.theme.surface)
                                        border.width: 1; border.color: app.theme.border
                                        ColumnLayout { anchors.fill: parent; anchors.margins: 4; spacing: 0
                                            PlainText { Layout.fillWidth: true; text: modelData.name || modelData.path || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                            PlainText { Layout.fillWidth: true; text: page.clip(modelData.path || "", 46) + " · " + (modelData.kind || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 7; elide: Text.ElideRight }
                                        }
                                        MouseArea { id: fileMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: { app.devOpenSourceFile(modelData.path || ""); page.forceSyncEditor() } }
                                    }
                                }
                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                PlainText { text: qsTr("BOUNDED SOURCE SEARCH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout { Layout.fillWidth: true; spacing: 4
                                    TextField { objectName: "devSourceSearchField"; Layout.fillWidth: true; text: page.sourceSearchQuery; placeholderText: qsTr("Search text"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.sourceSearchQuery = text }
                                    TechButton { objectName: "devSourceSearchButton"; text: qsTr("Find"); small: true; enabled: page.sourceSearchQuery.length > 0 && (app.devWorkspace || "").length > 0; onClicked: app.devSearchSources(page.sourceSearchQuery) }
                                }
                                PlainText { Layout.fillWidth: true; text: app.devSearchInfo && Object.keys(app.devSearchInfo).length > 0 ? qsTr("%1 hit(s) in %2 file(s)%3").arg(app.devSearchInfo.hits || 0).arg(app.devSearchInfo.scannedFiles || 0).arg(app.devSearchInfo.truncated ? qsTr(" (truncated)") : "") : qsTr("Search text files within the workspace bounds."); color: app.devSearchInfo && app.devSearchInfo.ok === false ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                ListView {
                                    Layout.fillWidth: true; Layout.preferredHeight: 120; clip: true; spacing: 2
                                    model: app.devSearchHits || []
                                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                    delegate: Rectangle { width: ListView.view.width; height: 30; radius: 3; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                        PlainText { anchors.fill: parent; anchors.margins: 3; text: (modelData.path || "") + ":" + (modelData.line || 0) + " · " + page.clip(modelData.excerpt || "", 70); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: { if (app.devOpenSourceFile(modelData.path || "")) { page.forceSyncEditor(); page.gotoLine(modelData.line || 1) } } }
                                    }
                                }
                            }
                        }
                        Rectangle {
                            Layout.fillWidth: true; Layout.fillHeight: true; Layout.minimumWidth: 0
                            color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                            ColumnLayout { anchors.fill: parent; anchors.margins: 7; spacing: 5
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 5
                                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: (app.devSourcePath || qsTr("No source file open")); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.DemiBold; elide: Text.ElideMiddle }
                                    Rectangle { visible: page.bufferDirty; implicitWidth: modifiedLabel.implicitWidth + 10; implicitHeight: 20; radius: 3; color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.18); border.width: 1; border.color: app.theme.warning
                                        PlainText { id: modifiedLabel; anchors.centerIn: parent; text: qsTr("MODIFIED"); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; font.weight: Font.DemiBold }
                                    }
                                    PlainText { text: qsTr("read-only") ; visible: app.devSourceReadOnly; color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 8 }
                                    PlainText { text: page.clip(app.devSourceLanguage || "plain", 12); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                    TechButton { objectName: "devSaveButton"; text: qsTr("Save"); primary: true; small: true; enabled: (app.devSourcePath || "").length > 0 && !app.devSourceReadOnly; onClicked: { app.devSaveSourceFile(editor.text) } }
                                    TechButton { objectName: "devReloadButton"; text: qsTr("Reload"); small: true; enabled: (app.devSourcePath || "").length > 0; onClicked: { if (app.devReloadSourceFile()) page.forceSyncEditor() } }
                                    TechButton { objectName: "devUndoButton"; text: qsTr("Undo"); small: true; enabled: (app.devSourcePath || "").length > 0; onClicked: editor.undo() }
                                    TechButton { objectName: "devRedoButton"; text: qsTr("Redo"); small: true; enabled: (app.devSourcePath || "").length > 0; onClicked: editor.redo() }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 5
                                    TextField { objectName: "devFindField"; Layout.fillWidth: true; Layout.minimumWidth: 60; text: page.findText; placeholderText: qsTr("Find text"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.findText = text }
                                    TechButton { objectName: "devFindNextButton"; text: qsTr("Next"); small: true; enabled: page.findText.length > 0; onClicked: page.findInEditor(true) }
                                    TechButton { objectName: "devFindPrevButton"; text: qsTr("Previous"); small: true; enabled: page.findText.length > 0; onClicked: page.findInEditor(false) }
                                    TextField { objectName: "devReplaceField"; Layout.fillWidth: true; Layout.minimumWidth: 60; text: page.replaceText; placeholderText: qsTr("Replace with"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.replaceText = text }
                                    TechButton { objectName: "devReplaceButton"; text: qsTr("Replace"); small: true; enabled: page.findText.length > 0 && !app.devSourceReadOnly; onClicked: page.replaceCurrent() }
                                    TechButton { objectName: "devReplaceAllButton"; text: qsTr("Replace all"); small: true; enabled: page.findText.length > 0 && !app.devSourceReadOnly; onClicked: page.replaceAllInEditor() }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 5
                                    PlainText { text: qsTr("Go to line"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                    TextField { objectName: "devGotoLineField"; Layout.preferredWidth: 64; text: page.gotoLineText; validator: IntValidator { bottom: 1; top: 1000000 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.gotoLineText = text }
                                    TechButton { objectName: "devGotoLineButton"; text: qsTr("Go"); small: true; onClicked: page.gotoLine(page.gotoLineText) }
                                    Rectangle { Layout.fillWidth: true; height: 1; color: "transparent" }
                                    TextField { objectName: "devNewFilePathField"; Layout.preferredWidth: 190; text: page.newFilePath; placeholderText: qsTr("New workspace-relative file path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.newFilePath = text }
                                    TechButton { objectName: "devNewFileButton"; text: qsTr("New text file"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.newFilePath.length > 0; onClicked: { if (app.devCreateSourceFile(page.newFilePath, "")) page.forceSyncEditor() } }
                                }
                                PlainText { Layout.fillWidth: true; visible: (app.devSourceError || "").length > 0; text: qsTr("Editor: %1").arg(page.clip(app.devSourceError || "", 300)); color: app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                Rectangle {
                                    Layout.fillWidth: true; Layout.fillHeight: true; Layout.minimumWidth: 0
                                    color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 3
                                    ScrollView {
                                        id: editorScroll
                                        anchors.fill: parent; anchors.margins: 1; clip: true
                                        ScrollBar.horizontal.policy: ScrollBar.AsNeeded
                                        TextArea {
                                            id: editor
                                            objectName: "devSourceEditor"
                                            width: Math.max(implicitWidth + 8, editorScroll.availableWidth)
                                            text: ""
                                            readOnly: true
                                            wrapMode: TextEdit.NoWrap
                                            selectByMouse: true
                                            persistentSelection: true
                                            font.family: app.theme.monoFont; font.pixelSize: 11
                                            color: app.theme.text
                                            selectionColor: app.theme.selection
                                            selectedTextColor: app.theme.text
                                            background: null
                                            onTextChanged: {
                                                if (!page.loadingEditor && text !== (app.devSourceText || "")) {
                                                    page.bufferDirty = true
                                                    app.devSetSourceModified(true)
                                                }
                                            }
                                            Keys.onPressed: function(event) {
                                                if ((event.modifiers & Qt.ControlModifier) && event.key === Qt.Key_S) {
                                                    if ((app.devSourcePath || "").length > 0 && !app.devSourceReadOnly) app.devSaveSourceFile(editor.text)
                                                    event.accepted = true
                                                } else if ((event.modifiers & Qt.ControlModifier) && event.key === Qt.Key_F) {
                                                    page.findInEditor(true)
                                                    event.accepted = true
                                                }
                                            }
                                            SourceCodeHighlighter {
                                                id: highlighter
                                                textDocument: editor.textDocument
                                                language: app.devSourceLanguage || "plain"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 2: Packages / parsed descriptors
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("PARSED PACKAGE & PLATFORM DESCRIPTOR DECLARATIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Bounded declaration-level INF/DEC/DSC/FDF parsing only. Macros, conditionals, expressions, PCD databases, library resolution and final EDK II build semantics are not evaluated; declared missing references are not proven absent from external packages."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Counts: %1 file(s) · %2 package(s) · %3 module(s) · %4 platform(s) · %5 flash definition(s) · %6 source file(s)").arg((inspection.counts || {}).files || 0).arg((inspection.counts || {}).packages || 0).arg((inspection.counts || {}).modules || 0).arg((inspection.counts || {}).platforms || 0).arg((inspection.counts || {}).flashDefinitions || 0).arg((inspection.counts || {}).sourceFiles || 0); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            Column { Layout.fillWidth: true; spacing: 6
                                Repeater {
                                    model: page.descriptorEntries()
                                    Rectangle {
                                        width: parent.width; implicitHeight: descCol.implicitHeight + 14; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        ColumnLayout { id: descCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 7; spacing: 2
                                            PlainText { Layout.fillWidth: true; text: (modelData.d.kind || "") + " · " + modelData.path + " · " + (modelData.d.ok ? qsTr("parsed") : qsTr("parse issue")) + " · " + page.clip(modelData.d.sha256 || "", 16); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                            PlainText {
                                                Layout.fillWidth: true
                                                text: {
                                                    var d = modelData.d || {}
                                                    if (d.kind === "inf")
                                                        return qsTr("baseName=%1 · moduleType=%2 · entryPoint=%3 · architectures=%4 · sources=%5 · packages=%6 · libraryClasses=%7").arg(page.clip(d.baseName || "", 60)).arg(page.clip(d.moduleType || "", 40)).arg(page.clip(d.entryPoint || "", 60)).arg((d.architectures || []).join(",")).arg((d.sources || []).length).arg((d.packages || []).length).arg((d.libraryClasses || []).length)
                                                    if (d.kind === "dec")
                                                        return qsTr("packageName=%1 · guid=%2 · version=%3 · architectures=%4 · includes=%5 · libraryClasses=%6 · protocols=%7 · pcds=%8").arg(page.clip(d.packageName || "", 60)).arg(page.clip(d.packageGuid || "", 50)).arg(page.clip(d.packageVersion || "", 20)).arg((d.architectures || []).join(",")).arg((d.includes || []).length).arg((d.libraryClasses || []).length).arg((d.protocols || []).length).arg((d.pcds || []).length)
                                                    if (d.kind === "dsc")
                                                        return qsTr("platformName=%1 · guid=%2 · version=%3 · targets=%4 · architectures=%5 · components=%6 · pcds=%7 · flashDefinition=%8").arg(page.clip(d.platformName || "", 60)).arg(page.clip(d.platformGuid || "", 50)).arg(page.clip(d.platformVersion || "", 20)).arg((d.buildTargets || []).join(",")).arg((d.supportedArchitectures || []).join(",")).arg((d.components || []).length).arg((d.pcds || []).length).arg(page.clip(d.flashDefinition || "", 60))
                                                    if (d.kind === "fdf")
                                                        return qsTr("FD=%1 · FV=%2 · capsules=%3 · components=%4 · regions=%5 · rules=%6 · declaredFiles=%7").arg(Object.keys(d.firmwareDevices || {}).length).arg(Object.keys(d.firmwareVolumes || {}).length).arg(Object.keys(d.capsules || {}).length).arg((d.components || []).length).arg((d.regions || []).length).arg((d.rules || []).length).arg((d.declaredFiles || []).length)
                                                    return qsTr("Descriptor status=%1 warnings=%2").arg(d.ok ? "ok" : "error").arg((d.diagnostics || []).length)
                                                }
                                                color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap
                                            }
                                            PlainText { Layout.fillWidth: true; visible: (modelData.d.limitations || []).length > 0; text: qsTr("Limitation: %1").arg(page.clip((modelData.d.limitations || [])[0] || "", 240)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                            RowLayout { spacing: 4
                                                TechButton { text: qsTr("Open in editor"); small: true; onClicked: { app.devOpenSourceFile(modelData.path); page.forceSyncEditor() } }
                                                PlainText { text: qsTr("sections: %1 · unsupported: %2 · conditionals: %3").arg((modelData.d.sectionsSeen || []).length).arg((modelData.d.unsupportedSections || []).length).arg((modelData.d.conditionalDirectives || []).length); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                            }
                                        }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: page.descriptorEntries().length === 0; text: qsTr("No descriptor declarations are loaded. Open an original development workspace to inspect INF, DEC, DSC and FDF files."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10 }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 3: Modules and declared dependency graph
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("DECLARED DEPENDENCY GRAPH & COMPONENT INVENTORY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Nodes and edges are extracted from parsed descriptor declarations only. They represent declared relationships, not evaluated EDK II build resolution or proven runtime dependencies."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { text: qsTr("Nodes (%1)").arg(page.nodeEntries().length); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 3
                                Repeater {
                                    model: page.nodeEntries()
                                    Rectangle { width: parent.width; height: 34; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        ColumnLayout { anchors.fill: parent; anchors.margins: 4; spacing: 0
                                            PlainText { Layout.fillWidth: true; text: modelData.kind + " · " + modelData.name + " · state=" + modelData.state; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                            PlainText { Layout.fillWidth: true; text: page.clip(modelData.path || "", 110) + (modelData.location ? " · " + modelData.location : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        }
                                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: { if ((modelData.path || "").length > 0) { app.devOpenSourceFile(modelData.path); page.forceSyncEditor() } } }
                                    }
                                }
                            }
                            PlainText { text: qsTr("Edges (%1)").arg(page.edgeEntries().length); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 3
                                Repeater {
                                    model: page.edgeEntries()
                                    Rectangle { width: parent.width; height: 32; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        ColumnLayout { anchors.fill: parent; anchors.margins: 4; spacing: 0
                                            PlainText { Layout.fillWidth: true; text: (modelData.from || "") + " --[" + (modelData.relation || "") + "]--> " + (modelData.to || "") + " · " + (modelData.state || ""); color: modelData.state === "missing" ? app.theme.warning : app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle }
                                            PlainText { Layout.fillWidth: true; text: page.clip(modelData.note || "", 150); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 4: Build profiles and controlled builds
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("VALIDATED STRUCTURED BUILD PROFILE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            GridLayout { Layout.fillWidth: true; columns: 4; columnSpacing: 6; rowSpacing: 4
                                TextField { Layout.fillWidth: true; text: page.profileId; placeholderText: qsTr("Profile id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profileId = text }
                                TextField { Layout.fillWidth: true; text: page.profileName; placeholderText: qsTr("Profile name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profileName = text }
                                ComboBox { Layout.fillWidth: true; model: page.toolchainIds(); currentIndex: { var ids = page.toolchainIds(); return Math.max(0, ids.indexOf(page.profileToolchainId)) } onActivated: { var ids = page.toolchainIds(); if (index >= 0 && index < ids.length) page.profileToolchainId = ids[index] } font.family: app.theme.monoFont; font.pixelSize: 9 }
                                ComboBox { Layout.fillWidth: true; model: ["trusted_local_freestanding_uefi", "registered_edk2_tree"]; currentIndex: page.profileBackend === "registered_edk2_tree" ? 1 : 0; onActivated: page.profileBackend = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                ComboBox { Layout.fillWidth: true; model: ["DEBUG", "RELEASE"]; currentIndex: page.profileTarget === "RELEASE" ? 1 : 0; onActivated: page.profileTarget = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                ComboBox { Layout.fillWidth: true; model: ["-O0", "-O1", "-O2", "-Os"]; currentIndex: { var i = ["-O0", "-O1", "-O2", "-Os"].indexOf(page.profileOptimization); return i < 0 ? 0 : i } onActivated: page.profileOptimization = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                TextField { Layout.fillWidth: true; text: page.profileTimeoutMs; placeholderText: qsTr("Timeout ms"); validator: IntValidator { bottom: 1000; top: 600000 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profileTimeoutMs = parseInt(text) || 120000 }
                                RowLayout { spacing: 6
                                    CheckBox { text: qsTr("Reproducible timestamp"); checked: page.profileReproducible; onToggled: page.profileReproducible = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                    CheckBox { text: qsTr("Debug info"); checked: page.profileDebugInfo; onToggled: page.profileDebugInfo = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                }
                            }
                            RowLayout { Layout.fillWidth: true; spacing: 6
                                TechButton { objectName: "devSaveProfileButton"; text: qsTr("Save validated profile"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.profileId.length > 0 && page.profileToolchainId.length > 0; onClicked: app.devSaveBuildProfile(page.profileId, page.profileName, page.profileToolchainId, page.profileBackend, page.profileTarget, page.profileOptimization, page.profileReproducible, page.profileTimeoutMs, page.profileDebugInfo) }
                                PlainText { Layout.fillWidth: true; text: qsTr("Controlled builds require explicit workspace authorization, a registered trusted local toolchain whose hashes still validate and a structured profile. Arbitrary commands, shell scripts, injected compiler defines and imported build scripts are rejected."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            }
                            PlainText { text: qsTr("SAVED PROFILES (%1)").arg((app.devBuildProfiles || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: app.devBuildProfiles || []
                                    Rectangle { width: parent.width; height: 42; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            ColumnLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 0
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · " + ((modelData.profile || {}).backend || "") + " · " + ((modelData.profile || {}).target || "") + "/" + ((modelData.profile || {}).optimization || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: "toolchain=" + ((modelData.profile || {}).toolchainId || "") + " · profileHash=" + page.clip(modelData.profileHash || "", 24); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            TechButton { objectName: "devRunBuildButton"; text: page.info.buildAuthorized ? qsTr("Run controlled build") : qsTr("Authorize before build"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.info.buildAuthorized === true && page.info.state !== "running"; onClicked: app.devRunBuild(modelData.id || "") }
                                        }
                                    }
                                }
                            }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("SELECTED BUILD DETAILS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText {
                                Layout.fillWidth: true
                                text: (selectedBuild.buildId || "").length > 0
                                      ? qsTr("Build %1 · profile %2 · state %3 · backend %4 · source digest %5 · profile hash %6 · duration %7 ms · artifacts %8 · diagnostics %9")
                                        .arg(page.clip(selectedBuild.buildId || "", 50))
                                        .arg(page.clip((selectedBuild.record || {}).profileId || selectedBuild.profileId || "", 40))
                                        .arg(page.clip((selectedBuild.record || {}).state || selectedBuild.state || "", 20))
                                        .arg(page.clip(selectedBuild.backend || "", 40))
                                        .arg(page.clip(selectedBuild.sourceDigest || "", 24))
                                        .arg(page.clip(selectedBuild.profileHash || "", 24))
                                        .arg(selectedBuild.durationMs || 0)
                                        .arg(page.selectedBuildArtifacts().length)
                                        .arg(page.selectedBuildDiagnostics().length)
                                      : qsTr("No build selected. Select a build from History or run a controlled build.")
                                color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            Rectangle {
                                Layout.fillWidth: true; implicitHeight: 150; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                ScrollView { anchors.fill: parent; anchors.margins: 6; clip: true
                                    PlainText { width: parent.width; text: (selectedBuild.logExcerpt || (selectedBuild.summary || "")).length > 0 ? (selectedBuild.logExcerpt || selectedBuild.summary || "") : qsTr("Bounded build log excerpt appears here after a controlled build."); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Build limitations: %1").arg(page.clip((selectedBuild.limitations || []).length > 0 ? selectedBuild.limitations.join(" ") : qsTr("Original freestanding templates use a minimal documented UEFI header and the repository-owned freestanding PE/COFF build backend; full upstream EDK II BaseTools project builds are not claimed unless a registered trusted EDK II tree backend is validated."), 300)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 5: Diagnostics
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("STRUCTURED DIAGNOSTICS (PARSER, PREFLIGHT, COMPILER, LINKER)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Application-side preflight failures are distinguished from actual compiler/linker output by category. Click a diagnostic with a source location to open that file and line."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { text: qsTr("Selected build diagnostics (%1)").arg(page.selectedBuildDiagnostics().length); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: page.selectedBuildDiagnostics()
                                    Rectangle { width: parent.width; implicitHeight: 44; radius: 4; color: modelData.severity === "error" ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.10) : app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        ColumnLayout { anchors.fill: parent; anchors.margins: 5; spacing: 1
                                            PlainText { Layout.fillWidth: true; text: "[" + (modelData.severity || "") + "] " + (modelData.category || "") + " · " + (modelData.code || "") + " · " + page.clip(modelData.message || "", 180); color: modelData.severity === "error" ? app.theme.danger : app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                            PlainText { Layout.fillWidth: true; text: ((modelData.location || {}).path || "") + (((modelData.location || {}).line || 0) > 0 ? ":" + modelData.location.line : "") + (((modelData.location || {}).column || 0) > 0 ? ":" + modelData.location.column : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        }
                                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: { var loc = modelData.location || {}; if ((loc.path || "").length > 0 && (loc.line || 0) > 0) { if (app.devOpenSourceFile(loc.path)) { page.forceSyncEditor(); page.gotoLine(loc.line) } } } }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: page.selectedBuildDiagnostics().length === 0; text: qsTr("No diagnostics are recorded for the selected build."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("Workspace descriptor diagnostics (%1)").arg(page.workspaceDiagnostics().length); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: page.workspaceDiagnostics()
                                    Rectangle { width: parent.width; implicitHeight: 40; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        ColumnLayout { anchors.fill: parent; anchors.margins: 5; spacing: 1
                                            PlainText { Layout.fillWidth: true; text: "[" + (modelData.severity || "") + "] " + (modelData.code || "") + " · " + page.clip(modelData.message || "", 200); color: modelData.severity === "error" ? app.theme.danger : app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                            PlainText { Layout.fillWidth: true; text: ((modelData.location || {}).path || "") + (((modelData.location || {}).line || 0) > 0 ? ":" + modelData.location.line : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        }
                                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: { var loc = modelData.location || {}; if ((loc.path || "").length > 0) { if (app.devOpenSourceFile(loc.path)) { page.forceSyncEditor(); if ((loc.line || 0) > 0) page.gotoLine(loc.line) } } } }
                                    }
                                }
                            }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 6: Artifacts and provenance
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("BUILD ARTIFACTS & SOURCE-TO-ARTIFACT PROVENANCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Artifacts are bounded original build outputs. Provenance links declared module sources and staged source hashes to the produced artifact in the same build manifest; it is not statement-to-instruction mapping, source reconstruction or proof of runtime behavior. Opening an artifact in the analyzer is read-only."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: page.artifactEntries()
                                    Rectangle { width: parent.width; height: 46; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            ColumnLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 0
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.kind || "") + " · " + (modelData.size || 0) + " bytes"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: "sha256=" + page.clip(modelData.sha256 || "", 34) + " · " + page.clip(modelData.relativePath || "", 70); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            TechButton { text: qsTr("Inspect"); small: true; enabled: (selectedBuild.buildId || "").length > 0; onClicked: app.devSelectArtifact(selectedBuild.buildId || "", modelData.id || "") }
                                            TechButton { text: qsTr("Open in analyzer"); small: true; enabled: (selectedBuild.buildId || "").length > 0; onClicked: app.devOpenArtifactInAnalyzer(selectedBuild.buildId || "", modelData.id || "") }
                                        }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: page.artifactEntries().length === 0; text: qsTr("No build artifacts are selected. Run a controlled build or select a recorded build in History."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("SELECTED ARTIFACT INSPECTION REPORT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText {
                                Layout.fillWidth: true
                                text: Object.keys(artifactInspection).length > 0
                                      ? qsTr("%1 · kind=%2 · sha256=%3 · verifiedCurrent=%4 · size=%5 · path=%6")
                                        .arg(page.clip(artifactInspection.summary || "", 140))
                                        .arg(page.clip(artifactInspection.artifactKind || "", 40))
                                        .arg(page.clip(artifactInspection.sha256 || "", 32))
                                        .arg(artifactInspection.verifiedCurrent ? qsTr("yes") : qsTr("NO (missing or changed)"))
                                        .arg(artifactInspection.size || 0)
                                        .arg(page.clip(artifactInspection.relativePath || "", 100))
                                      : qsTr("Select an artifact above to load its recorded metadata and static PE/COFF inspection.")
                                color: artifactInspection.verifiedCurrent === false ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            PlainText { Layout.fillWidth: true; visible: Object.keys(artifactInspection).length > 0; text: qsTr("Static PE analysis: format=%1 · architecture=%2 · subsystem=%3 · entryRva=%4 · sectionCount=%5 · evidence=%6").arg(page.clip((artifactInspection.artifactAnalysis || {}).formatKey || "", 30)).arg(page.clip((artifactInspection.artifactAnalysis || {}).architectureKey || (artifactInspection.artifactAnalysis || {}).architecture || "", 24)).arg(page.clip((artifactInspection.artifactAnalysis || {}).subsystem || "", 40)).arg((artifactInspection.artifactAnalysis || {}).entryPointRva || (artifactInspection.artifactAnalysis || {}).entryRva || 0).arg(((artifactInspection.artifactAnalysis || {}).sections || []).length).arg(page.clip((artifactInspection.artifactAnalysis || {}).evidenceClass || "", 90)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; visible: Object.keys(artifactInspection).length > 0; text: qsTr("Provenance limitation: %1").arg(page.clip(artifactInspection.limitation || "", 300)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("METADATA-ONLY REPORT, CORPUS & INVESTIGATION CASE EVIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                ComboBox { model: ["json", "markdown"]; currentIndex: page.exportFormat === "markdown" ? 1 : 0; onActivated: page.exportFormat = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                TextField { objectName: "devExportPathField"; Layout.fillWidth: true; Layout.minimumWidth: 100; text: page.exportPath; placeholderText: qsTr("Explicit development report output path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.exportPath = text }
                                CheckBox { text: qsTr("Overwrite"); checked: page.exportOverwrite; onToggled: page.exportOverwrite = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                TechButton { objectName: "devExportButton"; text: qsTr("Export report"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.exportPath.length > 0; onClicked: app.devExportReport(page.exportFormat, page.exportPath, page.exportOverwrite) }
                            }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 100; text: page.corpusDir; placeholderText: qsTr("Existing research corpus directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.corpusDir = text }
                                TechButton { objectName: "devCorpusIndexButton"; text: qsTr("Index metadata in corpus"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.corpusDir.length > 0; onClicked: app.devIndexInCorpus(page.corpusDir) }
                            }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TextField { Layout.preferredWidth: 130; text: page.caseId; placeholderText: qsTr("Investigation case id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseId = text }
                                ComboBox { model: ["workspace", "build", "artifact", "validation", "build_comparison", "validation_comparison"]; currentIndex: Math.max(0, ["workspace", "build", "artifact", "validation", "build_comparison", "validation_comparison"].indexOf(page.caseEvidenceKind)); onActivated: page.caseEvidenceKind = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                TextField { Layout.fillWidth: true; Layout.minimumWidth: 100; text: page.caseEvidenceTitle; placeholderText: qsTr("Deliberate evidence title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseEvidenceTitle = text }
                                TechButton { objectName: "devRecordEvidenceButton"; text: qsTr("Record case evidence"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.corpusDir.length > 0 && page.caseId.length > 0; onClicked: app.devRecordEvidence(page.corpusDir, page.caseId, page.caseEvidenceKind, page.caseEvidenceTitle) }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Corpus indexing stores metadata-only records (project, source revision, build, artifact, validation, comparison) in existing lab record kinds; source trees and executable payloads are never copied. Case evidence requires this deliberate action and never creates findings automatically."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 7: Isolated validation
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("STRUCTURED ISOLATED VIRTUAL VALIDATION PROFILE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            GridLayout { Layout.fillWidth: true; columns: 3; columnSpacing: 6; rowSpacing: 4
                                TextField { Layout.fillWidth: true; text: page.valProfileId; placeholderText: qsTr("Validation profile id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileId = text }
                                TextField { Layout.fillWidth: true; text: page.valProfileName; placeholderText: qsTr("Validation profile name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileName = text }
                                TextField { Layout.fillWidth: true; text: page.valProfileTimeoutMs; placeholderText: qsTr("Timeout ms"); validator: IntValidator { bottom: 2000; top: 300000 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileTimeoutMs = parseInt(text) || 20000 }
                                TextField { Layout.fillWidth: true; text: page.valProfileMarkers; placeholderText: qsTr("Expected FSDEV marker(s), comma-separated"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileMarkers = text }
                                TextField { Layout.fillWidth: true; text: page.valProfileSerial; placeholderText: qsTr("Expected serial text fragment(s), comma-separated"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileSerial = text }
                                TextField { Layout.fillWidth: true; text: page.valProfileCompletion; placeholderText: qsTr("Completion marker"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.valProfileCompletion = text }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Validation runs only the exact registered build artifact (hash-verified bridge manifest) inside isolated trusted-system-OVMF QEMU software emulation with bounded serial marker assertions. No guest network, host sharing, passthrough or raw devices are used; virtual observations are not physical hardware behavior."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                TechButton { objectName: "devSaveValidationProfileButton"; text: qsTr("Save validation profile"); small: true; enabled: (app.devWorkspace || "").length > 0 && page.valProfileId.length > 0 && page.valProfileMarkers.length > 0; onClicked: app.devSaveValidationProfile(page.valProfileId, page.valProfileName, (app.devInfo || {}).projectId || "", page.valProfileMarkers, page.valProfileSerial, page.valProfileCompletion, page.valProfileTimeoutMs) }
                            }
                            PlainText { text: qsTr("SAVED VALIDATION PROFILES (%1)").arg((app.devValidationProfiles || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: app.devValidationProfiles || []
                                    Rectangle { width: parent.width; height: 38; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · markers: " + ((modelData.expectedMarkers || []).join(", ")); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                            TechButton { objectName: "devRunValidationButton"; text: qsTr("Run isolated validation"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && (selectedBuild.buildId || "").length > 0 && page.info.state !== "running"; onClicked: app.devRunValidation(selectedBuild.buildId || "", modelData.id || "") }
                                        }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("Selected build for validation: %1").arg((selectedBuild.buildId || "").length > 0 ? page.clip(selectedBuild.buildId || "", 60) : qsTr("none (select a build in History first)")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("SELECTED ISOLATED VALIDATION RESULT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText {
                                Layout.fillWidth: true
                                text: Object.keys(validationResult).length > 0
                                      ? qsTr("Validation %1 · state %2 · build %3 · profile %4 · sourceChangedSinceBuild=%5 · assertions=%6 · missing=%7 · markers=%8 · duration=%9 ms")
                                        .arg(page.clip(validationResult.validationId || "", 50))
                                        .arg(page.clip(validationResult.state || "", 20))
                                        .arg(page.clip(validationResult.buildId || "", 50))
                                        .arg(page.clip(validationResult.validationProfileId || "", 40))
                                        .arg(validationResult.sourceChangedSinceBuild ? qsTr("YES") : qsTr("no"))
                                        .arg((validationResult.assertions || []).length)
                                        .arg((validationResult.missingAssertions || []).length)
                                        .arg((validationResult.runtime || {}).markerCount || 0)
                                        .arg(validationResult.durationMs || 0)
                                      : qsTr("No validation result loaded. Save a structured validation profile and run isolated validation against a selected build.")
                                color: validationResult.ok === false || validationResult.state === "failed" ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            Column { Layout.fillWidth: true; spacing: 3
                                Repeater {
                                    model: validationResult.assertions || []
                                    Rectangle { width: parent.width; height: 30; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        PlainText { anchors.fill: parent; anchors.margins: 4; text: (modelData.kind || "") + " · expected=" + page.clip(modelData.expected || "", 90) + " · observed=" + (modelData.observed ? qsTr("yes") : qsTr("NO")) + (modelData.detail ? " · " + page.clip(modelData.detail, 100) : ""); color: modelData.observed ? app.theme.text : app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: Object.keys(validationResult).length > 0; text: qsTr("Validation limitation: %1").arg(page.clip((validationResult.limitation || ((validationResult.limitations || [])[0]) || ""), 280)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }

                    // ---------------------------------------------------------
                    // Tab 8: History, comparison and regression
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout { width: parent.width; spacing: 6
                            PlainText { text: qsTr("RECORDED BUILD HISTORY (%1)").arg((app.devBuilds || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: app.devBuilds || []
                                    Rectangle { width: parent.width; height: 44; radius: 4; color: (selectedBuild.buildId || "") === (modelData.id || "") ? app.theme.selection : app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            ColumnLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 0
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.profileId || "") + " · " + (modelData.state || "") + " · " + (modelData.durationMs || 0) + " ms"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: "source=" + page.clip(modelData.sourceDigest || "", 20) + " · target=" + (modelData.target || "") + "/" + (modelData.optimization || "") + " · artifact=" + page.clip(modelData.primaryArtifactSha256 || "", 20) + " · " + page.clip(modelData.startedAt || "", 19); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            TechButton { text: qsTr("Select"); small: true; onClicked: app.devSelectBuild(modelData.id || "") }
                                        }
                                        MouseArea { anchors.fill: parent; z: -1; onClicked: app.devSelectBuild(modelData.id || "") }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: (app.devBuilds || []).length === 0; text: qsTr("No controlled builds recorded in this workspace."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("BUILD & VALIDATION COMPARISON / REGRESSION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                PlainText { text: qsTr("Builds"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                ComboBox { Layout.fillWidth: true; Layout.minimumWidth: 80; model: page.buildIds(); currentIndex: { var ids = page.buildIds(); return Math.max(0, ids.indexOf(page.compareLeftBuild)) } onActivated: { var ids = page.buildIds(); if (index >= 0 && index < ids.length) page.compareLeftBuild = ids[index] } font.family: app.theme.monoFont; font.pixelSize: 8 }
                                ComboBox { Layout.fillWidth: true; Layout.minimumWidth: 80; model: page.buildIds(); currentIndex: { var ids = page.buildIds(); return Math.max(0, ids.indexOf(page.compareRightBuild)) } onActivated: { var ids = page.buildIds(); if (index >= 0 && index < ids.length) page.compareRightBuild = ids[index] } font.family: app.theme.monoFont; font.pixelSize: 8 }
                                TechButton { objectName: "devCompareBuildsButton"; text: qsTr("Compare builds"); small: true; enabled: page.compareLeftBuild.length > 0 && page.compareRightBuild.length > 0; onClicked: app.devCompareBuilds(page.compareLeftBuild, page.compareRightBuild) }
                            }
                            RowLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                PlainText { text: qsTr("Validations"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                ComboBox { Layout.fillWidth: true; Layout.minimumWidth: 80; model: page.validationIds(); currentIndex: { var ids = page.validationIds(); return Math.max(0, ids.indexOf(page.compareLeftValidation)) } onActivated: { var ids = page.validationIds(); if (index >= 0 && index < ids.length) page.compareLeftValidation = ids[index] } font.family: app.theme.monoFont; font.pixelSize: 8 }
                                ComboBox { Layout.fillWidth: true; Layout.minimumWidth: 80; model: page.validationIds(); currentIndex: { var ids = page.validationIds(); return Math.max(0, ids.indexOf(page.compareRightValidation)) } onActivated: { var ids = page.validationIds(); if (index >= 0 && index < ids.length) page.compareRightValidation = ids[index] } font.family: app.theme.monoFont; font.pixelSize: 8 }
                                TechButton { objectName: "devCompareValidationsButton"; text: qsTr("Compare validations"); small: true; enabled: page.compareLeftValidation.length > 0 && page.compareRightValidation.length > 0; onClicked: app.devCompareValidations(page.compareLeftValidation, page.compareRightValidation) }
                            }
                            PlainText {
                                Layout.fillWidth: true
                                text: Object.keys(comparison).length > 0
                                      ? qsTr("Comparison %1: %2").arg(page.clip(comparison.schema || "", 60)).arg(page.clip(comparison.conclusion || "", 360))
                                      : qsTr("Select two recorded builds or validations and run a deterministic comparison. Comparisons report recorded metadata, hashes, status records and markers only; they do not prove source-code or behavioral equivalence.")
                                color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                            }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("VALIDATION HISTORY (%1)").arg((app.devValidations || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            Column { Layout.fillWidth: true; spacing: 4
                                Repeater {
                                    model: app.devValidations || []
                                    Rectangle { width: parent.width; height: 38; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                        RowLayout { anchors.fill: parent; anchors.margins: 5; spacing: 6
                                            ColumnLayout { Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 0
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.profileId || "") + " · " + (modelData.state || "") + " · build=" + page.clip(modelData.buildId || "", 40); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: "missing=" + (modelData.missingAssertions || []).length + " · " + page.clip(modelData.createdAt || "", 19); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                            TechButton { text: qsTr("Show result"); small: true; onClicked: app.devSelectValidation(modelData.id || "") }
                                        }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: (app.devValidations || []).length === 0; text: qsTr("No isolated validation records recorded in this workspace."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                        }
                    }
                }
            }
        }
    }
}
