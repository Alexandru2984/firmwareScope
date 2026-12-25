import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    objectName: "matrixPage"
    property string matrixName: "Original multi-architecture build matrix"
    property string buildItemsJson: "[]"
    property string validationItemsJson: "[]"
    property string validationMatrixName: "Isolated validation matrix"
    property int buildConcurrency: 1
    property int validationConcurrency: 1
    property bool buildCache: false

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function stateColor(state) {
        if (state === "failed" || state === "unsupported") return app.theme.danger
        if (state === "unavailable" || state === "cancelled" || state === "timed_out" || state === "partial") return app.theme.warning
        if (state === "completed" || state === "completed_with_unavailable" || state === "passed") return app.theme.success
        if (state === "running" || state === "ready") return app.theme.accent
        return app.theme.muted
    }

    function buildItemsFromProfiles() {
        var profiles = app.devBuildProfiles || []
        var out = []
        for (var i = 0; i < profiles.length && i < 16; ++i) {
            var p = profiles[i].profile || ({})
            out.push({ id: "item-" + (i + 1), architecture: p.architecture || "X64", backend: p.backend || "trusted_local_freestanding_uefi", profileId: profiles[i].id || "" })
        }
        return JSON.stringify(out)
    }

    function validationItemsFromSelection() {
        var buildId = (app.devSelectedBuild || {}).buildId || ""
        if (!buildId && (app.devBuilds || []).length > 0) buildId = app.devBuilds[0].id || ""
        var vp = (app.devValidationProfiles || [])[0] || ({})
        var items = []
        if (buildId.length > 0) {
            var sc = app.devInfo || {}
            items.push({ id: "vitem-1", buildId: buildId, platformId: "x86_64_q35_ovmf", validationProfileId: vp.id || "" })
            if ((app.devArchitectures || []).length > 0 && (app.devArchitectures || []).some(function(a) { return a.architecture === "AARCH64" })) {
                items.push({ id: "vitem-2", buildId: buildId, platformId: "aarch64_virt_qemu_efi", validationProfileId: vp.id || "", architecture: "AARCH64" })
            }
        }
        return items.length > 0 ? JSON.stringify(items) : "[]"
    }

    Component.onCompleted: {
        if ((app.devArchitectures || []).length === 0 && (((app.devInfo || {}).state || "") !== "running"))
            app.devRefreshArchitecture("")
        page.buildItemsJson = page.buildItemsFromProfiles()
        page.validationItemsJson = page.validationItemsFromSelection()
    }

    Connections {
        target: app
        function onDevChanged() {
            if (page.buildItemsJson === "[]")
                page.buildItemsJson = page.buildItemsFromProfiles()
            if (page.validationItemsJson === "[]")
                page.validationItemsJson = page.validationItemsFromSelection()
        }
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("BOUNDED MULTI-ARCHITECTURE BUILD & VALIDATION MATRICES")
        title: qsTr("Build Matrix & Comparative Validation")
        subtitle: qsTr("Explicitly selected, capability-preflighted build matrices with bounded concurrency, cache provenance and failure isolation, plus isolated virtual validation matrices and comparative evidence. Unsupported or unavailable combinations are never executed and never presented as successes.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 6
        RowLayout {
            Layout.fillWidth: true
            spacing: 6
            PlainText {
                Layout.fillWidth: true
                text: app.devInfo && (app.devInfo.message || "").length > 0 ? app.devInfo.message : qsTr("Open an authorized original development workspace with saved build and validation profiles to plan matrices.")
                color: (app.devInfo || {}).state === "failed" ? app.theme.danger : app.theme.muted
                font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
            }
            TechButton { text: qsTr("Refresh capabilities & lists"); small: true; enabled: page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devRefreshArchitecture("") }
            TechButton { text: qsTr("Architecture Explorer"); small: true; onClicked: app.currentPage = "architecture" }
            TechButton { text: qsTr("Cancel active work"); danger: true; small: true; enabled: page.clip((app.devInfo || {}).state || "", 20) === "running"; onClicked: app.devCancel() }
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
                    id: matrixTabs
                    objectName: "matrixTabBar"
                    Layout.fillWidth: true
                    spacing: 2
                    TabButton { objectName: "matrixTabBuild"; text: qsTr("Build Matrix"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "matrixTabValidation"; text: qsTr("Validation Matrix"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                    TabButton { objectName: "matrixTabCompare"; text: qsTr("Comparative Evidence"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                }
                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    currentIndex: matrixTabs.currentIndex
                    RowLayout {
                        spacing: 8
                        Rectangle {
                            Layout.preferredWidth: Math.min(430, Math.max(320, page.width * 0.32))
                            Layout.fillHeight: true
                            color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4
                            ScrollView {
                                anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                ColumnLayout {
                                    width: parent.width
                                    spacing: 6
                                    PlainText { text: qsTr("PLAN BUILD MATRIX"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                    TextField { objectName: "matrixNameField"; Layout.fillWidth: true; text: page.matrixName; placeholderText: qsTr("Matrix display name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.matrixName = text }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Selected items JSON array: architecture, backend, profileId (max 64). Unavailable profiles/toolchains and unsupported architecture/backend pairs are classified during preflight."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    ScrollView {
                                        Layout.fillWidth: true; Layout.preferredHeight: 130; clip: true
                                        TextArea { id: buildItemsArea; objectName: "matrixBuildItemsField"; text: page.buildItemsJson; font.family: app.theme.monoFont; font.pixelSize: 8; color: app.theme.text; wrapMode: TextEdit.Wrap; background: Rectangle { color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4 } onTextChanged: page.buildItemsJson = text }
                                    }
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 5
                                        TechButton { text: qsTr("Use saved profiles"); small: true; onClicked: { page.buildItemsJson = page.buildItemsFromProfiles(); buildItemsArea.text = page.buildItemsJson } }
                                        PlainText { text: qsTr("Concurrency"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8 }
                                        ComboBox { Layout.preferredWidth: 55; model: [1, 2, 3, 4]; currentIndex: page.buildConcurrency - 1; onActivated: page.buildConcurrency = index + 1; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                        CheckBox { text: qsTr("Safe cache"); checked: page.buildCache; onToggled: page.buildCache = checked; font.family: app.theme.uiFont; font.pixelSize: 8; palette.windowText: app.theme.text }
                                    }
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 5
                                        TechButton { objectName: "matrixPlanBuildButton"; text: qsTr("Plan matrix"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.buildItemsJson.length > 0; onClicked: app.devPlanBuildMatrix(page.matrixName, page.buildItemsJson, page.buildConcurrency, page.buildCache) }
                                        TechButton { objectName: "matrixRunBuildButton"; text: qsTr("Run selected matrix"); primary: true; small: true; enabled: (app.devSelectedBuildMatrix.id || "").length > 0 && page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devRunBuildMatrix(app.devSelectedBuildMatrix.id || "", page.buildConcurrency, page.buildCache) }
                                    }
                                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                    PlainText { text: qsTr("BUILD MATRIX HISTORY (%1)").arg((app.devBuildMatrices || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                    Repeater {
                                        model: app.devBuildMatrices || []
                                        Rectangle {
                                            Layout.fillWidth: true; height: 34; radius: 3; color: (app.devSelectedBuildMatrix.id || "") === (modelData.id || "") ? app.theme.selection : app.theme.surface; border.width: 1; border.color: app.theme.border
                                            RowLayout { anchors.fill: parent; anchors.margins: 4; spacing: 4
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · " + (modelData.state || ""); color: page.stateColor(modelData.state); font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                TechButton { text: qsTr("Select"); small: true; onClicked: app.devSelectBuildMatrix(modelData.id || "") }
                                            }
                                        }
                                    }
                                    PlainText { Layout.fillWidth: true; visible: (app.devBuildMatrices || []).length === 0; text: qsTr("No persistent build matrices in this workspace yet."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8 }
                                }
                            }
                        }
                        Rectangle {
                            Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                            ScrollView {
                                anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                ColumnLayout {
                                    width: parent.width
                                    spacing: 5
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 6
                                        PlainText { Layout.fillWidth: true; text: qsTr("SELECTED BUILD MATRIX %1 · state=%2 · completed=%3 · cacheHits=%4 · new=%5").arg(page.clip((app.devSelectedBuildMatrix.id || ""), 48)).arg(page.clip((app.devSelectedBuildMatrix.state || "none"), 32)).arg((app.devSelectedBuildMatrix.summary || {}).completed || 0).arg((app.devSelectedBuildMatrix.summary || {}).cacheHits || 0).arg((app.devSelectedBuildMatrix.summary || {}).newExecutions || 0); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                        TechButton { objectName: "matrixCompareBuildButton"; text: qsTr("Compare artifact metadata"); small: true; enabled: (app.devSelectedBuildMatrix.id || "").length > 0; onClicked: { app.devCompareBuildMatrix(app.devSelectedBuildMatrix.id || ""); matrixTabs.currentIndex = 2 } }
                                    }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Cached completions are labelled and reused only after exact input-identity and artifact-hash revalidation; failed items are isolated from unrelated results. Unsupported/unavailable combinations are intentionally never executed."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    Repeater {
                                        model: app.devSelectedBuildMatrix.items || []
                                        Rectangle {
                                            Layout.fillWidth: true; implicitHeight: itemCol.implicitHeight + 12; radius: 4; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                            ColumnLayout {
                                                id: itemCol
                                                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                                spacing: 2
                                                RowLayout {
                                                    Layout.fillWidth: true; spacing: 5
                                                    PlainText { text: (modelData.id || "") + " · " + (modelData.architecture || "") + " · " + (modelData.backend || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.fillWidth: true }
                                                    Rectangle { implicitWidth: 86; implicitHeight: 16; radius: 3; color: Qt.rgba(page.stateColor(modelData.state).r, page.stateColor(modelData.state).g, page.stateColor(modelData.state).b, 0.15); border.width: 1; border.color: page.stateColor(modelData.state); PlainText { anchors.centerIn: parent; text: (modelData.state || "") + (modelData.cacheHit ? " · cache" : ""); color: page.stateColor(modelData.state); font.family: app.theme.monoFont; font.pixelSize: 7 } }
                                                }
                                                PlainText { Layout.fillWidth: true; text: qsTr("profile=%1 · toolchain=%2 · build=%3 · artifact=%4 · duration=%5 ms").arg(page.clip(modelData.profileId || "", 40)).arg(page.clip(modelData.toolchainId || "", 40)).arg(page.clip(modelData.buildId || "-", 48)).arg(page.clip(modelData.artifactId || "-", 32)).arg(modelData.durationMs || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; visible: (modelData.reason || "").length > 0; text: page.clip(modelData.reason || "", 280); color: modelData.state === "failed" || modelData.state === "unsupported" || modelData.state === "unavailable" ? page.stateColor(modelData.state) : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; visible: (modelData.artifactSha256 || "").length > 0; text: "SHA-256 " + modelData.artifactSha256; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 7; elide: Text.ElideMiddle }
                                                RowLayout { visible: (modelData.buildId || "").length > 0; spacing: 5
                                                    TechButton { text: qsTr("Select build"); small: true; onClicked: { app.devSelectBuild(modelData.buildId || ""); app.currentPage = "development" } }
                                                    TechButton { text: qsTr("Artifacts"); small: true; onClicked: { app.devSelectBuild(modelData.buildId || ""); app.currentPage = "development" } }
                                                }
                                            }
                                        }
                                    }
                                    PlainText { Layout.fillWidth: true; visible: (app.devSelectedBuildMatrix.items || []).length === 0; text: qsTr("Select a planned/executed build matrix or create a new selection."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                }
                            }
                        }
                    }
                    RowLayout {
                        spacing: 8
                        Rectangle {
                            Layout.preferredWidth: 430; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4
                            ScrollView {
                                anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                ColumnLayout {
                                    width: parent.width; spacing: 6
                                    PlainText { text: qsTr("PLAN ISOLATED VALIDATION MATRIX"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                    TextField { Layout.fillWidth: true; text: page.validationMatrixName; placeholderText: qsTr("Validation matrix name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.validationMatrixName = text }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Items JSON array: buildId, platformId, validationProfileId. Preflight requires a completed build, compatible architecture, trusted runnable platform/firmware and structured validation profile. Unsupported combinations are never executed."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    ScrollView {
                                        Layout.fillWidth: true; Layout.preferredHeight: 130; clip: true
                                        TextArea { id: validationItemsArea; objectName: "matrixValidationItemsField"; text: page.validationItemsJson; font.family: app.theme.monoFont; font.pixelSize: 8; color: app.theme.text; wrapMode: TextEdit.Wrap; background: Rectangle { color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4 } onTextChanged: page.validationItemsJson = text }
                                    }
                                    RowLayout { Layout.fillWidth: true; spacing: 5
                                        TechButton { text: qsTr("Use selected build & profile"); small: true; onClicked: { page.validationItemsJson = page.validationItemsFromSelection(); validationItemsArea.text = page.validationItemsJson } }
                                        PlainText { text: qsTr("Concurrency"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8 }
                                        ComboBox { Layout.preferredWidth: 55; model: [1, 2, 3, 4]; currentIndex: page.validationConcurrency - 1; onActivated: page.validationConcurrency = index + 1; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                    }
                                    RowLayout { Layout.fillWidth: true; spacing: 5
                                        TechButton { objectName: "matrixPlanValidationButton"; text: qsTr("Plan validation matrix"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.validationItemsJson.length > 0; onClicked: app.devPlanValidationMatrix(page.validationMatrixName, page.validationItemsJson, app.devSelectedBuildMatrix.id || "", page.validationConcurrency) }
                                        TechButton { objectName: "matrixRunValidationButton"; text: qsTr("Run selected validation matrix"); primary: true; small: true; enabled: (app.devSelectedValidationMatrix.id || "").length > 0 && page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devRunValidationMatrix(app.devSelectedValidationMatrix.id || "", page.validationConcurrency) }
                                    }
                                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                    PlainText { text: qsTr("VALIDATION MATRIX HISTORY (%1)").arg((app.devValidationMatrices || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                    Repeater {
                                        model: app.devValidationMatrices || []
                                        Rectangle {
                                            Layout.fillWidth: true; height: 34; radius: 3; color: (app.devSelectedValidationMatrix.id || "") === (modelData.id || "") ? app.theme.selection : app.theme.surface; border.width: 1; border.color: app.theme.border
                                            RowLayout { anchors.fill: parent; anchors.margins: 4; spacing: 4
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · " + (modelData.state || ""); color: page.stateColor(modelData.state); font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                TechButton { text: qsTr("Select"); small: true; onClicked: app.devSelectValidationMatrix(modelData.id || "") }
                                            }
                                        }
                                    }
                                    PlainText { Layout.fillWidth: true; visible: (app.devValidationMatrices || []).length === 0; text: qsTr("No persistent validation matrices in this workspace yet."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8 }
                                }
                            }
                        }
                        Rectangle {
                            Layout.fillWidth: true; Layout.fillHeight: true; color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                            ScrollView {
                                anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                ColumnLayout {
                                    width: parent.width; spacing: 5
                                    RowLayout { Layout.fillWidth: true; spacing: 6
                                        PlainText { Layout.fillWidth: true; text: qsTr("SELECTED VALIDATION MATRIX %1 · state=%2 · passed=%3 · completed=%4").arg(page.clip((app.devSelectedValidationMatrix.id || ""), 48)).arg(page.clip((app.devSelectedValidationMatrix.state || "none"), 32)).arg((app.devSelectedValidationMatrix.summary || {}).passed || 0).arg((app.devSelectedValidationMatrix.summary || {}).completed || 0); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                        TechButton { objectName: "matrixCompareValidationButton"; text: qsTr("Compare validation observations"); small: true; enabled: (app.devSelectedValidationMatrix.id || "").length > 0; onClicked: { app.devCompareValidationMatrix(app.devSelectedValidationMatrix.id || ""); matrixTabs.currentIndex = 2 } }
                                    }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Validation matrix runs only ready, architecture-compatible isolated virtual experiments; unavailable platforms arches are classified honestly and not marked validated. Outputs are bounded virtual console/assertion evidence only."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    Repeater {
                                        model: app.devSelectedValidationMatrix.items || []
                                        Rectangle {
                                            Layout.fillWidth: true; implicitHeight: vItemCol.implicitHeight + 12; radius: 4; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                            ColumnLayout {
                                                id: vItemCol
                                                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                                spacing: 2
                                                RowLayout { Layout.fillWidth: true; spacing: 5
                                                    PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.architecture || "") + " · " + (modelData.platformId || "") + " · " + (modelData.validationProfileId || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                                    Rectangle { implicitWidth: 86; implicitHeight: 16; radius: 3; color: Qt.rgba(page.stateColor(modelData.state).r, page.stateColor(modelData.state).g, page.stateColor(modelData.state).b, 0.15); border.width: 1; border.color: page.stateColor(modelData.state); PlainText { anchors.centerIn: parent; text: modelData.state || ""; color: page.stateColor(modelData.state); font.family: app.theme.monoFont; font.pixelSize: 7 } }
                                                }
                                                PlainText { Layout.fillWidth: true; text: qsTr("build=%1 · validation=%2 · validationState=%3 · duration=%4 ms").arg(page.clip(modelData.buildId || "-", 44)).arg(page.clip(modelData.validationId || "-", 44)).arg(modelData.validationState || "-").arg(modelData.durationMs || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                PlainText { Layout.fillWidth: true; visible: (modelData.reason || "").length > 0; text: page.clip(modelData.reason || "", 280); color: modelData.state === "failed" || modelData.state === "unsupported" || modelData.state === "unavailable" ? page.stateColor(modelData.state) : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                                TechButton { visible: (modelData.validationId || "").length > 0; text: qsTr("Inspect validation record"); small: true; onClicked: { app.devSelectValidation(modelData.validationId || ""); app.currentPage = "development" } }
                                            }
                                        }
                                    }
                                    PlainText { Layout.fillWidth: true; visible: (app.devSelectedValidationMatrix.items || []).length === 0; text: qsTr("Select a planned/executed validation matrix or plan a new one."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                }
                            }
                        }
                    }
                    ScrollView {
                        clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        ColumnLayout {
                            width: parent.width; spacing: 6
                            PlainText { text: qsTr("CROSS-ARCHITECTURE / CROSS-PROFILE COMPARATIVE EVIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Compare recorded build artifact metadata/provenance or isolated virtual validation observations. Matching formats, hashes or markers across architectures do not prove semantic or instruction-level equivalence; durations are single-host measurements, not native architecture performance."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            RowLayout { spacing: 6
                                TechButton { objectName: "matrixCompareBuildTabButton"; text: qsTr("Compare selected build matrix"); small: true; enabled: (app.devSelectedBuildMatrix.id || "").length > 0; onClicked: app.devCompareBuildMatrix(app.devSelectedBuildMatrix.id || "") }
                                TechButton { objectName: "matrixCompareValidationTabButton"; text: qsTr("Compare selected validation matrix"); small: true; enabled: (app.devSelectedValidationMatrix.id || "").length > 0; onClicked: app.devCompareValidationMatrix(app.devSelectedValidationMatrix.id || "") }
                            }
                            PlainText { Layout.fillWidth: true; visible: (app.devMatrixComparison.schema || "").length > 0; text: qsTr("Comparison schema: %1").arg(page.clip(app.devMatrixComparison.schema || "", 70)); color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            PlainText { Layout.fillWidth: true; text: page.clip(app.devMatrixComparison.conclusion || qsTr("No comparison generated yet. Select a build or validation matrix and run comparison."), 500); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                            Repeater {
                                model: app.devMatrixComparison.rows || []
                                Rectangle {
                                    Layout.fillWidth: true; implicitHeight: compRowCol.implicitHeight + 12; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                    ColumnLayout {
                                        id: compRowCol
                                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                        spacing: 2
                                        PlainText { Layout.fillWidth: true; text: (modelData.itemId || "") + " · " + (modelData.architecture || "") + " · " + (modelData.backend || modelData.platformId || "") + " · " + (modelData.state || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.buildId || "").length > 0; text: qsTr("build=%1 · profile=%2 · SHA-256=%3 · format=%4 · artifactArch=%5 · sections=%6 · size=%7 · duration=%8 ms").arg(page.clip(modelData.buildId || "", 40)).arg(page.clip(modelData.profileId || "", 32)).arg(page.clip(modelData.artifactSha256 || "-", 24)).arg(modelData.artifactFormat || "-").arg(modelData.executableArchitecture || "-").arg(modelData.sectionCount || 0).arg(modelData.artifactSize || 0).arg(modelData.durationMs || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.validationState || "").length > 0; text: qsTr("validation=%1 · state=%2 · observedMarkers=%3 · missing=%4 · validations=%5 · duration=%6 ms").arg(page.clip(modelData.validationId || "-", 40)).arg(modelData.validationState || "-").arg((modelData.observedMarkers || []).length).arg((modelData.missingAssertions || []).length).arg((modelData.assertions || []).length).arg(modelData.durationMs || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.reason || "").length > 0; text: page.clip(modelData.reason || "", 260); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: (app.devMatrixComparison.rows || []).length === 0; text: qsTr("No comparative rows are loaded."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            PlainText { Layout.fillWidth: true; visible: (app.devMatrixComparison.limitations || []).length > 0; text: qsTr("Limitations: %1").arg((app.devMatrixComparison.limitations || []).join(" ")); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }
                }
            }
        }
    }
}
