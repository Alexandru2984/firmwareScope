import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    objectName: "architecturePage"
    property string edk2SourcePath: ""
    property string toolDir: ""
    property string toolId: "local-tools"
    property string toolName: "Registered local toolchain"

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function stateColor(state) {
        if (state === "unavailable" || state === "missing") return app.theme.danger
        if (state === "static_only" || state === "build_available" || state === "completed_with_unavailable") return app.theme.warning
        if (state === "build_and_platform_available" || state === "available" || state === "verified") return app.theme.success
        return app.theme.muted
    }

    Component.onCompleted: {
        if ((app.devArchitectures || []).length === 0 && (((app.devInfo || {}).state || "") !== "running"))
            app.devRefreshArchitecture("")
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("MULTI-ARCHITECTURE CAPABILITY & TRUSTED TOOLCHAIN MANAGEMENT")
        title: qsTr("Architecture Explorer")
        subtitle: qsTr("Capability-driven architecture, toolchain, virtual platform and firmware inventory. Static format recognition, build backend/toolchain readiness, emulator discovery and recorded actual verification are shown independently; discovered tools are never presented as successful execution.")
    }

    RowLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredWidth: 760
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 10
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 6
                    PlainText { text: qsTr("ARCHITECTURE CAPABILITIES (%1)").arg((app.devArchitectures || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Rectangle { Layout.fillWidth: true; height: 1; color: "transparent" }
                    TechButton { objectName: "archRefreshButton"; text: qsTr("Refresh capabilities"); primary: true; small: true; enabled: page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devRefreshArchitecture(page.edk2SourcePath) }
                    TechButton { objectName: "archAiButton"; text: qsTr("AI architecture context"); small: true; enabled: !app.aiBusy && page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devRecallArchitectureContext() }
                    TechButton { objectName: "archToDevelopmentButton"; text: qsTr("Development Studio"); small: true; onClicked: app.currentPage = "development" }
                    TechButton { objectName: "archToMatrixButton"; text: qsTr("Build Matrix"); small: true; onClicked: app.currentPage = "matrix" }
                    TechButton { objectName: "archToLabButton"; text: qsTr("Virtual Lab"); small: true; onClicked: app.currentPage = "laboratory" }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: app.devInfo && (app.devInfo.message || "").length > 0 ? app.devInfo.message : qsTr("Refresh capabilities to inspect local architecture compilers, emulators, trusted reference firmware and registered toolchains.")
                    color: (app.devInfo || {}).state === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
                ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width
                        spacing: 6
                        Repeater {
                            model: app.devArchitectures || []
                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: archCol.implicitHeight + 16
                                radius: 5
                                color: app.theme.surface2
                                border.width: 1
                                border.color: modelData.virtualPlatformAvailable ? app.theme.border : Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.35)
                                ColumnLayout {
                                    id: archCol
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 8
                                    spacing: 2
                                    RowLayout {
                                        Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                        PlainText { text: modelData.displayName || modelData.architecture; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold }
                                        Rectangle {
                                            implicitWidth: stateText.implicitWidth + 12; implicitHeight: 18; radius: 3
                                            color: Qt.rgba(page.stateColor(modelData.state).r, page.stateColor(modelData.state).g, page.stateColor(modelData.state).b, 0.15)
                                            border.width: 1; border.color: page.stateColor(modelData.state)
                                            PlainText { id: stateText; anchors.centerIn: parent; text: (modelData.state || "unavailable"); color: page.stateColor(modelData.state); font.family: app.theme.monoFont; font.pixelSize: 8 }
                                        }
                                        PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: modelData.architecture + " · " + modelData.pointerBits + "-bit"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Static formats: %1").arg((modelData.executableFormats || []).join(", ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Artifact validation supported: %1 · compiler %2: %3").arg(modelData.artifactValidationSupported ? qsTr("yes (static)") : qsTr("no")).arg(modelData.compilerId || "").arg(modelData.compilerAvailable ? qsTr("available") : qsTr("unavailable")); color: modelData.compilerAvailable ? app.theme.text : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; visible: (modelData.compilerPath || "").length > 0; text: qsTr("Compiler: %1 · %2").arg(page.clip(modelData.compilerPath || "", 80)).arg(page.clip(modelData.compilerVersion || "", 70)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Build backends: %1").arg(page.clip(JSON.stringify(modelData.buildBackendStates || ({})), 260)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Emulator %1: %2 · trusted firmware: %3 · platform %4: %5").arg(modelData.emulatorId || "").arg(modelData.emulatorAvailable ? qsTr("available") : qsTr("unavailable")).arg(modelData.firmwareStatus || qsTr("unavailable")).arg(modelData.platformId || "").arg(modelData.platformState || qsTr("unavailable")); color: modelData.virtualPlatformAvailable ? app.theme.text : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Recorded verification in workspace: completed builds %1 · passed isolated validations %2 (stored evidence only; current capability discovery alone does not verify execution).").arg(modelData.recordedCompletedBuilds || 0).arg(modelData.recordedPassedValidations || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; visible: (modelData.missingPrerequisites || []).length > 0; text: qsTr("Missing prerequisites: %1").arg((modelData.missingPrerequisites || []).join("; ")); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; visible: (modelData.limitations || []).length > 0; text: qsTr("Limitations: %1").arg((modelData.limitations || []).join(" ")); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                }
                            }
                        }
                    }
                }
            }
        }

        Rectangle {
            Layout.preferredWidth: 430
            Layout.minimumWidth: 300
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true
            ScrollView {
                anchors.fill: parent
                anchors.margins: 10
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                ColumnLayout {
                    width: parent.width
                    spacing: 8
                    PlainText { text: qsTr("TRUSTED TOOLCHAIN MANAGER & EDK II BASICS READINESS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Registered local toolchains are validated read-only; discovery never installs packages, changes system compilers/alternatives or modifies external source trees. Upstream EDK II readiness separates source presence, tools, BaseTools build state, wrapper execution and actual verified builds."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    TextField { objectName: "archEdk2SourceField"; Layout.fillWidth: true; text: page.edk2SourcePath; placeholderText: qsTr("Optional local EDK II source tree path for readiness inspection"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.edk2SourcePath = text }
                    Rectangle {
                        Layout.fillWidth: true; implicitHeight: edk2Col.implicitHeight + 14; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                        ColumnLayout {
                            id: edk2Col
                            anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 7
                            spacing: 2
                            PlainText { Layout.fillWidth: true; text: qsTr("EDK II readiness state: %1").arg(page.clip((app.devEdk2Readiness || {}).state || "not_inspected", 80)); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Source found=%1 valid=%2 · BaseTools dir=%3 built=%4 · wrapper executable=%5").arg((app.devEdk2Readiness || {}).sourceFound ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).sourceValid ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).baseToolsDirectoryPresent ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).baseToolsBuilt ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).wrapperExecutable ? qsTr("yes") : qsTr("no")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Required tools present=%1 executable=%2 · environment compatible=%3 · project configuration available=%4 · verified build=%5").arg((app.devEdk2Readiness || {}).toolsPresent ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).toolsExecutable ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).buildEnvironmentCompatible ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).projectConfigurationAvailable ? qsTr("yes") : qsTr("no")).arg((app.devEdk2Readiness || {}).verifiedBuild ? qsTr("yes") : qsTr("no")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Missing prerequisites: %1").arg(((app.devEdk2Readiness || {}).missingPrerequisites || []).join("; ")); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.clip(((app.devEdk2Readiness || {}).limitations || []).join(" "), 300); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 5
                        TextField { Layout.fillWidth: true; text: page.toolDir; placeholderText: qsTr("Optional explicit tool directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolDir = text }
                        TechButton { text: qsTr("Inspect tools"); small: true; enabled: page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devInspectToolchains(page.toolDir, page.edk2SourcePath) }
                    }
                    RowLayout {
                        Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 5
                        TextField { Layout.preferredWidth: 110; text: page.toolId; placeholderText: qsTr("Toolchain id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolId = text }
                        TextField { Layout.fillWidth: true; text: page.toolName; placeholderText: qsTr("Toolchain name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.toolName = text }
                        TechButton { text: qsTr("Register"); primary: true; small: true; enabled: (app.devWorkspace || "").length > 0 && page.toolId.length > 0 && page.toolName.length > 0; onClicked: app.devRegisterToolchain(page.toolId, page.toolName, page.toolDir, page.edk2SourcePath) }
                    }
                    PlainText { text: qsTr("REGISTERED TOOLCHAINS (%1)").arg((app.devToolchains || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Repeater {
                        model: app.devToolchains || []
                        Rectangle {
                            Layout.fillWidth: true; implicitHeight: tcCol.implicitHeight + 12; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            ColumnLayout {
                                id: tcCol
                                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                spacing: 2
                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.name || "") + " · validated " + page.clip(modelData.validatedAt || "", 19); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: qsTr("local UEFI ready=%1 · EDK II ready=%2 · status=%3").arg(modelData.localUefiBuildReady ? qsTr("yes") : qsTr("no")).arg(modelData.edk2BuildReady ? qsTr("yes") : qsTr("no")).arg(page.clip((modelData.validation || {}).status || "", 32)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                TechButton { text: qsTr("Revalidate hashes and versions"); small: true; enabled: page.clip((app.devInfo || {}).state || "", 20) !== "running"; onClicked: app.devValidateToolchain(modelData.id || "") }
                            }
                        }
                    }
                    PlainText { Layout.fillWidth: true; visible: (app.devToolchains || []).length === 0; text: qsTr("No registered toolchains in the open workspace. Open or create a Development Studio workspace, then explicitly register local tools."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("VIRTUAL PLATFORMS (%1)").arg((app.devVirtualPlatforms || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Repeater {
                        model: app.devVirtualPlatforms || []
                        Rectangle {
                            Layout.fillWidth: true; implicitHeight: pltCol.implicitHeight + 12; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            ColumnLayout {
                                id: pltCol
                                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6
                                spacing: 2
                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.architecture || "") + " · " + (modelData.validationState || ""); color: page.stateColor(modelData.validationState); font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                PlainText { Layout.fillWidth: true; text: qsTr("Emulator %1: %2 · firmware trusted=%3 (%4 / %5)").arg(modelData.emulatorId || "").arg(modelData.emulatorAvailable ? qsTr("available") : qsTr("unavailable")).arg(modelData.trustedFirmwareAvailable ? qsTr("yes") : qsTr("no")).arg(page.clip(modelData.firmwareCodePath || "missing", 45)).arg(page.clip(modelData.firmwareVarsPath || "missing", 45)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                PlainText { Layout.fillWidth: true; visible: (modelData.missingPrerequisites || []).length > 0; text: qsTr("Unavailable because: %1").arg((modelData.missingPrerequisites || []).join("; ")); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                PlainText { Layout.fillWidth: true; text: qsTr("Isolation: %1").arg((modelData.isolationCapabilities || []).join(", ")); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 7; wrapMode: Text.Wrap }
                            }
                        }
                    }
                }
            }
        }
    }
}
