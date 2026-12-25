import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var info: app.labInfo || ({})
    property var tools: app.labToolsInfo || ({})
    property var build: app.labBuildInfo || ({})
    property var profileInfo: app.labProfileInfo || ({})
    property var experiment: app.labExperimentInfo || ({})
    property var comparison: app.labComparisonInfo || ({})
    property var correlation: app.labCorrelationInfo || ({})
    property var dossier: app.labDossierInfo || ({})
    property var campaignInfo: app.labCampaignInfo || ({})
    property var campaigns: app.labCampaigns || []
    property var campaignItems: app.labCampaignItems || []
    property var campaignRegression: app.labCampaignRegression || ({})
    property string campaignProfilePath: ""
    property string campaignId: "lab-campaign-1"
    property string campaignName: "OVMF virtual experiment campaign"
    property string campaignVariantSpecs: "reference:reference:1:256:2;instrumented:instrumented:1:256:1"
    property int campaignConcurrency: 1
    property int campaignMemoryBudget: 1024
    property int campaignTimeoutBudget: 600000
    property bool campaignUseCache: true
    property bool campaignForceRerun: false
    property bool campaignDryRun: false
    property string campaignDir: ""
    property string campaignCompareLeft: ""
    property string campaignCompareRight: ""
    property string campaignCorpusDir: ""
    property string workspaceText: app.labWorkspace || ""
    property string sourcePath: ""
    property string repositoryText: "https://github.com/tianocore/edk2.git"
    property string ovmfSource: ""
    property string buildProfile: "debug"
    property bool buildShell: true
    property string codePath: "/usr/share/OVMF/OVMF_CODE_4M.fd"
    property string varsPath: "/usr/share/OVMF/OVMF_VARS_4M.fd"
    property string appVariant: "reference"
    property string entryMode: "direct_efi"
    property string profilePath: ""
    property string profileName: "OVMF isolated reference experiment"
    property string profileId: "lab-ovmf-reference"
    property string machine: "q35"
    property string accel: "tcg"
    property string cpuModel: "qemu64"
    property int cpus: 1
    property int memoryMiB: 256
    property int timeoutMs: 20000
    property string expectedMarkers: "FSLAB:DONE:0"
    property bool trustUserFirmware: false
    property string trustReason: ""
    property string leftResult: ""
    property string rightResult: ""
    property string compareFirmware: ""
    property string dossierOutput: ""
    property string dossierTitle: "FirmwareScope virtual UEFI laboratory dossier"
    property string dossierNote: ""
    property string inspectPath: ""
    property string corpusDir: ""
    property string observationOutput: ""

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function refreshWorkspaceDefaults() {
        if (app.labWorkspace && app.labWorkspace.length > 0 && page.workspaceText.length === 0)
            page.workspaceText = app.labWorkspace
        if (app.labWorkspace && page.profilePath.length === 0)
            page.profilePath = app.labWorkspace + "/experiment-profile.json"
        if (app.labWorkspace && page.codePath.length === 0)
            page.codePath = "/usr/share/OVMF/OVMF_CODE_4M.fd"
        if (app.labWorkspace && page.dossierOutput.length === 0)
            page.dossierOutput = app.labWorkspace + "/laboratory-dossier.json"
        if (app.labWorkspace && page.campaignProfilePath.length === 0)
            page.campaignProfilePath = app.labWorkspace + "/experiment-profile.json"
        if (app.labWorkspace && page.campaignDir.length === 0)
            page.campaignDir = app.labWorkspace + "/campaigns/" + page.campaignId
        if (app.labWorkspace && page.campaignCorpusDir.length === 0)
            page.campaignCorpusDir = app.labWorkspace + "/corpus"
    }

    Component.onCompleted: {
        if (!app.labWorkspace || app.labWorkspace.length === 0)
            app.labSetWorkspace("")
        page.refreshWorkspaceDefaults()
    }

    Connections {
        target: app
        function onLabChanged() { page.refreshWorkspaceDefaults() }
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("ISOLATED VIRTUAL UEFI RESEARCH LABORATORY")
        title: qsTr("Virtual Firmware Lab")
        subtitle: qsTr("Managed QEMU, trusted OVMF, owner-authored UEFI laboratory applications, isolated experiments, QMP/serial evidence, virtual NVRAM/ACPI/SMBIOS observations, static-to-runtime correlation and reproducible dossiers. Proprietary or untrusted firmware is never executed and host firmware is never accessed.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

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
                        Layout.fillWidth: true
                        Layout.minimumWidth: 120
                        text: page.workspaceText
                        placeholderText: qsTr("Laboratory workspace directory (created on demand)")
                        font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        onEditingFinished: page.workspaceText = text
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 6
                    TechButton { text: qsTr("Apply workspace"); small: true; onClicked: { app.labSetWorkspace(page.workspaceText); page.refreshWorkspaceDefaults() } }
                    TechButton { text: qsTr("Default workspace"); small: true; onClicked: { app.labSetWorkspace(""); page.workspaceText = app.labWorkspace; page.refreshWorkspaceDefaults() } }
                    TechButton { text: qsTr("Refresh tools"); primary: true; small: true; enabled: page.info.state !== "running"; onClicked: app.labRefreshTools() }
                    TechButton { text: qsTr("Recover orphans"); small: true; onClicked: app.labRecoverWorkspace() }
                    TechButton { text: qsTr("AI lab context"); small: true; enabled: !app.aiBusy; onClicked: app.askAssistant("laboratory") }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumWidth: 0
            spacing: 8

            Rectangle {
                Layout.preferredWidth: Math.min(280, Math.max(230, page.width * 0.26))
                Layout.fillHeight: true
                color: app.theme.surface
                border.width: 1
                border.color: app.theme.border
                radius: 6
                clip: true
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 6
                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("LABORATORY STATUS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold; elide: Text.ElideRight }
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        text: page.info.message ? page.info.message : qsTr("No laboratory operation yet. Refresh tools to discover QEMU, OVMF and the EDK II toolchain.")
                        color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                        font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                    }
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        visible: (page.info.error || "").length > 0
                        text: qsTr("Error: %1").arg(page.clip(page.info.error || "", 220))
                        color: app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("MANAGED TOOL CAPABILITIES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold; elide: Text.ElideRight }
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        text: page.tools.found === true
                              ? qsTr("QEMU %1\nAcceleration: %2\nQMP: %3 · software emulation: %4 · seccomp sandbox: %5\nKVM device present: %6")
                                .arg(page.tools.version || "?")
                                .arg((page.tools.accelerators || []).join(", "))
                                .arg(page.tools.qmpSupported ? qsTr("available") : qsTr("unavailable"))
                                .arg(page.tools.softwareEmulationAvailable ? qsTr("yes") : qsTr("no"))
                                .arg(page.tools.sandboxSupported ? qsTr("yes") : qsTr("no"))
                                .arg(page.tools.kvmDevicePresent ? qsTr("yes (not used by default)") : qsTr("no"))
                              : qsTr("QEMU has not been verified yet. Static firmware analysis remains fully available without it.")
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("ISOLATION POLICY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold; elide: Text.ElideRight }
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        text: qsTr("No guest network, no physical/USB passthrough, no host block devices, no host filesystem sharing, no host EFI variable access, no privileged QEMU. Only trusted OVMF and owner-authored workspace-built applications are allowed. Virtualization is not presented as an absolute boundary.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("ARCHITECTURE-QUALIFIED VIRTUAL PLATFORMS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold; elide: Text.ElideRight }
                    Column {
                        Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 2
                        Repeater {
                            model: app.devVirtualPlatforms || []
                            PlainText { width: parent.width; text: (modelData.architecture || "") + " · " + (modelData.id || "") + " · " + (modelData.validationState || "") + ((modelData.missingPrerequisites || []).length > 0 ? " · missing: " + page.clip((modelData.missingPrerequisites || []).join("; "), 90) : ""); color: modelData.runnable ? app.theme.accent : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        PlainText { visible: (app.devVirtualPlatforms || []).length === 0; text: qsTr("Open Architecture Explorer to probe local emulator, trusted firmware and availability. Only architectures with verified platform prerequisites are runnable."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap; width: parent.width }
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { Layout.fillWidth: true; Layout.minimumWidth: 0; text: qsTr("TRUSTED OVMF CATALOG"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold; elide: Text.ElideRight }
                    ListView {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 3
                        model: app.labOvmfEntries
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: ListView.view.width
                            height: 48
                            radius: 4
                            color: modelData.trusted ? app.theme.surface2 : Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.08)
                            border.width: 1
                            border.color: app.theme.border
                            ColumnLayout {
                                anchors.fill: parent; anchors.margins: 5; spacing: 1
                                PlainText { Layout.fillWidth: true; text: (modelData.role || "") + " · " + (modelData.trustClass || "unverified"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: page.clip(modelData.path || "", 48); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: (modelData.sha256 || "").substring(0, 24) + (modelData.trusted ? " · trusted" : " · unverified"); color: modelData.trusted ? app.theme.accent : app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                        }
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
                        id: labTabs
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        clip: true
                        spacing: 2
                        TabButton { text: qsTr("Tools & Build"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 14; font.family: app.theme.uiFont; font.pixelSize: 8; leftPadding: 3; rightPadding: 3 }
                        TabButton { text: qsTr("Experiment"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 14; font.family: app.theme.uiFont; font.pixelSize: 8; leftPadding: 3; rightPadding: 3 }
                        TabButton { text: qsTr("Observations"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 14; font.family: app.theme.uiFont; font.pixelSize: 8; leftPadding: 3; rightPadding: 3 }
                        TabButton { text: qsTr("Compare & Dossier"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 14; font.family: app.theme.uiFont; font.pixelSize: 8; leftPadding: 3; rightPadding: 3 }
                        TabButton { text: qsTr("Campaigns"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 14; font.family: app.theme.uiFont; font.pixelSize: 8; leftPadding: 3; rightPadding: 3 }
                    }

                    StackLayout {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        Layout.minimumWidth: 0
                        currentIndex: labTabs.currentIndex

                        // Tab 0: tools, sources, builds
                        ScrollView {
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width
                                spacing: 8

                                PlainText { text: qsTr("EDK II SOURCE TREES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                    TextField { id: sourceField; Layout.fillWidth: true; Layout.minimumWidth: 90; text: page.sourcePath; placeholderText: qsTr("Authorized local EDK II source tree path"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.sourcePath = text }
                                    TechButton { text: qsTr("Register source"); primary: true; small: true; enabled: page.sourcePath.length > 0 && page.info.state !== "running"; onClicked: app.labRegisterEdk2Source(page.sourcePath, page.repositoryText) }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                    TextField { Layout.fillWidth: true; Layout.minimumWidth: 110; text: page.repositoryText; placeholderText: qsTr("Source repository URL"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.repositoryText = text }
                                }
                                Column {
                                    Layout.preferredWidth: 0
                                    Layout.fillWidth: true
                                    spacing: 8
                                    visible: sourceRep.count > 0
                                    Repeater {
                                        id: sourceRep
                                        model: app.labSources
                                        Rectangle {
                                            width: parent.width; height: 40; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                            ColumnLayout { anchors.fill: parent; anchors.margins: 5; spacing: 1
                                                PlainText { Layout.fillWidth: true; text: (modelData.commit || "").substring(0, 16) + " · " + page.clip(modelData.repository || "", 70); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: page.clip(modelData.path || "", 110) + " · " + (modelData.sourceTreeState || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }

                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                PlainText { text: qsTr("OWNER-AUTHORED UEFI LABORATORY APPLICATIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 8
                                    TechButton { text: qsTr("Build reference apps"); primary: true; small: true; enabled: page.info.state !== "running"; onClicked: app.labBuildLabApp("reference") }
                                    TechButton { text: qsTr("Build instrumented apps"); small: true; enabled: page.info.state !== "running"; onClicked: app.labBuildLabApp("instrumented") }
                                }
                                PlainText { text: qsTr("Compiled from bundled owner-authored sources with the validated freestanding UEFI toolchain; recorded in workspace build manifests."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; Layout.fillWidth: true; Layout.minimumWidth: 0; wrapMode: Text.Wrap }

                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                PlainText { text: qsTr("EDK II OVMF BUILD WORKFLOW"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 6
                                    TextField { Layout.fillWidth: true; Layout.minimumWidth: 80; text: page.ovmfSource; placeholderText: qsTr("Registered EDK II source path (requires prebuilt BaseTools in that tree)"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.ovmfSource = text }
                                    ComboBox { Layout.minimumWidth: 70; model: ["debug", "release"]; currentIndex: page.buildProfile === "release" ? 1 : 0; onActivated: page.buildProfile = model[index]; font.family: app.theme.monoFont; font.pixelSize: 10 }
                                    CheckBox { text: qsTr("Build shell"); checked: page.buildShell; onToggled: page.buildShell = checked; font.family: app.theme.uiFont; font.pixelSize: 10; palette.windowText: app.theme.text }
                                    TechButton { text: qsTr("Build OVMF"); small: true; enabled: page.ovmfSource.length > 0 && page.info.state !== "running"; onClicked: app.labBuildOvmf(page.ovmfSource, page.buildProfile, page.buildShell) }
                                }
                                PlainText { text: page.ovmfSource.length > 0 && (page.build.error || "").length > 0 ? qsTr("Build diagnostics: %1").arg(page.clip(page.build.error || "", 260)) : qsTr("Build status: %1").arg(page.build.state || qsTr("idle")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true; wrapMode: Text.Wrap }
                                Column {
                                    Layout.preferredWidth: 0
                                    Layout.fillWidth: true
                                    spacing: 8
                                    visible: artifactsRep.count > 0
                                    Repeater {
                                        id: artifactsRep
                                        model: app.labBuildArtifacts
                                        Rectangle {
                                            width: parent.width; height: 38; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                            ColumnLayout { anchors.fill: parent; anchors.margins: 4; spacing: 1
                                                PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.kind || "") + " · " + (modelData.variant || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: (modelData.sha256 || "").substring(0, 32) + " · " + page.clip(modelData.path || "", 65); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true; implicitHeight: 140; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                    ScrollView { id: labLogScroll; anchors.fill: parent; anchors.margins: 6; clip: true
                                        PlainText { text: app.labBuildLog && app.labBuildLog.length > 0 ? app.labBuildLog : qsTr("Build log excerpt appears here (bounded, textual only)."); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap; width: Math.max(120, labLogScroll.availableWidth - 12) }
                                    }
                                }
                            }
                        }

                        // Tab 1: experiment profiles and live console
                        ScrollView {
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width
                                spacing: 6
                                PlainText { text: qsTr("VALIDATED EXPERIMENT PROFILE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                GridLayout {
                                    Layout.fillWidth: true; columns: 4; columnSpacing: 6; rowSpacing: 4
                                    TextField { Layout.fillWidth: true; text: page.profileName; placeholderText: qsTr("Profile name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profileName = text }
                                    TextField { Layout.fillWidth: true; text: page.profileId; placeholderText: qsTr("Profile id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profileId = text }
                                    TextField { Layout.fillWidth: true; text: page.codePath; placeholderText: qsTr("OVMF code artifact"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.codePath = text }
                                    TextField { Layout.fillWidth: true; text: page.varsPath; placeholderText: qsTr("OVMF variable-store template"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.varsPath = text }
                                    ComboBox { Layout.fillWidth: true; model: ["reference", "instrumented"]; currentIndex: page.appVariant === "instrumented" ? 1 : 0; onActivated: page.appVariant = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    ComboBox { Layout.fillWidth: true; model: [qsTr("Direct EFI"), qsTr("UEFI Shell lab app")]; currentIndex: page.entryMode === "shell_lab_app" ? 1 : 0; onActivated: page.entryMode = index === 1 ? "shell_lab_app" : "direct_efi"; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    TextField { Layout.fillWidth: true; text: page.machine; placeholderText: qsTr("Machine (q35)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.machine = text }
                                    TextField { Layout.fillWidth: true; text: page.accel; placeholderText: qsTr("Acceleration (tcg)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.accel = text }
                                    TextField { Layout.fillWidth: true; text: page.cpuModel; placeholderText: qsTr("CPU model"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.cpuModel = text }
                                    TextField { Layout.fillWidth: true; text: page.cpus; placeholderText: qsTr("CPUs"); validator: IntValidator { bottom: 1; top: 8 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.cpus = parseInt(text) || 1 }
                                    TextField { Layout.fillWidth: true; text: page.memoryMiB; placeholderText: qsTr("Memory MiB"); validator: IntValidator { bottom: 64; top: 2048 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.memoryMiB = parseInt(text) || 256 }
                                    TextField { Layout.fillWidth: true; text: page.timeoutMs; placeholderText: qsTr("Timeout ms"); validator: IntValidator { bottom: 1000; top: 600000 }
                                        font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.timeoutMs = parseInt(text) || 20000 }
                                    TextField { Layout.fillWidth: true; text: page.expectedMarkers; placeholderText: qsTr("Expected FSLAB marker(s), comma-separated"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.expectedMarkers = text }
                                    TextField { Layout.fillWidth: true; text: page.profilePath; placeholderText: qsTr("Profile JSON file path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.profilePath = text }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    CheckBox { text: qsTr("Explicit user trust for non-system OVMF"); checked: page.trustUserFirmware; onToggled: page.trustUserFirmware = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                    TextField { Layout.fillWidth: true; text: page.trustReason; placeholderText: qsTr("Explicit trust reason (required for user-supplied OVMF)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.trustReason = text }
                                }
                                RowLayout {
                                    spacing: 6
                                    TechButton { text: qsTr("Create profile"); small: true; onClicked: app.labCreateProfile(page.profilePath, page.codePath, page.varsPath, page.appVariant, page.profileName, page.profileId, page.machine, page.accel, page.cpuModel, page.cpus, page.memoryMiB, page.timeoutMs, page.expectedMarkers, page.trustUserFirmware, page.trustReason, page.entryMode) }
                                    TechButton { text: qsTr("Load profile"); small: true; onClicked: app.labLoadProfile(page.profilePath) }
                                    TechButton { text: qsTr("Run isolated experiment"); primary: true; small: true; enabled: page.info.state !== "running"; onClicked: app.labRunExperiment(page.profilePath, page.trustUserFirmware, page.trustReason) }
                                    TechButton { text: qsTr("Pause"); small: true; enabled: page.info.state === "running"; onClicked: app.labPauseExperiment() }
                                    TechButton { text: qsTr("Resume"); small: true; enabled: page.info.state === "running"; onClicked: app.labResumeExperiment() }
                                    TechButton { text: qsTr("Cancel / stop"); danger: true; small: true; enabled: page.info.state === "running"; onClicked: app.labCancel() }
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: {
                                        if (!page.profileInfo || Object.keys(page.profileInfo).length === 0) return qsTr("No validated profile loaded. Codes/vars default to trusted system OVMF; workspace-built applications are required.")
                                        if (!page.profileInfo.ok) return qsTr("Profile error: %1").arg(page.clip(page.profileInfo.error || "", 260))
                                        var p = page.profileInfo.profile || {}
                                        return qsTr("Profile: %1 · trust %2 · app %3 · entry %4 · machine %5/%6 · %7 CPU · %8 MiB · timeout %9 ms · expected %10")
                                            .arg(p.name || "").arg(p.firmwareTrustClass || "").arg(p.applicationId || "").arg(p.entryMode || "")
                                            .arg(p.machine || "").arg(p.acceleration || "").arg(p.cpuCount || 0).arg(p.memoryMiB || 0).arg(p.timeoutMs || 0).arg((p.expectedMarkers || []).join(", "))
                                    }
                                    color: (page.profileInfo && page.profileInfo.ok === false) ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                PlainText { text: qsTr("LIVE EXPERIMENT & SERIAL CONSOLE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: qsTr("State: %1 · elapsed %2 ms · markers %3 · serial %4 bytes%5")
                                        .arg(page.experiment.state || qsTr("idle"))
                                        .arg(page.experiment.durationMs || page.experiment.elapsedMs || 0)
                                        .arg((page.experiment.markersFound || []).join(", "))
                                        .arg(page.experiment.serialBytes || 0)
                                        .arg((page.experiment.error || "").length > 0 ? qsTr(" · error: %1").arg(page.clip(page.experiment.error, 200)) : "")
                                    color: page.experiment.ok === false ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: 210
                                    radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                    ListView {
                                        id: consoleList
                                        anchors.fill: parent; anchors.margins: 6; clip: true; spacing: 1
                                        model: app.labConsoleLines.slice(Math.max(0, app.labConsoleLines.length - 400))
                                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                        onCountChanged: positionViewAtEnd()
                                        delegate: PlainText {
                                            width: consoleList.width
                                            text: modelData.text || ""
                                            color: modelData.severity === "error" ? app.theme.danger : (modelData.severity === "warning" ? app.theme.warning : app.theme.muted)
                                            font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap
                                        }
                                    }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 8
                                    ColumnLayout {
                                        Layout.fillWidth: true; spacing: 2
                                        PlainText { text: qsTr("Boot / instrumented event timeline"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8 }
                                        Rectangle {
                                            Layout.fillWidth: true; implicitHeight: 120; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                            ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labTimelineEvents.slice(0, 300); ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                                delegate: PlainText { width: ListView.view.width; text: "[" + (modelData.elapsedMs || 0) + "ms] " + (modelData.kind || "") + " · " + (modelData.marker || modelData.text || ""); color: modelData.severity === "error" ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                    ColumnLayout {
                                        Layout.preferredWidth: 260; spacing: 2
                                        PlainText { text: qsTr("QMP events (tool-reported)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8 }
                                        Rectangle {
                                            Layout.fillWidth: true; implicitHeight: 120; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                            ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labQmpEvents; ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                                delegate: PlainText { width: ListView.view.width; text: (modelData.event || "") + " @ " + (modelData.elapsedMs || 0) + "ms"; color: modelData.malformed ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Tab 2: observations
                        ScrollView {
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width
                                spacing: 6
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TextField { id: resultPathField; Layout.fillWidth: true; text: page.leftResult; placeholderText: qsTr("Recorded experiment-result.json path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.leftResult = text }
                                    TechButton { text: qsTr("Load result"); small: true; onClicked: app.labLoadResult(page.leftResult) }
                                    TechButton { text: qsTr("Export observation"); small: true; enabled: (page.observationOutput.length > 0 || page.leftResult.length > 0); onClicked: { var out = page.observationOutput.length > 0 ? page.observationOutput : (app.labWorkspace + "/hardware-scope-observation.json"); app.labExportObservation(page.leftResult, out, false) } }
                                    TextField { Layout.preferredWidth: 240; text: page.observationOutput; placeholderText: qsTr("Observation export JSON path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.observationOutput = text }
                                }
                                PlainText { text: qsTr("Guest-reported memory map: %1 descriptor(s), %2 overlap(s), %3 malformed, covered pages %4 (virtual guest addresses only).")
                                        .arg(app.labMemoryRows.length).arg(page.experiment.memoryOverlapCount || 0).arg(page.experiment.memoryMalformedCount || 0).arg(page.experiment.memoryCoveredPages || 0)
                                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap; Layout.fillWidth: true }
                                Rectangle { Layout.fillWidth: true; implicitHeight: 120; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                    ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labMemoryRows; ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                        delegate: PlainText { width: ListView.view.width; text: "#" + modelData.index + " " + modelData.typeName + " " + modelData.start + " · " + modelData.pages + " page(s) · attr " + modelData.attributes + (modelData.malformed ? " · MALFORMED: " + modelData.reason : ""); color: modelData.malformed ? app.theme.danger : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 8
                                    ColumnLayout { Layout.fillWidth: true; spacing: 2
                                        PlainText { text: qsTr("Runtime ACPI table headers"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8 }
                                        Rectangle { Layout.fillWidth: true; implicitHeight: 110; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                            ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labAcpiRows; ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                                delegate: PlainText { width: ListView.view.width; text: (modelData.signature || "") + " · len " + (modelData.length || 0) + " · rev " + (modelData.revision || 0) + " · checksum " + (modelData.checksumValid ? "ok" : "bad") + " · " + (modelData.oemId || "") + "/" + (modelData.oemTableId || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                    ColumnLayout { Layout.fillWidth: true; spacing: 2
                                        PlainText { text: qsTr("Runtime SMBIOS structures (guest virtual hardware metadata)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8 }
                                        Rectangle { Layout.fillWidth: true; implicitHeight: 110; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                            ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labSmbiosRows; ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                                delegate: PlainText { width: ListView.view.width; text: "type " + (modelData.type || 0) + " · " + (modelData.typeName || "") + " · handle " + (modelData.handle || 0) + " · " + ((modelData.strings || []).join(" | ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }
                                PlainText { text: qsTr("Isolated virtual NVRAM diff (active variables; value bytes omitted)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8 }
                                Rectangle { Layout.fillWidth: true; implicitHeight: 110; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                    ListView { anchors.fill: parent; anchors.margins: 5; clip: true; model: app.labNvramRows; ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                        delegate: PlainText { width: ListView.view.width; text: (modelData.change || "") + " · " + (modelData.name || "") + " · " + (modelData.guid || "") + " · " + (modelData.beforeLength || 0) + "->" + (modelData.afterLength || 0) + " bytes"; color: modelData.change === "added" ? app.theme.accent : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TextField { Layout.fillWidth: true; text: page.compareFirmware; placeholderText: qsTr("Static firmware artifact to correlate / include in dossier"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.compareFirmware = text }
                                    TechButton { text: qsTr("Correlate static → runtime"); small: true; enabled: page.compareFirmware.length > 0 && page.leftResult.length > 0 && page.info.state !== "running"; onClicked: app.labCorrelateRuntime(page.compareFirmware, page.leftResult) }
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: (page.correlation && page.correlation.ok === true)
                                          ? qsTr("Correlation: %1 static / %2 runtime ACPI table(s), %3 header match(es), %4 evidence edge(s). %5")
                                            .arg(page.correlation.acpiStaticCount || 0).arg(page.correlation.acpiRuntimeCount || 0).arg(page.correlation.acpiMatched || 0)
                                            .arg((page.correlation.evidenceEdges || []).length).arg(page.clip((page.correlation.limitations || [])[0] || "", 220))
                                          : (page.correlation && page.correlation.error ? qsTr("Correlation error: %1").arg(page.clip(page.correlation.error, 220)) : qsTr("No static-to-runtime correlation loaded."))
                                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                            }
                        }

                        // Tab 3: compare and dossier
                        ScrollView {
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width
                                spacing: 6
                                PlainText { text: qsTr("EXPERIMENT COMPARISON"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TextField { Layout.fillWidth: true; text: page.leftResult; placeholderText: qsTr("Left / base result JSON"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.leftResult = text }
                                    TextField { Layout.fillWidth: true; text: page.rightResult; placeholderText: qsTr("Right / variant result JSON"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.rightResult = text }
                                    TechButton { text: qsTr("Compare experiments"); primary: true; small: true; enabled: page.leftResult.length > 0 && page.rightResult.length > 0 && page.info.state !== "running"; onClicked: app.labCompareResults(page.leftResult, page.rightResult) }
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: (page.comparison && page.comparison.ok === true)
                                          ? qsTr("Comparison: ACPI +%1/-%2/changed %3/unchanged %4 · NVRAM +%5/-%6/modified %7 · serial line differences %8 · markers +%9/-%10 · firmware changed: %11\n%12")
                                            .arg(page.comparison.acpiAdded || 0).arg(page.comparison.acpiRemoved || 0).arg(page.comparison.acpiChanged || 0).arg(page.comparison.acpiUnchanged || 0)
                                            .arg(page.comparison.nvramDiff ? page.comparison.nvramDiff.added || 0 : 0).arg(page.comparison.nvramDiff ? page.comparison.nvramDiff.removed || 0 : 0).arg(page.comparison.nvramDiff ? page.comparison.nvramDiff.modified || 0 : 0)
                                            .arg(page.comparison.serialLinesDifferent || 0).arg((page.comparison.markersAdded || []).length).arg((page.comparison.markersRemoved || []).length)
                                            .arg((page.comparison.firmwareChanged || []).join(", "))
                                            .arg((page.comparison.conclusions || []).join(" "))
                                          : (page.comparison && page.comparison.error ? qsTr("Comparison error: %1").arg(page.clip(page.comparison.error, 220)) : qsTr("No comparison loaded. Equal observed output never proves complete behavioral equivalence."))
                                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                                PlainText { text: qsTr("REPRODUCIBLE LABORATORY DOSSIER & CORPUS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TextField { Layout.fillWidth: true; text: page.dossierTitle; placeholderText: qsTr("Dossier title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.dossierTitle = text }
                                    TextField { Layout.fillWidth: true; text: page.dossierNote; placeholderText: qsTr("Research note (untrusted text)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.dossierNote = text }
                                    TextField { Layout.fillWidth: true; text: page.dossierOutput; placeholderText: qsTr("Dossier output JSON path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.dossierOutput = text }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TechButton { text: qsTr("Export laboratory dossier"); primary: true; small: true; enabled: page.leftResult.length > 0 && page.dossierOutput.length > 0 && page.info.state !== "running"; onClicked: app.labExportDossier(page.leftResult, page.rightResult, page.compareFirmware, page.dossierOutput, page.dossierTitle, page.dossierNote, false) }
                                    TextField { Layout.fillWidth: true; text: page.inspectPath; placeholderText: qsTr("Dossier JSON path to inspect (untrusted import validation)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.inspectPath = text }
                                    TechButton { text: qsTr("Inspect dossier"); small: true; enabled: page.inspectPath.length > 0; onClicked: app.labInspectDossier(page.inspectPath) }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 6
                                    TextField { Layout.fillWidth: true; text: page.corpusDir; placeholderText: qsTr("Existing research corpus directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.corpusDir = text }
                                    TechButton { text: qsTr("Index result metadata into corpus"); small: true; enabled: page.leftResult.length > 0 && page.corpusDir.length > 0; onClicked: app.labIndexResultToCorpus(page.leftResult, page.corpusDir) }
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: (page.dossier && Object.keys(page.dossier).length > 0)
                                          ? (page.dossier.ok === true ? qsTr("Dossier validated: %1 experiment(s), %2 evidence, %3 comparison(s), %4 observations, %5 bytes; no firmware bytes or private keys.")
                                                                          .arg(page.dossier.experimentCount || 0).arg(page.dossier.evidenceCount || 0).arg(page.dossier.comparisonCount || 0).arg(page.dossier.observationCount || 0).arg(page.dossier.bytes || 0)
                                            : qsTr("Dossier error: %1").arg(page.clip(page.dossier.error || "", 240)))
                                          : qsTr("Dossiers are metadata/evidence-only investigation bundles with an added laboratoryObservation extension; imports are validated structurally and never executed.")
                                    color: (page.dossier && page.dossier.ok === false) ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: qsTr("Experimental firmware workflow: register trusted EDK II source → build/validate artifacts → statically analyze the artifact → isolate an experiment profile → run & capture evidence → correlate static/runtime → compare variants → export a reproducible dossier. Physical firmware development and flashing are out of scope.")
                                    color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                }
                            }
                        }

                        // Tab 4: bounded isolated experiment campaigns
                        ScrollView {
                            clip: true
                            contentWidth: availableWidth
                            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                            ColumnLayout {
                                width: parent.width
                                spacing: 6
                                PlainText { text: qsTr("BOUNDED EXPERIMENT CAMPAIGNS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 4
                                    TextField { Layout.fillWidth: true; text: page.campaignProfilePath; placeholderText: qsTr("Validated base experiment-profile JSON path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignProfilePath = text }
                                    TextField { Layout.preferredWidth: 130; text: page.campaignId; placeholderText: qsTr("Campaign id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignId = text }
                                    TextField { Layout.preferredWidth: 210; text: page.campaignName; placeholderText: qsTr("Campaign name"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignName = text }
                                    TextField { Layout.preferredWidth: 70; text: page.campaignConcurrency; placeholderText: qsTr("Conc"); validator: IntValidator { bottom: 1; top: 4 } font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignConcurrency = parseInt(text) || 1 }
                                    TextField { Layout.preferredWidth: 90; text: page.campaignMemoryBudget; placeholderText: qsTr("Mem MiB"); validator: IntValidator { bottom: 128; top: 16384 } font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignMemoryBudget = parseInt(text) || 1024 }
                                    TextField { Layout.preferredWidth: 105; text: page.campaignTimeoutBudget; placeholderText: qsTr("Timeout ms"); validator: IntValidator { bottom: 1000; top: 172800000 } font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignTimeoutBudget = parseInt(text) || 600000 }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 4
                                    TextField { Layout.fillWidth: true; text: page.campaignVariantSpecs; placeholderText: qsTr("Variant specs separated by ';' — label[:appVariant[:cpus[:memMiB[:repeats[:timeoutMs[:machine[:accel[:cpuModel[:entryMode]]]]]]]]]"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignVariantSpecs = text }
                                    CheckBox { text: qsTr("Cache"); checked: page.campaignUseCache; onToggled: page.campaignUseCache = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                    CheckBox { text: qsTr("Force rerun"); checked: page.campaignForceRerun; onToggled: page.campaignForceRerun = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                    CheckBox { text: qsTr("Plan only"); checked: page.campaignDryRun; onToggled: page.campaignDryRun = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                                    TechButton { text: qsTr("Create campaign"); primary: true; small: true; enabled: page.campaignProfilePath.length > 0 && page.campaignId.length > 0 && page.info.state !== "running"; onClicked: { app.labCreateCampaign(page.campaignProfilePath, page.campaignId, page.campaignName, page.campaignVariantSpecs, page.campaignConcurrency, page.campaignMemoryBudget, page.campaignTimeoutBudget, page.campaignUseCache, page.campaignForceRerun); page.campaignDir = app.labWorkspace + "/campaigns/" + page.campaignId } }
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 4
                                    TextField { Layout.fillWidth: true; text: page.campaignDir; placeholderText: qsTr("Campaign directory (workspace/campaigns/<id>)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignDir = text }
                                    TextField { Layout.preferredWidth: 190; text: page.campaignCorpusDir; placeholderText: qsTr("Optional corpus for campaign metadata"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignCorpusDir = text }
                                    TechButton { text: page.campaignDryRun ? qsTr("Plan campaign") : qsTr("Run campaign"); primary: true; small: true; enabled: page.campaignDir.length > 0 && page.info.state !== "running"; onClicked: app.labRunCampaign(page.campaignDir, page.campaignConcurrency, page.campaignForceRerun, page.campaignDryRun, page.campaignCorpusDir) }
                                    TechButton { text: qsTr("Load results"); small: true; enabled: page.campaignDir.length > 0 && page.info.state !== "running"; onClicked: app.labLoadCampaign(page.campaignDir) }
                                    TechButton { text: qsTr("Cancel campaign"); danger: true; small: true; enabled: page.info.state === "running"; onClicked: app.labCancel() }
                                    TechButton { text: qsTr("Reconcile interrupted"); small: true; enabled: page.campaignDir.length > 0 && page.info.state !== "running"; onClicked: app.labReconcileCampaign(page.campaignDir) }
                                    TechButton { text: qsTr("Refresh list"); small: true; onClicked: app.labRefreshCampaigns() }
                                }
                                PlainText {
                                    Layout.fillWidth: true; wrapMode: Text.Wrap
                                    text: (page.campaignInfo && Object.keys(page.campaignInfo).length > 0)
                                          ? qsTr("Campaign: %1 · state %2 · %3
%4
%5").arg(page.campaignInfo.campaignId || "").arg(page.campaignInfo.state || "").arg(page.clip(page.campaignInfo.message || "", 260)).arg(page.clip(page.campaignInfo.error || "", 240)).arg(page.campaignInfo.estimate ? qsTr("Estimate: %1 experiment(s), peak %2 MiB / budget %3 MiB, max duration %4 ms / budget %5 ms, disk %6 / budget %7 bytes.").arg(page.campaignInfo.estimate.experimentCount || 0).arg(page.campaignInfo.estimate.peakMemoryMiB || 0).arg(page.campaignInfo.estimate.memoryBudgetMiB || 0).arg(page.campaignInfo.estimate.estimatedMaxDurationMs || 0).arg(page.campaignInfo.estimate.timeoutBudgetMs || 0).arg(page.campaignInfo.estimate.estimatedDiskBytes || 0).arg(page.campaignInfo.estimate.diskBudgetBytes || 0) : "")
                                          : qsTr("No campaign loaded. Campaign creation validates the base profile, bounded variants, concurrency/memory/timeout/disk budgets before execution; all experiments use existing isolated QEMU/OVMF trust and cleanup restrictions.")
                                    color: (page.campaignInfo && page.campaignInfo.ok === false) ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.monoFont; font.pixelSize: 9
                                }
                                Rectangle {
                                    Layout.fillWidth: true; Layout.preferredHeight: 96; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                                    ListView {
                                        anchors.fill: parent; anchors.margins: 4; clip: true; spacing: 2
                                        model: page.campaignItems
                                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                        delegate: Rectangle {
                                            width: ListView.view.width; height: 28; radius: 3; color: app.theme.surface2
                                            PlainText {
                                                anchors.fill: parent; anchors.margins: 4; verticalAlignment: Text.AlignVCenter
                                                text: "#" + (modelData.index !== undefined ? modelData.index : "") + " " + (modelData.variantLabel || "") + " r" + (modelData.repeatIndex || 0) + " · " + (modelData.state || "") + " · " + (modelData.executionMode || "") + (modelData.cached ? " (cached, historical)" : "") + " · markers " + (modelData.markersFound || []).join(",") + " · ACPI " + (modelData.acpiSignatures || []).length + " · SMBIOS " + (modelData.smbiosStructureTypes || []).length + " · " + (modelData.durationMs || 0) + " ms"
                                                color: modelData.state === "completed" ? app.theme.text : app.theme.warning
                                                font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight
                                            }
                                        }
                                    }
                                }
                                PlainText {
                                    Layout.fillWidth: true; wrapMode: Text.Wrap
                                    text: (page.campaignRegression && Object.keys(page.campaignRegression).length > 0)
                                          ? qsTr("Regression matrix (virtual observations only): baseline #%1 · compared %2 · no difference %3 · nondeterministic %4 · semantic difference %5 · configuration difference %6 · observed regression candidates %7 · failed %8.
%9")
                                            .arg((page.campaignRegression.baselineItemIndex !== undefined && page.campaignRegression.baselineItemIndex >= 0) ? page.campaignRegression.baselineItemIndex : "none")
                                            .arg(((page.campaignRegression.summary || {}).comparedItems) || 0).arg(((page.campaignRegression.summary || {}).noObservedDifference) || 0).arg(((page.campaignRegression.summary || {}).nondeterministicDifference) || 0)
                                            .arg(((page.campaignRegression.summary || {}).semanticDifference) || 0).arg(((page.campaignRegression.summary || {}).configurationDifference) || 0)
                                            .arg(((page.campaignRegression.summary || {}).observedRegression) || 0).arg(((page.campaignRegression.summary || {}).failedExperiment) || 0)
                                            .arg((page.campaignRegression.limitations || [])[0] || "")
                                          : qsTr("Regression matrix separates semantic marker/phase/ACPI/SMBIOS/memory/NVRAM summary differences from nondeterministic timing and from configuration differences. It never claims a firmware bug or physical behavior.")
                                    color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 4
                                    TextField { Layout.fillWidth: true; text: page.campaignCompareLeft; placeholderText: qsTr("Left campaign directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignCompareLeft = text }
                                    TextField { Layout.fillWidth: true; text: page.campaignCompareRight; placeholderText: qsTr("Right campaign directory"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.campaignCompareRight = text }
                                    TechButton { text: qsTr("Compare campaigns"); small: true; enabled: page.campaignCompareLeft.length > 0 && page.campaignCompareRight.length > 0 && page.info.state !== "running"; onClicked: app.labCompareCampaigns(page.campaignCompareLeft, page.campaignCompareRight) }
                                }
                                PlainText {
                                    Layout.fillWidth: true; wrapMode: Text.Wrap
                                    text: (page.campaignInfo && page.campaignInfo.comparison) ? qsTr("Campaign comparison: %1 · semantic differences %2 · nondeterministic %3 · configuration differences %4 · same semantic summary %5 · failed/incomplete %6. Cached items remain historical observations.").arg((page.campaignInfo.comparison.summary || {}).compared || 0).arg((page.campaignInfo.comparison.summary || {}).semanticDifference || 0).arg((page.campaignInfo.comparison.summary || {}).nondeterministicDifference || 0).arg((page.campaignInfo.comparison.summary || {}).configurationDifference || 0).arg((page.campaignInfo.comparison.summary || {}).sameSemanticSummary || 0).arg((page.campaignInfo.comparison.summary || {}).failedOrIncomplete || 0) : qsTr("No campaign comparison loaded.")
                                    color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9
                                }
                                PlainText { text: qsTr("RECORDED CAMPAIGNS IN WORKSPACE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                                Column {
                                    Layout.preferredWidth: 0
                                    Layout.fillWidth: true
                                    spacing: 8
                                    visible: campaignsRep.count > 0
                                    Repeater {
                                        id: campaignsRep
                                        model: page.campaigns
                                        Rectangle {
                                            width: parent.width; height: 32; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                            RowLayout { anchors.fill: parent; anchors.margins: 4; spacing: 6
                                                PlainText { Layout.fillWidth: true; text: (modelData.campaignId || "") + " · " + (modelData.state || "") + " · " + (modelData.completedExperiments || 0) + "/" + (modelData.totalExperiments || 0) + " completed · failed " + (modelData.failedExperiments || 0) + " · cached " + (modelData.cachedExperiments || 0) + " · " + page.clip(modelData.campaignDir || "", 120); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                TechButton { text: qsTr("Load"); small: true; onClicked: { page.campaignDir = modelData.campaignDir; app.labLoadCampaign(modelData.campaignDir) } }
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
}
