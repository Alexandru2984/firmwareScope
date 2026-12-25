import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    property bool shown: false
    property var theme: app.theme
    signal closeRequested()

    visible: shown
    z: 250
    anchors.fill: parent

    Rectangle {
        anchors.fill: parent
        color: Qt.rgba(0, 0, 0, 0.62)
    }

    Panel {
        anchors.centerIn: parent
        width: Math.min(860, Math.max(520, parent.width - 140))
        height: Math.min(680, Math.max(460, parent.height - 120))
        accent: true
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 18
            spacing: 10
            PlainText { text: qsTr("WELCOME TO FIRMWARESCOPE"); color: root.theme.accent; font.family: root.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.2; font.weight: Font.DemiBold }
            PlainText { text: qsTr("Offline, read-only firmware research and forensic investigation"); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 21; font.weight: Font.DemiBold; Layout.fillWidth: true; wrapMode: Text.Wrap }
            PlainText {
                Layout.fillWidth: true; wrapMode: Text.Wrap
                text: qsTr("FirmwareScope works without an account, telemetry, network service or local AI runtime. Firmware artifacts are treated as hostile input and opened read-only; the application never flashes hardware, accesses raw devices, executes imported firmware or uploads files. Optional external tools are user-provided and never downloaded automatically.")
                color: root.theme.muted; font.family: root.theme.uiFont; font.pixelSize: 12
            }
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: steps.implicitHeight + 20
                radius: 5
                color: root.theme.bg
                border.width: 1
                border.color: root.theme.border
                ColumnLayout {
                    id: steps
                    anchors.fill: parent; anchors.margins: 10; spacing: 5
                    PlainText { text: qsTr("GET STARTED"); color: root.theme.faint; font.family: root.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("1. Open a firmware/binary image or create a project (Ctrl+O, or Project tabs)."); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11 }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("2. Explore parsed structures, strings, ACPI/AML, executables, embedded filesystems and security inventory; optional tools stay explicit."); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11 }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("3. Create or open a research corpus and investigation case for evidence-linked work; preserve limitations and missing evidence."); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11 }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("4. Use the virtual laboratory only with trusted OVMF and owner-authored artifacts; no proprietary firmware execution or host sharing is permitted."); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11 }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("5. Back up metadata workspaces via Reports → Workspace Backup & Health; verify backups before restoring to a new destination. Firmware images remain external."); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11 }
                }
            }
            PlainText {
                Layout.fillWidth: true; wrapMode: Text.Wrap
                visible: (app.onboardingInfo.error || "").length > 0
                text: app.onboardingInfo.error || ""
                color: root.theme.danger; font.family: root.theme.monoFont; font.pixelSize: 10
            }
            Flow {
                Layout.fillWidth: true
                spacing: 8
                TechButton { primary: true; text: qsTr("Open image…"); onClicked: { app.openImageDialog(); root.closeRequested() } }
                TechButton { text: qsTr("Open project…"); onClicked: app.onboardingOpenExistingProjectDialog() }
                TechButton { text: qsTr("Open/create research corpus…"); onClicked: { app.researchOpenCorpusDialog(); root.closeRequested() } }
                TechButton { text: qsTr("Create safe synthetic demo…"); onClicked: app.onboardingCreateDemoDialog() }
                TechButton {
                    visible: app.lastWorkspaceInfo.projectAvailable === true || app.lastWorkspaceInfo.corpusAvailable === true || app.lastWorkspaceInfo.labAvailable === true
                    text: qsTr("Reopen last workspace")
                    onClicked: { if (app.reopenLastWorkspace()) root.closeRequested() }
                }
            }
            PlainText {
                Layout.fillWidth: true; wrapMode: Text.Wrap
                visible: app.lastWorkspaceInfo.projectPath && (app.lastWorkspaceInfo.projectPath.length > 0)
                text: qsTr("Last saved workspace (metadata only; not reopened automatically): %1").arg(app.lastWorkspaceInfo.projectPath || "")
                color: root.theme.faint; font.family: root.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                Item { Layout.fillWidth: true }
                TechButton { small: true; text: qsTr("Open Settings"); onClicked: { app.currentPage = "settings"; root.closeRequested() } }
                TechButton { text: qsTr("Continue offline"); onClicked: { app.completeOnboarding(); root.closeRequested() } }
            }
            PlainText {
                Layout.fillWidth: true; wrapMode: Text.Wrap
                text: qsTr("All workspace data stays local under your configured application/storage paths. Optional AI requires an explicit loopback-only endpoint and model; no cloud connection is made. Romanian translations are machine-assisted and should be reviewed by a native speaker.")
                color: root.theme.faint; font.family: root.theme.uiFont; font.pixelSize: 9
            }
        }
    }
    Keys.onEscapePressed: root.closeRequested()
}
