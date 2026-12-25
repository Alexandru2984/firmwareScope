import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: root
    objectName: "intelGhidraTab"
    property var info: app.intelGhidraInfo || ({})
    property var runs: app.intelGhidraRuns || []
    property var selected: app.intelSelected || ({})
    property string moduleInput: ""

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function stateColor(state) {
        if (state === "failed" || state === "incompatible" || state === "unavailable") return app.theme.warning
        if (state === "unsupported" || state === "cancelled" || state === "running") return app.theme.warning
        if (state === "completed" || state === "cached" || state === "available") return app.theme.success
        return app.theme.muted
    }

    function runResult() { return ((root.info.run || {}).resultJson) || ({}) }

    Connections {
        target: app
        function onIntelGhidraChanged() {
            if ((root.info.moduleSelector || "").length > 0 && root.moduleInput.length === 0)
                root.moduleInput = root.info.moduleSelector
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 5
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: ghidraNote.implicitHeight + 12
            color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.08)
            border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.35); radius: 4
            PlainText {
                id: ghidraNote
                anchors.fill: parent; anchors.margins: 6
                text: qsTr("Optional isolated Ghidra headless integration. Firmware bytes are never executed and imported content is never run as a host script. Ghidra function discovery, inferred names, references and decompiler pseudocode are attributed tool interpretations, not confirmed facts or original source code. Missing or incompatible installations are reported explicitly; UEFI TE payloads are rejected gracefully by the headless adapter and remain available in the static Capstone workspace.")
                color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap
            }
        }
        RowLayout {
            Layout.fillWidth: true; spacing: 5
            TechButton { objectName: "intelGhidraEnvButton"; text: qsTr("Check environment"); small: true; onClicked: app.intelCheckGhidraEnvironment() }
            TextField {
                Layout.fillWidth: true
                objectName: "intelGhidraModuleField"
                text: root.moduleInput
                placeholderText: qsTr("UEFI executable module id, GUID or artifact path (select a module in UEFI Modules tab or enter here)")
                color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8
                onTextEdited: root.moduleInput = text
            }
            TechButton {
                objectName: "intelGhidraRunButton"
                text: qsTr("Run isolated Ghidra analysis")
                primary: true; small: true
                enabled: (root.moduleInput.trim().length > 0 && (root.info.state || "") !== "running" && (root.selected.sha256 || "").length > 0)
                onClicked: app.intelRunGhidra(root.moduleInput.trim())
            }
            TechButton { text: qsTr("Cancel"); danger: true; small: true; enabled: (root.info.state || "") === "running"; onClicked: app.intelCancel() }
        }
        PlainText {
            Layout.fillWidth: true
            text: root.info.message || qsTr("Select a stored UEFI analysis and an executable module, then run optional Ghidra analysis or check installation compatibility.")
            color: root.stateColor(root.info.state || "idle"); font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
        }
        Rectangle {
            Layout.fillWidth: true; Layout.fillHeight: true
            color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
            RowLayout {
                anchors.fill: parent; anchors.margins: 8; spacing: 8
                ScrollView {
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width; spacing: 5
                        PlainText { text: qsTr("ENVIRONMENT & PROVENANCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; text: qsTr("State: %1 · Ghidra %2 · Java %3 (required %4) · environment %5").arg(root.info.state || "idle").arg((root.info.environment || {}).ghidraVersion || ((root.info.run || {}).ghidraVersion || qsTr("unknown"))).arg((root.info.environment || {}).javaVersion || ((root.info.run || {}).javaVersion || qsTr("unknown"))).arg((root.info.environment || {}).requiredJavaMajor || 0).arg((root.info.environment || {}).state || "unknown"); color: root.stateColor(root.info.state || "idle"); font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        PlainText { Layout.fillWidth: true; visible: (root.info.error || "").length > 0; text: qsTr("Error/state detail: %1").arg(root.info.error || ""); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        PlainText { Layout.fillWidth: true; visible: (root.info.run || {}).id !== undefined; text: qsTr("Run %1 · module %2 · payload SHA-256 %3 · source hash verified by tool: %4 · architecture match: %5 · cache: %6").arg((root.info.run || {}).id || "").arg((root.info.run || {}).modulePath || "").arg((root.info.run || {}).payloadSha256 || "").arg((root.info.run || {}).sourceHashVerified ? qsTr("yes") : qsTr("not confirmed")).arg((root.info.run || {}).architectureMatch === false ? qsTr("mismatch warning") : qsTr("matched/unspecified")).arg((root.info.run || {}).cacheHit ? qsTr("hit") : qsTr("miss")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("FUNCTIONS (TOOL INTERPRETATION, %1 SHOWN)").arg((root.runResult().functions || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; visible: (root.runResult().functions || []).length === 0; text: qsTr("No function output is present. Missing/incompatible tools or unsupported formats produce explicit states instead of fabricated results."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        Repeater {
                            model: (root.runResult().functions || []).slice(0, 64)
                            Rectangle {
                                Layout.fillWidth: true; implicitHeight: fnCol.implicitHeight + 10; radius: 3
                                color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                ColumnLayout {
                                    id: fnCol
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                    PlainText { Layout.fillWidth: true; text: (modelData.name || "") + " @ " + (modelData.entry || "") + " · name origin: " + (modelData.nameOrigin || "") + (modelData.decompilationAvailable ? " · pseudocode available" : ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("instructions %1 · blocks %2 · callers %3 · callees %4 · offset mapping %5 · external %6 · thunk %7").arg(modelData.instructionCount || 0).arg(modelData.basicBlockCount || 0).arg(modelData.callerCount || 0).arg(modelData.calleeCount || 0).arg(modelData.offsetMapping || "").arg(modelData.external ? "yes" : "no").arg(modelData.thunk ? "yes" : "no"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; visible: (modelData.pseudocode || "").length > 0; text: qsTr("Decompiler output (%1; truncated %2): %3").arg(modelData.pseudocodeOrigin || "").arg(modelData.pseudocodeTruncated ? "yes" : "no").arg(root.clip(modelData.pseudocode || "", 1200)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                }
                            }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("SYMBOLS & SECTIONS (%1 symbols · %2 sections)").arg((root.runResult().symbols || []).length).arg((root.runResult().sections || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: (root.runResult().symbols || []).slice(0, 80)
                            PlainText { Layout.fillWidth: true; text: qsTr("%1 · %2 · namespace %3 · %4 · origin %5").arg(modelData.name || "").arg(modelData.type || "").arg(modelData.namespace || "").arg(modelData.address || "").arg(modelData.origin || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Repeater {
                            model: (root.runResult().sections || []).slice(0, 32)
                            PlainText { Layout.fillWidth: true; text: qsTr("%1 · %2..%3 · readable %4 writable %5 executable %6").arg(modelData.name || "").arg(modelData.start || "").arg(modelData.end || "").arg(modelData.readable ? "yes" : "no").arg(modelData.writable ? "yes" : "no").arg(modelData.executable ? "yes" : "no"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Repeater { model: (root.info.run || {}).limitations || []; PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                        Repeater { model: (root.info.run || {}).warnings || []; PlainText { Layout.fillWidth: true; text: qsTr("Warning: %1").arg(modelData); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                        PlainText { Layout.fillWidth: true; visible: Object.keys(root.info.provenance || {}).length > 0; text: qsTr("Provenance classes: source identity vs imported symbols vs tool-inferred functions vs decompiler pseudocode are separated in the stored run record. Report exports exclude host project paths and volatile execution timing."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                    }
                }
                Rectangle {
                    Layout.preferredWidth: 360; Layout.fillHeight: true
                    color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 7; spacing: 4
                        PlainText { text: qsTr("STORED GHIDRA PROVENANCE RUNS (%1)").arg(root.runs.length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; visible: root.runs.length === 0; text: qsTr("No Ghidra runs recorded in this workspace yet. Ghidra integration is optional and never fabricates results when unavailable."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ListView {
                            Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 3
                            model: root.runs
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: ListView.view.width; implicitHeight: runCol.implicitHeight + 10; radius: 3
                                color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                ColumnLayout {
                                    id: runCol
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                    PlainText { Layout.fillWidth: true; text: (modelData.state || "") + " · " + (modelData.modulePath || modelData.moduleId || ""); color: root.stateColor(modelData.state || ""); font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Ghidra %1 · Java %2 · language %3 · payload %4").arg(modelData.ghidraVersion || "unknown").arg(modelData.javaVersion || "unknown").arg(modelData.languageId || "unknown").arg(root.clip(modelData.payloadSha256 || "", 24)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; visible: (modelData.error || "").length > 0; text: modelData.error || ""; color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
