import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: root
    objectName: "intelUefiTab"
    signal ghidraRequested(string moduleId)
    property var uefi: (app.intelSelected || {}).uefi || ({})
    property string moduleQuery: ""
    property string selectedModuleId: ""

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function hex(value) {
        var n = Number(value)
        if (isNaN(n)) return "0x0"
        return "0x" + n.toString(16)
    }

    function modules() {
        return (root.uefi.modules || [])
    }

    function filteredModules() {
        var list = root.modules()
        var q = root.moduleQuery.trim().toLowerCase()
        var out = []
        for (var i = 0; i < list.length && out.length < 500; ++i) {
            var m = list[i]
            if (q.length > 0) {
                var hay = ((m.name || "") + " " + (m.guid || "") + " " + (m.id || "") + " " + (m.artifactPath || "") + " " +
                           (m.role || "") + " " + (m.fileTypeKey || "") + " " + ((m.architectures || []).join(" "))).toLowerCase()
                if (hay.indexOf(q) < 0) continue
            }
            out.push(m)
        }
        return out
    }

    function moduleById(id) {
        var list = root.modules()
        for (var i = 0; i < list.length; ++i) {
            if ((list[i].id || "") === id) return list[i]
        }
        return ({})
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 5
        RowLayout {
            Layout.fillWidth: true
            spacing: 6
            PlainText {
                Layout.fillWidth: true
                text: (root.uefi.summary || qsTr("Select a supported UEFI firmware image analysis to inspect parsed firmware volumes, FFS modules, sections, PE/TE executable payloads, Depex dependency metadata and declared boot-stage projection."))
                color: (root.uefi.summary || "").length > 0 ? app.theme.text : app.theme.muted
                font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
            }
            PlainText { text: qsTr("Volumes %1 · modules %2 · sections %3 · PE %4 · TE %5 · Depex %6").arg(root.uefi.volumeCount || 0).arg(root.uefi.moduleCount || 0).arg(root.uefi.sectionCount || 0).arg(root.uefi.peModuleCount || 0).arg(root.uefi.teModuleCount || 0).arg(root.uefi.depexModuleCount || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
        }
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: uefiNote.implicitHeight + 12
            color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.08)
            border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.35); radius: 4
            PlainText {
                id: uefiNote
                anchors.fill: parent; anchors.margins: 6
                text: qsTr("Read-only structural evidence only. UEFI volumes, FFS files, section metadata, Depex expressions, certificate-table metadata, GUIDs and boot-stage roles are declared parser observations; no module is executed, runtime loading/dispatch order and Secure Boot enforcement are not verified, and no trust or compromise conclusion is implied. Derived/decoded bytes retain their provenance.")
                color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap
            }
        }
        RowLayout {
            Layout.fillWidth: true
            spacing: 5
            TextField {
                Layout.preferredWidth: 360
                objectName: "intelUefiModuleFilter"
                text: root.moduleQuery
                placeholderText: qsTr("Filter modules by name, GUID, path, role or architecture")
                color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                onTextEdited: root.moduleQuery = text
            }
            PlainText { Layout.fillWidth: true; text: qsTr("Matched modules: %1 of %2").arg(root.filteredModules().length).arg(root.modules().length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
        }
        RowLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 7
            Rectangle {
                Layout.preferredWidth: 420; Layout.fillHeight: true
                color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 7; spacing: 4
                    PlainText { text: qsTr("FFS MODULES (BOUNDED)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; visible: root.modules().length === 0; text: qsTr("No structured UEFI module intelligence is present for the selected analysis. Supported UEFI firmware volume images populate this view; unsupported or non-UEFI images remain explicit parser limitations."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    ListView {
                        Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 3
                        model: root.filteredModules()
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: ListView.view.width; implicitHeight: modRow.implicitHeight + 12; radius: 3
                            color: root.selectedModuleId === (modelData.id || "") ? app.theme.selection : app.theme.surface
                            border.width: 1; border.color: app.theme.border
                            ColumnLayout {
                                id: modRow
                                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 6; spacing: 2
                                PlainText { Layout.fillWidth: true; text: (modelData.name || modelData.id || "") + " · " + (modelData.role || "other"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: qsTr("GUID %1 · %2 · %3 · %4 B").arg(modelData.guid || qsTr("unknown")).arg(modelData.fileTypeKey || "").arg(((modelData.architectures || []).join("/")) || qsTr("arch unknown")).arg(modelData.size || 0); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: qsTr("formats %1 · sections %2 · depex %3 · signature metadata: %4").arg(((modelData.executableFormats || []).join("/")) || "none").arg(modelData.sectionCount || 0).arg(modelData.depexPresent ? (modelData.depexValid ? qsTr("valid declaration") : qsTr("unparsed/partial")) : qsTr("not present")).arg(modelData.securityState || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: qsTr("artifact %1").arg(root.clip(modelData.artifactPath || "", 200)); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle }
                                RowLayout {
                                    spacing: 4
                                    TechButton { text: qsTr("Inspect"); small: true; onClicked: root.selectedModuleId = modelData.id || "" }
                                    TechButton { text: (modelData.executableFormats || []).indexOf("te") >= 0 && (modelData.executableFormats || []).length === 1 ? qsTr("Ghidra (TE unsupported)") : qsTr("Analyze with Ghidra"); small: true; enabled: (modelData.executableFormats || []).length > 0; onClicked: root.ghidraRequested(modelData.id || modelData.guid || modelData.artifactPath || "") }
                                }
                            }
                        }
                    }
                }
            }
            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true
                color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width; spacing: 5
                        PlainText { text: qsTr("MODULE DETAIL & SECTIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; visible: root.selectedModuleId.length === 0; text: qsTr("Select a UEFI module row to inspect its GUID, declared role evidence, offsets and hashes, section hierarchy, compression provenance, Depex summary and parser warnings. All values are static metadata."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 3; visible: root.selectedModuleId.length > 0
                            property var mod: root.moduleById(root.selectedModuleId)
                            PlainText { Layout.fillWidth: true; text: (parent.mod.name || parent.mod.id || "") + " [" + (parent.mod.role || "other") + "]"; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 13; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("ID %1 · GUID %2 · file type %3 (%4)").arg(parent.mod.id || "").arg(parent.mod.guid || qsTr("unknown")).arg(parent.mod.fileTypeKey || "").arg(parent.mod.fileType || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("physical offset %1 · logical offset %2 · size %3 · header %4 · derived %5").arg(root.hex(parent.mod.physicalOffset || 0)).arg(root.hex(parent.mod.logicalOffset || 0)).arg(parent.mod.size || 0).arg(parent.mod.headerSize || 0).arg(parent.mod.derived ? qsTr("yes") : qsTr("no")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("formats %1 · architectures %2 · sections %3 (compressed %4, unsupported %5) · boot-chain relevant %6").arg(((parent.mod.executableFormats || []).join(", ")) || "none").arg(((parent.mod.architectures || []).join(", ")) || "unknown").arg(parent.mod.sectionCount || 0).arg(parent.mod.compressedSectionCount || 0).arg(parent.mod.unsupportedSectionCount || 0).arg(parent.mod.bootChainRelevant ? qsTr("yes") : qsTr("no")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("SHA-256 %1").arg(parent.mod.sha256 || qsTr("unavailable")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                            PlainText { Layout.fillWidth: true; text: qsTr("provenance: %1").arg(root.clip(parent.mod.provenance || "", 300)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("role evidence: %1").arg(root.clip(parent.mod.roleEvidence || "", 240)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Depex: %1 · summary: %2").arg(parent.mod.depexPresent ? (parent.mod.depexValid ? qsTr("parsed declaration") : qsTr("present/unparsed")) : qsTr("not present")).arg(root.clip(parent.mod.depexSummary || "", 300)); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Signature metadata observation: %1 (certificate-table metadata %2; trust/signature validity NOT verified)").arg(parent.mod.securityState || "").arg(parent.mod.hasCertificateTableMetadata ? qsTr("observed") : qsTr("not observed")); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; visible: (parent.mod.componentIds || []).length > 0; text: qsTr("Component evidence links: %1").arg((parent.mod.componentIds || []).join(", ")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("SECTIONS (%1)").arg((parent.mod.sections || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            Repeater {
                                model: parent.mod.sections || []
                                Rectangle {
                                    Layout.fillWidth: true; implicitHeight: secCol.implicitHeight + 10; radius: 3
                                    color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                    ColumnLayout {
                                        id: secCol
                                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                        PlainText { Layout.fillWidth: true; text: (modelData.sectionTypeKey || "section") + " · " + (modelData.sectionTypeLabel || "") + (modelData.uiName ? " · UI: " + modelData.uiName : "") + (modelData.versionText ? " · version: " + modelData.versionText : ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("offset %1 · payload %2 · size %3 · header %4 · derived %5 · compression %6").arg(root.hex(modelData.physicalOffset || 0)).arg(root.hex(modelData.payloadOffset || 0)).arg(modelData.size || 0).arg(modelData.headerSize || 0).arg(modelData.derived ? qsTr("yes") : qsTr("no")).arg(modelData.compression || qsTr("none")); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.sha256 || "").length > 0; text: "SHA-256 " + (modelData.sha256 || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.depexSummary || "").length > 0; text: qsTr("Depex: %1 [valid=%2 complete=%3]").arg(root.clip(modelData.depexSummary || "", 260)).arg(modelData.depexValid ? "true" : "false").arg(modelData.depexComplete ? "true" : "false"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.provenance || "").length > 0; text: qsTr("provenance: %1").arg(root.clip(modelData.provenance || "", 240)); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; visible: (modelData.warnings || []).length > 0; text: qsTr("warnings: %1").arg((modelData.warnings || []).join(" | ")); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    }
                                }
                            }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("FIRMWARE VOLUMES (%1)").arg((root.uefi.volumes || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: (root.uefi.volumes || []).slice(0, 64)
                            PlainText { Layout.fillWidth: true; text: (modelData.name || "") + " · GUID " + (modelData.guid || "unknown") + " · offset " + root.hex(modelData.physicalOffset || 0) + " · size " + (modelData.size || 0) + " · files " + (modelData.fileCount || 0) + " · layout " + (modelData.layoutIndex || 0) + (modelData.derived ? " · derived" : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("BOOT-STAGE PROJECTION (DECLARED ROLES ONLY)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: root.uefi.bootStages || []
                            PlainText { Layout.fillWidth: true; text: (modelData.key || "") + ": " + ((modelData.moduleNames || []).join(", ") || qsTr("none")) + " — " + (modelData.evidence || "") + " [" + (modelData.limitation || "") + "]"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("DEPENDENCY / DEPEX EDGES (%1)").arg((root.uefi.dependencies || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: (root.uefi.dependencies || []).slice(0, 160)
                            PlainText { Layout.fillWidth: true; text: (modelData.kind || "") + " · " + (modelData.fromModuleId || "") + " -> " + (modelData.toModuleId || modelData.targetGuid || "") + " · confidence " + (modelData.confidence || "") + " · runtime dispatch verified: no"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("VALIDATED VENDOR STRUCTURES (%1)").arg((root.uefi.vendorStructures || []).length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                        Repeater {
                            model: (root.uefi.vendorStructures || []).slice(0, 32)
                            PlainText { Layout.fillWidth: true; text: (modelData.kind || "") + ": " + (modelData.name || "") + " · " + (modelData.supported ? qsTr("validated metadata") : qsTr("unsupported/partial")) + " · confidence " + (modelData.confidence || "") + " · offset " + root.hex(modelData.physicalOffset || 0) + " · size " + (modelData.size || 0) + " · " + (modelData.evidence || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Repeater { model: root.uefi.limitations || []; PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                        Repeater { model: root.uefi.warnings || []; PlainText { Layout.fillWidth: true; text: qsTr("Warning: %1").arg(modelData); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                    }
                }
            }
        }
    }
}
