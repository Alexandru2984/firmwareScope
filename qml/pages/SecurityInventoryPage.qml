import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var info: app.securityInventoryInfo || ({})
    property int selectedRow: -1
    property var categories: [qsTr("All categories"), qsTr("Signature lists"), qsTr("Certificates"), qsTr("Secure Boot references"), qsTr("TPM references"), qsTr("Firmware update"), qsTr("Rollback"), qsTr("Executable signatures"), qsTr("Security modules"), qsTr("ACPI references")]
    property var categoryKeys: ["", "signature_list", "certificate", "secure_boot_reference", "tpm_reference", "firmware_update", "rollback", "executable_signature_metadata", "security_module", "acpi_reference"]
    property string categoryFilter: ""
    property var selectedItem: null

    function filteredCount() {
        return app.securityInventoryProxy ? app.securityInventoryProxy.count : 0
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("UEFI SECURITY EVIDENCE")
        title: qsTr("Security Inventory")
        subtitle: qsTr("Read-only inventory of UEFI signature databases, X.509 metadata, certificate-table references, capsule/FMP metadata, security-related module names and references. Structural detection, parsing, cryptographic verification, trust and runtime configuration are reported separately. No protection is inferred to be enabled on a physical device.")
    }

    ColumnLayout {
        anchors.top: header.bottom; anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: secHeaderCol.implicitHeight + 26
            ColumnLayout {
                id: secHeaderCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    TechButton { text: qsTr("Run security inventory"); primary: true; enabled: !!page.doc && page.info.state !== "running"; onClicked: app.runSecurityInventory() }
                    TechButton { text: qsTr("Cancel"); danger: true; visible: page.info.state === "running"; onClicked: app.cancelSecurityInventoryAnalysis() }
                    TechButton { text: qsTr("Verify with trust anchor…"); enabled: !!page.doc && page.info.state === "done" && app.cryptoInfo.state !== "running"; onClicked: app.verifySecurityCertificatesDialog() }
                    TechButton { text: qsTr("Cancel verification"); danger: true; visible: app.cryptoInfo.state === "running"; onClicked: app.cancelCryptoVerification() }
                    TechButton { text: qsTr("Explain with Assistant"); enabled: !!page.doc; onClicked: app.askAssistant("summary") }
                    Item { Layout.fillWidth: true }
                    PlainText { text: page.doc ? qsTr("State: %1").arg(page.info.state || "idle") : qsTr("No image open"); color: page.info.state === "failed" ? app.theme.danger : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.info.summary || "").length > 0 ? page.info.summary : (page.info.state === "running" ? qsTr("Scanning bounded firmware payloads in a background job…") : qsTr("Run the inventory to inspect EFI_SIGNATURE_LIST entries, X.509 certificate metadata, capsule/FMP structures and references. Payload scan limits are 4,096 payloads / 96 MiB; limits are reported explicitly."))
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                PlainText {
                    visible: (app.cryptoInfo.summary || "").length > 0 || app.cryptoInfo.state === "running"
                    Layout.fillWidth: true
                    text: app.cryptoInfo.state === "running" ? qsTr("Verifying certificate signatures and chains against explicit trust anchors in a background worker…") : (app.cryptoInfo.summary || "")
                    color: app.cryptoInfo.state === "failed" ? app.theme.danger : app.theme.secondary
                    font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    Repeater {
                        model: [
                            { label: qsTr("Signature lists"), value: page.info.signatureListCount || 0 },
                            { label: qsTr("Certificates parsed"), value: (page.info.parsedCertificateCount || 0) + " / " + (page.info.certificateCount || 0) },
                            { label: qsTr("Secure Boot refs"), value: page.info.secureBootReferenceCount || 0 },
                            { label: qsTr("TPM refs"), value: page.info.tpmReferenceCount || 0 },
                            { label: qsTr("Update/capsule"), value: page.info.firmwareUpdateReferenceCount || 0 },
                            { label: qsTr("Rollback"), value: page.info.rollbackReferenceCount || 0 },
                            { label: qsTr("Exec cert tables"), value: page.info.executableSignatureMetadataCount || 0 },
                            { label: qsTr("Cryptographically verified"), value: "0" },
                            { label: qsTr("Trust established"), value: "0" },
                            { label: qsTr("Runtime verified"), value: "0" }
                        ]
                        Rectangle {
                            height: 22; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: chipText.implicitWidth + 16
                            PlainText { id: chipText; anchors.centerIn: parent; text: modelData.label + ": " + modelData.value; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 8

            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 40; color: app.theme.surface2
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 6
                            TextField {
                                Layout.fillWidth: true
                                placeholderText: qsTr("Filter security evidence by category, state, label, detail, provenance, GUID…")
                                text: app.securityInventoryFilter
                                onTextEdited: app.securityInventoryFilter = text
                                font.family: app.theme.monoFont; font.pixelSize: 10
                                color: app.theme.text; placeholderTextColor: app.theme.faint
                                background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                            }
                            ComboBox {
                                Layout.preferredWidth: 190
                                model: page.categories
                                onActivated: { page.categoryFilter = page.categoryKeys[index]; app.securityInventoryFilter = page.categoryFilter; }
                                font.family: app.theme.uiFont; font.pixelSize: 10
                            }
                            PlainText { text: app.securityInventoryProxy ? (" " + app.securityInventoryProxy.count + " / " + app.securityInventoryModel.count) : "0"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                    ListView {
                        id: secList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true; spacing: 2
                        model: app.securityInventoryProxy
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: secList.width; height: 50; radius: 3
                            color: page.selectedRow === model.index ? app.theme.selection : (rowMouse.containsMouse ? app.theme.surface2 : app.theme.bg)
                            border.width: 1; border.color: page.selectedRow === model.index ? app.theme.accent : app.theme.border
                            MouseArea { id: rowMouse; anchors.fill: parent; hoverEnabled: true; onClicked: { page.selectedRow = model.index; page.selectedItem = { category: model.category, label: model.label, detail: model.detail, parseState: model.parseState, confidence: model.confidence, fileGuid: model.fileGuid, fileName: model.fileName, provenance: model.provenance, offset: model.offset, sourceOffset: model.sourceOffset, length: model.length, fields: model.fields } } }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                PlainText { text: model.category || ""; color: model.category === "certificate" ? app.theme.secondary : model.category === "signature_list" ? app.theme.success : model.category === "security_module" ? app.theme.warning : app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 180; elide: Text.ElideRight }
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: model.label || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (model.parseState || "") + " · " + (model.confidence || "") + " · " + (model.detail || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                                PlainText { text: (model.offset || "") + "\n" + (model.sourceOffset || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; horizontalAlignment: Text.AlignRight }
                            }
                        }
                    }
                    PlainText { visible: app.securityInventoryModel.count === 0; Layout.alignment: Qt.AlignHCenter; Layout.fillWidth: true; Layout.maximumWidth: 560; horizontalAlignment: Text.AlignHCenter; text: page.info.state === "running" ? qsTr("Security inventory is running…") : qsTr("No security evidence inventory items yet. Open an image and run the inventory. Absence of items is not a security certification."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                }
            }

            Rectangle {
                Layout.preferredWidth: 360; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 10; clip: true
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width - 6; spacing: 6
                        PlainText { text: qsTr("EVIDENCE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                        PlainText { visible: page.selectedItem === null; Layout.fillWidth: true; text: qsTr("Select an inventory row to inspect its evidence fields, provenance, original/source offsets and explicit confidence/verification states. Inventory stores only bounded metadata; raw firmware is never modified."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        ColumnLayout {
                            visible: page.selectedItem !== null
                            Layout.fillWidth: true; spacing: 4
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.label || "") : ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 13; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.category + " · " + page.selectedItem.parseState + " · " + page.selectedItem.confidence) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.detail || "") : ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? qsTr("Offset: %1 · source offset: %2 · length: %3 bytes\nProvenance: %4\nFile: %5 %6").arg(page.selectedItem.offset || "").arg(page.selectedItem.sourceOffset || "").arg(page.selectedItem.length || 0).arg(page.selectedItem.provenance || "").arg(page.selectedItem.fileGuid || "").arg(page.selectedItem.fileName || "") : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.fields || "") : ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                        }
                        PlainText { Layout.fillWidth: true; text: qsTr("Honest boundaries: parsed X.509 metadata does not establish trust or signature validity; certificate-table presence does not authenticate an executable; protocol/variable references and security-related names do not prove runtime configuration or enabled protections. Cryptographic verification is intentionally not claimed."); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }
                }
            }
        }
    }
}
