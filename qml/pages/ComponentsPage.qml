import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var info: app.componentInventoryInfo || ({})
    property var selectedItem: null

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("THIRD-PARTY EVIDENCE & SBOM")
        title: qsTr("Components & SBOM")
        subtitle: qsTr("Offline, evidence-based component inventory from bounded firmware strings, module names and executable symbol markers against local versioned reference databases. Probable identifications, confirmed presence, external references, unknown notices, versions and advisory matches are separated explicitly. No version, vendor, CVE or license conclusion is invented.")
    }

    ColumnLayout {
        anchors.top: header.bottom; anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: compTop.implicitHeight + 26
            ColumnLayout {
                id: compTop; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    TechButton { text: qsTr("Run component inventory"); primary: true; enabled: !!page.doc && page.info.state !== "running"; onClicked: app.runComponentInventory() }
                    TechButton { text: qsTr("Cancel"); danger: true; visible: page.info.state === "running"; onClicked: app.cancelComponentInventoryAnalysis() }
                    TechButton { text: qsTr("Export SPDX 2.3"); enabled: page.info.state === "done"; onClicked: app.exportSbomDialog("spdx") }
                    TechButton { text: qsTr("Export CycloneDX 1.5"); enabled: page.info.state === "done"; onClicked: app.exportSbomDialog("cyclonedx") }
                    TechButton { small: true; text: qsTr("Export inventory JSON"); enabled: page.info.state === "done"; onClicked: app.exportSbomDialog("json") }
                    Item { Layout.fillWidth: true }
                    PlainText { text: page.doc ? qsTr("State: %1").arg(page.info.state || "idle") : qsTr("No image open"); color: page.info.state === "failed" ? app.theme.danger : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.info.summary || "").length > 0 ? page.info.summary : (page.info.state === "running" ? qsTr("Extracting bounded strings and matching local component databases in a background job…") : qsTr("Run the offline component inventory to identify third-party evidence. Optional user/advisory databases can be supplied through the CLI --component-db and --advisory-db options; advisory matches are version matches only and never verified vulnerability applicability."))
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    Repeater {
                        model: [
                            { label: qsTr("Findings"), value: page.info.componentCount || 0 },
                            { label: qsTr("Confirmed present"), value: page.info.confirmedCount || 0 },
                            { label: qsTr("Probable identification"), value: page.info.probableCount || 0 },
                            { label: qsTr("External references"), value: page.info.referencedCount || 0 },
                            { label: qsTr("Unknown notices"), value: page.info.unknownCount || 0 },
                            { label: qsTr("Unknown versions"), value: page.info.unknownVersionCount || 0 },
                            { label: qsTr("Advisory potential matches"), value: page.info.advisoryPotentialCount || 0 },
                            { label: qsTr("Advisory confirmed version matches"), value: page.info.advisoryConfirmedVersionCount || 0 }
                        ]
                        Rectangle {
                            height: 22; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: compChip.implicitWidth + 16
                            PlainText { id: compChip; anchors.centerIn: parent; text: modelData.label + ": " + modelData.value; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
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
                        Layout.fillWidth: true; Layout.preferredHeight: 42; color: app.theme.surface2
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                            TextField {
                                Layout.fillWidth: true
                                placeholderText: qsTr("Filter components by name, vendor, version, state, evidence, advisory ID…")
                                text: app.componentInventoryFilter
                                onTextEdited: app.componentInventoryFilter = text
                                font.family: app.theme.monoFont; font.pixelSize: 10
                                color: app.theme.text; placeholderTextColor: app.theme.faint
                                background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                            }
                            PlainText { text: app.componentInventoryProxy ? (" " + app.componentInventoryProxy.count + " / " + app.componentInventoryModel.count) : "0"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                    ListView {
                        id: compList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true; spacing: 2
                        model: app.componentInventoryProxy
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: compList.width; height: 50; radius: 3
                            color: compMouse.containsMouse ? app.theme.surface2 : app.theme.bg
                            border.width: 1
                            border.color: model.identificationState === "confirmed_present" ? app.theme.success : model.identificationState === "probable_identification" ? app.theme.secondary : model.identificationState === "unknown" ? app.theme.warning : app.theme.border
                            MouseArea { id: compMouse; anchors.fill: parent; hoverEnabled: true; onClicked: page.selectedItem = { id: model.id, name: model.name, vendor: model.vendor, componentType: model.componentType, version: model.version, versionConfidence: model.versionConfidence, identificationState: model.identificationState, confidence: model.confidence, source: model.source, evidence: model.evidence, licenseNotice: model.licenseNotice, advisoryIds: model.advisoryIds } }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                PlainText { text: model.identificationState || ""; color: model.identificationState === "confirmed_present" ? app.theme.success : model.identificationState === "probable_identification" ? app.theme.secondary : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 150; elide: Text.ElideRight }
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    RowLayout { Layout.fillWidth: true; spacing: 6
                                        PlainText { text: model.name || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.fillWidth: true }
                                        PlainText { visible: (model.version || "").length > 0; text: (model.version || "") + " (" + (model.versionConfidence || "unknown") + ")"; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    }
                                    PlainText { Layout.fillWidth: true; text: (model.vendor || "") + " · " + (model.componentType || "") + " · " + (model.source || "") + ((model.advisoryIds || "").length > 0 ? " · advisories: " + model.advisoryIds : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                    }
                    PlainText { visible: app.componentInventoryModel.count === 0; Layout.alignment: Qt.AlignHCenter; Layout.fillWidth: true; Layout.maximumWidth: 560; horizontalAlignment: Text.AlignHCenter; text: page.info.state === "running" ? qsTr("Component inventory is running…") : qsTr("No component findings loaded. Run the offline component inventory; unmatched evidence remains unknown rather than being assigned a vendor or CVE."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                }
            }

            Rectangle {
                Layout.preferredWidth: 370; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 10; clip: true
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width - 6; spacing: 6
                        PlainText { text: qsTr("COMPONENT EVIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                        PlainText { visible: page.selectedItem === null; Layout.fillWidth: true; text: qsTr("Select a component row to inspect matched evidence, observed license text and advisory matches. String-only matches are probable; confirmed presence requires corroborating executable symbol evidence. No CVE ID, vendor, version or legal license conclusion is invented."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        ColumnLayout {
                            visible: page.selectedItem !== null
                            Layout.fillWidth: true; spacing: 4
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.name || "") : ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 14; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.identificationState + " · confidence " + page.selectedItem.confidence + " · version " + (page.selectedItem.version || "unknown") + " (" + page.selectedItem.versionConfidence + ")") : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? qsTr("Vendor: %1 · type: %2 · source: %3").arg(page.selectedItem.vendor || "unknown").arg(page.selectedItem.componentType || "").arg(page.selectedItem.source || "") : ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? qsTr("EVIDENCE: %1").arg(page.selectedItem.evidence || "") : ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                            PlainText { visible: page.selectedItem && (page.selectedItem.licenseNotice || "").length > 0; Layout.fillWidth: true; text: page.selectedItem ? qsTr("Observed license/copyright text (not a legal conclusion): %1").arg(page.selectedItem.licenseNotice || "") : ""; color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                            PlainText { visible: page.selectedItem && (page.selectedItem.advisoryIds || "").length > 0; Layout.fillWidth: true; text: page.selectedItem ? qsTr("Imported advisory version matches: %1 — applicability and exploitability were not verified.").arg(page.selectedItem.advisoryIds || "") : ""; color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { Layout.fillWidth: true; text: qsTr("SBOM exports validate internally for SPDX 2.3 / CycloneDX 1.5 structure and include identification state and confidence properties. No external schema validator was installed or contacted for this export."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }
                }
            }
        }
    }
}
