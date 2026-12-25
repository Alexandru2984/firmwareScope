import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var summary: page.doc ? page.doc.findingsSummary : ({})

    function cardKey(i) {
        var keys = [qsTr("TOTAL"), qsTr("HIGH"), qsTr("MEDIUM"), qsTr("LOW"), qsTr("INFO")]
        return keys[i] || ""
    }
    function cardValue(i) {
        if (i === 0) return page.summary.total || 0
        if (i === 1) return page.summary.high || 0
        if (i === 2) return page.summary.medium || 0
        if (i === 3) return page.summary.low || 0
        return page.summary.info || 0
    }
    function cardColor(i) {
        return i === 0 ? app.theme.text : i === 1 ? app.theme.danger : i === 2 ? app.theme.warning : i === 3 ? app.theme.secondary : app.theme.muted
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("INTEGRITY AND SECURITY REVIEW")
        title: qsTr("Security Review")
        subtitle: qsTr("Evidence-based offline observations with severity, confidence, source region and specification references. Not a security certification and never an exploit report.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Summary cards
        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Repeater {
                model: 5
                Rectangle {
                    Layout.fillWidth: true; height: 56; radius: 5; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                    ColumnLayout { anchors.centerIn: parent; spacing: 0
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: "" + page.cardValue(index); color: page.cardColor(index); font.family: app.theme.monoFont; font.pixelSize: 20; font.weight: Font.DemiBold }
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: page.cardKey(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    }
                }
            }
        }

        Panel {
            Layout.fillWidth: true
            implicitHeight: securityTop.implicitHeight + 28
            ColumnLayout {
                id: securityTop
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 7
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    TextField {
                        id: filterField
                        Layout.fillWidth: true
                        placeholderText: qsTr("Filter findings by title, description, evidence, category, confidence or severity…")
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                        onTextChanged: if (page.doc) page.doc.findingsProxy.filterText = text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: filterField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    PlainText { text: page.doc ? qsTr("%1 shown / %2 total").arg(page.doc.findingsProxy.count).arg(page.doc.findingsModel.count) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    TechButton { text: qsTr("Refresh baseline"); enabled: !!page.doc; onClicked: app.refreshBaseline() }
                    TechButton { text: qsTr("Ask about all findings"); enabled: !!page.doc; onClicked: app.askAssistant("findings") }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: qsTr("Confirmed structural errors, parser limitations, heuristic observations and signature-status notes are distinct. High entropy alone is never called encryption; a certificate table is never called a verified signature.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; spacing: 0
                Rectangle {
                    Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                    RowLayout { anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 10
                        PlainText { text: qsTr("SEVERITY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; Layout.preferredWidth: 76 }
                        PlainText { text: qsTr("FINDING · CONFIDENCE · CATEGORY · EVIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; Layout.fillWidth: true }
                        PlainText { text: qsTr("SOURCE OFFSET"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; Layout.preferredWidth: 90; horizontalAlignment: Text.AlignRight }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }
                ListView {
                    id: findingList
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true
                    model: page.doc ? page.doc.findingsProxy : null
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: findingList.width
                        height: 82
                        property bool selected: app.inspector.kind === "finding" && app.inspector.sourceIndex === model.index
                        color: selected ? app.theme.selection : (findingMouse.containsMouse ? app.theme.surface2 : "transparent")
                        Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                        MouseArea { id: findingMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectFindingRow(model.index) }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; anchors.topMargin: 8; anchors.bottomMargin: 7; spacing: 10
                            ColumnLayout {
                                Layout.preferredWidth: 66; spacing: 3
                                Rectangle {
                                    Layout.preferredWidth: 62; height: 20; radius: 3
                                    property color sc: model.severity === "high" ? app.theme.danger : model.severity === "medium" ? app.theme.warning : model.severity === "low" ? app.theme.secondary : app.theme.muted
                                    color: Qt.rgba(sc.r, sc.g, sc.b, 0.16); border.width: 1; border.color: Qt.rgba(sc.r, sc.g, sc.b, 0.48)
                                    PlainText { anchors.centerIn: parent; text: model.severity.toUpperCase(); color: parent.sc; font.family: app.theme.monoFont; font.pixelSize: 8; font.weight: Font.DemiBold }
                                }
                                PlainText { text: model.confidence; color: model.confidence === "heuristic" ? app.theme.accent : model.confidence === "parser-limitation" ? app.theme.muted : app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                PlainText { text: model.id; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true; spacing: 1
                                RowLayout { spacing: 6
                                    PlainText { text: model.category; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; font.letterSpacing: 0.4 }
                                    PlainText { Layout.fillWidth: true; text: model.title; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 12; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                }
                                PlainText { Layout.fillWidth: true; text: model.description; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap; maximumLineCount: 2; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: model.evidence; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight; textFormat: Text.PlainText }
                            }
                            ColumnLayout {
                                Layout.preferredWidth: 88; spacing: 2
                                PlainText { Layout.alignment: Qt.AlignRight; text: model.offset; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                                PlainText { Layout.alignment: Qt.AlignRight; text: "" + model.length + " bytes"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                PlainText { Layout.alignment: Qt.AlignRight; text: model.source.split(" ")[0]; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; width: 88; elide: Text.ElideMiddle }
                            }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: Qt.rgba(app.theme.border.r, app.theme.border.g, app.theme.border.b, 0.55) }
                    }
                }
                ColumnLayout {
                    visible: !page.doc || (page.doc.findingsState === "done" && page.doc.findingsProxy.count === 0)
                    Layout.fillWidth: true; Layout.fillHeight: true
                    spacing: 8
                    Item { Layout.fillHeight: true }
                    PlainText { Layout.alignment: Qt.AlignHCenter; text: !page.doc ? qsTr("No image open") : page.doc.findingsModel.count === 0 ? qsTr("No findings recorded") : qsTr("No findings match the filter"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold }
                    PlainText { Layout.preferredWidth: Math.min(620, page.width - 120); Layout.alignment: Qt.AlignHCenter; horizontalAlignment: Text.AlignHCenter; text: !page.doc ? qsTr("Open an image to build the evidence-based integrity and security review.") : qsTr("Clear or change the filter to see other findings. Review scope is limited to implemented structural, ACPI, executable-header and entropy checks; absence of findings is not proof that firmware is safe."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap }
                    Item { Layout.fillHeight: true }
                }
            }
        }
        PlainText {
            Layout.fillWidth: true
            text: qsTr("Select a finding to read its full description, evidence, confidence, specification reference and recommended investigation in the Inspector. Findings describe observed data and never claim authenticity, exploitability or absence of other issues.")
            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
        }
    }
    Connections {
        target: app
        function onActiveImageChanged() { filterField.text = ""; if (page.doc) page.doc.findingsProxy.filterText = "" }
    }
}
