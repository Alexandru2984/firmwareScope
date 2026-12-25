import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    property bool shown: false
    property var theme: app.theme
    signal closeRequested()

    visible: shown
    z: 300
    anchors.fill: parent

    Rectangle {
        anchors.fill: parent
        color: Qt.rgba(0, 0, 0, 0.55)
        MouseArea { anchors.fill: parent; onClicked: root.closeRequested() }
    }

    Panel {
        anchors.centerIn: parent
        width: Math.min(980, Math.max(560, parent.width - 120))
        height: Math.min(680, Math.max(420, parent.height - 100))
        accent: true
        MouseArea { anchors.fill: parent; acceptedButtons: Qt.AllButtons; onClicked: function(mouse) { mouse.accepted = true } }

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 14
            spacing: 8
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                ColumnLayout {
                    spacing: 1
                    PlainText { text: qsTr("GLOBAL EVIDENCE SEARCH"); color: root.theme.faint; font.family: root.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { text: qsTr("Search indexed project metadata, annotations, corpus observations, cases and campaigns"); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 16; font.weight: Font.DemiBold }
                }
                Item { Layout.fillWidth: true }
                TechButton { small: true; text: qsTr("Close (Esc)"); onClicked: root.closeRequested() }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: 6
                TextField {
                    id: searchField
                    Layout.fillWidth: true
                    text: app.globalSearchQuery
                    placeholderText: qsTr("Search identifiers, names, paths, notes, cases, evidence, observations, campaigns… (200 chars max)")
                    font.family: root.theme.monoFont; font.pixelSize: 11
                    color: root.theme.text; placeholderTextColor: root.theme.faint
                    selectByMouse: true
                    Accessible.name: qsTr("Global search text")
                    onAccepted: app.performGlobalSearch(text, scopeBox.currentValue, 0)
                    background: Rectangle { color: root.theme.surface2; border.width: 1; border.color: searchField.activeFocus ? root.theme.accent : root.theme.border; radius: 4 }
                }
                ComboBox {
                    id: scopeBox
                    Layout.preferredWidth: 180
                    textRole: "label"
                    valueRole: "value"
                    model: [
                        { label: qsTr("All scopes"), value: "all" },
                        { label: qsTr("Project knowledge"), value: "knowledge" },
                        { label: qsTr("Project annotations"), value: "annotations" },
                        { label: qsTr("Corpus records"), value: "records" },
                        { label: qsTr("Software components"), value: "components" },
                        { label: qsTr("Symbols"), value: "symbols" },
                        { label: qsTr("Corpus observations"), value: "observations" },
                        { label: qsTr("Investigation cases"), value: "cases" },
                        { label: qsTr("Campaigns"), value: "campaigns" },
                        { label: qsTr("Laboratory records"), value: "laboratory" }
                    ]
                    currentIndex: Math.max(0, ["all", "knowledge", "annotations", "records", "components", "symbols", "observations", "cases", "campaigns", "laboratory"].indexOf(app.globalSearchScope))
                    onActivated: app.performGlobalSearch(searchField.text, model[index].value, 0)
                    Accessible.name: qsTr("Search scope")
                }
                TechButton { primary: true; text: qsTr("Search"); onClicked: app.performGlobalSearch(searchField.text, scopeBox.model[scopeBox.currentIndex].value, 0) }
            }
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: infoText.implicitHeight + 14
                radius: 4
                color: root.theme.surface2
                border.width: 1
                border.color: app.globalSearchInfo.state === "failed" ? root.theme.danger : root.theme.border
                PlainText {
                    id: infoText
                    anchors.fill: parent; anchors.margins: 7
                    text: {
                        var info = app.globalSearchInfo || {}
                        var state = info.state || "idle"
                        if (state === "running") return qsTr("Searching… %1").arg(info.message || "")
                        if (state === "failed" || state === "cancelled") return (state === "cancelled" ? qsTr("Search cancelled.") : qsTr("Search failed: %1").arg(info.error || info.message || ""))
                        if (state === "done") {
                            var s = qsTr("Returned %1 result(s) · exact %2 · substring %3%4").arg(info.returned || 0).arg(info.exactMatches || 0).arg(info.approximateMatches || 0).arg(info.hasMore ? qsTr(" · more results available") : "")
                            var w = (info.warnings || [])
                            if (w.length > 0) s += "\n" + w.join(" ")
                            return s
                        }
                        return info.message || qsTr("Enter a query and press Search. Only indexed metadata/annotations are searched; no firmware payloads or network access.")
                    }
                    color: app.globalSearchInfo.state === "failed" ? root.theme.danger : root.theme.muted
                    font.family: root.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
            }
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 3
                model: app.globalSearchResults
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                delegate: Rectangle {
                    width: ListView.view.width
                    height: 46
                    radius: 4
                    color: rowMouse.containsMouse ? root.theme.selection : root.theme.bg
                    border.width: 1
                    border.color: modelData.exact ? root.theme.secondary : root.theme.border
                    Accessible.role: Accessible.ListItem
                    Accessible.name: (modelData.category || "") + ": " + (modelData.title || "")
                    RowLayout {
                        anchors.fill: parent; anchors.margins: 6; spacing: 8
                        Rectangle {
                            Layout.preferredWidth: 24; Layout.preferredHeight: 24; radius: 3
                            color: root.theme.surface2
                            PlainText { anchors.centerIn: parent; text: modelData.exact ? "=" : "~"; color: modelData.exact ? root.theme.secondary : root.theme.warning; font.family: root.theme.monoFont; font.pixelSize: 11; font.weight: Font.Bold }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 0
                            PlainText { Layout.fillWidth: true; text: (modelData.title || modelData.id || "") + "  ·  " + (modelData.category || "") + " / " + (modelData.kind || ""); color: root.theme.text; font.family: root.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold; elide: Text.ElideRight }
                            PlainText { Layout.fillWidth: true; text: (modelData.snippet || ""); color: root.theme.muted; font.family: root.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                        }
                        PlainText { text: modelData.exact ? qsTr("EXACT") : qsTr("SUBSTRING"); color: modelData.exact ? root.theme.secondary : root.theme.warning; font.family: root.theme.monoFont; font.pixelSize: 8; font.weight: Font.DemiBold }
                    }
                    MouseArea { id: rowMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: { app.openGlobalSearchResult(index); root.closeRequested() } }
                }
                PlainText {
                    visible: app.globalSearchResults.length === 0 && app.globalSearchInfo.state !== "running"
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.top: parent.top; anchors.topMargin: 24
                    width: parent.width * 0.8
                    horizontalAlignment: Text.AlignHCenter
                    text: qsTr("No result rows yet. Search results clearly distinguish exact title/identifier equality from substring matches and never imply factual equivalence.")
                    color: root.theme.faint; font.family: root.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                TechButton {
                    small: true; text: qsTr("Previous page")
                    enabled: app.globalSearchInfo.state === "done" && (app.globalSearchInfo.offset || 0) > 0
                    onClicked: app.performGlobalSearch(app.globalSearchQuery, app.globalSearchScope, Math.max(0, (app.globalSearchInfo.offset || 0) - 50))
                }
                TechButton {
                    small: true; text: qsTr("Next page")
                    enabled: app.globalSearchInfo.state === "done" && app.globalSearchInfo.hasMore === true
                    onClicked: app.performGlobalSearch(app.globalSearchQuery, app.globalSearchScope, (app.globalSearchInfo.offset || 0) + 50)
                }
                TechButton { small: true; text: qsTr("Clear"); onClicked: { searchField.text = ""; app.clearGlobalSearch() } }
                Item { Layout.fillWidth: true }
                TechButton { small: true; text: qsTr("Cancel search"); visible: app.globalSearchInfo.state === "running"; onClicked: { app.clearGlobalSearch() } }
                PlainText { text: qsTr("Ctrl+Shift+F · Esc closes"); color: root.theme.faint; font.family: root.theme.monoFont; font.pixelSize: 8 }
            }
        }
    }
    focus: shown
    Keys.onEscapePressed: root.closeRequested()
}
