import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var summary: app.knowledgeSummary
    property var kindNames: [
        { key: "", label: qsTr("All entity types") },
        { key: "artifact", label: qsTr("Artifacts") },
        { key: "volume", label: qsTr("Firmware volumes") },
        { key: "capsule", label: qsTr("Capsules") },
        { key: "module", label: qsTr("Modules") },
        { key: "section", label: qsTr("Sections") },
        { key: "string", label: qsTr("Strings") },
        { key: "architecture", label: qsTr("Executables / architectures") },
        { key: "function", label: qsTr("Ghidra functions") },
        { key: "symbol", label: qsTr("Ghidra symbols") },
        { key: "xref", label: qsTr("Cross-references") },
        { key: "finding", label: qsTr("Findings") }
    ]
    property int selectedRow: -1
    property string saveSearchName: ""

    function countEntries(counts) {
        if (!counts)
            return []
        var result = []
        var keys = Object.keys(counts).sort()
        for (var i = 0; i < keys.length; ++i)
            result.push({ "kind": keys[i], "count": counts[keys[i]] })
        return result
    }
    function kindCode(kind) {
        switch (kind) {
        case "artifact": return "ART"
        case "volume": return "FV"
        case "capsule": return "CAP"
        case "module": return "FFS"
        case "section": return "SEC"
        case "string": return "STR"
        case "architecture": return "EXE"
        case "function": return "FN"
        case "symbol": return "SYM"
        case "xref": return "XREF"
        case "finding": return "FND"
        default: return "KN"
        }
    }
    function kindColor(kind) {
        switch (kind) {
        case "finding": return app.theme.warning
        case "function":
        case "symbol":
        case "xref": return app.theme.secondary
        case "artifact":
        case "architecture": return app.theme.success
        case "module":
        case "volume": return app.theme.accent
        default: return app.theme.muted
        }
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("INDEXED PROJECT EVIDENCE")
        title: qsTr("Knowledge Explorer")
        subtitle: qsTr("Unified searchable navigation across artifacts, parsed volumes/modules/sections, strings, architectures, Ghidra functions/symbols/xrefs, findings and analysis provenance. Only bounded metadata is stored — never firmware payloads.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: filterCol.implicitHeight + 26
            ColumnLayout {
                id: filterCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 7
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    TextField {
                        id: queryField
                        Layout.fillWidth: true
                        text: app.knowledgeQuery
                        placeholderText: qsTr("Search names, GUIDs, offsets, strings, function names, evidence text…")
                        font.family: app.theme.monoFont; font.pixelSize: 11
                        color: app.theme.text; placeholderTextColor: app.theme.faint
                        onTextChanged: app.knowledgeQuery = text
                        onAccepted: app.searchKnowledge()
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: queryField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ComboBox {
                        id: kindBox
                        Layout.preferredWidth: 220
                        model: page.kindNames
                        textRole: "label"
                        onActivated: { app.knowledgeKind = model[index].key; app.searchKnowledge() }
                        font.family: app.theme.uiFont; font.pixelSize: 11
                    }
                    TechButton { text: qsTr("Search"); primary: true; onClicked: app.searchKnowledge() }
                    TechButton { text: qsTr("Index active image"); enabled: app.projectOpen && !!page.doc && page.doc.projectImageId > 0; onClicked: app.indexActiveImageKnowledge() }
                    TechButton { text: qsTr("Clear"); onClicked: { page.selectedRow = -1; app.knowledgeClearFilters(); kindBox.currentIndex = 0 } }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    PlainText {
                        Layout.fillWidth: true
                        text: app.knowledgeStatus
                        color: app.knowledgeStatus.toLowerCase().indexOf("failed") >= 0 ? app.theme.danger : app.theme.muted
                        font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight
                    }
                    PlainText {
                        visible: app.projectOpen
                        text: qsTr("Schema v%1 · %2 total entities").arg(app.projectInfo.schemaVersion || 0).arg(Math.round(page.summary.total || 0))
                        color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9
                    }
                    TechButton { small: true; text: qsTr("Previous"); enabled: (page.summary.offset || 0) > 0; onClicked: app.knowledgePrevPage() }
                    TechButton { small: true; text: qsTr("Next"); enabled: page.summary.hasMore === true; onClicked: app.knowledgeNextPage() }
                }
                Flow {
                    Layout.fillWidth: true
                    spacing: 6
                    Repeater {
                        model: app.projectOpen ? page.countEntries(page.summary.counts) : []
                        Rectangle {
                            height: 20; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: kindText.implicitWidth + 14
                            PlainText { id: kindText; anchors.centerIn: parent; text: modelData.kind + ": " + modelData.count; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 6
                    PlainText { text: qsTr("RECENT SEARCHES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.preferredWidth: 116 }
                    PlainText { visible: app.knowledgeHistory.length === 0; text: qsTr("No searches yet in this session"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    Flow {
                        Layout.fillWidth: true; spacing: 5
                        Repeater {
                            model: app.knowledgeHistory
                            TechButton {
                                small: true
                                text: modelData.length > 32 ? modelData.substring(0, 29) + "…" : modelData
                                onClicked: { app.knowledgeQuery = modelData; app.searchKnowledge() }
                            }
                        }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 6
                    visible: app.projectOpen
                    PlainText { text: qsTr("SAVED QUERIES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.preferredWidth: 116 }
                    TextField {
                        Layout.fillWidth: true
                        placeholderText: qsTr("Optional saved search name for the current query")
                        text: page.saveSearchName
                        onTextEdited: page.saveSearchName = text
                        font.family: app.theme.monoFont; font.pixelSize: 10
                        color: app.theme.text; placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                    }
                    TechButton {
                        small: true
                        text: qsTr("Save current query")
                        enabled: app.knowledgeQuery.trim().length > 0
                        onClicked: { if (app.saveKnowledgeSearch(page.saveSearchName)) page.saveSearchName = "" }
                    }
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    visible: app.projectOpen && app.projectSearchesModel.count > 0
                    Repeater {
                        model: app.projectOpen ? app.projectSearchesModel : []
                        Rectangle {
                            height: 24; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: savedRow.implicitWidth + 12
                            RowLayout {
                                id: savedRow
                                anchors.centerIn: parent; spacing: 5
                                PlainText { text: model.name + " [" + model.mode + "]"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                TechButton { small: true; text: qsTr("Apply"); onClicked: app.applySavedSearch(model.index) }
                                TechButton { small: true; text: qsTr("×"); danger: true; onClicked: app.removeSavedSearch(model.index) }
                            }
                        }
                    }
                }
            }
        }

        Panel {
            Layout.fillWidth: true
            implicitHeight: crossCol.implicitHeight + 26
            ColumnLayout {
                id: crossCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText { text: qsTr("CROSS-PROJECT SEARCH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    TextField {
                        id: crossField
                        Layout.fillWidth: true
                        placeholderText: qsTr("Search indexed knowledge across all open project tabs…")
                        font.family: app.theme.monoFont; font.pixelSize: 10
                        color: app.theme.text; placeholderTextColor: app.theme.faint
                        onAccepted: app.searchAcrossProjects(text)
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: crossField.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                    }
                    TechButton { small: true; text: qsTr("Search all projects"); primary: true; onClicked: app.searchAcrossProjects(crossField.text) }
                    TechButton { small: true; text: qsTr("Clear"); onClicked: app.clearCrossProjectSearch() }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: app.crossProjectSearchInfo.status || qsTr("Search indexed knowledge in every open project tab. Each project keeps its own database and independent analysis jobs.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight
                }
                ListView {
                    id: crossList
                    visible: count > 0
                    Layout.fillWidth: true; Layout.preferredHeight: Math.min(132, count * 26)
                    clip: true
                    model: app.crossProjectSearchModel
                    delegate: Rectangle {
                        width: crossList.width; height: 26
                        color: crossMouse.containsMouse ? app.theme.surface2 : "transparent"
                        MouseArea { id: crossMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.openCrossProjectSearchHit(model.index) }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 8
                            PlainText { text: model.projectName || ""; color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 140; elide: Text.ElideRight }
                            PlainText { text: model.kind || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 90; elide: Text.ElideRight }
                            PlainText { Layout.fillWidth: true; text: (model.name || "") + " · " + (model.preview || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight }
                        }
                    }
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
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 8
                        PlainText { text: qsTr("KIND"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.preferredWidth: 56 }
                        PlainText { text: qsTr("ENTITY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.fillWidth: true }
                        PlainText { text: qsTr("IMAGE / PROVENANCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.preferredWidth: 210 }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }
                ListView {
                    id: knowledgeList
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true
                    model: app.knowledgeModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: knowledgeList.width; height: 44
                        property bool selected: page.selectedRow === model.index
                        color: selected ? app.theme.selection : (rowMouse.containsMouse ? app.theme.surface2 : (index % 2 === 0 ? "transparent" : Qt.rgba(app.theme.surface2.r, app.theme.surface2.g, app.theme.surface2.b, 0.35)))
                        Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                        MouseArea {
                            id: rowMouse
                            anchors.fill: parent; hoverEnabled: true
                            onClicked: { page.selectedRow = model.index; app.navigateKnowledgeRow(model.index) }
                        }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 8
                            Rectangle {
                                Layout.preferredWidth: 46; height: 18; radius: 2
                                color: Qt.rgba(page.kindColor(model.kind).r, page.kindColor(model.kind).g, page.kindColor(model.kind).b, 0.17)
                                PlainText { anchors.centerIn: parent; text: page.kindCode(model.kind); color: page.kindColor(model.kind); font.family: app.theme.monoFont; font.pixelSize: 8; font.weight: Font.DemiBold }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true; spacing: 0
                                PlainText { Layout.fillWidth: true; text: model.name; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: model.preview; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                            }
                            ColumnLayout {
                                Layout.preferredWidth: 210; spacing: 0
                                PlainText { Layout.fillWidth: true; text: model.kind + " · " + model.shortSha; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle }
                                PlainText { Layout.fillWidth: true; text: model.navTarget || qsTr("metadata only"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideMiddle }
                            }
                        }
                    }
                    // Empty states are overlaid by the ColumnLayout below.
                }
                ColumnLayout {
                    visible: app.knowledgeModel.count === 0
                    Layout.fillWidth: true; Layout.fillHeight: true
                    anchors.leftMargin: 24; anchors.rightMargin: 24
                    spacing: 8
                    Item { Layout.fillHeight: true }
                    PlainText {
                        Layout.alignment: Qt.AlignHCenter
                        text: !app.projectOpen ? qsTr("No project open") : qsTr("No indexed knowledge entities to display")
                        color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold
                    }
                    PlainText {
                        Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                        text: !app.projectOpen
                              ? qsTr("Create or open a FirmwareScope project, add an image, then build the metadata index. Firmware payloads are never copied into the knowledge database.")
                              : qsTr("Use “Index active image” to index the parsed structure and available analyses, or adjust the search filters.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                    }
                    TechButton { Layout.alignment: Qt.AlignHCenter; visible: app.projectOpen; text: qsTr("Index active image"); primary: true; enabled: !!page.doc; onClicked: app.indexActiveImageKnowledge() }
                    Item { Layout.fillHeight: true }
                }
            }
        }
    }
}
