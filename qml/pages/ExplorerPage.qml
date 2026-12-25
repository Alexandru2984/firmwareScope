import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var tree: page.doc ? page.doc.treeModel : null
    property var typeKeys: ["all", "firmware-volume", "file", "section", "invalid", "bookmark"]
    property var typeLabels: [qsTr("All node types"), qsTr("Firmware volumes"), qsTr("FFS files"), qsTr("Sections"), qsTr("Invalid / warnings"), qsTr("Bookmarked")]
    property string filterTypeKey: "all"
    property bool onlyProblems: false

    function typeAbbr(key) {
        switch (key) {
        case "image": return "IMG"
        case "firmware-volume": return "FV"
        case "file": return "FFS"
        case "section": return "SEC"
        case "compressed-section": return "CMP"
        case "guid-defined-section": return "GDS"
        case "free-space": return "FREE"
        case "padding": return "PAD"
        case "capsule": return "CAP"
        case "fmp-image": return "FMP"
        case "cbfs-file": return "CBFS"
        case "cbfs-segment": return "SEG"
        default: return "UNK"
        }
    }
    function applyFilter() {
        if (page.tree)
            page.tree.setFilter(searchField.text, page.filterTypeKey, page.onlyProblems)
    }
    function scrollTreeToCurrent() {
        if (!page.tree)
            return
        const row = page.tree.currentVisibleRow()
        if (row >= 0 && treeList.count > 0)
            treeList.positionViewAtIndex(row, ListView.Contain)
    }
    function moveTreeSelection(delta) {
        if (!page.tree)
            return
        const row = page.tree.currentVisibleRow()
        if (row < 0)
            return
        const next = row + delta
        if (next < 0 || next >= page.tree.rowCount())
            return
        const id = page.tree.nodeIdForRow(next)
        if (id >= 0)
            app.selectTreeNode(id)
    }
    function breadcrumb() {
        if (!page.doc || app.inspector.kind !== "node")
            return qsTr("Select a node to inspect its structure and provenance")
        return app.inspector.subtitle + "  ›  " + app.inspector.title + (app.inspector.badge ? "  ·  " + app.inspector.badge : "")
    }
    Timer {
        id: filterTimer
        interval: 220
        repeat: false
        onTriggered: page.applyFilter()
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("UEFI STRUCTURE")
        title: qsTr("Firmware Explorer")
        subtitle: qsTr("Lazy flat-visible tree over parsed firmware volumes, FFS files and nested sections. Derived/decoded nodes are never presented as original physical offsets.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: 88
            ColumnLayout {
                anchors.fill: parent; spacing: 7
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    TextField {
                        id: searchField
                        Layout.fillWidth: true
                        Layout.minimumWidth: 200
                        placeholderText: qsTr("Search GUID, type, name, offset (0x…), size or attributes…")
                        font.family: app.theme.monoFont
                        font.pixelSize: 12
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        onTextChanged: filterTimer.restart()
                        onAccepted: page.applyFilter()
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: searchField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ComboBox {
                        id: typeCombo
                        Layout.preferredWidth: 168
                        model: page.typeLabels
                        currentIndex: 0
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        onActivated: { page.filterTypeKey = page.typeKeys[index]; page.applyFilter() }
                    }
                    CheckBox {
                        id: problemsCheck
                        text: qsTr("Problems only")
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        onToggled: { page.onlyProblems = checked; page.applyFilter() }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    TechButton { small: true; text: qsTr("Expand bounded"); enabled: !!page.tree; onClicked: page.tree.expandAll(3500) }
                    TechButton { small: true; text: qsTr("Collapse all"); enabled: !!page.tree; onClicked: page.tree.collapseAll() }
                    TechButton { small: true; text: qsTr("Clear filters"); enabled: !!page.tree; onClicked: { searchField.text = ""; typeCombo.currentIndex = 0; page.filterTypeKey = "all"; page.onlyProblems = false; problemsCheck.checked = false; page.applyFilter() } }
                    Rectangle { width: 1; height: 18; color: app.theme.border }
                    PlainText { text: qsTr("Visible: %1").arg(page.tree ? page.tree.visibleCount : 0); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { text: page.tree && page.tree.filterActive ? qsTr("FILTER ACTIVE") : qsTr("FULL TREE"); color: page.tree && page.tree.filterActive ? app.theme.accent : app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; font.letterSpacing: 0.6 }
                    Item { Layout.fillWidth: true }
                    PlainText { text: qsTr("Expand limited to 3500 nodes to bound memory"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                }
            }
        }

        // Legend and breadcrumb
        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            PlainText { text: page.breadcrumb(); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideMiddle; Layout.fillWidth: true }
            Rectangle { width: 7; height: 7; radius: 1; color: app.theme.secondary }
            PlainText { text: qsTr("original"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
            Rectangle { width: 7; height: 7; radius: 1; color: app.theme.derived }
            PlainText { text: qsTr("derived/decoded"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
            Rectangle { width: 7; height: 7; radius: 1; color: app.theme.danger }
            PlainText { text: qsTr("invalid/unsupported"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
        }

        // Explorer tree panel
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 1
            border.color: app.theme.border
            radius: 6
            clip: true

            // Header
            Rectangle {
                id: treeHeader
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                height: 28; color: app.theme.surface2
                Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                RowLayout {
                    anchors.fill: parent; anchors.leftMargin: 34; anchors.rightMargin: 12; spacing: 10
                    PlainText { text: qsTr("STRUCTURE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                    PlainText { text: qsTr("PHYSICAL OFFSET"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 98; horizontalAlignment: Text.AlignRight }
                    PlainText { text: qsTr("SIZE"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 68; horizontalAlignment: Text.AlignRight }
                    PlainText { text: qsTr("INTEGRITY"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 72; horizontalAlignment: Text.AlignRight }
                }
            }

            ListView {
                id: treeList
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: treeHeader.bottom; anchors.bottom: parent.bottom
                clip: true
                focus: true
                activeFocusOnTab: true
                Accessible.role: Accessible.List
                Accessible.name: qsTr("Firmware structure tree")
                boundsBehavior: Flickable.StopAtBounds
                model: page.tree
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                Keys.onUpPressed: { page.moveTreeSelection(-1); event.accepted = true }
                Keys.onDownPressed: { page.moveTreeSelection(1); event.accepted = true }
                Keys.onRightPressed: {
                    if (page.tree) {
                        const id = page.tree.currentNodeId
                        if (id >= 0) page.tree.setExpanded(id, true)
                    }
                    event.accepted = true
                }
                Keys.onLeftPressed: {
                    if (page.tree) {
                        const id = page.tree.currentNodeId
                        if (id >= 0) page.tree.setExpanded(id, false)
                    }
                    event.accepted = true
                }
                Connections {
                    target: page.tree
                    function onCurrentNodeIdChanged() { Qt.callLater(page.scrollTreeToCurrent) }
                    function onCountChanged() { Qt.callLater(page.scrollTreeToCurrent) }
                }
                delegate: Rectangle {
                    id: row
                    width: treeList.width
                    height: 27
                    property bool selected: page.tree && page.tree.currentNodeId === model.nodeId
                    Accessible.role: Accessible.ListItem
                    Accessible.name: model.type + " " + model.name + " at " + model.offsetHex
                    Accessible.selected: selected
                    color: selected ? app.theme.selection : (rowMouse.containsMouse ? app.theme.surface2 : "transparent")
                    Rectangle { visible: row.selected; width: 2; height: parent.height; color: app.theme.accent }
                    MouseArea {
                        id: rowMouse
                        anchors.fill: parent
                        hoverEnabled: true
                        acceptedButtons: Qt.LeftButton | Qt.RightButton
                        onClicked: {
                            treeList.forceActiveFocus()
                            app.selectTreeNode(model.nodeId)
                            if (mouse.button === Qt.RightButton)
                                treeMenu.popup()
                        }
                    }
                    Menu {
                        id: treeMenu
                        MenuItem {
                            text: qsTr("Inspect node and show in hex")
                            onClicked: app.selectTreeNode(model.nodeId)
                        }
                        MenuItem {
                            text: qsTr("Toggle bookmark")
                            enabled: app.projectOpen
                            onClicked: { app.selectTreeNode(model.nodeId); app.inspectorAction("toggle_bookmark") }
                        }
                        MenuItem {
                            text: qsTr("Explain selected node")
                            onClicked: { app.selectTreeNode(model.nodeId); app.askAssistant("node") }
                        }
                    }
                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 8 + model.depth * 15
                        anchors.rightMargin: 10
                        spacing: 6
                        Item {
                            Layout.preferredWidth: 15; Layout.preferredHeight: 24
                            PlainText {
                                anchors.centerIn: parent
                                visible: model.hasChildren
                                text: model.expanded ? "▾" : "▸"
                                color: rowMouse.containsMouse ? app.theme.accent : app.theme.muted
                                font.pixelSize: 12
                            }
                            MouseArea {
                                anchors.fill: parent
                                enabled: model.hasChildren
                                cursorShape: Qt.PointingHandCursor
                                onClicked: page.tree.toggleExpanded(model.nodeId)
                            }
                        }
                        Rectangle {
                            Layout.preferredWidth: 35; Layout.preferredHeight: 17; radius: 2
                            color: model.derived ? Qt.rgba(app.theme.derived.r, app.theme.derived.g, app.theme.derived.b, 0.17) : app.theme.surface3
                            border.width: 1
                            border.color: model.integrity === "invalid" ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.6) : model.derived ? Qt.rgba(app.theme.derived.r, app.theme.derived.g, app.theme.derived.b, 0.4) : app.theme.border
                            PlainText {
                                anchors.centerIn: parent
                                text: page.typeAbbr(model.typeKey)
                                color: model.integrity === "invalid" ? app.theme.danger : model.derived ? app.theme.derived : app.theme.secondary
                                font.family: app.theme.monoFont
                                font.pixelSize: 8
                                font.weight: Font.DemiBold
                            }
                        }
                        PlainText {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 120
                            text: model.name
                            color: model.integrity === "invalid" ? app.theme.danger : (model.derived ? app.theme.derived : app.theme.text)
                            font.family: app.theme.uiFont
                            font.pixelSize: 12
                            font.weight: row.selected ? Font.DemiBold : Font.Normal
                            elide: Text.ElideRight
                        }
                        PlainText {
                            visible: model.bookmark || model.noted
                            text: (model.bookmark ? "★" : "") + (model.noted ? "✎" : "")
                            color: app.theme.accent
                            font.pixelSize: 10
                            Layout.preferredWidth: 22
                        }
                        PlainText {
                            Layout.preferredWidth: 205
                            text: model.guid.length > 0 ? model.guid : (model.provenance.length > 0 ? model.provenance : "")
                            color: model.derived ? app.theme.derived : app.theme.faint
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            elide: Text.ElideMiddle
                            horizontalAlignment: Text.AlignRight
                        }
                        PlainText {
                            Layout.preferredWidth: 92
                            text: model.offsetHex
                            color: app.theme.muted
                            font.family: app.theme.monoFont
                            font.pixelSize: 10
                            horizontalAlignment: Text.AlignRight
                        }
                        PlainText {
                            Layout.preferredWidth: 60
                            text: model.sizeText
                            color: app.theme.muted
                            font.family: app.theme.monoFont
                            font.pixelSize: 10
                            horizontalAlignment: Text.AlignRight
                        }
                        PlainText {
                            Layout.preferredWidth: 68
                            text: model.integrity
                            color: model.integrity === "invalid" || model.integrity === "unsupported" ? app.theme.danger : model.integrity === "valid" ? app.theme.success : app.theme.faint
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            horizontalAlignment: Text.AlignRight
                        }
                    }
                }
            }

            // Empty overlays
            ColumnLayout {
                visible: !page.doc
                anchors.centerIn: parent
                spacing: 8
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("No firmware image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold }
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("Open an image to parse firmware volumes, files and sections."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
                TechButton { Layout.alignment: Qt.AlignHCenter; text: qsTr("Open image"); primary: true; onClicked: app.openImageDialog() }
            }
            ColumnLayout {
                visible: !!page.doc && page.tree && page.tree.visibleCount === 0
                anchors.centerIn: parent
                spacing: 8
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("No nodes match the active filter"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 16; font.weight: Font.DemiBold }
                PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("Adjust or clear the search text, type filter or problem filter."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
            }
        }
    }

    Connections {
        target: app
        function onActiveImageChanged() {
            searchField.text = ""
            page.filterTypeKey = "all"
            page.onlyProblems = false
            if (page.tree) page.tree.clearFilter()
        }
    }
}
