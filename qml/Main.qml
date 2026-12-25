import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "components"
import "pages"

ApplicationWindow {
    id: win
    visible: true
    width: 1520
    height: 950
    minimumWidth: 1024
    minimumHeight: 680
    title: qsTr("FirmwareScope — Native Firmware Analysis Studio")
    color: app.theme.bg
    palette.window: app.theme.bg
    palette.windowText: app.theme.text
    palette.base: app.theme.surface2
    palette.alternateBase: app.theme.surface
    palette.text: app.theme.text
    palette.button: app.theme.surface2
    palette.buttonText: app.theme.text
    palette.highlight: app.theme.accent
    palette.highlightedText: app.theme.accentText
    palette.mid: app.theme.border
    palette.dark: app.theme.border
    palette.light: app.theme.borderStrong
    palette.placeholderText: app.theme.faint
    palette.toolTipBase: app.theme.surface3
    palette.toolTipText: app.theme.text

    property var t: app.theme
    property var navItems: [
        { id: "overview", label: qsTr("Overview"), code: "OV" },
        { id: "explorer", label: qsTr("Firmware Explorer"), code: "FW" },
        { id: "embedded", label: qsTr("Embedded & Filesystems"), code: "EM" },
        { id: "layout", label: qsTr("Layout & Boot Chain"), code: "LB" },
        { id: "hex", label: qsTr("Hex Viewer"), code: "HX" },
        { id: "compare", label: qsTr("Binary Compare"), code: "CM" },
        { id: "executables", label: qsTr("Executables"), code: "EX" },
        { id: "disassembly", label: qsTr("Disassembly"), code: "DS" },
        { id: "acpi", label: qsTr("ACPI Explorer"), code: "AC" },
        { id: "graph", label: qsTr("Dependency Graph"), code: "DG" },
        { id: "relationships", label: qsTr("Relationships"), code: "RG" },
        { id: "entropy", label: qsTr("Entropy"), code: "EN" },
        { id: "strings", label: qsTr("Strings"), code: "ST" },
        { id: "security", label: qsTr("Security Review"), code: "SR" },
        { id: "securityinventory", label: qsTr("Security Inventory"), code: "SI" },
        { id: "intelligence", label: qsTr("Firmware Intelligence"), code: "FI" },
        { id: "components", label: qsTr("Components & SBOM"), code: "CB" },
        { id: "research", label: qsTr("Research Corpus"), code: "RS" },
        { id: "binary", label: qsTr("Binary Research"), code: "BI" },
        { id: "development", label: qsTr("Development Studio"), code: "DV" },
        { id: "architecture", label: qsTr("Architecture Explorer"), code: "AR" },
        { id: "matrix", label: qsTr("Build & Validation Matrix"), code: "BM" },
        { id: "laboratory", label: qsTr("Virtual Firmware Lab"), code: "VL" },
        { id: "investigation", label: qsTr("Investigation Workbench"), code: "IW" },
        { id: "knowledge", label: qsTr("Knowledge Explorer"), code: "KN" },
        { id: "reports", label: qsTr("Reports"), code: "RP" },
        { id: "ghidra", label: qsTr("Ghidra"), code: "GH" },
        { id: "assistant", label: qsTr("Assistant"), code: "AI" },
        { id: "settings", label: qsTr("Settings"), code: "SET" }
    ]
    property bool dockOpen: true
    property int dockTab: 0
    property bool globalSearchOpen: false

    Shortcut { sequences: [StandardKey.Open]; onActivated: app.openImageDialog() }
    Shortcut { sequence: "Ctrl+W"; onActivated: if (app.imageCount > 0) app.closeImage(app.activeImageIndex) }
    Shortcut { sequence: "Ctrl+E"; onActivated: app.currentPage = "explorer" }
    Shortcut { sequence: "Ctrl+H"; onActivated: app.currentPage = "hex" }
    Shortcut { sequence: "Ctrl+K"; onActivated: app.currentPage = "knowledge" }
    Shortcut { sequence: "Ctrl+B"; onActivated: app.currentPage = "assistant" }
    Shortcut { sequence: "F5"; onActivated: app.refreshBaseline() }
    Shortcut { sequence: "F1"; onActivated: app.currentPage = "settings" }
    Shortcut { sequence: "Ctrl+R"; onActivated: app.currentPage = "relationships" }
    Shortcut { sequence: "Ctrl+Shift+F"; onActivated: { win.globalSearchOpen = true; app.performGlobalSearch(app.globalSearchQuery, app.globalSearchScope, 0) } }
    Shortcut { sequence: "Ctrl+Tab"; onActivated: if (app.imageCount > 1) app.activeImageIndex = (app.activeImageIndex + 1) % app.imageCount }
    Shortcut {
        sequence: "Alt+Right"
        onActivated: { if (app.canNavigateForward) app.navigateForward(); else { var found = -1; for (var i = 0; i < navItems.length; ++i) if (navItems[i].id === app.currentPage) found = i; app.currentPage = navItems[(found + 1) % navItems.length].id } }
    }
    Shortcut {
        sequence: "Alt+Left"
        onActivated: { if (app.canNavigateBack) app.navigateBack(); else { var found = -1; for (var i = 0; i < navItems.length; ++i) if (navItems[i].id === app.currentPage) found = i; app.currentPage = navItems[(found <= 0 ? navItems.length : found) - 1].id } }
    }

    function pageSource(id) {
        switch (id) {
        case "overview": return "pages/OverviewPage.qml"
        case "explorer": return "pages/ExplorerPage.qml"
        case "embedded": return "pages/EmbeddedPage.qml"
        case "layout": return "pages/LayoutPage.qml"
        case "hex": return "pages/HexPage.qml"
        case "compare": return "pages/ComparePage.qml"
        case "executables": return "pages/ExecutablesPage.qml"
        case "disassembly": return "pages/DisassemblyPage.qml"
        case "acpi": return "pages/AcpiPage.qml"
        case "graph": return "pages/GraphPage.qml"
        case "relationships": return "pages/RelationshipPage.qml"
        case "entropy": return "pages/EntropyPage.qml"
        case "strings": return "pages/StringsPage.qml"
        case "security": return "pages/SecurityPage.qml"
        case "securityinventory": return "pages/SecurityInventoryPage.qml"
        case "intelligence": return "pages/IntelligencePage.qml"
        case "components": return "pages/ComponentsPage.qml"
        case "research": return "pages/ResearchPage.qml"
        case "binary": return "pages/BinaryPage.qml"
        case "development": return "pages/DevelopmentPage.qml"
        case "architecture": return "pages/ArchitecturePage.qml"
        case "matrix": return "pages/BuildMatrixPage.qml"
        case "laboratory": return "pages/LabPage.qml"
        case "investigation": return "pages/InvestigationPage.qml"
        case "knowledge": return "pages/KnowledgePage.qml"
        case "reports": return "pages/ReportsPage.qml"
        case "ghidra": return "pages/GhidraPage.qml"
        case "assistant": return "pages/AssistantPage.qml"
        case "settings": return "pages/SettingsPage.qml"
        default: return "pages/OverviewPage.qml"
        }
    }
    function syncNav() {
        for (var i = 0; i < navItems.length; ++i) {
            if (navItems[i].id === app.currentPage) {
                navList.currentIndex = i
                return
            }
        }
        navList.currentIndex = 0
    }
    Component.onCompleted: syncNav()
    Connections {
        target: app
        function onCurrentPageChanged() { win.syncNav() }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        // ------------------------------------------------------------------
        // Sidebar
        // ------------------------------------------------------------------
        Rectangle {
            id: sidebar
            Layout.preferredWidth: app.sidebarWidth
            Layout.minimumWidth: 176
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 0

            // Resizable sidebar handle (persisted through AppController layout settings).
            Rectangle {
                anchors.right: parent.right; anchors.top: parent.top; anchors.bottom: parent.bottom
                width: 4; color: sidebarDrag.containsMouse || sidebarDrag.pressed ? app.theme.accent : app.theme.border
                z: 20
                MouseArea {
                    id: sidebarDrag
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.SizeHorCursor
                    property real startGlobalX: 0
                    property int startWidth: 0
                    onPressed: {
                        startGlobalX = mapToItem(win.contentItem, mouse.x, mouse.y).x
                        startWidth = app.sidebarWidth
                    }
                    onPositionChanged: {
                        if (pressed)
                            app.sidebarWidth = startWidth + Math.round(mapToItem(win.contentItem, mouse.x, mouse.y).x - startGlobalX)
                    }
                }
            }

            ColumnLayout {
                anchors.fill: parent
                spacing: 0

                // Brand mark
                RowLayout {
                    Layout.fillWidth: true
                    Layout.margins: 16
                    spacing: 11
                    Rectangle {
                        width: 34; height: 34; radius: 5
                        color: app.theme.bg
                        border.width: 1; border.color: app.theme.accent
                        PlainText {
                            anchors.centerIn: parent
                            text: "F" + "\u0332"
                            color: app.theme.accent
                            font.family: app.theme.monoFont
                            font.pixelSize: 19
                            font.weight: Font.Bold
                        }
                        Rectangle { x: 4; y: 4; width: 5; height: 5; color: app.theme.secondary }
                    }
                    ColumnLayout {
                        spacing: -1
                        PlainText {
                            text: "FirmwareScope"
                            color: app.theme.text
                            font.family: app.theme.uiFont
                            font.pixelSize: 16
                            font.weight: Font.DemiBold
                        }
                        PlainText {
                            text: qsTr("OFFLINE FIRMWARE STUDIO")
                            color: app.theme.faint
                            font.family: app.theme.monoFont
                            font.pixelSize: 8
                            font.letterSpacing: 0.7
                        }
                    }
                }
                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }

                ListView {
                    id: navList
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.topMargin: 8
                    clip: true
                    focus: true
                    activeFocusOnTab: true
                    Accessible.role: Accessible.List
                    Accessible.name: qsTr("Workspaces")
                    boundsBehavior: Flickable.StopAtBounds
                    model: win.navItems
                    Keys.onUpPressed: {
                        if (currentIndex > 0) currentIndex = currentIndex - 1
                        app.currentPage = win.navItems[Math.max(0, currentIndex)].id
                        event.accepted = true
                    }
                    Keys.onDownPressed: {
                        if (currentIndex + 1 < win.navItems.length) currentIndex = currentIndex + 1
                        app.currentPage = win.navItems[Math.max(0, currentIndex)].id
                        event.accepted = true
                    }
                    delegate: Item {
                        width: navList.width
                        height: 35
                        property bool active: app.currentPage === modelData.id
                        Accessible.role: Accessible.ListItem
                        Accessible.name: modelData.label
                        Accessible.selected: active
                        Rectangle {
                            anchors.fill: parent
                            anchors.leftMargin: 8
                            anchors.rightMargin: 8
                            radius: 4
                            color: parent.active ? app.theme.selection : (navMouse.containsMouse ? app.theme.surface2 : "transparent")
                            Rectangle {
                                visible: parent.parent.active
                                width: 3; height: parent.height - 10; y: 5
                                color: app.theme.accent
                                radius: 1
                            }
                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 12
                                anchors.rightMargin: 8
                                spacing: 10
                                PlainText {
                                    text: modelData.code
                                    color: parent.parent.parent.active ? app.theme.accent : app.theme.faint
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                    font.weight: Font.DemiBold
                                    Layout.preferredWidth: 28
                                }
                                PlainText {
                                    text: modelData.label
                                    color: parent.parent.parent.active ? app.theme.text : app.theme.muted
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 13
                                    font.weight: parent.parent.parent.active ? Font.DemiBold : Font.Normal
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }
                        }
                        MouseArea {
                            id: navMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: {
                                navList.forceActiveFocus()
                                navList.currentIndex = index
                                app.currentPage = modelData.id
                            }
                        }
                    }
                }

                Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.margins: 14
                    spacing: 6
                    RowLayout {
                        spacing: 6
                        Rectangle { width: 6; height: 6; radius: 3; color: app.busy ? app.theme.accent : app.theme.success }
                        PlainText {
                            text: app.busy ? qsTr("BACKGROUND ANALYSIS ACTIVE") : qsTr("READ-ONLY · OFFLINE")
                            color: app.busy ? app.theme.accent : app.theme.muted
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            font.letterSpacing: 0.5
                        }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: app.projectOpen ? qsTr("Project · %1 image(s)").arg(app.projectImagesModel.count) : qsTr("No project open")
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        elide: Text.ElideMiddle
                    }
                    RowLayout {
                        spacing: 6
                        TechButton {
                            small: true
                            text: app.theme.dark ? qsTr("Dark") : qsTr("Light")
                            onClicked: app.themeMode = (app.themeMode === "dark" ? "light" : "dark")
                        }
                        TechButton {
                            small: true
                            text: app.language === "ro" ? "RO" : "EN"
                            onClicked: app.language = (app.language === "ro" ? "en" : "ro")
                        }
                        Item { Layout.fillWidth: true }
                        PlainText {
                            text: "v" + app.appVersion
                            color: app.theme.faint
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                        }
                    }
                }
            }
        }

        // ------------------------------------------------------------------
        // Main column
        // ------------------------------------------------------------------
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Open project tabs (independent project stores, jobs and document ownership)
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: app.projectTabs.length > 0 ? 34 : 0
                visible: app.projectTabs.length > 0
                color: app.theme.bg
                Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 12
                    anchors.rightMargin: 12
                    spacing: 6
                    PlainText {
                        text: qsTr("PROJECT TABS")
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 9
                        font.letterSpacing: 0.9
                        font.weight: Font.DemiBold
                    }
                    // Positioner-owned delegates avoid recreating layout items inside this RowLayout
                    // whenever project tabs are opened, switched or closed.
                    Row {
                        spacing: 6
                        Repeater {
                            model: app.projectTabs
                            delegate: Rectangle {
                                width: Math.min(250, projectTabLabel.implicitWidth + 44)
                                height: 24
                                radius: 3
                                color: modelData.active ? app.theme.surface2 : app.theme.surface
                                border.width: 1
                                border.color: modelData.active ? app.theme.accent : app.theme.border
                                PlainText {
                                    id: projectTabLabel
                                    anchors.left: parent.left; anchors.leftMargin: 8; anchors.right: projectClose.left; anchors.rightMargin: 2
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: (modelData.active ? "● " : "") + (modelData.name || qsTr("project")) + " · " + modelData.imageCount
                                    color: modelData.active ? app.theme.text : app.theme.muted
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                    elide: Text.ElideMiddle
                                }
                                Item {
                                    id: projectClose
                                    anchors.right: parent.right
                                    width: 20; height: parent.height
                                    PlainText {
                                        anchors.centerIn: parent
                                        text: "×"
                                        color: projectCloseMouse.containsMouse ? app.theme.danger : app.theme.faint
                                        font.pixelSize: 13
                                    }
                                    MouseArea {
                                        id: projectCloseMouse
                                        anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                                        onClicked: app.closeProjectTab(modelData.index)
                                    }
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    anchors.rightMargin: 20
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: app.selectProjectTab(modelData.index)
                                }
                            }
                        }
                    }
                    TechButton { small: true; text: qsTr("+ Project"); onClicked: app.newProjectDialog() }
                    TechButton { small: true; text: qsTr("Open project"); onClicked: app.openProjectDialog() }
                    Item { Layout.fillWidth: true }
                    PlainText {
                        Layout.maximumWidth: 420
                        text: app.projectStatusText
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 9
                        elide: Text.ElideRight
                    }
                }
            }

            // Top bar with image tabs
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 52
                color: app.theme.surface
                border.width: 0
                Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 12
                    anchors.rightMargin: 12
                    spacing: 8
                    TechButton {
                        text: qsTr("Open image")
                        primary: true
                        onClicked: app.openImageDialog()
                    }
                    TechButton { small: true; text: qsTr("Back"); enabled: app.canNavigateBack; onClicked: app.navigateBack() }
                    TechButton { small: true; text: qsTr("Forward"); enabled: app.canNavigateForward; onClicked: app.navigateForward() }
                    TechButton { small: true; text: qsTr("Search"); onClicked: { win.globalSearchOpen = true; app.performGlobalSearch(app.globalSearchQuery, app.globalSearchScope, 0) } }
                    Rectangle { width: 1; height: 26; color: app.theme.border }
                    ListView {
                        id: tabList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        orientation: ListView.Horizontal
                        clip: true
                        spacing: 4
                        boundsBehavior: Flickable.StopAtBounds
                        model: app.images
                        visible: count > 0
                        delegate: Rectangle {
                            width: Math.min(230, tabLabel.implicitWidth + 56)
                            height: 34
                            y: (tabList.height - height) / 2
                            radius: 4
                            color: modelData.index === app.activeImageIndex ? app.theme.surface2 : "transparent"
                            border.width: 1
                            border.color: modelData.index === app.activeImageIndex ? app.theme.borderStrong : "transparent"
                            Rectangle {
                                visible: modelData.index === app.activeImageIndex
                                anchors.bottom: parent.bottom; anchors.left: parent.left; anchors.right: parent.right
                                height: 2; color: app.theme.accent
                            }
                            PlainText {
                                id: tabLabel
                                anchors.left: parent.left
                                anchors.leftMargin: 11
                                anchors.right: closeArea.left
                                anchors.rightMargin: 2
                                anchors.verticalCenter: parent.verticalCenter
                                text: modelData.tabLabel
                                color: modelData.index === app.activeImageIndex ? app.theme.text : app.theme.muted
                                font.family: app.theme.uiFont
                                font.pixelSize: 12
                                elide: Text.ElideMiddle
                            }
                            MouseArea {
                                anchors.fill: parent
                                anchors.rightMargin: 24
                                cursorShape: Qt.PointingHandCursor
                                onClicked: app.activeImageIndex = modelData.index
                            }
                            Item {
                                id: closeArea
                                anchors.right: parent.right
                                width: 24; height: parent.height
                                PlainText {
                                    anchors.centerIn: parent
                                    text: "×"
                                    color: closeMouse.containsMouse ? app.theme.danger : app.theme.faint
                                    font.pixelSize: 16
                                }
                                MouseArea {
                                    id: closeMouse
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: app.closeImage(modelData.index)
                                }
                            }
                        }
                    }
                    PlainText {
                        visible: app.imageCount === 0
                        Layout.fillWidth: true
                        text: qsTr("No images open · Open a firmware or binary image to begin")
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 12
                        elide: Text.ElideRight
                    }
                    PlainText {
                        Layout.maximumWidth: 330
                        text: app.statusText
                        color: app.theme.muted
                        font.family: app.theme.monoFont
                        font.pixelSize: 10
                        elide: Text.ElideMiddle
                    }
                }
            }

            // Central + inspector
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0
                Rectangle {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    color: app.theme.bg
                    clip: true
                    Loader {
                        id: pageLoader
                        anchors.fill: parent
                        anchors.margins: 18
                        anchors.bottomMargin: 10
                        source: win.pageSource(app.currentPage)
                        asynchronous: false
                        onLoaded: {
                            if (item && item.forceActiveFocus)
                                item.forceActiveFocus()
                        }
                    }
                }
                Rectangle {
                    Layout.preferredWidth: app.inspectorWidth
                    Layout.minimumWidth: 260
                    Layout.fillHeight: true
                    color: app.theme.surface
                    Rectangle { anchors.left: parent.left; width: 1; height: parent.height; color: app.theme.border }
                    Rectangle {
                        anchors.left: parent.left; anchors.top: parent.top; anchors.bottom: parent.bottom
                        width: 4; color: inspectorDrag.containsMouse || inspectorDrag.pressed ? app.theme.accent : "transparent"
                        z: 20
                        MouseArea {
                            id: inspectorDrag
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.SizeHorCursor
                            property real startGlobalX: 0
                            property int startWidth: 0
                            onPressed: {
                                startGlobalX = mapToItem(win.contentItem, mouse.x, mouse.y).x
                                startWidth = app.inspectorWidth
                            }
                            onPositionChanged: {
                                if (pressed)
                                    app.inspectorWidth = startWidth - Math.round(mapToItem(win.contentItem, mouse.x, mouse.y).x - startGlobalX)
                            }
                        }
                    }
                    InspectorPanel {
                        anchors.fill: parent
                        anchors.leftMargin: 1
                    }
                }
            }

            // Bottom dock
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: win.dockOpen ? app.dockHeight : 28
                Layout.minimumHeight: 28
                color: app.theme.surface
                border.width: 0
                Rectangle { anchors.top: parent.top; width: parent.width; height: 1; color: app.theme.border }
                Rectangle {
                    anchors.top: parent.top; anchors.left: parent.left; anchors.right: parent.right
                    height: 4; color: dockDrag.containsMouse || dockDrag.pressed ? app.theme.accent : "transparent"
                    z: 20
                    MouseArea {
                        id: dockDrag
                        anchors.fill: parent
                        enabled: win.dockOpen
                        hoverEnabled: true
                        cursorShape: Qt.SizeVerCursor
                        property real startGlobalY: 0
                        property int startHeight: 0
                        onPressed: {
                            startGlobalY = mapToItem(win.contentItem, mouse.x, mouse.y).y
                            startHeight = app.dockHeight
                        }
                        onPositionChanged: {
                            if (pressed)
                                app.dockHeight = startHeight - Math.round(mapToItem(win.contentItem, mouse.x, mouse.y).y - startGlobalY)
                        }
                    }
                }
                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0
                    RowLayout {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 28
                        Layout.leftMargin: 12
                        spacing: 4
                        // Keep the Repeater model constant: mutating a JS object-array model on every
                        // job/message/finding notification recreates delegates inside a QtQuick.Layouts
                        // row, which triggered a Qt 6.4 layout-engine use-after-free. Labels/badges bind
                        // inside the stable delegates instead.
                        Repeater {
                            model: 3
                            Rectangle {
                                implicitHeight: 22
                                implicitWidth: dockLabel.implicitWidth + 18
                                radius: 3
                                Accessible.role: Accessible.Button
                                Accessible.name: dockLabel.text
                                Accessible.focusable: true
                                color: win.dockTab === index && win.dockOpen ? app.theme.selection : (dockTabMouse.containsMouse ? app.theme.surface2 : "transparent")
                                PlainText {
                                    id: dockLabel
                                    anchors.centerIn: parent
                                    text: index === 0
                                          ? qsTr("Jobs") + (app.jobs.length > 0 ? (" " + app.jobs.length) : "")
                                          : index === 1
                                            ? qsTr("Messages") + (app.messages.length > 0 ? (" " + app.messages.length) : "")
                                            : qsTr("Findings") + (app.activeDocument ? (" " + app.activeDocument.findingsSummary.total) : "")
                                    color: win.dockTab === index && win.dockOpen ? app.theme.text : app.theme.muted
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 11
                                    font.weight: win.dockTab === index ? Font.DemiBold : Font.Normal
                                }
                                MouseArea {
                                    id: dockTabMouse
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: {
                                        if (win.dockTab === index) win.dockOpen = !win.dockOpen
                                        else { win.dockTab = index; win.dockOpen = true }
                                    }
                                }
                            }
                        }
                        Item { Layout.fillWidth: true }
                        PlainText {
                            text: app.busy ? qsTr("Workers active") : qsTr("Idle")
                            color: app.busy ? app.theme.accent : app.theme.faint
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                        }
                        PlainText {
                            text: win.dockOpen ? "▾" : "▴"
                            color: app.theme.muted
                            font.pixelSize: 13
                            MouseArea {
                                anchors.fill: parent
                                anchors.margins: -6
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.dockOpen = !win.dockOpen
                            }
                        }
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }

                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        visible: win.dockOpen

                        // Jobs
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12; anchors.rightMargin: 12; anchors.topMargin: 4
                            visible: win.dockTab === 0
                            spacing: 4
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6
                                TextField {
                                    Layout.preferredWidth: 220
                                    placeholderText: qsTr("Filter job history by title, tag or message…")
                                    text: app.jobFilterText
                                    font.family: app.theme.monoFont; font.pixelSize: 10
                                    color: app.theme.text; placeholderTextColor: app.theme.faint
                                    background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                                    onTextEdited: app.jobFilterText = text
                                }
                                ComboBox {
                                    Layout.preferredWidth: 150
                                    model: [qsTr("All states"), qsTr("Active"), qsTr("Finished"), qsTr("Done"), qsTr("Failed"), qsTr("Cancelled")]
                                    property var keys: ["all", "active", "finished", "done", "failed", "cancelled"]
                                    currentIndex: Math.max(0, keys.indexOf(app.jobFilterState))
                                    onActivated: app.jobFilterState = keys[index]
                                    font.family: app.theme.uiFont; font.pixelSize: 10
                                }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: qsTr("%1 job record(s) matching filter (completed history bounded to 128)").arg(app.jobs.length)
                                    color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight
                                }
                                TechButton {
                                    small: true; text: qsTr("Clear filter")
                                    enabled: app.jobFilterText.length > 0 || app.jobFilterState !== "all"
                                    onClicked: { app.jobFilterText = ""; app.jobFilterState = "all" }
                                }
                            }
                            ListView {
                                Layout.fillWidth: true; Layout.fillHeight: true
                                clip: true
                                model: app.jobs
                                spacing: 3
                                delegate: RowLayout {
                                width: parent.width
                                height: 24
                                spacing: 8
                                PlainText {
                                    text: modelData.state === "running" ? "●" : modelData.state === "done" ? "✓" : modelData.state === "failed" ? "!" : modelData.state === "cancelled" ? "×" : "…"
                                    color: modelData.state === "running" ? app.theme.accent : modelData.state === "done" ? app.theme.success : modelData.state === "failed" ? app.theme.danger : app.theme.faint
                                    font.pixelSize: 11
                                }
                                PlainText {
                                    text: modelData.title
                                    color: app.theme.text
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 11
                                    elide: Text.ElideRight
                                    Layout.preferredWidth: 220
                                }
                                Rectangle {
                                    Layout.preferredWidth: 150; height: 5; radius: 2
                                    color: app.theme.surface3
                                    Rectangle {
                                        width: parent.width * Math.max(0, Math.min(100, modelData.progress || 0)) / 100
                                        height: parent.height; radius: 2
                                        color: modelData.state === "failed" ? app.theme.danger : modelData.state === "cancelled" ? app.theme.warning : modelData.state === "done" ? app.theme.success : app.theme.secondary
                                    }
                                }
                                PlainText {
                                    text: ("" + Math.round(modelData.progress || 0)) + "%"
                                    color: app.theme.faint
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                    Layout.preferredWidth: 34
                                    horizontalAlignment: Text.AlignRight
                                }
                                PlainText {
                                    text: modelData.message
                                    color: modelData.state === "failed" ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 10
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                                TechButton {
                                    visible: modelData.cancellable === true
                                    small: true
                                    text: qsTr("Cancel")
                                    onClicked: app.cancelJob(modelData.id)
                                }
                            }
                            }
                        }

                        // Messages
                        ListView {
                            anchors.fill: parent
                            anchors.leftMargin: 12; anchors.rightMargin: 12; anchors.topMargin: 4
                            visible: win.dockTab === 1
                            clip: true
                            model: app.messages
                            spacing: 2
                            delegate: RowLayout {
                                width: parent.width
                                height: 21
                                spacing: 8
                                PlainText {
                                    text: modelData.time
                                    color: app.theme.faint
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                    Layout.preferredWidth: 62
                                }
                                PlainText {
                                    text: modelData.level.toUpperCase()
                                    color: modelData.level === "error" ? app.theme.danger : modelData.level === "warning" ? app.theme.warning : modelData.level === "info" ? app.theme.secondary : app.theme.muted
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                    Layout.preferredWidth: 58
                                }
                                PlainText {
                                    text: modelData.text
                                    color: app.theme.text
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 11
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }
                        }

                        // Findings summary
                        RowLayout {
                            anchors.fill: parent
                            anchors.margins: 12
                            visible: win.dockTab === 2
                            spacing: 10
                            PlainText {
                                visible: !app.activeDocument
                                text: qsTr("Open an image to review integrity findings.")
                                color: app.theme.muted
                                font.family: app.theme.uiFont
                                font.pixelSize: 12
                            }
                            Repeater {
                                model: 4
                                Rectangle {
                                    visible: !!app.activeDocument
                                    width: 100; height: 62; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                    property color severityColor: index === 0 ? app.theme.danger : index === 1 ? app.theme.warning : index === 2 ? app.theme.secondary : app.theme.muted
                                    property int severityCount: {
                                        if (!app.activeDocument) return 0
                                        var s = app.activeDocument.findingsSummary
                                        return index === 0 ? (s.high || 0) : index === 1 ? (s.medium || 0) : index === 2 ? (s.low || 0) : (s.info || 0)
                                    }
                                    property string severityLabel: index === 0 ? qsTr("HIGH") : index === 1 ? qsTr("MEDIUM") : index === 2 ? qsTr("LOW") : qsTr("INFO")
                                    ColumnLayout { anchors.centerIn: parent; spacing: 1
                                        PlainText { text: parent.parent.severityCount; color: parent.parent.severityColor; font.family: app.theme.monoFont; font.pixelSize: 19; font.weight: Font.Bold; Layout.alignment: Qt.AlignHCenter }
                                        PlainText { text: parent.parent.severityLabel; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.7; Layout.alignment: Qt.AlignHCenter }
                                    }
                                }
                            }
                            PlainText {
                                visible: !!app.activeDocument
                                Layout.fillWidth: true
                                text: qsTr("Evidence-based offline observations. Signature verification is not performed. Open Security Review for descriptions, evidence and guidance.")
                                color: app.theme.muted
                                font.family: app.theme.uiFont
                                font.pixelSize: 11
                                wrapMode: Text.Wrap
                            }
                            TechButton {
                                visible: !!app.activeDocument
                                text: qsTr("Open Security Review")
                                onClicked: app.currentPage = "security"
                            }
                        }
                    }
                }
            }
        }
    }

    // 1.0 global search and first-run overlays (native QML, no web runtime).
    GlobalSearchOverlay {
        id: globalSearchOverlay
        anchors.fill: parent
        z: 300
        shown: win.globalSearchOpen
        onCloseRequested: win.globalSearchOpen = false
    }
    OnboardingOverlay {
        id: onboardingOverlay
        anchors.fill: parent
        z: 250
        shown: app.onboardingRequired
        onCloseRequested: app.dismissOnboarding()
    }
}
