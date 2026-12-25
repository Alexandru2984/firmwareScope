import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var info: page.doc ? page.doc.ghidraInfo : ({})
    property var detail: page.doc ? page.doc.ghidraFunctionDetail : ({})
    property var compareSummary: app.ghidraCompareSummary
    property var compareDetail: app.ghidraCompareDetail
    property int detailTab: 0
    property string profileName: ""
    property string historySearch: ""

    function detailRowKey(i) {
        var keys = [qsTr("Entry address"), qsTr("RVA (derived)"), qsTr("Mapped file offset"), qsTr("Mapping status"),
                    qsTr("Parameters"), qsTr("Body size"), qsTr("Basic blocks"), qsTr("External / thunk"),
                    qsTr("Labels"), qsTr("Constants")]
        return keys[i] || ""
    }
    function detailRowValue(i) {
        if (i === 0) return page.detail.entry || ""
        if (i === 1) return page.detail.rva || ""
        if (i === 2) return page.detail.fileOffset || ""
        if (i === 3) return (page.detail.offsetMapping || "") + (page.detail.offsetMappingNote ? " · " + page.detail.offsetMappingNote : "")
        if (i === 4) return page.detail.parameters || ""
        if (i === 5) return (page.detail.bodySize !== undefined ? page.detail.bodySize : 0) + " bytes"
        if (i === 6) return "" + (page.detail.blockCount || 0)
        if (i === 7) return (page.detail.external ? qsTr("external") : qsTr("internal")) + (page.detail.thunk ? qsTr(" · thunk") : "")
        if (i === 8) return page.detail.labels || ""
        if (i === 9) return page.detail.constants || ""
        return ""
    }
    function relationKey(i) {
        return i === 0 ? qsTr("CALLERS") : i === 1 ? qsTr("CALLEES") : qsTr("CROSS REFERENCES TO ENTRY")
    }
    function relationValue(i) {
        return i === 0 ? (page.detail.callers || "") : i === 1 ? (page.detail.callees || "") : (page.detail.xrefs || "")
    }
    function relationHint(i) {
        return i === 0 ? qsTr("Functions calling the selected function, with file offsets when the validated section table maps them.")
             : i === 1 ? qsTr("Functions called by the selected function.")
             : qsTr("References reported by Ghidra to the entry address.")
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("OPTIONAL REVERSE-ENGINEERING ADAPTER")
        title: qsTr("Ghidra")
        subtitle: qsTr("Optional headless analysis of explicitly selected executable payloads in isolated application-owned projects. Deterministic parsers and Capstone remain fully usable without Ghidra.")
    }

    ScrollView {
        id: pageScroll
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ColumnLayout {
        width: pageScroll.availableWidth - 4
        spacing: 8

        // Status and actions
        Panel {
            Layout.fillWidth: true
            implicitHeight: actCol.implicitHeight + 26
            ColumnLayout {
                id: actCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    Rectangle {
                        width: 8; height: 8; radius: 4
                        color: app.ghidraInstallation.valid ? app.theme.success : app.theme.warning
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: app.ghidraInstallation.valid
                              ? qsTr("Ghidra installation ready: %1 · Java %2 · %3").arg(app.ghidraInstallation.ghidraVersion || qsTr("version unknown")).arg(app.ghidraInstallation.javaVersion || "?").arg(app.ghidraInstallation.headlessScript || "")
                              : qsTr("Ghidra unavailable: %1").arg(app.ghidraInstallation.error || qsTr("not checked"))
                        color: app.ghidraInstallation.valid ? app.theme.success : app.theme.warning
                        font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight
                    }
                    TechButton { small: true; text: qsTr("Settings…"); onClicked: app.currentPage = "settings" }
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    TechButton {
                        text: page.doc && page.doc.ghidraState === "running" ? qsTr("Ghidra analysis running…") : qsTr("Analyze selected executable with Ghidra")
                        primary: true
                        enabled: !!page.doc && app.ghidraInstallation.valid && page.doc.selectedExecutableIndex >= 0 && page.doc.ghidraState !== "running"
                        onClicked: app.runGhidraOnSelectedExecutable()
                    }
                    TechButton {
                        text: qsTr("Open isolated project in Ghidra GUI")
                        enabled: !!page.doc && page.doc.ghidraInfo.projectDir !== undefined && ("" + (page.doc.ghidraInfo.projectDir || "")).length > 0 && page.doc.ghidraState === "done"
                        onClicked: app.launchGhidraGui()
                    }
                    TechButton {
                        text: qsTr("Compare A/B analyzed modules")
                        enabled: app.compareAIndex >= 0 && app.compareBIndex >= 0 && page.ghidraCompareState !== "running"
                        onClicked: app.compareGhidraAcrossImages()
                    }
                    TechButton { text: qsTr("Copy pseudocode"); enabled: page.doc && page.doc.selectedGhidraFunction >= 0; onClicked: app.copyGhidraPseudocode() }
                    TechButton { text: qsTr("Function bytes"); enabled: page.doc && page.doc.selectedGhidraFunction >= 0 && page.detail.offsetMapping === "mapped"; onClicked: app.navigateGhidraFunctionToHex() }
                    TechButton { text: qsTr("Executable node"); enabled: page.doc && page.doc.ghidraState === "done"; onClicked: app.navigateGhidraToExecutableTree() }
                    TechButton { text: qsTr("Explain selected function"); enabled: page.doc && page.doc.selectedGhidraFunction >= 0; onClicked: app.askAssistant("ghidra") }
                }
                PlainText { Layout.fillWidth: true; text: page.doc ? qsTr("Selected executable: %1").arg(page.doc.selectedExecutableIndex >= 0 ? "yes" : qsTr("none (select in Executables)")) : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
            }
        }

        // Multi-module batch orchestration: selection, profiles, pause/resume/cancel/retry,
        // history search, cache invalidation and project cleanup.
        Panel {
            Layout.fillWidth: true
            implicitHeight: batchCol.implicitHeight + 26
            ColumnLayout {
                id: batchCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText { text: qsTr("MULTI-MODULE GHIDRA BATCH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: app.ghidraBatchInfo.summary || ""; color: (app.ghidraBatchInfo.state === "failed" || app.ghidraBatchInfo.state === "cancelled") ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                    PlainText { text: qsTr("%1 selected / %2 module(s)").arg(app.ghidraBatchInfo.selectionCount || 0).arg(app.ghidraBatchInfo.candidateCount || 0); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9 }
                }
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    // Module selection list
                    Rectangle {
                        Layout.preferredWidth: 330; Layout.preferredHeight: 96
                        color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                        ListView {
                            id: batchList
                            anchors.fill: parent; anchors.margins: 3; clip: true
                            model: app.ghidraBatchModel
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: batchList.width; height: 24
                                color: model.selected ? Qt.rgba(app.theme.accent.r, app.theme.accent.g, app.theme.accent.b, 0.13) : (batchMouse.containsMouse ? app.theme.surface2 : "transparent")
                                radius: 2
                                MouseArea { id: batchMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.setGhidraBatchModuleSelected(model.index, !model.selected) }
                                RowLayout {
                                    anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 5
                                    Rectangle {
                                        width: 13; height: 13; radius: 2; color: model.selected ? app.theme.accent : "transparent"; border.width: 1; border.color: model.selected ? app.theme.accent : app.theme.borderStrong
                                        PlainText { anchors.centerIn: parent; visible: model.selected; text: "✓"; color: app.theme.accentText; font.pixelSize: 9; font.weight: Font.Bold }
                                    }
                                    PlainText { Layout.preferredWidth: 130; text: model.name || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: model.state ? (model.state + (model.cacheHit ? " · cache" : model.state === "done" ? " · " + model.functionCount + " fn" : "")) : (model.format + " " + model.arch); color: model.state === "failed" || model.state === "unsupported" ? app.theme.danger : (model.state === "done" || model.state === "cached" ? app.theme.success : app.theme.faint); font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true; spacing: 5
                        Flow {
                            Layout.fillWidth: true; spacing: 5
                            TechButton { small: true; text: qsTr("Select all"); onClicked: app.selectAllGhidraBatchModules(true) }
                            TechButton { small: true; text: qsTr("Clear selection"); onClicked: app.selectAllGhidraBatchModules(false) }
                            ComboBox {
                                id: profileBox
                                width: 140
                                model: app.ghidraBatchProfiles
                                textRole: "name"
                                onActivated: app.applyGhidraBatchProfile(app.ghidraBatchProfiles[index].name)
                                Component.onCompleted: {
                                    for (var i = 0; i < app.ghidraBatchProfiles.length; ++i)
                                        if (app.ghidraBatchProfiles[i].name === app.ghidraBatchInfo.profileName) currentIndex = i
                                }
                            }
                            TextField {
                                id: profileNameField
                                width: 130
                                placeholderText: qsTr("New profile name")
                                text: page.profileName
                                onTextEdited: page.profileName = text
                                font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint
                                background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: profileNameField.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                            }
                            TechButton { small: true; text: qsTr("Save profile"); onClicked: if (app.saveGhidraBatchProfile(page.profileName)) page.profileName = "" }
                        }
                        Flow {
                            Layout.fillWidth: true; spacing: 5
                            PlainText { text: qsTr("Concurrency"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            TextField { id: concField; width: 44; text: "" + (app.ghidraBatchInfo.maxConcurrency || 2); onEditingFinished: app.setGhidraBatchConcurrency(parseInt(text)); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 3 } }
                            PlainText { text: qsTr("Params"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            TextField { width: 140; text: app.ghidraBatchInfo.analysisParameters || "default"; onEditingFinished: app.setGhidraBatchAnalysisParameters(text); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 3 } }
                            PlainText { text: qsTr("Timeout ms"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            TextField { width: 82; text: "" + (app.ghidraBatchInfo.timeoutMs || 300000); onEditingFinished: app.setGhidraBatchTimeoutMs(parseInt(text)); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 3 } }
                            Rectangle {
                                width: 13; height: 13; radius: 2
                                color: app.ghidraBatchInfo.useCache ? app.theme.accent : "transparent"; border.width: 1; border.color: app.ghidraBatchInfo.useCache ? app.theme.accent : app.theme.borderStrong
                                PlainText { anchors.centerIn: parent; visible: app.ghidraBatchInfo.useCache; text: "✓"; color: app.theme.accentText; font.pixelSize: 9; font.weight: Font.Bold }
                                MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: app.setGhidraBatchUseCache(!app.ghidraBatchInfo.useCache) }
                            }
                            PlainText { text: qsTr("cache"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Flow {
                            Layout.fillWidth: true; spacing: 5
                            TechButton { small: true; primary: true; text: qsTr("Run batch"); enabled: !!page.doc && app.ghidraInstallation.valid && (app.ghidraBatchInfo.selectionCount || 0) > 0 && app.ghidraBatchInfo.state !== "running" && app.ghidraBatchInfo.state !== "paused"; onClicked: app.runGhidraBatchOnSelection() }
                            TechButton { small: true; text: qsTr("Pause"); enabled: app.ghidraBatchInfo.state === "running"; onClicked: app.pauseGhidraBatch() }
                            TechButton { small: true; text: qsTr("Resume"); enabled: app.ghidraBatchInfo.state === "paused"; onClicked: app.resumeGhidraBatch() }
                            TechButton { small: true; text: qsTr("Cancel"); danger: true; enabled: app.ghidraBatchInfo.state === "running" || app.ghidraBatchInfo.state === "paused"; onClicked: app.cancelGhidraBatch() }
                            TechButton { small: true; text: qsTr("Retry failed"); onClicked: app.retryFailedGhidraBatch() }
                            TechButton { small: true; text: qsTr("Invalidate cache (selected)"); onClicked: app.invalidateSelectedGhidraCache() }
                            TechButton { small: true; text: qsTr("Clear all cache"); onClicked: app.clearAllGhidraCache() }
                        }
                    }
                }
                ColumnLayout {
                    Layout.fillWidth: true; spacing: 5
                    Flow {
                        Layout.fillWidth: true; spacing: 6
                        PlainText { text: qsTr("HISTORY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        TextField {
                            width: 220
                            placeholderText: qsTr("Filter batch history…")
                            text: page.historySearch
                            onTextEdited: { page.historySearch = text; app.ghidraBatchHistorySearch = text }
                            font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                        }
                        TechButton { small: true; text: qsTr("Projects (%1)").arg(app.ghidraProjects.length); onClicked: app.refreshGhidraProjects() }
                        TechButton {
                            small: true; danger: true
                            visible: app.ghidraProjects.length > 0
                            text: visible ? qsTr("Remove ") + app.ghidraProjects[0].projectName : ""
                            onClicked: { if (app.ghidraProjects.length > 0) app.removeGhidraProject(app.ghidraProjects[0].projectName) }
                        }
                        TechButton {
                            small: true; danger: true
                            visible: app.ghidraProjects.length > 1
                            text: visible ? qsTr("Remove ") + app.ghidraProjects[1].projectName : ""
                            onClicked: { if (app.ghidraProjects.length > 1) app.removeGhidraProject(app.ghidraProjects[1].projectName) }
                        }
                    }
                    ListView {
                        Layout.fillWidth: true; Layout.preferredHeight: 24; orientation: ListView.Horizontal; clip: true; spacing: 5
                        model: app.ghidraBatchHistoryModel
                        delegate: Rectangle {
                            height: 22; radius: 3; color: app.theme.surface2; border.width: 1; border.color: model.state === "done" ? app.theme.success : app.theme.border
                            width: histLabel.implicitWidth + 16
                            PlainText { id: histLabel; anchors.centerIn: parent; text: model.time + " · " + model.profileName + " · " + model.summary; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8 }
                        }
                    }
                }
            }
        }

        // Main analysis workspace
        RowLayout {
            Layout.fillWidth: true
            Layout.preferredHeight: 430
            Layout.minimumHeight: 320
            spacing: 8

            // Left: functions or state
            Rectangle {
                Layout.minimumWidth: 230
                Layout.preferredWidth: Math.min(350, Math.max(230, page.width * 0.34))
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: qsTr("ANALYZED FUNCTIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            PlainText { text: page.doc && page.doc.ghidraState === "done" ? qsTr("%1 shown").arg(page.doc.ghidraFunctionsProxy.count) : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    TextField {
                        id: fnFilter
                        visible: !!page.doc && page.doc.ghidraState === "done"
                        Layout.fillWidth: true
                        Layout.leftMargin: 8; Layout.rightMargin: 8; Layout.topMargin: 4; Layout.bottomMargin: 2
                        placeholderText: qsTr("Filter functions by name, address, offset…")
                        font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint
                        onTextChanged: if (page.doc && page.doc.ghidraFunctionsProxy) page.doc.ghidraFunctionsProxy.filterText = text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: fnFilter.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ListView {
                        id: fnList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true
                        model: page.doc && page.doc.ghidraState === "done" ? page.doc.ghidraFunctionsProxy : null
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: fnList.width; height: 42
                            property bool selected: page.doc && page.doc.selectedGhidraFunction === model.index
                            color: selected ? app.theme.selection : (fnMouse.containsMouse ? app.theme.surface2 : "transparent")
                            Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                            MouseArea { id: fnMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectGhidraFunctionRow(model.index) }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 6
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: model.name; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: model.entry + " · " + model.fileOffset + " · " + model.instructionCount + " insn"; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                }
                                PlainText { visible: model.hasDecompiled; text: "C"; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.Bold }
                            }
                        }
                    }
                    // Symbols explorer
                    Rectangle {
                        visible: !!page.doc && page.doc.ghidraState === "done"
                        Layout.fillWidth: true; Layout.preferredHeight: 27; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: qsTr("IMPORTED SYMBOLS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            PlainText { text: page.doc ? qsTr("%1 shown").arg(page.doc.ghidraSymbolsProxy.count) : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    TextField {
                        id: symFilter
                        visible: !!page.doc && page.doc.ghidraState === "done"
                        Layout.fillWidth: true
                        Layout.leftMargin: 8; Layout.rightMargin: 8; Layout.topMargin: 4; Layout.bottomMargin: 2
                        placeholderText: qsTr("Filter symbols by name, type, address…")
                        font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint
                        onTextChanged: if (page.doc && page.doc.ghidraSymbolsProxy) page.doc.ghidraSymbolsProxy.filterText = text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: symFilter.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ListView {
                        id: symList
                        visible: !!page.doc && page.doc.ghidraState === "done"
                        Layout.fillWidth: true; Layout.preferredHeight: 138
                        clip: true
                        model: page.doc && page.doc.ghidraState === "done" ? page.doc.ghidraSymbolsProxy : null
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: symList.width; height: 34
                            property bool selected: page.doc && page.doc.selectedGhidraSymbol === model.index
                            color: selected ? app.theme.selection : (symMouse.containsMouse ? app.theme.surface2 : "transparent")
                            Rectangle { visible: parent.selected; width: 2; height: parent.height; color: app.theme.accent }
                            MouseArea { id: symMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectGhidraSymbolRow(model.index) }
                            ColumnLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 8; spacing: 0
                                PlainText { Layout.fillWidth: true; text: model.name; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: model.type + " · " + model.address + " · " + model.fileOffset; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                        }
                    }
                    // Empty / state panel
                    ColumnLayout {
                        visible: !page.doc || page.doc.ghidraState !== "done"
                        Layout.fillWidth: true; Layout.fillHeight: true
                        spacing: 8
                        anchors.leftMargin: 22; anchors.rightMargin: 22
                        Item { Layout.fillHeight: true }
                        PlainText {
                            Layout.alignment: Qt.AlignHCenter
                            text: !page.doc ? qsTr("No image open")
                                  : page.doc.ghidraState === "running" ? qsTr("Ghidra headless analysis in progress…")
                                  : page.doc.ghidraState === "failed" ? qsTr("Ghidra analysis failed")
                                  : page.doc.ghidraState === "unavailable" ? qsTr("Ghidra is not available")
                                  : qsTr("No Ghidra analysis for this image yet")
                            color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold
                        }
                        PlainText {
                            Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                            text: !page.doc ? qsTr("Open an image and select an executable in Executables to begin.")
                                  : page.doc.ghidraState === "running" ? qsTr("The configured analyzer runs in a background worker with a timeout and cancellation. The UI remains responsive; cancel from the Jobs dock if needed.")
                                  : page.doc.ghidraState === "failed" || page.doc.ghidraState === "unavailable" ? (page.doc.ghidraInfo.error || qsTr("See the Inspector or analysis log for details."))
                                  : qsTr("1. Configure a user-installed Ghidra in Settings. 2. Select an executable payload in Executables. 3. Run “Analyze selected executable with Ghidra”. Only that payload is extracted into an isolated application-owned directory and processed by the trusted packaged export script; imported firmware code is never executed by FirmwareScope.")
                            color: page.doc && (page.doc.ghidraState === "failed" || page.doc.ghidraState === "unavailable") ? app.theme.warning : app.theme.muted
                            font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                        }
                        TechButton { Layout.alignment: Qt.AlignHCenter; visible: !!page.doc && app.ghidraInstallation.valid && page.doc.selectedExecutableIndex >= 0 && page.doc.ghidraState !== "running"; text: qsTr("Analyze selected executable"); primary: true; onClicked: app.runGhidraOnSelectedExecutable() }
                        Item { Layout.fillHeight: true }
                    }
                }
            }

            // Right: function detail
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 30; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 8
                            PlainText { Layout.fillWidth: true; text: page.detail.name !== undefined ? page.detail.name + "  ·  " + page.detail.entry : qsTr("GHIDRA RESULTS · IMPORTED STRUCTURED DATA"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; font.letterSpacing: 0.6; font.weight: Font.DemiBold; elide: Text.ElideRight }
                            PlainText { visible: page.detail.fileOffset !== undefined; text: page.detail.fileOffset !== undefined ? qsTr("mapped file offset: ") + page.detail.fileOffset : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    Item {
                        Layout.fillWidth: true; Layout.fillHeight: true
                        ColumnLayout {
                            anchors.centerIn: parent; width: parent.width - 70; spacing: 9; visible: page.detail.name === undefined
                            PlainText { Layout.alignment: Qt.AlignHCenter; text: page.doc && page.doc.ghidraState === "done" ? qsTr("Select a function from the left list") : qsTr("No imported structured results to display"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 17; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: page.doc && page.doc.ghidraState === "done" ? qsTr("Decompiled pseudocode, disassembled instructions, constants, basic blocks, xrefs and call relationships exported by the trusted script are displayed here. Ghidra results are tool-generated interpretations, not deterministic parser facts; virtual-to-file mappings appear only when the validated PE/ELF section table resolves them reliably.") : qsTr("Result fields are imported only from the trusted FirmwareScopeExport.java JSON schema. Unmapped virtual addresses are labelled unmapped rather than guessed."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                        }
                        ColumnLayout {
                            anchors.fill: parent; spacing: 0
                            visible: page.detail.name !== undefined
                            RowLayout {
                                Layout.fillWidth: true; Layout.leftMargin: 8; Layout.rightMargin: 8; Layout.topMargin: 5; spacing: 6
                                // Constant model: rebuilding delegates inside a RowLayout when
                                // page.detail changes corrupted the Qt 6.4 layout engine item map.
                                // The instruction count now updates inside the stable delegate.
                                Repeater {
                                    model: 3
                                    Rectangle {
                                        implicitWidth: tabLabel.implicitWidth + 20; implicitHeight: 25; radius: 3
                                        color: page.detailTab === index ? app.theme.selection : (tabMouse.containsMouse ? app.theme.surface2 : "transparent")
                                        border.width: 1; border.color: page.detailTab === index ? app.theme.accent : "transparent"
                                        PlainText {
                                            id: tabLabel
                                            anchors.centerIn: parent
                                            text: index === 0 ? qsTr("Pseudocode")
                                                  : index === 1 ? qsTr("Instructions (%1)").arg((page.detail.instructionCount || 0))
                                                  : qsTr("Relations · xrefs · metadata")
                                            color: page.detailTab === index ? app.theme.text : app.theme.muted
                                            font.family: app.theme.uiFont; font.pixelSize: 10
                                        }
                                        MouseArea { id: tabMouse; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: page.detailTab = index }
                                    }
                                }
                                Item { Layout.fillWidth: true }
                                PlainText { text: page.detail.signature || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight; Layout.maximumWidth: 300 }
                            }
                            StackLayout {
                                Layout.fillWidth: true; Layout.fillHeight: true
                                currentIndex: page.detailTab
                                // Pseudocode
                                ScrollView {
                                    id: pseudoScroll
                                    clip: true
                                    ScrollBar.horizontal.policy: ScrollBar.AsNeeded
                                    ScrollBar.vertical.policy: ScrollBar.AsNeeded
                                    contentWidth: codeText.implicitWidth + 28
                                    contentHeight: codeText.implicitHeight + 22
                                    background: Rectangle { color: app.theme.bg }
                                    PlainText {
                                        id: codeText
                                        x: 12; y: 10
                                        text: page.detail.decompiled !== undefined && page.detail.decompiled.length > 0 ? page.detail.decompiled : qsTr("No decompiled pseudocode is available for this function. Ghidra may not have completed decompilation, or the export may be truncated. Disassembly and metadata remain available on the other tabs.")
                                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11
                                        wrapMode: Text.NoWrap
                                    }
                                }
                                // Instructions
                                ListView {
                                    id: ghInsnList
                                    clip: true
                                    model: page.doc ? page.doc.ghidraFunctionInstructionsModel : null
                                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                    delegate: Rectangle {
                                        width: ghInsnList.width; height: 23
                                        color: index % 2 === 0 ? "transparent" : Qt.rgba(app.theme.surface2.r, app.theme.surface2.g, app.theme.surface2.b, 0.45)
                                        RowLayout {
                                            anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 10
                                            PlainText { text: model.address; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.preferredWidth: 116 }
                                            PlainText { text: model.bytes; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 158; elide: Text.ElideRight }
                                            PlainText { text: model.mnemonic + " " + model.operands; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.fillWidth: true; elide: Text.ElideRight }
                                            PlainText { text: model.fileOffset; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 112; horizontalAlignment: Text.AlignRight; elide: Text.ElideMiddle }
                                        }
                                    }
                                    PlainText { visible: ghInsnList.count === 0; anchors.centerIn: parent; text: qsTr("No decoded instructions were exported for this function."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 11 }
                                }
                                // Relations
                                ScrollView {
                                    clip: true
                                    contentWidth: availableWidth
                                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                                    ColumnLayout {
                                        width: parent.width - 16
                                        x: 10; y: 10
                                        spacing: 9
                                        GridLayout {
                                            Layout.fillWidth: true; columns: 2; columnSpacing: 12; rowSpacing: 5
                                            // Constant model keeps GridLayout delegates stable while detail data changes
                                            // (dynamic delegate recreation inside QtQuick.Layouts crashed Qt 6.4).
                                            Repeater {
                                                model: 10
                                                PlainText { text: page.detailRowKey(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.6; Layout.preferredWidth: 160; Layout.alignment: Qt.AlignTop }
                                                PlainText { Layout.fillWidth: true; text: page.detailRowValue(index); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                                            }
                                        }
                                        Repeater {
                                            model: 3
                                            ColumnLayout {
                                                Layout.fillWidth: true; spacing: 2
                                                PlainText { text: page.relationKey(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.7; font.weight: Font.DemiBold }
                                                PlainText { Layout.fillWidth: true; text: page.relationValue(index).length > 0 ? page.relationValue(index) : qsTr("None exported."); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.WrapAtWordBoundaryOrAnywhere; textFormat: Text.PlainText }
                                                PlainText { Layout.fillWidth: true; text: page.relationHint(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Rectangle {
                        visible: page.doc && page.doc.ghidraState === "done"
                        Layout.fillWidth: true; Layout.preferredHeight: 42; color: app.theme.surface2
                        PlainText { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; verticalAlignment: Text.AlignVCenter; text: page.info.exportNote || ""; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight }
                    }
                }
            }
        }

        // Ghidra analysis comparison
        Panel {
            Layout.fillWidth: true
            implicitHeight: cmpCol.implicitHeight + 26
            ColumnLayout {
                id: cmpCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 6
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText { text: qsTr("GHIDRA ANALYSIS COMPARISON (USES COMPARE A/B IMAGES)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { visible: app.ghidraCompareState === "failed"; Layout.fillWidth: true; text: app.ghidraCompareError; color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight }
                    Item { Layout.fillWidth: true; visible: app.ghidraCompareState !== "failed" }
                    PlainText { visible: app.ghidraCompareState === "done"; text: qsTr("%1 function entries · symbol %2 · normalized %3 · approximate %4 · ambiguous %5 · only A %6 · only B %7").arg(page.compareSummary.entries || 0).arg(page.compareSummary.symbolMatches || 0).arg(page.compareSummary.normalizedMatches || 0).arg(page.compareSummary.structuralMatches || 0).arg(page.compareSummary.ambiguousMatches || 0).arg(page.compareSummary.onlyOld || 0).arg(page.compareSummary.onlyNew || 0); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight; Layout.maximumWidth: 760 }
                }
                PlainText {
                    visible: app.ghidraCompareState !== "done"
                    Layout.fillWidth: true
                    text: app.ghidraCompareState === "failed" ? app.ghidraCompareError : qsTr("To compare two analyzed modules: select images A and B on the Binary Compare page, run “Analyze selected executable with Ghidra” in each image, then press “Compare A/B analyzed modules”. Symbol matches, normalized instruction-sequence matches, approximate structural pairings and ambiguous matches are distinguished explicitly.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                RowLayout {
                    visible: app.ghidraCompareState === "done"
                    Layout.fillWidth: true; spacing: 8
                    ListView {
                        id: cmpList
                        Layout.fillWidth: true
                        Layout.preferredWidth: Math.min(560, Math.max(240, page.width * 0.45))
                        Layout.minimumWidth: 220
                        Layout.preferredHeight: 116
                        clip: true; model: app.ghidraCompareProxy
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: cmpList.width; height: 26
                            property bool selected: page.compareDetail.index === model.index
                            color: selected ? app.theme.selection : (cmpMouse.containsMouse ? app.theme.surface2 : "transparent")
                            MouseArea { id: cmpMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectGhidraCompareRow(model.index) }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 6
                                PlainText { text: model.kindLabel; color: model.kind === "symbol" ? app.theme.success : model.kind === "normalized-sequence" ? app.theme.secondary : model.kind === "ambiguous" ? app.theme.danger : model.kind === "structural-approx" ? app.theme.accent : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 112; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: (model.oldName.length > 0 ? model.oldName : "-") + "  →  " + (model.newName.length > 0 ? model.newName : "-"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                PlainText { visible: model.pseudocodeChanged || model.instructionsChanged; text: (model.pseudocodeChanged ? "CΔ" : "") + (model.instructionsChanged ? " IΔ" : ""); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 40 }
                            }
                        }
                    }
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 116; color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 3
                            PlainText { Layout.fillWidth: true; text: page.compareDetail.title !== undefined ? page.compareDetail.kindLabel + " · " + (page.compareDetail.oldName || "-") + " → " + (page.compareDetail.newName || "-") + " · confidence " + (page.compareDetail.confidence || "-") : qsTr("Select a comparison row"); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                            PlainText { Layout.fillWidth: true; text: page.compareDetail.details || qsTr("Pseudo-code changes are displayed below side by side for the selected matched pair."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap; maximumLineCount: 2; elide: Text.ElideRight }
                            RowLayout {
                                Layout.fillWidth: true; Layout.fillHeight: true; spacing: 6
                                TextArea {
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    readOnly: true; text: page.compareDetail.oldPseudocode !== undefined && page.compareDetail.oldPseudocode.length > 0 ? page.compareDetail.oldPseudocode : qsTr("(no pseudocode for A)")
                                    color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: TextEdit.NoWrap
                                    background: Rectangle { color: app.theme.surface2; radius: 3 }
                                }
                                TextArea {
                                    Layout.fillWidth: true; Layout.fillHeight: true
                                    readOnly: true; text: page.compareDetail.newPseudocode !== undefined && page.compareDetail.newPseudocode.length > 0 ? page.compareDetail.newPseudocode : qsTr("(no pseudocode for B)")
                                    color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: TextEdit.NoWrap
                                    background: Rectangle { color: app.theme.surface2; radius: 3 }
                                }
                            }
                        }
                    }
                }
                PlainText {
                    visible: app.ghidraCompareState === "done"
                    Layout.fillWidth: true
                    text: qsTr("Matching uses unique non-generated symbol identity first, then normalized instruction-sequence fingerprints, then bounded approximate structural similarity (mnemonic histogram, size, call relationships, constants). Approximate and ambiguous pairings are heuristic and never claimed as semantic equivalence.")
                    color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
            }
        }
        }
    }
}
