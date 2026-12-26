import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    objectName: "comparePage"
    property var rawSummary: app.rawSummary
    property var structSummary: app.structSummary
    property var detail: app.compareDetail
    property string view: "update" // update | structure | raw

    function updateColor(change) {
        if (change === "lost" || change === "older" || change === "removed") return app.theme.danger
        if (change === "gained" || change === "newer") return app.theme.success
        if (change === "added") return app.theme.secondary
        return app.theme.accent
    }
    function updateGroupTitle(group) {
        if (group === "protections") return qsTr("PROTECTIONS")
        if (group === "microcode") return qsTr("PROCESSOR MICROCODE")
        return qsTr("MODULES")
    }
    function updateHint() {
        if (app.structCompareState === "running") return qsTr("Comparing the two versions…")
        if (app.structCompareState === "failed") return app.structCompareError
        if (app.structCompareState === "done") return app.updateSummary.ok === true ? qsTr("The two versions have the same modules, microcode and protections.") : (app.updateSummary.error || "")
        return qsTr("Select the old version as A and the new one as B, then compare them. The summary lists modules added, removed or changed, module versions, microcode revisions and protections lost or gained.")
    }

    function kindColor(kind) {
        if (kind === "changed") return app.theme.accent
        if (kind === "removed") return app.theme.danger
        if (kind === "inserted") return app.theme.secondary
        if (kind === "equal") return app.theme.faint
        if (kind === "moved") return app.theme.derived
        return app.theme.secondary
    }
    function rawStatKey(i) {
        var keys = [qsTr("EQUAL"), qsTr("CHANGED A/B"), qsTr("ONLY IN A"), qsTr("ONLY IN B"), qsTr("SEGMENTS")]
        return keys[i] || ""
    }
    function rawStatValue(i) {
        if (i === 0) return page.rawSummary.equalBytes || 0
        if (i === 1) return (page.rawSummary.changedBytesA || 0) + " / " + (page.rawSummary.changedBytesB || 0)
        if (i === 2) return page.rawSummary.removedBytes || 0
        if (i === 3) return page.rawSummary.insertedBytes || 0
        if (i === 4) return (page.rawSummary.segmentCount || 0) + (page.rawSummary.truncated ? " (capped)" : "")
        return ""
    }
    function rawStatColor(i) {
        return i === 0 ? app.theme.success : i === 1 ? app.theme.accent : (i === 2 || i === 4) ? app.theme.danger : i === 3 ? app.theme.secondary : app.theme.muted
    }
    function structStatKey(i) {
        var keys = [qsTr("ADDED"), qsTr("REMOVED"), qsTr("CONTENT CHANGED"), qsTr("METADATA CHANGED"),
                    qsTr("MOVED / RELOCATED"), qsTr("UNCHANGED FILES"), qsTr("FVs COMPARED")]
        return keys[i] || ""
    }
    function structStatValue(i) {
        if (i === 0) return page.structSummary.added || 0
        if (i === 1) return page.structSummary.removed || 0
        if (i === 2) return page.structSummary.contentChanged || 0
        if (i === 3) return page.structSummary.metadataChanged || 0
        if (i === 4) return page.structSummary.moved || 0
        if (i === 5) return page.structSummary.unchanged || 0
        if (i === 6) return page.structSummary.volumesCompared || 0
        return 0
    }
    function structStatColor(i) {
        return i === 0 ? app.theme.secondary : i === 1 ? app.theme.danger : i === 2 ? app.theme.accent : i === 3 ? app.theme.warning : i === 4 ? app.theme.derived : i === 5 ? app.theme.success : app.theme.muted
    }
    function detailPaneTitle(i) {
        return (i === 0 ? (page.detail.leftTitle || "A") : (page.detail.rightTitle || "B"))
    }
    function detailPaneHtml(i) {
        if (page.detail.mode !== "raw" && page.detail.mode !== "structural") return ""
        return i === 0 ? (page.detail.leftHtml || "") : (page.detail.rightHtml || "")
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("REVISION DIFF")
        title: qsTr("Binary Compare")
        subtitle: qsTr("Raw byte comparison with bounded lookahead resynchronization and structural UEFI comparison with conservative duplicate-GUID handling.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Image selectors and actions
        Panel {
            Layout.fillWidth: true
            implicitHeight: selectorCol.implicitHeight + 26
            ColumnLayout {
                id: selectorCol
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 8
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    PlainText { text: "A"; color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 12; font.weight: Font.Bold }
                    ComboBox {
                        id: comboA
                        Layout.fillWidth: true
                        model: app.images
                        textRole: "tabLabel"
                        currentIndex: app.compareAIndex
                        displayText: currentIndex >= 0 ? currentText : qsTr("Select image A (old / reference)")
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        onActivated: app.compareAIndex = index
                    }
                    PlainText { text: "B"; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 12; font.weight: Font.Bold }
                    ComboBox {
                        id: comboB
                        Layout.fillWidth: true
                        model: app.images
                        textRole: "tabLabel"
                        currentIndex: app.compareBIndex
                        displayText: currentIndex >= 0 ? currentText : qsTr("Select image B (new / candidate)")
                        font.family: app.theme.uiFont
                        font.pixelSize: 11
                        onActivated: app.compareBIndex = index
                    }
                    TechButton {
                        text: qsTr("Compare versions"); primary: true
                        enabled: app.compareAIndex >= 0 && app.compareBIndex >= 0 && app.structCompareState !== "running"
                        onClicked: { page.view = "update"; app.runStructuralCompare() }
                    }
                    TechButton {
                        text: qsTr("Run raw compare")
                        enabled: app.compareAIndex >= 0 && app.compareBIndex >= 0 && app.rawCompareState !== "running"
                        onClicked: { page.view = "raw"; app.runRawCompare() }
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    PlainText {
                        Layout.fillWidth: true
                        text: app.compareAIndex < 0 || app.compareBIndex < 0 ? qsTr("Open at least two images. Select A and B to enable comparisons; comparing an image with itself yields no differences.") : qsTr("A: %1  ·  B: %2").arg(app.images[app.compareAIndex].sha256).arg(app.images[app.compareBIndex].sha256)
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle
                    }
                    TechButton { small: true; text: qsTr("Export JSON"); enabled: app.structCompareState === "done"; onClicked: app.exportStructuralComparison("json") }
                    TechButton { small: true; text: qsTr("Export CSV"); enabled: app.structCompareState === "done"; onClicked: app.exportStructuralComparison("csv") }
                    TechButton { small: true; text: qsTr("Export HTML"); enabled: app.structCompareState === "done"; onClicked: app.exportStructuralComparison("html") }
                    TechButton { small: true; text: qsTr("Explain difference"); enabled: !!(app.rawSummary.equalBytes !== undefined || app.structSummary.comparable !== undefined); onClicked: app.askAssistant("comparison") }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    visible: page.detail.mode === "structural" || page.detail.mode === "raw"
                    PlainText { text: qsTr("EVIDENCE NAVIGATION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    TechButton { small: true; text: qsTr("Reveal A in tree"); visible: page.detail.mode === "structural"; enabled: !!(page.detail.oldStableKey && page.detail.oldStableKey.length > 0); onClicked: app.navigateComparisonToTree("A") }
                    TechButton { small: true; text: qsTr("Reveal B in tree"); visible: page.detail.mode === "structural"; enabled: !!(page.detail.newStableKey && page.detail.newStableKey.length > 0); onClicked: app.navigateComparisonToTree("B") }
                    TechButton { small: true; text: qsTr("Hex A"); enabled: page.detail.mode === "raw" || !!(page.detail.oldStableKey && page.detail.oldStableKey.length > 0); onClicked: app.navigateComparisonToHex("A") }
                    TechButton { small: true; text: qsTr("Hex B"); enabled: page.detail.mode === "raw" || !!(page.detail.newStableKey && page.detail.newStableKey.length > 0); onClicked: app.navigateComparisonToHex("B") }
                    PlainText { Layout.fillWidth: true; text: page.detail.mode === "structural" ? qsTr("Category: %1 · depth %2").arg(page.detail.category || "content").arg(page.detail.depth || 0) : qsTr("Selected raw segment"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 6
            TechButton { small: true; text: qsTr("What changed"); active: page.view === "update"; onClicked: page.view = "update" }
            TechButton { small: true; text: qsTr("Structural details"); active: page.view === "structure"; onClicked: page.view = "structure" }
            TechButton { small: true; text: qsTr("Raw bytes"); active: page.view === "raw"; onClicked: page.view = "raw" }
            Item { Layout.fillWidth: true }
            TechButton { small: true; visible: page.view === "update"; text: qsTr("Export summary HTML"); enabled: app.updateSummary.ok === true; onClicked: app.exportUpdateSummary("html") }
            TechButton { small: true; visible: page.view === "update"; text: qsTr("Export summary JSON"); enabled: app.updateSummary.ok === true; onClicked: app.exportUpdateSummary("json") }
        }

        // Update summary
        Rectangle {
            visible: page.view === "update"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: 200
            Layout.preferredHeight: 340
            color: app.theme.surface
            border.width: 1
            border.color: (app.updateSummary.protectionsLost || 0) > 0 ? app.theme.danger : app.theme.border
            radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 10; spacing: 6
                PlainText {
                    visible: text.length > 0
                    Layout.fillWidth: true
                    text: app.updateSummary.headline || ""
                    color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 12; font.weight: Font.DemiBold; wrapMode: Text.Wrap
                }
                PlainText {
                    visible: updateList.count === 0
                    Layout.fillWidth: true; Layout.fillHeight: true
                    horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter
                    text: page.updateHint()
                    color: app.structCompareState === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                }
                ListView {
                    id: updateList
                    visible: count > 0
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true; model: app.updateModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    section.property: "group"
                    section.delegate: PlainText {
                        required property string section
                        width: updateList.width; height: 26
                        verticalAlignment: Text.AlignVCenter
                        text: page.updateGroupTitle(section)
                        color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold
                    }
                    delegate: RowLayout {
                        width: updateList.width - 12; height: 24
                        spacing: 8
                        Rectangle { width: 3; height: 14; radius: 1; color: page.updateColor(model.change) }
                        PlainText { Layout.preferredWidth: 92; text: model.changeLabel; color: page.updateColor(model.change); font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                        PlainText { visible: text.length > 0; Layout.preferredWidth: 270; text: model.name; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                        PlainText { Layout.fillWidth: true; text: model.detail; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                        PlainText { visible: text.length > 0 && updateList.width > 1000; Layout.preferredWidth: 250; text: model.guid; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                    }
                }
                PlainText {
                    visible: app.updateSummary.ok === true
                    Layout.fillWidth: true
                    text: (app.updateSummary.limitations || []).join(" ")
                    color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
            }
        }

        // Raw summary strip
        Rectangle {
            visible: page.view === "raw"
            Layout.fillWidth: true
            Layout.preferredHeight: 44
            radius: 5
            color: app.theme.surface
            border.width: 1
            border.color: app.rawCompareState === "failed" ? app.theme.danger : app.theme.border
            RowLayout {
                anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12; spacing: 14
                PlainText { text: qsTr("RAW BYTE DIFF"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                PlainText { visible: app.rawCompareState === "running"; text: qsTr("Comparing bytes in background…"); color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 11 }
                PlainText { visible: app.rawCompareState === "failed"; Layout.fillWidth: true; text: app.rawCompareError; color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                PlainText { visible: app.rawCompareState === "idle"; Layout.fillWidth: true; text: qsTr("Choose A and B and run a raw comparison. Identical regions, changed bytes, insertions and deletions are reported."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                // Constant repeater models keep layout-owned delegates alive while comparison
                // results and tab data update (avoids Qt 6.4 layout-engine stale items).
                Repeater {
                    model: 5
                    RowLayout {
                        id: rawStat
                        visible: page.rawCompareState === "done"
                        spacing: 5
                        PlainText { text: page.rawStatKey(index); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; font.letterSpacing: 0.4 }
                        PlainText { text: "" + page.rawStatValue(index); color: page.rawStatColor(index); font.family: app.theme.monoFont; font.pixelSize: 12; font.weight: Font.DemiBold }
                    }
                }
            }
        }

        // Raw workspace
        RowLayout {
            visible: page.view === "raw"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: 200
            Layout.preferredHeight: 290
            spacing: 8

            Rectangle {
                Layout.preferredWidth: 320
                Layout.fillHeight: true
                color: app.theme.surface
                border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 26; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: qsTr("DIFF SEGMENTS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            PlainText { text: app.rawCompareState === "done" ? qsTr("%1 list / %2 total").arg(app.rawDiffModel.count).arg(page.rawSummary.segmentCount || 0) : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    ListView {
                        id: rawList
                        Layout.fillWidth: true; Layout.fillHeight: true
                        clip: true; model: app.rawDiffModel
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: rawList.width; height: 30
                            property bool selected: page.detail.mode === "raw" && page.detail.index === model.index
                            color: selected ? app.theme.selection : (rawMouse.containsMouse ? app.theme.surface2 : "transparent")
                            MouseArea { id: rawMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectRawDiffRow(model.index) }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; spacing: 6
                                Rectangle { width: 3; height: 16; radius: 1; color: page.kindColor(model.kind) }
                                PlainText { text: model.kindLabel; color: page.kindColor(model.kind); font.family: app.theme.uiFont; font.pixelSize: 10; Layout.preferredWidth: 128; elide: Text.ElideRight }
                                PlainText { text: "A " + model.offsetA + "  B " + model.offsetB; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight; Layout.fillWidth: true }
                            }
                        }
                    }
                    PlainText {
                        visible: app.rawCompareState !== "done" || app.rawDiffModel.count === 0
                        Layout.fillWidth: true; Layout.preferredHeight: 84
                        horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter
                        text: app.rawCompareState === "done" ? qsTr("No diff segments.") : qsTr("Raw difference segments appear here after comparison.")
                        color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: app.theme.surface
                border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 26; color: app.theme.surface2
                        RowLayout { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                            PlainText { text: page.detail.mode === "raw" ? qsTr("SIDE-BY-SIDE HEX CONTEXT · %1").arg(page.detail.kindLabel) : qsTr("SIDE-BY-SIDE HEX CONTEXT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                            PlainText { visible: page.detail.mode === "raw"; text: page.detail.summary || ""; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight; Layout.maximumWidth: 420 }
                        }
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                    }
                    Item {
                        Layout.fillWidth: true; Layout.fillHeight: true
                        PlainText {
                            visible: page.detail.mode !== "raw"
                            anchors.centerIn: parent
                            width: parent.width - 60
                            horizontalAlignment: Text.AlignHCenter
                            text: qsTr("Select a difference segment to load bounded hex excerpts from A and B. Changed bytes are highlighted; surrounding equal bytes provide offset context.")
                            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                        }
                        ScrollView {
                            anchors.fill: parent
                            visible: page.detail.mode === "raw"
                            clip: true
                            contentWidth: panes.implicitWidth + 24
                            ScrollBar.horizontal.policy: ScrollBar.AsNeeded
                            RowLayout {
                                id: panes
                                x: 10; y: 8
                                spacing: 10
                                Repeater {
                                    model: 2
                                    ColumnLayout {
                                        visible: page.detail.mode === "raw"
                                        spacing: 4
                                        PlainText { text: page.detailPaneTitle(index); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; font.weight: Font.DemiBold }
                                        Rectangle {
                                            width: Math.min(590, Math.max(430, excerptText.implicitWidth + 16))
                                            height: excerptText.implicitHeight + 14
                                            color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4
                                            Text {
                                                id: excerptText
                                                x: 8; y: 7
                                                textFormat: Text.RichText
                                                text: page.detailPaneHtml(index)
                                                color: app.theme.text
                                                font.family: app.theme.monoFont
                                                font.pixelSize: 11
                                                wrapMode: Text.NoWrap
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Rectangle {
                        visible: app.rawCompareState === "done" && page.rawSummary.algorithmNote !== undefined
                        Layout.fillWidth: true; Layout.preferredHeight: 24; color: app.theme.surface2
                        PlainText { anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10; verticalAlignment: Text.AlignVCenter; text: page.rawSummary.algorithmNote || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                    }
                }
            }
        }

        // Structural summary and differences
        Panel {
            visible: page.view === "structure"
            Layout.fillWidth: true
            Layout.fillHeight: true
            implicitHeight: structCol.implicitHeight + 26
            ColumnLayout {
                id: structCol
                anchors.fill: parent
                spacing: 8
                RowLayout {
                    Layout.fillWidth: true; spacing: 8
                    PlainText { text: qsTr("STRUCTURAL FIRMWARE DIFF"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { visible: app.structCompareState === "running"; text: qsTr("Parsing and comparing firmware volumes…"); color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    PlainText { visible: app.structCompareState === "failed"; Layout.fillWidth: true; text: app.structCompareError; color: app.theme.danger; font.family: app.theme.uiFont; font.pixelSize: 11; elide: Text.ElideRight }
                    Item { Layout.fillWidth: true; visible: app.structCompareState !== "failed" }
                    PlainText { visible: app.structCompareState === "done"; text: qsTr("Total entries: %1%2").arg(page.structSummary.entriesTotal || 0).arg(page.structSummary.truncated ? qsTr(" (entry cap reached)") : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                }
                RowLayout {
                    visible: app.structCompareState === "done"
                    Layout.fillWidth: true
                    spacing: 7
                    Repeater {
                        model: 7
                        Rectangle {
                            Layout.fillWidth: true; height: 46; radius: 4; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            ColumnLayout { anchors.centerIn: parent; spacing: 0
                                PlainText { text: "" + page.structStatValue(index); color: page.structStatColor(index); font.family: app.theme.monoFont; font.pixelSize: 16; font.weight: Font.DemiBold; Layout.alignment: Qt.AlignHCenter }
                                PlainText { text: page.structStatKey(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.5; Layout.alignment: Qt.AlignHCenter }
                            }
                        }
                    }
                }
                RowLayout {
                    visible: app.structCompareState === "done"
                    Layout.fillWidth: true; spacing: 6
                    PlainText { text: qsTr("Filter:"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    TextField {
                        id: structSearch
                        Layout.preferredWidth: 250
                        placeholderText: qsTr("Search name, GUID, details, offsets…")
                        font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                        onTextChanged: app.structDiffProxy.filterText = text
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: structSearch.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    ComboBox {
                        Layout.preferredWidth: 152
                        model: [qsTr("All changes"), qsTr("Added"), qsTr("Removed"), qsTr("Content changed"), qsTr("Metadata changed"), qsTr("Moved") ]
                        property var kinds: ["", "added", "removed", "content-changed", "metadata-changed", "moved"]
                        onActivated: app.structDiffProxy.filterKind = kinds[index]
                    }
                    PlainText { Layout.fillWidth: true; text: page.structCompareState === "done" ? qsTr("%1 row(s) shown").arg(app.structDiffProxy.count) : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    PlainText { visible: app.structCompareState === "done" && page.structSummary.comparable === false; text: qsTr("No parsed UEFI firmware volumes were available for structural matching — use raw comparison."); color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10 }
                }
                RowLayout {
                    visible: app.structCompareState === "done"
                    Layout.fillWidth: true; spacing: 12
                    PlainText { text: qsTr("EVIDENCE SUMMARY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true
                        text: page.structSummary.evidenceSummary || qsTr("No comparison evidence summary is available.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap; maximumLineCount: 3; elide: Text.ElideRight
                    }
                }
                Rectangle {
                    visible: app.structCompareState === "done"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.minimumHeight: 100
                    Layout.preferredHeight: 200
                    color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                    ColumnLayout {
                        anchors.fill: parent; spacing: 0
                        Rectangle {
                            Layout.fillWidth: true; Layout.preferredHeight: 25; color: app.theme.surface2
                            RowLayout { anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                PlainText { text: qsTr("CHANGE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 96 }
                                PlainText { text: qsTr("NODE / NAME / DETAILS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.fillWidth: true }
                                PlainText { text: qsTr("OFFSETS A → B"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 172 }
                                PlainText { text: qsTr("CONFIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 70 }
                            }
                        }
                        ListView {
                            id: structList
                            Layout.fillWidth: true; Layout.fillHeight: true
                            clip: true; model: app.structDiffProxy
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: structList.width
                                height: 27
                                property bool selected: page.detail.mode === "structural" && page.detail.index === model.index
                                color: selected ? app.theme.selection : (structMouse.containsMouse ? app.theme.surface2 : "transparent")
                                MouseArea { id: structMouse; anchors.fill: parent; hoverEnabled: true; onClicked: app.selectStructDiffRow(model.index) }
                                RowLayout {
                                    anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                    Rectangle { Layout.preferredWidth: 88; height: 17; radius: 2; color: Qt.rgba(page.kindColor(model.kind).r, page.kindColor(model.kind).g, page.kindColor(model.kind).b, 0.16)
                                        PlainText { anchors.centerIn: parent; text: model.kindLabel; color: page.kindColor(model.kind); font.family: app.theme.monoFont; font.pixelSize: 8; font.weight: Font.DemiBold }
                                    }
                                    PlainText { Layout.fillWidth: true; text: model.nodeType + " · " + (model.name.length > 0 ? model.name : "-") + (model.guid.length > 0 ? " [" + model.guid + "]" : ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.preferredWidth: 172; text: model.oldOffset + " → " + model.newOffset; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.preferredWidth: 70; text: model.confidence; color: model.confidence === "uncertain" || model.confidence === "ambiguous" ? app.theme.warning : app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                    }
                    PlainText { visible: app.structDiffProxy.count === 0; anchors.centerIn: parent; text: qsTr("No structural differences match the current filter."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 11 }
                }
                Rectangle {
                    visible: page.detail.mode === "structural" && (page.detail.leftHtml || "").length > 0
                    Layout.fillWidth: true; Layout.preferredHeight: 170
                    color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                    ColumnLayout {
                        anchors.fill: parent; spacing: 0
                        Rectangle {
                            Layout.fillWidth: true; Layout.preferredHeight: 24; color: app.theme.surface2
                            PlainText { anchors.fill: parent; anchors.leftMargin: 10; verticalAlignment: Text.AlignVCenter; text: page.detail.summary || qsTr("SIDE-BY-SIDE HEX CONTEXT"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                        }
                        ScrollView {
                            Layout.fillWidth: true; Layout.fillHeight: true
                            clip: true
                            contentWidth: sidePanes.implicitWidth + 24
                            ScrollBar.horizontal.policy: ScrollBar.AsNeeded
                            RowLayout {
                                id: sidePanes
                                x: 10; y: 8; spacing: 10
                                Repeater {
                                    model: 2
                                    ColumnLayout {
                                        spacing: 3
                                        PlainText { text: page.detailPaneTitle(index); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                        Rectangle {
                                            width: Math.min(480, Math.max(360, sideText.implicitWidth + 14))
                                            height: sideText.implicitHeight + 12
                                            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 3
                                            Text { id: sideText; x: 7; y: 6; textFormat: Text.RichText; text: page.detailPaneHtml(index); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.NoWrap }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                PlainText {
                    visible: app.structCompareState === "done" && page.structSummary.warnings !== undefined && page.structSummary.warnings.length > 0
                    Layout.fillWidth: true
                    text: app.structCompareState === "done" ? (page.structSummary.warnings || []).join("  ·  ") : ""
                    color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                Rectangle {
                    visible: app.structCompareState === "done" && app.semanticSummary.ok === true
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.minimumHeight: 150
                    Layout.preferredHeight: 226
                    color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 8; spacing: 5
                        RowLayout {
                            Layout.fillWidth: true; spacing: 6
                            PlainText { text: qsTr("SEMANTIC FIRMWARE COMPARISON"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                            Item { Layout.fillWidth: true }
                            TechButton { small: true; text: qsTr("Export semantic JSON"); onClicked: app.exportSemanticComparisonDialog("json") }
                            TechButton { small: true; text: qsTr("Export semantic HTML"); onClicked: app.exportSemanticComparisonDialog("html") }
                        }
                        PlainText {
                            Layout.fillWidth: true; text: app.semanticSummary.summary || ""
                            color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap; maximumLineCount: 3; elide: Text.ElideRight
                        }
                        RowLayout {
                            Layout.fillWidth: true; spacing: 6
                            TextField {
                                id: semanticSearch
                                Layout.preferredWidth: 300
                                placeholderText: qsTr("Filter semantic entries by class, layer, name, GUID, detail…")
                                text: app.semanticFilter
                                onTextEdited: app.semanticFilter = text
                                font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint
                                background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: semanticSearch.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("%1 semantic entries · %2 potential functional changes require further investigation; matching metadata/hashes never prove behavioral equivalence.").arg(app.semanticProxy ? app.semanticProxy.count : 0).arg(app.semanticSummary.potentialFunctionalChanges || 0); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight }
                        }
                        ListView {
                            id: semanticList
                            Layout.fillWidth: true; Layout.fillHeight: true
                            clip: true; model: app.semanticProxy
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: semanticList.width; height: 28; radius: 2
                                color: semanticMouse.containsMouse ? app.theme.surface2 : "transparent"
                                border.width: 1
                                border.color: model.changeClass === "potential_functional_change" ? Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.35) : app.theme.border
                                MouseArea { id: semanticMouse; anchors.fill: parent; hoverEnabled: true; onDoubleClicked: app.navigateSemanticEntry(model.index, "A") }
                                RowLayout {
                                    anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 6
                                    PlainText { text: model.changeClass || ""; color: model.changeClass === "potential_functional_change" ? app.theme.warning : model.changeClass === "added" ? app.theme.success : model.changeClass === "removed" ? app.theme.danger : model.changeClass === "recompressed_equivalent" ? app.theme.derived : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 155; elide: Text.ElideRight }
                                    PlainText { text: model.layer || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 115; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (model.name || model.guid || "") + " · " + (model.details || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    TechButton { small: true; text: "A"; enabled: (model.oldStableKey || "").length > 0; onClicked: app.navigateSemanticEntry(model.index, "A") }
                                    TechButton { small: true; text: "B"; enabled: (model.newStableKey || "").length > 0; onClicked: app.navigateSemanticEntry(model.index, "B") }
                                }
                            }
                        }
                    }
                }
                PlainText {
                    visible: app.structCompareState !== "done"
                    Layout.fillWidth: true
                    text: qsTr("Structural comparison pairs firmware volumes/files by GUID/type with deterministic duplicate handling, matches nested/decoded sections, and distinguishes padding-only, compression-only, relocation-metadata and content changes. Content-identical moves are labelled probable, not certain. Unsupported compressed payloads are compared as raw bytes.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap
                }
                Item { visible: app.structCompareState !== "done"; Layout.fillHeight: true }
            }
        }
    }
}
