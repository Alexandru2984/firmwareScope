import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var binInfo: app.researchBinaryInfo || ({})
    property var binRows: app.researchBinaryRows || []
    property var fnInfo: app.researchFunctionCompareInfo || ({})
    property var fnRows: app.researchFunctionRows || []
    property var depInfo: app.researchDependencyInfo || ({})
    property var depRows: app.researchDependencyRows || []
    property var impactInfo: app.researchDependencyImpactInfo || ({})
    property var lineageInfo: app.researchLineageInfo || ({})
    property var lineageRows: app.researchLineageRows || []
    property var timelineRows: app.researchTimelineRows || []
    property var sbomInfo: app.researchSbomDiffInfo || ({})
    property var sbomRows: app.researchSbomDiffRows || []
    property int selectedBinaryRow: -1
    property int selectedFunctionRow: -1
    property int selectedDependencyRow: -1
    property string selectedDependencyNode: ""
    property var depGraph: app.researchDependencyGraph || ({})
    property bool busy: (app.researchInfo || ({})).state === "running"
    property var firmwareChoices: {
        var list = app.researchFirmwares || []
        var out = []
        for (var i = 0; i < list.length; ++i)
            out.push((list[i].label || ("firmware " + i)) + " · " + (list[i].sha256 || "").substring(0, 12) + (list[i].versionLabel ? (" · " + list[i].versionLabel) : ""))
        return out
    }
    function firmwareShaAt(index) {
        var list = app.researchFirmwares || []
        if (index < 0 || index >= list.length)
            return ""
        return list[index].sha256 || ""
    }
    function clip(text, maxLength) {
        var value = (text === undefined || text === null) ? "" : ("" + text)
        return value.length > maxLength ? value.substring(0, maxLength) : value
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("BINARY INTELLIGENCE, LINEAGE & SUPPLY CHAIN")
        title: qsTr("Binary Research")
        subtitle: qsTr("Explainable executable features and similarity, static function correspondence, longitudinal component evolution and declared dependency research. All comparisons are bounded, offline and read-only; similarity scores are evidence indicators, never probabilities or behavioral equivalence.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 7

        RowLayout {
            Layout.fillWidth: true
            spacing: 6
            PlainText {
                Layout.fillWidth: true
                text: (app.researchCorpusDir || "").length > 0 ? qsTr("Research corpus: %1 · schema v%2 · %3 firmware image(s)").arg(app.researchCorpusDir).arg((app.researchInfo || ({})).schemaVersion || 0).arg((app.researchInfo || ({})).firmwareCount || 0) : qsTr("No research corpus open. Create or open a corpus in Research Corpus before corpus-backed binary, lineage or dependency research.")
                color: app.theme.muted
                font.family: app.theme.monoFont
                font.pixelSize: 9
                elide: Text.ElideMiddle
            }
            TechButton { small: true; text: qsTr("Research Corpus"); onClicked: app.currentPage = "research" }
            TechButton { small: true; text: qsTr("Refresh corpus"); enabled: (app.researchCorpusDir || "").length > 0 && !page.busy; onClicked: app.researchRefreshCorpus() }
            TextField {
                id: caseEvidenceField
                Layout.preferredWidth: 150
                placeholderText: qsTr("Case id")
                font.family: app.theme.monoFont
                font.pixelSize: 9
                color: app.theme.text
                placeholderTextColor: app.theme.faint
                background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: caseEvidenceField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
            }
            TechButton {
                small: true
                text: qsTr("Record result in case")
                enabled: (app.researchCorpusDir || "").length > 0 && caseEvidenceField.text.trim().length > 0 && !page.busy
                onClicked: app.researchRecordCurrentResultInCase(caseEvidenceField.text.trim(), qsTr("Research evidence"))
            }
        }

        TabBar {
            id: tabs
            Layout.fillWidth: true
            clip: true
            currentIndex: app.researchBinaryTab || 0
            onCurrentIndexChanged: if (app.researchBinaryTab !== currentIndex) app.researchBinaryTab = currentIndex
            TabButton { text: qsTr("Binary Intelligence"); font.family: app.theme.uiFont; font.pixelSize: 10 }
            TabButton { text: qsTr("Function Compare"); font.family: app.theme.uiFont; font.pixelSize: 10 }
            TabButton { text: qsTr("Component Evolution"); font.family: app.theme.uiFont; font.pixelSize: 10 }
            TabButton { text: qsTr("Dependency Research"); font.family: app.theme.uiFont; font.pixelSize: 10 }
        }

        StackLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: tabs.currentIndex

            // 1. Binary intelligence workspace.
            ColumnLayout {
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TextField {
                        id: targetField
                        Layout.fillWidth: true
                        placeholderText: qsTr("Executable artifact SHA-256 target (indexed corpus metadata)")
                        font.family: app.theme.monoFont
                        font.pixelSize: 10
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: targetField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    TechButton { text: qsTr("Exact matches"); primary: true; enabled: !page.busy && targetField.text.trim().length >= 64; onClicked: app.researchRunBinaryExact(targetField.text.trim()) }
                    TechButton { text: qsTr("Candidate search"); primary: true; enabled: !page.busy && targetField.text.trim().length >= 64; onClicked: app.researchRunBinarySearch(targetField.text.trim()) }
                    TechButton { text: qsTr("Stop"); danger: true; visible: page.busy; onClicked: app.researchCancel() }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.binInfo.summary || "").length > 0 ? page.binInfo.summary : ((page.binInfo.error || "").length > 0 ? qsTr("Error: %1").arg(page.clip(page.binInfo.error, 240)) : qsTr("Exact matching reports full-byte, normalized-content and supported section-content identity groups with per-occurrence provenance. Candidate search reports weighted-Jaccard structural evidence, matching/conflicting features and explicit truncation. No bytes are stored in the corpus and no executable is run."))
                    color: (page.binInfo.error || "").length > 0 ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont
                    font.pixelSize: 10
                    wrapMode: Text.Wrap
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    color: app.theme.surface
                    border.width: 1
                    border.color: app.theme.border
                    radius: 5
                    clip: true
                    ListView {
                        id: binaryList
                        anchors.fill: parent
                        anchors.margins: 4
                        clip: true
                        spacing: 3
                        model: page.binRows
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: binaryList.width
                            height: 52
                            radius: 3
                            color: page.selectedBinaryRow === index ? app.theme.selection : app.theme.bg
                            border.width: 1
                            border.color: app.theme.border
                            MouseArea { anchors.fill: parent; onClicked: page.selectedBinaryRow = index }
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 6
                                spacing: 1
                                PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.kind || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                        }
                    }
                    PlainText {
                        anchors.centerIn: parent
                        width: parent.width - 60
                        visible: page.binRows.length === 0
                        horizontalAlignment: Text.AlignHCenter
                        text: page.binInfo.state === "running" ? qsTr("Background binary research running…") : qsTr("No binary research rows yet. Enter an indexed executable artifact SHA-256 and run exact matches or bounded candidate search.")
                        color: app.theme.muted
                        font.family: app.theme.uiFont
                        font.pixelSize: 10
                        wrapMode: Text.Wrap
                    }
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 128
                    visible: page.selectedBinaryRow >= 0 && page.selectedBinaryRow < page.binRows.length
                    color: app.theme.surface2
                    border.width: 1
                    border.color: app.theme.border
                    radius: 4
                    ScrollView {
                        anchors.fill: parent
                        anchors.margins: 6
                        clip: true
                        PlainText {
                            width: parent.width
                            text: page.selectedBinaryRow >= 0 && page.selectedBinaryRow < page.binRows.length ? (page.binRows[page.selectedBinaryRow].detail || "") : ""
                            color: app.theme.secondary
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }

            // 2. Function comparison workspace.
            ColumnLayout {
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TextField {
                        id: oldPathField
                        Layout.fillWidth: true
                        text: app.researchFunctionCompareOldPath || ""
                        placeholderText: qsTr("Old local executable path")
                        font.family: app.theme.monoFont
                        font.pixelSize: 9
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: oldPathField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    TextField {
                        id: newPathField
                        Layout.fillWidth: true
                        text: app.researchFunctionCompareNewPath || ""
                        placeholderText: qsTr("New local executable path")
                        font.family: app.theme.monoFont
                        font.pixelSize: 9
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: newPathField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    TechButton { text: qsTr("Compare functions"); primary: true; enabled: !page.busy && oldPathField.text.trim().length > 0 && newPathField.text.trim().length > 0; onClicked: app.researchRunFunctionCompare(oldPathField.text.trim(), newPathField.text.trim()) }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.fnInfo.summary || "").length > 0 ? page.fnInfo.summary : ((page.fnInfo.error || "").length > 0 ? qsTr("Error: %1").arg(page.clip(page.fnInfo.error, 240)) : qsTr("Static bounded Capstone/symbol function correspondence for local regular files. Functions are never executed; symbol/analyzer boundaries are evidence, not proof of source identity or semantic equivalence."))
                    color: page.fnInfo.incomparable === true ? app.theme.warning : ((page.fnInfo.error || "").length > 0 ? app.theme.danger : app.theme.muted)
                    font.family: app.theme.uiFont
                    font.pixelSize: 10
                    wrapMode: Text.Wrap
                }
                Rectangle {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    color: app.theme.surface
                    border.width: 1
                    border.color: app.theme.border
                    radius: 5
                    clip: true
                    ListView {
                        id: functionList
                        anchors.fill: parent
                        anchors.margins: 4
                        clip: true
                        spacing: 3
                        model: page.fnRows
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: functionList.width
                            height: 52
                            radius: 3
                            color: page.selectedFunctionRow === index ? app.theme.selection : app.theme.bg
                            border.width: 1
                            border.color: app.theme.border
                            MouseArea { anchors.fill: parent; onClicked: page.selectedFunctionRow = index }
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 6
                                spacing: 1
                                PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.kind || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                        }
                    }
                    PlainText {
                        anchors.centerIn: parent
                        width: parent.width - 60
                        visible: page.fnRows.length === 0
                        horizontalAlignment: Text.AlignHCenter
                        text: (page.fnInfo.state === "running") ? qsTr("Comparing function metadata and bounded disassembly in background…") : (page.fnInfo.incomparable === true ? qsTr("Function-level comparison is incomparable across architecture or executable-format boundaries. Metadata/interface comparison remains available in Binary Intelligence.") : qsTr("No function correspondence rows yet. Provide two local executable paths of the same architecture and format."))
                        color: app.theme.muted
                        font.family: app.theme.uiFont
                        font.pixelSize: 10
                        wrapMode: Text.Wrap
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 124
                    visible: page.selectedFunctionRow >= 0 && page.selectedFunctionRow < page.fnRows.length
                    spacing: 6
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        color: app.theme.surface2
                        border.width: 1
                        border.color: app.theme.border
                        radius: 4
                        ScrollView { anchors.fill: parent; anchors.margins: 5; clip: true; PlainText { width: parent.width; text: page.selectedFunctionRow >= 0 && page.selectedFunctionRow < page.fnRows.length ? (qsTr("Old normalized evidence: ") + (page.fnRows[page.selectedFunctionRow].oldExcerpt || "")) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        color: app.theme.surface2
                        border.width: 1
                        border.color: app.theme.border
                        radius: 4
                        ScrollView { anchors.fill: parent; anchors.margins: 5; clip: true; PlainText { width: parent.width; text: page.selectedFunctionRow >= 0 && page.selectedFunctionRow < page.fnRows.length ? (qsTr("New normalized evidence: ") + (page.fnRows[page.selectedFunctionRow].newExcerpt || "") + "\n\n" + (page.fnRows[page.selectedFunctionRow].limitation || "")) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                    }
                }
            }

            // 3. Component evolution workspace (reuses lineage and SBOM comparison).
            ColumnLayout {
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    PlainText { text: qsTr("OLD REVISION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                    ComboBox { id: evoOldBox; Layout.fillWidth: true; Layout.minimumWidth: 120; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    PlainText { text: qsTr("NEW REVISION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                    ComboBox { id: evoNewBox; Layout.fillWidth: true; Layout.minimumWidth: 120; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TechButton { text: qsTr("Analyze component lineage"); primary: true; enabled: !page.busy && (app.researchCorpusDir || "").length > 0; onClicked: app.researchRunLineage() }
                    TechButton { text: qsTr("Compare observed SBOM metadata"); enabled: !page.busy && page.firmwareShaAt(evoOldBox.currentIndex).length === 64 && page.firmwareShaAt(evoNewBox.currentIndex).length === 64; onClicked: app.researchRunSbomDiff(page.firmwareShaAt(evoOldBox.currentIndex), page.firmwareShaAt(evoNewBox.currentIndex)) }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.lineageInfo.summary || (page.lineageInfo.state === "running" ? qsTr("Building component lineage and timeline…") : qsTr("Lineage traces observed component appearances across indexed firmware revisions; explicit parent metadata is distinguished from shared-content candidates. Timeline basis: %1.").arg((page.lineageInfo.timelineBasis || "not analyzed"))))
                    color: app.theme.muted
                    font.family: app.theme.uiFont
                    font.pixelSize: 10
                    wrapMode: Text.Wrap
                }
                PlainText {
                    Layout.fillWidth: true
                    visible: (page.sbomInfo.summary || "").length > 0
                    text: page.sbomInfo.summary || ""
                    color: app.theme.muted
                    font.family: app.theme.uiFont
                    font.pixelSize: 10
                    wrapMode: Text.Wrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: 6
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        color: app.theme.surface
                        border.width: 1
                        border.color: app.theme.border
                        radius: 5
                        clip: true
                        ListView {
                            id: lineageList
                            anchors.fill: parent
                            anchors.margins: 4
                            clip: true
                            spacing: 2
                            model: page.lineageRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: lineageList.width
                                height: 48
                                radius: 3
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 5
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: (modelData.name || modelData.componentId || "") + " · " + (modelData.state || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (modelData.layer || "") + " · " + (modelData.confidence || "") + " · version " + (modelData.firstObservedVersion || "unknown") + " -> " + (modelData.lastObservedVersion || "unknown"); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (modelData.appearances ? modelData.appearances.length : 0) + qsTr(" appearance(s) · evidence "); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText { anchors.centerIn: parent; width: parent.width - 40; visible: page.lineageRows.length === 0; horizontalAlignment: Text.AlignHCenter; text: qsTr("No component lineage analysis loaded. Index firmware revisions, select a scope and analyze lineage."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        color: app.theme.surface
                        border.width: 1
                        border.color: app.theme.border
                        radius: 5
                        clip: true
                        ListView {
                            id: sbomListPage
                            anchors.fill: parent
                            anchors.margins: 4
                            clip: true
                            spacing: 2
                            model: page.sbomRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: sbomListPage.width
                                height: 44
                                radius: 3
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 5
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: (modelData.title || "") + " · " + (modelData.change || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText { anchors.centerIn: parent; width: parent.width - 40; visible: page.sbomRows.length === 0; horizontalAlignment: Text.AlignHCenter; text: qsTr("No SBOM evolution comparison loaded. Select old/new revisions and compare observed component/package metadata."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }
                }
            }

            // 4. Dependency research workspace.
            ColumnLayout {
                spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    ComboBox { id: depFirmwareBox; Layout.fillWidth: true; Layout.minimumWidth: 160; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    TechButton { text: qsTr("Analyze declared dependencies"); primary: true; enabled: !page.busy && page.firmwareShaAt(depFirmwareBox.currentIndex).length === 64; onClicked: app.researchRunDependencyResearch(page.firmwareShaAt(depFirmwareBox.currentIndex)) }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TextField {
                        id: impactNodeField
                        Layout.fillWidth: true
                        placeholderText: qsTr("Node id for declared reverse impact (artifact:<sha256> or package:<manager>:<name>)")
                        font.family: app.theme.monoFont
                        font.pixelSize: 9
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: impactNodeField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    }
                    SpinBox { id: impactDepthBox; from: 1; to: 6; value: 2; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    TechButton { text: qsTr("Project declared reverse impact"); enabled: !page.busy && page.firmwareShaAt(depFirmwareBox.currentIndex).length === 64 && impactNodeField.text.trim().length > 0; onClicked: app.researchRunDependencyImpact(page.firmwareShaAt(depFirmwareBox.currentIndex), impactNodeField.text.trim(), impactDepthBox.value) }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.depInfo.summary || "").length > 0 ? page.depInfo.summary : ((page.depInfo.error || "").length > 0 ? qsTr("Error: %1").arg(page.clip(page.depInfo.error, 240)) : qsTr("Dependencies are declared metadata resolved only against artifacts/packages indexed in the selected firmware scope. rpath/runpath are preserved as metadata, not runtime loader proof. Declared reverse impact is structural only, not runtime reachability."))
                    color: (page.depInfo.error || "").length > 0 ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont
                    font.pixelSize: 10
                    wrapMode: Text.Wrap
                }
                PlainText {
                    Layout.fillWidth: true
                    visible: (page.impactInfo.summary || page.impactInfo.error || "").length > 0
                    text: (page.impactInfo.summary || ("Error: " + page.clip(page.impactInfo.error || "", 240)))
                    color: (page.impactInfo.error || "").length > 0 ? app.theme.danger : app.theme.secondary
                    font.family: app.theme.monoFont
                    font.pixelSize: 9
                    wrapMode: Text.Wrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: 6
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        Layout.minimumWidth: 280
                        color: app.theme.bg
                        border.width: 1
                        border.color: app.theme.border
                        radius: 5
                        clip: true
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 6
                            spacing: 4
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6
                                PlainText { text: qsTr("BOUNDED DECLARED DEPENDENCY GRAPH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                                PlainText { Layout.fillWidth: true; text: qsTr("%1 / %2 node(s) · %3 / %4 edge(s)%5").arg(page.depGraph.nodeCount || 0).arg(page.depGraph.totalGraphNodes || 0).arg(page.depGraph.edgeCount || 0).arg(page.depGraph.totalGraphEdges || 0).arg(page.depGraph.truncated === true ? qsTr(" · truncated") : ""); color: page.depGraph.truncated === true ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                TechButton { small: true; text: qsTr("Fit graph"); enabled: (page.depGraph.nodeCount || 0) > 0; onClicked: dependencyGraphView.fitView() }
                            }
                            Item {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                DependencyGraphView {
                                    id: dependencyGraphView
                                    anchors.fill: parent
                                    graph: page.depGraph
                                    graphMode: "binary-dependency"
                                    selectedGuid: page.selectedDependencyNode
                                    backgroundColor: app.theme.bg
                                    textColor: app.theme.text
                                    onNodeSelected: function(nodeId) {
                                        page.selectedDependencyNode = nodeId
                                        if ((nodeId.indexOf("artifact:") === 0 || nodeId.indexOf("package:") === 0) && nodeId.indexOf("declared:") !== 0)
                                            impactNodeField.text = nodeId
                                    }
                                }
                                PlainText {
                                    anchors.centerIn: parent
                                    width: parent.width - 60
                                    visible: (page.depGraph.nodeCount || 0) === 0
                                    horizontalAlignment: Text.AlignHCenter
                                    text: page.depInfo.state === "running" ? qsTr("Analyzing declared dependencies in background…") : qsTr("No bounded dependency graph loaded. Select an indexed firmware revision and analyze declared library and package dependencies.")
                                    color: app.theme.muted
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 10
                                    wrapMode: Text.Wrap
                                }
                            }
                            PlainText {
                                Layout.fillWidth: true
                                visible: (page.depGraph.explanation || "").length > 0
                                text: page.depGraph.explanation || ""
                                color: app.theme.faint
                                font.family: app.theme.uiFont
                                font.pixelSize: 8
                                wrapMode: Text.Wrap
                            }
                        }
                    }
                    Rectangle {
                        Layout.preferredWidth: Math.min(380, Math.max(250, page.width * 0.33))
                        Layout.fillHeight: true
                        color: app.theme.surface
                        border.width: 1
                        border.color: app.theme.border
                        radius: 5
                        clip: true
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 4
                            spacing: 4
                            ListView {
                                id: dependencyList
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                clip: true
                                spacing: 3
                                model: page.depRows
                                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                delegate: Rectangle {
                                    width: dependencyList.width
                                    height: 54
                                    radius: 3
                                    color: page.selectedDependencyRow === index ? app.theme.selection : app.theme.bg
                                    border.width: 1
                                    border.color: app.theme.border
                                    MouseArea { anchors.fill: parent; onClicked: { page.selectedDependencyRow = index; if ((modelData.fromNodeId || "").length > 0) impactNodeField.text = modelData.fromNodeId } }
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 5
                                        spacing: 1
                                        PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                        PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                        PlainText { Layout.fillWidth: true; text: modelData.kind || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    }
                                }
                            }
                            PlainText {
                                Layout.fillWidth: true
                                visible: page.depRows.length === 0
                                horizontalAlignment: Text.AlignHCenter
                                text: page.depInfo.state === "running" ? qsTr("Analyzing declared dependencies in background…") : qsTr("No dependency edge rows yet. Declared resolved, ambiguous, missing and unsupported states appear here and in the bounded graph.")
                                color: app.theme.muted
                                font.family: app.theme.uiFont
                                font.pixelSize: 9
                                wrapMode: Text.Wrap
                            }
                            Rectangle {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 92
                                visible: page.selectedDependencyRow >= 0 && page.selectedDependencyRow < page.depRows.length
                                color: app.theme.surface2
                                border.width: 1
                                border.color: app.theme.border
                                radius: 4
                                ScrollView { anchors.fill: parent; anchors.margins: 6; clip: true; PlainText { width: parent.width; text: page.selectedDependencyRow >= 0 && page.selectedDependencyRow < page.depRows.length ? (page.depRows[page.selectedDependencyRow].detail || "") : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap } }
                            }
                        }
                    }
                }
            }
        }
    }
}
