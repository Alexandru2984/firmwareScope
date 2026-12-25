import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var info: app.researchInfo || ({})
    property var qmeta: app.researchQueryMeta || ({})
    property var simInfo: app.researchSimilarityInfo || ({})
    property var linInfo: app.researchLineageInfo || ({})
    property var fsInfo: app.researchFsDiffInfo || ({})
    property var sbomInfo: app.researchSbomDiffInfo || ({})
    property var provInfo: app.researchProvenanceInfo || ({})
    property var graphInfo: app.researchGraphInfo || ({})
    property var dossierInfo: app.researchDossierInfo || ({})
    property int selectedQueryRow: -1
    property int selectedSimRow: -1
    property int selectedGraphRow: -1
    property string graphHighlight: ""
    property bool includeLineage: true
    property bool includeSimilarity: false
    property bool includeSbomDiff: true
    property bool includeGraph: false
    property var queryModeKeys: ["artifacts", "components", "symbols", "strings", "firmwares"]
    property var queryModeLabels: [qsTr("Artifacts"), qsTr("Components"), qsTr("Symbols"), qsTr("Strings"), qsTr("Firmware records")]
    property var classificationKeys: ["confirmed", "probable", "heuristic", "unresolved", "contradictory"]
    property var firmwareChoices: {
        var list = app.researchFirmwares || []
        var out = [qsTr("All firmware")]
        for (var i = 0; i < list.length; ++i)
            out.push((list[i].label || list[i].sha256.substring(0, 12)) + " · " + list[i].sha256.substring(0, 12))
        return out
    }

    function clip(text, maxLength) {
        var value = (text === undefined || text === null) ? "" : ("" + text)
        return value.length > maxLength ? value.substring(0, maxLength) : value
    }

    function firmwareShaAt(index) {
        var list = app.researchFirmwares || []
        if (index <= 0 || index - 1 >= list.length)
            return ""
        return list[index - 1].sha256 || ""
    }

    PageHeader {
        id: header
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        eyebrow: qsTr("PERSISTENT MULTI-FIRMWARE RESEARCH")
        title: qsTr("Research Corpus")
        subtitle: qsTr("Index multiple authorized firmware images into a content-addressed local corpus (SQLite metadata only), search artifacts/components/symbols, compare executables and functions, trace component lineage and filesystem/SBOM evolution, match authorized source references, browse a provenance-labelled knowledge graph and export reproducible metadata-only dossiers.")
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
            Layout.minimumWidth: 0
            implicitHeight: corpusTop.implicitHeight + 26
            ColumnLayout {
                id: corpusTop
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                spacing: 7
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    PlainText {
                        text: qsTr("CORPUS")
                        color: app.theme.faint
                        font.family: app.theme.uiFont
                        font.pixelSize: 10
                        font.letterSpacing: 1.0
                        font.weight: Font.DemiBold
                    }
                    TextField {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 120
                        text: app.researchCorpusDir || ""
                        readOnly: true
                        clip: true
                        placeholderText: qsTr("No research corpus open — create or open a local corpus directory")
                        font.family: app.theme.monoFont
                        font.pixelSize: 10
                        color: app.theme.text
                        placeholderTextColor: app.theme.faint
                        background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 }
                    }
                }
                Flow {
                    Layout.fillWidth: true
                    spacing: 6
                    TechButton { text: qsTr("Create corpus…"); primary: true; enabled: page.info.state !== "running"; onClicked: app.researchCreateCorpusDialog() }
                    TechButton { text: qsTr("Open corpus…"); enabled: page.info.state !== "running"; onClicked: app.researchOpenCorpusDialog() }
                    TechButton { text: qsTr("Refresh"); small: true; enabled: (app.researchCorpusDir || "").length > 0 && page.info.state !== "running"; onClicked: app.researchRefreshCorpus() }
                    TechButton { text: qsTr("Cancel"); danger: true; visible: page.info.state === "running"; onClicked: app.researchCancel() }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TextField { id: mfField; Layout.preferredWidth: 130; Layout.minimumWidth: 90; placeholderText: qsTr("Manufacturer"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: mfField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                    TextField { id: famField; Layout.preferredWidth: 120; Layout.minimumWidth: 80; placeholderText: qsTr("Device family"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: famField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                    TextField { id: modelField; Layout.preferredWidth: 120; Layout.minimumWidth: 80; placeholderText: qsTr("Device model"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: modelField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                    TextField { id: verField; Layout.preferredWidth: 100; Layout.minimumWidth: 70; placeholderText: qsTr("Version label"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: verField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                    TextField { id: dateField; Layout.preferredWidth: 110; Layout.minimumWidth: 80; placeholderText: qsTr("Release date"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: dateField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    TextField { id: provField; Layout.fillWidth: true; Layout.minimumWidth: 140; placeholderText: qsTr("Source provenance (explicit, never guessed from filename)"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: provField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                    TechButton { text: qsTr("Add firmware…"); primary: true; enabled: (app.researchCorpusDir || "").length > 0 && page.info.state !== "running"; onClicked: app.researchAddFirmwareDialog(mfField.text, famField.text, modelField.text, verField.text, dateField.text, provField.text) }
                }
                RowLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 12
                    PlainText {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        text: (page.info.message || "").length > 0 ? page.info.message : (page.info.state === "running" ? qsTr("Background research operation in progress…") : qsTr("Create or open a local corpus directory, then add authorized firmware files. Bytes are never copied into SQLite; indexing is bounded and content-addressed."))
                        color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                        font.family: app.theme.uiFont
                        font.pixelSize: 10
                        wrapMode: Text.Wrap
                    }
                    PlainText { visible: (page.info.error || "").length > 0; text: qsTr("Error: %1").arg(page.clip(page.info.error || "", 160)); color: app.theme.danger; font.family: app.theme.monoFont; font.pixelSize: 9 }
                }
                Flow {
                    Layout.fillWidth: true
                    spacing: 6
                    Repeater {
                        model: [
                            { label: qsTr("Firmware"), value: page.info.firmwareCount || 0 },
                            { label: qsTr("Unique artifacts"), value: page.info.uniqueArtifactCount || 0 },
                            { label: qsTr("Shared artifacts"), value: page.info.sharedArtifactCount || 0 },
                            { label: qsTr("Components"), value: page.info.componentCount || 0 },
                            { label: qsTr("Packages"), value: page.info.packageCount || 0 },
                            { label: qsTr("Symbols"), value: page.info.symbolCount || 0 },
                            { label: qsTr("Schema"), value: page.info.schemaVersion || 0 }
                        ]
                        Rectangle {
                            height: 22
                            radius: 3
                            color: app.theme.surface2
                            border.width: 1
                            border.color: app.theme.border
                            implicitWidth: chipText.implicitWidth + 16
                            PlainText { id: chipText; anchors.centerIn: parent; text: modelData.label + ": " + modelData.value; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumWidth: 0
            spacing: 8

            Rectangle {
                Layout.preferredWidth: Math.min(300, Math.max(225, page.width * 0.28))
                Layout.fillHeight: true
                color: app.theme.surface
                border.width: 1
                border.color: app.theme.border
                radius: 6
                clip: true
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 6
                    PlainText { text: qsTr("CORPUS FIRMWARE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    ListView {
                        id: firmwareList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 3
                        model: app.researchFirmwares
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: firmwareList.width
                            height: 86
                            radius: 4
                            color: app.theme.bg
                            border.width: 1
                            border.color: app.theme.border
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 7
                                spacing: 2
                                PlainText { Layout.fillWidth: true; text: modelData.title || modelData.label || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                RowLayout {
                                    spacing: 5
                                    TechButton { small: true; text: qsTr("Open"); onClicked: app.researchOpenFirmware(modelData.sha256) }
                                    TechButton { small: true; text: qsTr("Verify"); onClicked: app.researchVerifyFirmware(modelData.sha256) }
                                    TechButton { small: true; danger: true; text: qsTr("Remove entry"); onClicked: app.researchRemoveFirmware(modelData.sha256) }
                                }
                            }
                        }
                    }
                    PlainText { visible: (app.researchFirmwares || []).length === 0; Layout.fillWidth: true; text: qsTr("No firmware indexed yet. Add an authorized local firmware image; metadata and hashes are indexed without copying bytes into the database."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.minimumWidth: 0
                spacing: 6
                TabBar {
                    id: researchTabs
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    clip: true
                    TabButton { text: qsTr("Search"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Similarity"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Lineage"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Files & SBOM"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Provenance"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Graph"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                    TabButton { text: qsTr("Dossier"); implicitWidth: Math.ceil(contentItem.implicitWidth) + 16; font.family: app.theme.uiFont; font.pixelSize: 9; leftPadding: 4; rightPadding: 4 }
                }
                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.minimumWidth: 0
                    currentIndex: researchTabs.currentIndex

                    // Search / query workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            spacing: 6
                            ComboBox { id: queryModeBox; Layout.preferredWidth: 140; Layout.minimumWidth: 90; model: page.queryModeLabels; font.family: app.theme.uiFont; font.pixelSize: 11 }
                            TextField { id: queryTextField; Layout.fillWidth: true; Layout.minimumWidth: 120; placeholderText: qsTr("Search indexed metadata, paths, components, symbols, strings…"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: queryTextField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                            TechButton { text: qsTr("Search"); primary: true; enabled: page.info.state !== "running"; onClicked: app.researchRunQuery(page.queryModeKeys[queryModeBox.currentIndex], queryTextField.text, queryTypeField.text, page.firmwareShaAt(queryFirmwareBox.currentIndex), unresolvedBox.checked) }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            spacing: 6
                            TextField { id: queryTypeField; Layout.preferredWidth: 120; Layout.minimumWidth: 80; placeholderText: qsTr("Artifact type"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: queryTypeField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } }
                            ComboBox { id: queryFirmwareBox; Layout.fillWidth: true; Layout.minimumWidth: 130; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                            CheckBox { id: unresolvedBox; text: qsTr("Unresolved only"); font.family: app.theme.uiFont; font.pixelSize: 10 }
                        }
                        PlainText {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            text: (page.qmeta.total || 0) > 0 ? qsTr("Query mode %1 · %2 total · showing %3 row(s)%4").arg(page.qmeta.mode || "").arg(page.qmeta.total || 0).arg(page.qmeta.rowCount || 0).arg(page.qmeta.hasMore ? qsTr(" · additional rows not loaded") : "") : qsTr("Run a bounded query over indexed firmware, artifacts, components, symbols and strings.")
                            color: app.theme.muted
                            font.family: app.theme.monoFont
                            font.pixelSize: 9
                            wrapMode: Text.Wrap
                        }
                        ListView {
                            id: queryList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            spacing: 3
                            model: app.researchQueryRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: queryList.width
                                height: 54
                                radius: 3
                                color: page.selectedQueryRow === index ? app.theme.selection : app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                MouseArea { anchors.fill: parent; onClicked: page.selectedQueryRow = index }
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: (modelData.kind || "") + " · " + (modelData.title || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        RowLayout {
                            spacing: 8
                            visible: page.selectedQueryRow >= 0 && page.selectedQueryRow < (app.researchQueryRows || []).length
                            PlainText {
                                Layout.fillWidth: true
                                text: page.selectedQueryRow >= 0 && page.selectedQueryRow < (app.researchQueryRows || []).length ? ((app.researchQueryRows[page.selectedQueryRow].kind || "") + " · " + (app.researchQueryRows[page.selectedQueryRow].sha256 || app.researchQueryRows[page.selectedQueryRow].componentId || app.researchQueryRows[page.selectedQueryRow].symbol || "")) : ""
                                color: app.theme.muted
                                font.family: app.theme.monoFont
                                font.pixelSize: 9
                                elide: Text.ElideRight
                            }
                            TechButton { small: true; text: qsTr("Use as similarity target"); enabled: page.selectedQueryRow >= 0 && (app.researchQueryRows[page.selectedQueryRow].kind || "") === "artifact"; onClicked: { simTargetField.text = app.researchQueryRows[page.selectedQueryRow].sha256 || ""; researchTabs.currentIndex = 1 } }
                            TechButton { small: true; text: qsTr("Open firmware"); enabled: page.selectedQueryRow >= 0 && (app.researchQueryRows[page.selectedQueryRow].firmwareSha || "").length > 0; onClicked: app.researchOpenFirmware(app.researchQueryRows[page.selectedQueryRow].firmwareSha) }
                        }
                    }

                    // Executable similarity workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            TextField { id: simTargetField; Layout.fillWidth: true; placeholderText: qsTr("Target executable artifact SHA-256 (select an executable artifact in Search)"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TechButton { text: qsTr("Find for target"); primary: true; enabled: page.info.state !== "running" && simTargetField.text.length >= 64; onClicked: app.researchRunSimilarity(false, simTargetField.text) }
                            TechButton { text: qsTr("Find all pairs"); enabled: page.info.state !== "running"; onClicked: app.researchRunSimilarity(true, "") }
                        }
                        PlainText {
                            Layout.fillWidth: true
                            text: (page.simInfo.summary || "").length > 0 ? page.simInfo.summary : qsTr("Cross-firmware executable similarity compares content hashes, normalized content, sections, imports/exports, symbols and build metadata with bounded candidate selection. Identical bytes or shared symbols never prove behavioral equivalence or source identity.")
                            color: app.theme.muted
                            font.family: app.theme.uiFont
                            font.pixelSize: 10
                            wrapMode: Text.Wrap
                        }
                        ListView {
                            id: similarityList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            spacing: 3
                            model: app.researchSimilarityRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: similarityList.width
                                height: 58
                                radius: 3
                                color: page.selectedSimRow === index ? app.theme.selection : app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                MouseArea { anchors.fill: parent; onClicked: page.selectedSimRow = index }
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText {
                            visible: (page.simInfo.limitation || "").length > 0
                            Layout.fillWidth: true
                            text: page.simInfo.limitation || ""
                            color: app.theme.faint
                            font.family: app.theme.uiFont
                            font.pixelSize: 9
                            wrapMode: Text.Wrap
                        }
                        RowLayout {
                            spacing: 8
                            visible: page.selectedSimRow >= 0 && page.selectedSimRow < (app.researchSimilarityRows || []).length
                            TechButton { small: true; text: qsTr("Open old firmware"); onClicked: app.researchOpenFirmware(app.researchSimilarityRows[page.selectedSimRow].oldFirmwareSha) }
                            TechButton { small: true; text: qsTr("Open new firmware"); onClicked: app.researchOpenFirmware(app.researchSimilarityRows[page.selectedSimRow].newFirmwareSha) }
                            PlainText { Layout.fillWidth: true; text: (page.selectedSimRow >= 0 && page.selectedSimRow < (app.researchSimilarityRows || []).length) ? (app.researchSimilarityRows[page.selectedSimRow].limitation || "") : ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight }
                        }
                    }

                    // Component lineage and timeline workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            TechButton { text: qsTr("Analyze component lineage"); primary: true; enabled: page.info.state !== "running" && (app.researchCorpusDir || "").length > 0; onClicked: app.researchRunLineage() }
                            PlainText { Layout.fillWidth: true; text: (page.linInfo.summary || "").length > 0 ? page.linInfo.summary : qsTr("Track component appearance, content preservation/change, renaming/moving, explicit parent metadata and heuristic shared-content candidates. Version numbers never imply direct firmware descent."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        }
                        PlainText { visible: (page.linInfo.limitation || "").length > 0; Layout.fillWidth: true; text: page.linInfo.limitation || ""; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            spacing: 6
                            Rectangle {
                                Layout.preferredWidth: 270
                                Layout.fillHeight: true
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                radius: 4
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 7
                                    spacing: 4
                                    PlainText { text: qsTr("REVISION TIMELINE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                    ListView {
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        clip: true
                                        spacing: 3
                                        model: app.researchTimelineRows
                                        delegate: Rectangle {
                                            width: ListView.view.width
                                            height: 52
                                            radius: 3
                                            color: app.theme.surface
                                            border.width: 1
                                            border.color: app.theme.border
                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 5
                                                spacing: 1
                                                PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 10; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                                TechButton { small: true; text: qsTr("Open"); onClicked: app.researchOpenFirmware(modelData.firmwareSha) }
                                            }
                                        }
                                    }
                                }
                            }
                            ListView {
                                id: lineageList
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                clip: true
                                spacing: 3
                                model: app.researchLineageRows
                                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                                delegate: Rectangle {
                                    width: lineageList.width
                                    height: 58
                                    radius: 3
                                    color: app.theme.bg
                                    border.width: 1
                                    border.color: app.theme.border
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 6
                                        spacing: 1
                                        PlainText { Layout.fillWidth: true; text: (modelData.title || "") + " · " + (modelData.state || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                        PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                        PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                    }
                                }
                            }
                        }
                    }

                    // Filesystem evolution and SBOM comparison workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            PlainText { text: qsTr("Old firmware"); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 10 }
                            ComboBox { id: fsOldBox; Layout.preferredWidth: 190; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                            PlainText { text: qsTr("New firmware"); color: app.theme.secondary; font.family: app.theme.uiFont; font.pixelSize: 10 }
                            ComboBox { id: fsNewBox; Layout.preferredWidth: 190; model: page.firmwareChoices; font.family: app.theme.uiFont; font.pixelSize: 10 }
                            TechButton { text: qsTr("Compare filesystems"); primary: true; enabled: page.info.state !== "running" && page.firmwareShaAt(fsOldBox.currentIndex).length > 0 && page.firmwareShaAt(fsNewBox.currentIndex).length > 0; onClicked: app.researchRunFilesystemDiff(page.firmwareShaAt(fsOldBox.currentIndex), page.firmwareShaAt(fsNewBox.currentIndex)) }
                            TechButton { text: qsTr("Compare SBOM evolution"); enabled: page.info.state !== "running" && page.firmwareShaAt(fsOldBox.currentIndex).length > 0 && page.firmwareShaAt(fsNewBox.currentIndex).length > 0; onClicked: app.researchRunSbomDiff(page.firmwareShaAt(fsOldBox.currentIndex), page.firmwareShaAt(fsNewBox.currentIndex)) }
                        }
                        PlainText {
                            Layout.fillWidth: true
                            text: (page.fsInfo.summary || "").length > 0 ? page.fsInfo.summary : ((page.sbomInfo.summary || "").length > 0 ? page.sbomInfo.summary : qsTr("Compare parsed embedded filesystem trees (path/content/rename/move/permissions/ownership/links/executable metadata/packages) and observed component/package SBOM metadata across indexed revisions. Comparisons are observational; no script or executable is run."))
                            color: app.theme.muted
                            font.family: app.theme.uiFont
                            font.pixelSize: 10
                            wrapMode: Text.Wrap
                        }
                        ListView {
                            id: fsList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            spacing: 3
                            model: app.researchFsDiffRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: fsList.width
                                height: 58
                                radius: 3
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText { visible: (page.fsInfo.limitation || "").length > 0; Layout.fillWidth: true; text: page.fsInfo.limitation || ""; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ListView {
                            id: sbomList
                            Layout.fillWidth: true
                            Layout.preferredHeight: 150
                            clip: true
                            spacing: 3
                            model: app.researchSbomDiffRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: sbomList.width
                                height: 50
                                radius: 3
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 5
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText { visible: (page.sbomInfo.limitation || "").length > 0; Layout.fillWidth: true; text: page.sbomInfo.limitation || ""; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }

                    // Source-to-binary provenance workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            TechButton { text: qsTr("Match authorized source references…"); primary: true; enabled: page.info.state !== "running" && (app.researchCorpusDir || "").length > 0; onClicked: app.researchRunProvenanceDialog() }
                            PlainText { Layout.fillWidth: true; text: (page.provInfo.summary || "").length > 0 ? page.provInfo.summary : qsTr("Match locally authorized source reference metadata (hashes, exported symbols, version/copyright/license strings, build/compiler metadata) against indexed artifacts. Shared strings alone never attribute source; conflicts are preserved and insufficient evidence is explicit."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        }
                        PlainText { visible: (page.provInfo.limitation || "").length > 0; Layout.fillWidth: true; text: page.provInfo.limitation || ""; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ListView {
                            id: provenanceList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            spacing: 3
                            model: app.researchProvenanceRows
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: provenanceList.width
                                height: 58
                                radius: 3
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 1
                                    PlainText { Layout.fillWidth: true; text: modelData.title || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.detail || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                    }

                    // Research knowledge graph workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            TextField { id: graphFocusField; Layout.preferredWidth: 190; placeholderText: qsTr("Focus node id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TextField { id: graphTypeField; Layout.preferredWidth: 110; placeholderText: qsTr("Node type"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TextField { id: graphTextField; Layout.fillWidth: true; placeholderText: qsTr("Filter text (label, id, GUID, provenance…)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TextField { id: graphEdgeField; Layout.preferredWidth: 110; placeholderText: qsTr("Edge type"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            CheckBox { id: graphAuthBox; text: qsTr("Authoritative only"); font.family: app.theme.uiFont; font.pixelSize: 9 }
                            TechButton { text: qsTr("Load graph"); primary: true; enabled: page.info.state !== "running" && (app.researchCorpusDir || "").length > 0; onClicked: app.researchLoadGraph(graphFocusField.text, 1, graphTypeField.text, graphTextField.text, graphEdgeField.text, graphAuthBox.checked, 180) }
                            TechButton { text: qsTr("Expand selected"); small: true; enabled: (app.researchGraphSelected || "").length > 0 && page.info.state !== "running"; onClicked: app.researchExpandGraphNode(app.researchGraphSelected) }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 10
                            PlainText { Layout.fillWidth: true; text: (page.graphInfo.summary || "").length > 0 ? page.graphInfo.summary : qsTr("Load a bounded corpus-level knowledge graph. Edges carry provenance and evidence class (authoritative structural vs observed metadata vs heuristic/user-defined). Use focus/neighborhood/type filters; the entire corpus is never rendered at once."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { text: qsTr("Focus: %1").arg(app.researchGraphFocus || qsTr("all")); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight; Layout.maximumWidth: 220 }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            spacing: 6
                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                radius: 4
                                clip: true
                                RelationshipGraphView {
                                    id: researchGraphView
                                    anchors.fill: parent
                                    anchors.margins: 1
                                    graph: app.researchGraphView
                                    selectedId: app.researchGraphSelected || ""
                                    highlightText: page.graphHighlight
                                    filterKind: "all"
                                    showInferred: true
                                    backgroundColor: app.theme.bg
                                    textColor: app.theme.text
                                    onNodeSelected: function(nodeId) { app.researchSelectGraphNode(nodeId) }
                                }
                                PlainText { visible: (page.graphInfo.nodeCount || 0) === 0; anchors.centerIn: parent; text: qsTr("No research graph loaded"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
                            }
                            Rectangle {
                                Layout.preferredWidth: 260
                                Layout.fillHeight: true
                                color: app.theme.surface
                                border.width: 1
                                border.color: app.theme.border
                                radius: 4
                                clip: true
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 4
                                    PlainText { text: qsTr("NODES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                    ListView {
                                        id: graphNodeList
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        clip: true
                                        spacing: 2
                                        model: app.researchGraphNodes
                                        delegate: Rectangle {
                                            width: graphNodeList.width
                                            height: 42
                                            radius: 3
                                            color: page.selectedGraphRow === index ? app.theme.selection : app.theme.bg
                                            border.width: 1
                                            border.color: app.theme.border
                                            MouseArea { anchors.fill: parent; onClicked: { page.selectedGraphRow = index; app.researchSelectGraphNode(modelData.id) } }
                                            ColumnLayout {
                                                anchors.fill: parent
                                                anchors.margins: 4
                                                spacing: 0
                                                PlainText { Layout.fillWidth: true; text: (modelData.kind || "") + " · " + (modelData.title || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                                PlainText { Layout.fillWidth: true; text: modelData.subtitle || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            PlainText {
                                Layout.fillWidth: true
                                text: (app.researchGraphSelected || "").length > 0 ? qsTr("Selected: %1 · %2 · %3 edge(s) · %4").arg(page.clip(app.researchGraphSelected, 80)).arg((app.researchGraphSelection.metadata && app.researchGraphSelection.metadata.kind) ? (app.researchGraphSelection.type + " " + app.researchGraphSelection.metadata.kind) : (app.researchGraphSelection.type || "")).arg((app.researchGraphSelection.relatedEdges || []).length).arg(page.clip(app.researchGraphSelection.provenance || "", 160)) : qsTr("Select a node in the graph or list to inspect provenance, evidence class and related edges.")
                                color: app.theme.muted
                                font.family: app.theme.monoFont
                                font.pixelSize: 9
                                wrapMode: Text.Wrap
                            }
                            TechButton { small: true; text: qsTr("Open firmware"); enabled: (app.researchGraphSelection.firmwareSha || "").length > 0; onClicked: app.researchOpenFirmware(app.researchGraphSelection.firmwareSha) }
                        }
                    }

                    // Reproducible dossier workspace.
                    ColumnLayout {
                        spacing: 6
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            PlainText { text: qsTr("SELECT FIRMWARE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Choose firmware images, add notes/questions/findings anchored to evidence ids, then export a metadata-only dossier (JSON extends the investigation-bundle format; Markdown is human-readable)."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        }
                        Flow {
                            Layout.fillWidth: true
                            spacing: 8
                            Repeater {
                                model: app.researchDossierFirmwares
                                CheckBox {
                                    text: (modelData.label || modelData.sha256.substring(0, 12)) + " · " + (modelData.versionLabel || "")
                                    checked: modelData.selected === true
                                    onToggled: app.researchToggleDossierFirmware(modelData.sha256)
                                    font.family: app.theme.monoFont
                                    font.pixelSize: 9
                                }
                            }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            TextField { id: noteField; Layout.fillWidth: true; placeholderText: qsTr("Research note…"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TechButton { small: true; text: qsTr("Add note"); onClicked: { if (noteField.text.length > 0) { app.researchAddDossierNote(noteField.text); noteField.text = "" } } }
                            TextField { id: questionField; Layout.fillWidth: true; placeholderText: qsTr("Unresolved research question…"); font.family: app.theme.monoFont; font.pixelSize: 10; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TechButton { small: true; text: qsTr("Add question"); onClicked: { if (questionField.text.length > 0) { app.researchAddDossierQuestion(questionField.text); questionField.text = "" } } }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6
                            TextField { id: findingTitleField; Layout.preferredWidth: 160; placeholderText: qsTr("Finding title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TextField { id: findingStatementField; Layout.fillWidth: true; placeholderText: qsTr("Finding statement"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            ComboBox { id: findingClassBox; Layout.preferredWidth: 120; model: page.classificationKeys; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            TextField { id: findingRefsField; Layout.preferredWidth: 130; placeholderText: qsTr("Evidence refs (comma)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TextField { id: findingContraField; Layout.preferredWidth: 120; placeholderText: qsTr("Contradictions"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4 } }
                            TechButton { small: true; text: qsTr("Add finding"); onClicked: { if (findingTitleField.text.length > 0 || findingStatementField.text.length > 0) { app.researchAddDossierFinding(findingTitleField.text, findingStatementField.text, page.findingClassificationKey(), findingRefsField.text, findingContraField.text); findingTitleField.text = ""; findingStatementField.text = ""; findingRefsField.text = ""; findingContraField.text = "" } } }
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            spacing: 6
                            Rectangle {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                color: app.theme.bg
                                border.width: 1
                                border.color: app.theme.border
                                radius: 4
                                clip: true
                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: 6
                                    spacing: 3
                                    PlainText { text: qsTr("NOTES · FINDINGS · QUESTIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                                    ListView {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: 70
                                        clip: true
                                        model: app.researchDossierNotes
                                        delegate: PlainText { width: ListView.view.width; text: qsTr("Note: %1").arg(modelData.text || ""); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap; maximumLineCount: 2; elide: Text.ElideRight }
                                    }
                                    ListView {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: 100
                                        clip: true
                                        model: app.researchDossierFindings
                                        delegate: PlainText { width: ListView.view.width; text: (modelData.classification || "") + " · " + (modelData.title || "") + " · " + (modelData.statement || "") + " [" + ((modelData.evidenceRefs || []).join(", ")) + "]"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    }
                                    ListView {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: 50
                                        clip: true
                                        model: app.researchDossierQuestions
                                        delegate: PlainText { width: ListView.view.width; text: qsTr("Question: %1").arg(modelData || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    }
                                    TechButton { small: true; text: qsTr("Clear dossier items"); danger: true; onClicked: app.researchClearDossierItems() }
                                }
                            }
                            ColumnLayout {
                                Layout.preferredWidth: 300
                                spacing: 5
                                CheckBox { text: qsTr("Include component lineage"); checked: page.includeLineage; onToggled: page.includeLineage = checked; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                CheckBox { text: qsTr("Include executable similarity"); checked: page.includeSimilarity; onToggled: page.includeSimilarity = checked; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                CheckBox { text: qsTr("Include SBOM evolution (first two selected)"); checked: page.includeSbomDiff; onToggled: page.includeSbomDiff = checked; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                CheckBox { text: qsTr("Include knowledge graph snapshot"); checked: page.includeGraph; onToggled: page.includeGraph = checked; font.family: app.theme.uiFont; font.pixelSize: 9 }
                                TechButton { text: qsTr("Export JSON dossier…"); primary: true; enabled: page.info.state !== "running" && (app.researchDossierFirmwares || []).length > 0; onClicked: app.researchExportDossierDialog("json", page.includeLineage, page.includeSimilarity, page.includeSbomDiff, page.includeGraph) }
                                TechButton { text: qsTr("Export Markdown dossier…"); enabled: page.info.state !== "running" && (app.researchDossierFirmwares || []).length > 0; onClicked: app.researchExportDossierDialog("markdown", page.includeLineage, page.includeSimilarity, page.includeSbomDiff, page.includeGraph) }
                                TechButton { text: qsTr("Inspect dossier…"); enabled: page.info.state !== "running"; onClicked: app.researchInspectDossierDialog() }
                                PlainText {
                                    Layout.fillWidth: true
                                    text: (page.dossierInfo.message || "").length > 0 ? page.dossierInfo.message : qsTr("Dossiers exclude firmware bytes and extracted executable payloads; all imported text is untrusted data.")
                                    color: page.dossierInfo.state === "failed" ? app.theme.danger : app.theme.muted
                                    font.family: app.theme.uiFont
                                    font.pixelSize: 9
                                    wrapMode: Text.Wrap
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    function findingClassificationKey() {
        return page.classificationKeys[Math.max(0, findingClassBox.currentIndex)]
    }
}
