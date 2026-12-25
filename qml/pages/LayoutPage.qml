import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var info: app.researchWorkspaceInfo || ({})
    property int activeTab: 0
    property string evidencePolicy: info.evidencePolicy || qsTr("Declared, observed, inferred and unknown evidence classes are kept distinct. Static metadata never proves runtime boot behavior.")

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("EMBEDDED RESEARCH WORKBENCH")
        title: qsTr("Flash Layout, Device Tree & Boot Chain")
        subtitle: qsTr("Layered read-only artifacts and address spaces, Intel IFD/CBFS/MBR/GPT regions, device-tree semantics, architecture-aware executable profiles and an evidence-labelled boot-chain/topology model. Every relationship keeps its evidence class; declared or inferred metadata is never presented as proven runtime behavior.")
    }

    ColumnLayout {
        anchors.top: header.bottom; anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: topColumn.implicitHeight + 24
            ColumnLayout {
                id: topColumn
                anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                spacing: 6
                Flow {
                    Layout.fillWidth: true
                    spacing: 6
                    TechButton {
                        text: qsTr("Run layout & boot-chain research")
                        primary: true
                        enabled: !!page.doc && page.info.state !== "running"
                        onClicked: app.runEmbeddedResearch()
                    }
                    TechButton {
                        text: qsTr("Cancel")
                        danger: true
                        visible: page.info.state === "running"
                        onClicked: app.cancelEmbeddedResearch()
                    }
                    TechButton {
                        text: qsTr("Embedded tree")
                        small: true
                        enabled: !!page.doc
                        onClicked: app.currentPage = "embedded"
                    }
                    TechButton {
                        text: qsTr("Executables")
                        small: true
                        enabled: !!page.doc
                        onClicked: app.currentPage = "executables"
                    }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: page.doc ? qsTr("Research state: %1%2").arg(page.info.state || "idle").arg((page.info.error || "").length > 0 ? " · " + page.info.error : "") : qsTr("No image open")
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.secondary
                    font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.info.summary || "").length > 0 ? page.info.summary : (page.info.state === "running" ? qsTr("Parsing bounded artifacts, regions, device-tree semantics and executable metadata…") : qsTr("Open an image and run research to build address ranges, device-tree topology and the boot-chain evidence model. No firmware is executed, mounted or modified."))
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    Repeater {
                        model: [
                            { label: qsTr("Format"), value: page.info.formatKey || "—" },
                            { label: qsTr("Artifacts"), value: page.info.artifactCount || 0 },
                            { label: qsTr("Ranges"), value: page.info.rangeCount || 0 },
                            { label: qsTr("Device trees"), value: page.info.deviceTreeCount || 0 },
                            { label: qsTr("FIT"), value: page.info.fitCount || 0 },
                            { label: qsTr("uImage"), value: page.info.uImageCount || 0 },
                            { label: qsTr("IFD"), value: page.info.ifdCount || 0 },
                            { label: qsTr("CBFS"), value: page.info.cbfsCount || 0 },
                            { label: qsTr("Partitions"), value: page.info.partitionTableCount || 0 },
                            { label: qsTr("Executables"), value: page.info.executableCount || 0 },
                            { label: qsTr("Boot components"), value: page.info.bootComponentCount || 0 },
                            { label: qsTr("Relationships"), value: page.info.bootRelationshipCount || 0 },
                            { label: qsTr("Topology nodes"), value: page.info.topologyNodeCount || 0 },
                            { label: qsTr("Topology edges"), value: page.info.topologyEdgeCount || 0 }
                        ]
                        Rectangle {
                            height: 22; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: chip.implicitWidth + 16
                            PlainText { id: chip; anchors.centerIn: parent; text: modelData.label + ": " + modelData.value; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                }
                PlainText {
                    Layout.fillWidth: true
                    text: page.evidencePolicy
                    color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true; spacing: 6
            Repeater {
                model: [
                    { label: qsTr("Address ranges"), model: app.researchRangeModel, count: page.info.rangeCount || 0 },
                    { label: qsTr("Artifacts"), model: app.researchArtifactModel, count: page.info.artifactCount || 0 },
                    { label: qsTr("Boot chain"), model: app.researchBootModel, count: (page.info.bootComponentCount || 0) + (page.info.bootRelationshipCount || 0) + (page.info.topologyEdgeCount || 0) },
                    { label: qsTr("Device trees"), model: app.researchDeviceTreeModel, count: page.info.topologyNodeCount || 0 },
                    { label: qsTr("Executables"), model: app.researchExecutableModel, count: page.info.executableCount || 0 }
                ]
                TechButton {
                    text: modelData.label + " (" + modelData.count + ")"
                    small: true
                    primary: page.activeTab === index
                    onClicked: page.activeTab = index
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true; Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 8; spacing: 6
                PlainText {
                    Layout.fillWidth: true
                    visible: page.activeTab === 0
                    text: qsTr("Layered address-space ranges. Spaces are never mixed: image bytes, physical flash/disk offsets, CPU addresses, executable virtual addresses and executable file offsets are kept distinct. overflow/truncated flags are explicit.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                ListView {
                    id: rangeList
                    visible: page.activeTab === 0
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                    model: app.researchRangeModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: rangeList.width; height: 38; radius: 3
                        color: app.theme.bg; border.width: 1; border.color: model.evidence === "unknown" ? app.theme.warning : app.theme.border
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                            PlainText { Layout.preferredWidth: 110; text: model.space || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                            PlainText { Layout.preferredWidth: 96; text: model.kind || ""; color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                            PlainText { Layout.preferredWidth: 170; text: (model.startHex || "") + " + " + (model.lengthHex || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            PlainText { Layout.fillWidth: true; text: (model.label || "") + (model.truncated ? qsTr(" · truncated") : "") + (model.overflow ? qsTr(" · OVERFLOW") : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                            PlainText { text: model.evidence || "unknown"; color: model.evidence === "declared" ? app.theme.secondary : model.evidence === "observed" ? app.theme.success : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8 }
                        }
                    }
                    PlainText { visible: rangeList.count === 0; anchors.centerIn: parent; width: Math.min(520, parent.width - 40); horizontalAlignment: Text.AlignHCenter; text: page.info.state === "running" ? qsTr("Building bounded address ranges…") : qsTr("No ranges yet. Run layout research to populate flash/partition/device-tree/executable address spaces."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }

                PlainText {
                    Layout.fillWidth: true
                    visible: page.activeTab === 1
                    text: qsTr("Artifacts preserve exact provenance, derived-stream identity and bounded SHA-256 hashes. 'not directly mapped' means no confirmed physical source offset was available; derived bytes never masquerade as physical bytes.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                ListView {
                    id: artifactList
                    visible: page.activeTab === 1
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                    model: app.researchArtifactModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: artifactList.width; height: 44; radius: 3
                        color: app.theme.bg; border.width: 1; border.color: model.derived ? app.theme.warning : app.theme.border
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                            ColumnLayout {
                                Layout.fillWidth: true; spacing: 0
                                PlainText { Layout.fillWidth: true; text: (model.kind || "") + " · " + (model.path || "") + " (" + (model.sizeText || "") + ")"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                PlainText { Layout.fillWidth: true; text: (model.formatKey || "") + " · " + (model.physicalOffsetText || "") + " · " + (model.sha256 || "").slice(0, 24) + (model.derived ? " · derived" : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                            PlainText { text: model.confidence || ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8 }
                            TechButton { text: qsTr("Hex"); small: true; enabled: model.embeddedNodeIndex >= 0; onClicked: app.navigateEmbeddedNodeToHex(model.embeddedNodeIndex) }
                        }
                    }
                    PlainText { visible: artifactList.count === 0; anchors.centerIn: parent; width: Math.min(520, parent.width - 40); horizontalAlignment: Text.AlignHCenter; text: qsTr("No artifacts yet. Run layout research to inventory containers, partitions, files, executables and derived streams."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }

                PlainText {
                    Layout.fillWidth: true
                    visible: page.activeTab === 2
                    text: qsTr("Boot-chain evidence graph (edge rows) and device-tree topology. Each component/edge carries declared, observed, inferred or unknown evidence. Resolved references use named properties; unresolved declared references remain visible with unresolved=true. Load/entry addresses are static metadata.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                ListView {
                    id: bootList
                    visible: page.activeTab === 2
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                    model: app.researchBootModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: bootList.width; height: 40; radius: 3
                        color: model.rowKind === "relationship" || model.rowKind === "topology-edge" ? app.theme.bg : app.theme.surface2
                        border.width: 1; border.color: model.resolved === false ? app.theme.warning : app.theme.border
                        ColumnLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 0
                            PlainText {
                                Layout.fillWidth: true
                                text: model.rowKind === "relationship" || model.rowKind === "topology-edge"
                                      ? (model.rowKind + ": " + model.fromId + " —[" + model.name + "/" + model.evidence + "]→ " + model.toId)
                                      : (model.rowKind + ": [" + model.evidence + "] " + model.id + " — " + model.name)
                                color: model.resolved === false ? app.theme.warning : app.theme.text
                                font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight
                            }
                            PlainText { Layout.fillWidth: true; text: model.detail || ""; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                        }
                    }
                    PlainText { visible: bootList.count === 0; anchors.centerIn: parent; width: Math.min(520, parent.width - 40); horizontalAlignment: Text.AlignHCenter; text: qsTr("No boot components or topology edges yet. Run research on an image containing FIT, uImage, DTBs, IFD/CBFS or partitions."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }

                PlainText {
                    Layout.fillWidth: true
                    visible: page.activeTab === 3
                    text: qsTr("Device-tree node explorer from parsed FDT blobs. Paths, compatible strings, properties, #address/#size cells, phandles, memory/reserved/bus ranges, interrupts and clocks are static declarations resolved conservatively.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                ListView {
                    id: dtList
                    visible: page.activeTab === 3
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                    model: app.researchDeviceTreeModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: dtList.width; height: 46; radius: 3; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                        ColumnLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 0
                            PlainText { Layout.fillWidth: true; text: "[" + (model.kind || "node") + "] " + (model.path || "") + (model.phandle ? " · phandle " + model.phandle : ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                            PlainText { Layout.fillWidth: true; text: (model.compatible ? model.compatible + " · " : "") + (model.properties || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                        }
                    }
                    PlainText { visible: dtList.count === 0; anchors.centerIn: parent; width: Math.min(520, parent.width - 40); horizontalAlignment: Text.AlignHCenter; text: qsTr("No device-tree nodes yet. Run research on a DTB, FIT image or firmware containing an FDT."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }

                PlainText {
                    Layout.fillWidth: true
                    visible: page.activeTab === 4
                    text: qsTr("Architecture-aware executable profiles (ELF/PE/TE). Sections, segments, entry points, ABI/endianness and Ghidra language hints are static metadata; binaries are never executed or loaded. Hints remain advisory.")
                    color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                ListView {
                    id: execList
                    visible: page.activeTab === 4
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                    model: app.researchExecutableModel
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    delegate: Rectangle {
                        width: execList.width; height: 48; radius: 3; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                        ColumnLayout {
                            anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 0
                            PlainText { Layout.fillWidth: true; text: (model.path || "") + " · " + (model.format || "") + " · " + (model.arch || "") + " " + (model.bits || "") + "-bit " + (model.endianness || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                            PlainText { Layout.fillWidth: true; text: "entry=" + (model.entryPoint || "") + " · " + (model.loadInfo || "") + " · segments=" + (model.segments || 0) + " sections=" + (model.sections || 0) + " imports=" + (model.imports || 0) + " exports=" + (model.exports || 0) + " · Ghidra hint=" + (model.ghidraLanguageHint || qsTr("unavailable")) + " / " + (model.ghidraCompilerHint || "default"); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                        }
                    }
                    PlainText { visible: execList.count === 0; anchors.centerIn: parent; width: Math.min(520, parent.width - 40); horizontalAlignment: Text.AlignHCenter; text: qsTr("No executable metadata records yet. Run research on an image containing ELF/PE/TE modules or include a binary."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }
            }
        }
    }
}
