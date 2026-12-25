import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property var info: app.embeddedInfo || ({})
    property var ext: app.embeddedExtractionInfo || ({})
    property var comp: app.embeddedComponentsInfo || ({})
    property var selectedItem: null

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("MULTI-FORMAT EMBEDDED EVIDENCE")
        title: qsTr("Embedded & Filesystems")
        subtitle: qsTr("Bounded, read-only detection and analysis of embedded containers, archives and filesystems (SquashFS, CramFS, CPIO, ext-family, FIT/FDT, uImage, TRX, UBI and compressed wrappers). Files are parsed lazily; extracted content is never executed, mounted or materialized as symlinks or device nodes.")
    }

    ColumnLayout {
        anchors.top: header.bottom; anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 8

        Panel {
            Layout.fillWidth: true
            implicitHeight: embTop.implicitHeight + 26
            ColumnLayout {
                id: embTop; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    TechButton { text: qsTr("Analyze embedded tree"); primary: true; enabled: !!page.doc && page.info.state !== "running" && page.info.analysisState !== "running"; onClicked: app.runEmbeddedAnalysis() }
                    TechButton { text: qsTr("Layout, DT & boot chain"); enabled: !!page.doc; onClicked: app.currentPage = "layout" }
                    TechButton { text: qsTr("Analyze Linux content"); enabled: !!page.doc && page.info.analysisState !== "running"; onClicked: app.runEmbeddedLinuxAnalysis() }
                    TechButton { text: qsTr("Cancel"); danger: true; visible: page.info.state === "running" || page.info.analysisState === "running"; onClicked: app.cancelEmbeddedAnalysis() }
                    TechButton { text: qsTr("Extract filesystems…"); enabled: !!page.doc && page.info.state === "done"; onClicked: app.extractEmbeddedDialog() }
                    TechButton { text: qsTr("Export SPDX"); small: true; enabled: page.info.componentsState === "done"; onClicked: app.exportEmbeddedSbomDialog("spdx") }
                    TechButton { text: qsTr("Export CycloneDX"); small: true; enabled: page.info.componentsState === "done"; onClicked: app.exportEmbeddedSbomDialog("cyclonedx") }
                    TechButton { text: qsTr("Export component JSON"); small: true; enabled: page.info.componentsState === "done"; onClicked: app.exportEmbeddedSbomDialog("json") }
                }
                PlainText { text: page.doc ? qsTr("Tree: %1 · Linux content: %2").arg(page.info.state || "idle").arg(page.info.analysisState || "idle") : qsTr("No image open"); color: (page.info.state === "failed" || page.info.analysisState === "failed") ? app.theme.danger : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                PlainText {
                    Layout.fillWidth: true
                    text: (page.info.summary || "").length > 0 ? page.info.summary : (page.info.state === "running" || page.info.analysisState === "running" ? qsTr("Analyzing embedded containers/filesystems in a bounded background job…") : qsTr("Run embedded analysis to inventory containers, filesystems, files, links, ELF metadata and configuration evidence. No content is mounted or executed."))
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                PlainText {
                    visible: (page.info.analysisSummary || "").length > 0
                    Layout.fillWidth: true
                    text: page.info.analysisSummary || ""
                    color: page.info.analysisState === "failed" ? app.theme.danger : app.theme.secondary
                    font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                }
                Flow {
                    Layout.fillWidth: true; spacing: 6
                    Repeater {
                        model: [
                            { label: qsTr("Format"), value: page.info.formatLabel || page.info.formatKey || "—" },
                            { label: qsTr("Nodes"), value: page.info.nodeCount || 0 },
                            { label: qsTr("Files"), value: page.info.fileCount || 0 },
                            { label: qsTr("Filesystems"), value: page.info.filesystemCount || 0 },
                            { label: qsTr("Executables"), value: page.info.executableCount || 0 },
                            { label: qsTr("Libraries"), value: page.info.libraryCount || 0 },
                            { label: qsTr("Packages"), value: page.info.packageCount || 0 },
                            { label: qsTr("Certificates"), value: page.info.certificateCount || 0 },
                            { label: qsTr("Reference-only"), value: page.info.referenceOnlyCount || 0 },
                            { label: qsTr("Decompressed bytes"), value: Math.round(page.info.bytesDecompressed || 0) },
                            { label: qsTr("Components"), value: comp.componentCount || 0 }
                        ]
                        Rectangle {
                            height: 22; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                            implicitWidth: embChip.implicitWidth + 16
                            PlainText { id: embChip; anchors.centerIn: parent; text: modelData.label + ": " + modelData.value; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        }
                    }
                }
                PlainText {
                    visible: (page.info.kernelVersion || page.info.busyboxVersion || page.info.osReleasePrettyName || "").length > 0
                    Layout.fillWidth: true
                    text: qsTr("Kernel: %1 · BusyBox: %2 · OS: %3 %4 · init hints: %5").arg(page.info.kernelVersion || qsTr("not observed")).arg(page.info.busyboxVersion || qsTr("not observed")).arg(page.info.osReleasePrettyName || qsTr("not observed")).arg(page.info.osReleaseVersion || "").arg((page.info.initSystemHints || []).join(qsTr("; ")))
                    color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                }
            }
        }

        ScrollView {
            id: embScroll
            Layout.fillWidth: true; Layout.fillHeight: true
            clip: true
            ScrollBar.horizontal.policy: ScrollBar.AsNeeded
            ScrollBar.vertical.policy: ScrollBar.AlwaysOff
            contentWidth: Math.max(embScroll.width, 1160)
            RowLayout {
                id: embPanes
                width: embScroll.contentWidth
                height: embScroll.height
                spacing: 8

            Rectangle {
                Layout.fillWidth: true; Layout.minimumWidth: 360; Layout.preferredWidth: 460; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 42; color: app.theme.surface2
                        TextField {
                            anchors.fill: parent; anchors.margins: 6
                            placeholderText: qsTr("Filter embedded nodes by path, kind, format, file type, hash…")
                            text: app.embeddedNodeFilter
                            onTextEdited: app.embeddedNodeFilter = text
                            font.family: app.theme.monoFont; font.pixelSize: 10
                            color: app.theme.text; placeholderTextColor: app.theme.faint
                            background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                        }
                    }
                    ListView {
                        id: nodeList
                        Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                        model: app.embeddedNodeProxy
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: nodeList.width; height: 46; radius: 3
                            color: nodeMouse.containsMouse ? app.theme.surface2 : app.theme.bg
                            border.width: 1
                            border.color: model.kind === "filesystem" || model.kind === "container" ? app.theme.secondary : (model.kind === "symlink" || model.kind === "hardlink" ? app.theme.warning : app.theme.border)
                            MouseArea {
                                id: nodeMouse; anchors.fill: parent; hoverEnabled: true
                                onClicked: page.selectedItem = { type: "node", nodeIndex: model.nodeIndex, path: model.path, name: model.name, kind: model.kindLabel, formatId: model.formatId, description: model.description, sizeText: model.sizeText, size: model.size, linkTarget: model.linkTarget, fileType: model.fileType, sha256: model.sha256, provenance: model.provenance, warnings: model.warnings, derived: model.derived, sourceOffset: model.sourceOffset, originalOffset: model.originalOffset }
                            }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                PlainText { text: model.kindLabel || ""; color: model.kind === "symlink" ? app.theme.warning : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 94; elide: Text.ElideRight }
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: (model.path || model.name || "").length > 0 ? (model.path || model.name) : qsTr("(filesystem root)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (model.formatId || "") + (model.fileType ? " · " + model.fileType : "") + (model.linkTarget ? " → " + model.linkTarget : "") + (model.derived ? " · derived" : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                                PlainText { text: model.sizeText || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            }
                        }
                    }
                    PlainText { visible: app.embeddedNodeModel.count === 0; Layout.alignment: Qt.AlignHCenter; Layout.fillWidth: true; Layout.maximumWidth: 480; horizontalAlignment: Text.AlignHCenter; text: page.info.state === "running" ? qsTr("Analyzing embedded structures…") : qsTr("No embedded tree loaded. Run embedded analysis to probe containers, filesystems, archives and compressed wrappers."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }
            }

            Rectangle {
                Layout.fillWidth: true; Layout.minimumWidth: 300; Layout.preferredWidth: 350; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ColumnLayout {
                    anchors.fill: parent; spacing: 0
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 42; color: app.theme.surface2
                        TextField {
                            anchors.fill: parent; anchors.margins: 6
                            placeholderText: qsTr("Filter Linux content (ELF, packages, certificates, references)…")
                            text: app.embeddedAnalysisFilter
                            onTextEdited: app.embeddedAnalysisFilter = text
                            font.family: app.theme.monoFont; font.pixelSize: 10
                            color: app.theme.text; placeholderTextColor: app.theme.faint
                            background: Rectangle { color: app.theme.surface; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 3 }
                        }
                    }
                    ListView {
                        id: analysisList
                        Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 2
                        model: app.embeddedAnalysisProxy
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        delegate: Rectangle {
                            width: analysisList.width; height: 44; radius: 3; color: anaMouse.containsMouse ? app.theme.surface2 : app.theme.bg; border.width: 1; border.color: app.theme.border
                            MouseArea { id: anaMouse; anchors.fill: parent; hoverEnabled: true; onClicked: page.selectedItem = { type: "analysis", kind: model.kind, path: model.path, detail: model.detail, format: model.format, arch: model.arch, extra: model.extra } }
                            RowLayout {
                                anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                PlainText { text: model.kind || ""; color: model.kind === "certificate" ? app.theme.secondary : model.kind === "package" ? app.theme.accent : app.theme.success; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 78; elide: Text.ElideRight }
                                ColumnLayout {
                                    Layout.fillWidth: true; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: model.path || ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (model.detail || "") + (model.format ? " · " + model.format : "") + (model.arch ? " · " + model.arch : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                    }
                    PlainText { visible: app.embeddedAnalysisModel.count === 0; Layout.alignment: Qt.AlignHCenter; Layout.fillWidth: true; Layout.maximumWidth: 360; horizontalAlignment: Text.AlignHCenter; text: page.info.analysisState === "running" ? qsTr("Inspecting ELF metadata, configurations, packages and certificates…") : qsTr("Run Linux content analysis to classify files, extract ELF metadata and package manifests, and separate present paths from reference-only strings."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                }
            }

            Rectangle {
                Layout.preferredWidth: 350; Layout.fillHeight: true
                color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 10; clip: true
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width - 6; spacing: 7
                        PlainText { text: qsTr("EVIDENCE DETAIL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                        PlainText { visible: page.selectedItem === null; Layout.fillWidth: true; text: qsTr("Select an embedded node or Linux content row. Byte content is read lazily; symlinks and special files are metadata-only. Analysis never executes imported code or mounts untrusted filesystems."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        ColumnLayout {
                            visible: page.selectedItem !== null
                            Layout.fillWidth: true; spacing: 4
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.path || page.selectedItem.name || "") : ""; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 11; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.type === "node" ? qsTr("%1 · %2 · %3 · %4").arg(page.selectedItem.kind || "").arg(page.selectedItem.formatId || "").arg(page.selectedItem.fileType || qsTr("file")).arg(page.selectedItem.sizeText || "") : qsTr("%1 · %2 %3 · %4").arg(page.selectedItem.kind || "").arg(page.selectedItem.format || "").arg(page.selectedItem.arch || "").arg(page.selectedItem.detail || "")) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: page.selectedItem ? (page.selectedItem.description || page.selectedItem.extra || "") : ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                            PlainText { visible: page.selectedItem && page.selectedItem.type === "node" && ((page.selectedItem.linkTarget || "").length > 0 || (page.selectedItem.sha256 || "").length > 0); Layout.fillWidth: true; text: page.selectedItem && page.selectedItem.type === "node" ? qsTr("Link target: %1\nSHA-256: %2\nProvenance: %3\nSource: %4 · original: %5").arg(page.selectedItem.linkTarget || "—").arg(page.selectedItem.sha256 || "—").arg(page.selectedItem.provenance || "—").arg(page.selectedItem.sourceOffset || "—").arg(page.selectedItem.originalOffset || "—") : ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAtWordBoundaryOrAnywhere }
                            TechButton { visible: page.selectedItem !== null && page.selectedItem.type === "node" && page.selectedItem.kind !== "Directory" && page.selectedItem.kind !== "Symlink"; text: qsTr("Open in Hex view"); onClicked: app.navigateEmbeddedNodeToHex(page.selectedItem.nodeIndex) }
                            TechButton { visible: page.selectedItem !== null; text: qsTr("Explain evidence"); onClicked: app.askAssistant("summary") }
                            PlainText { visible: page.selectedItem && page.selectedItem.type === "node" && (page.selectedItem.warnings || "").length > 0; Layout.fillWidth: true; text: page.selectedItem ? qsTr("Warnings: %1").arg(page.selectedItem.warnings || "") : ""; color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("EMBEDDED COMPONENT EVIDENCE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; text: (comp.summary || "").length > 0 ? comp.summary : qsTr("Run Linux content analysis to inventory embedded third-party component evidence and provenance conflicts."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ListView {
                            Layout.fillWidth: true; Layout.preferredHeight: Math.min(200, Math.max(24, app.embeddedComponentsModel.count * 38))
                            clip: true; spacing: 2; model: app.embeddedComponentsModel
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: parent.width; height: 36; radius: 3; color: app.theme.bg; border.width: 1; border.color: (model.conflicts || "").length > 0 ? app.theme.warning : app.theme.border
                                ColumnLayout {
                                    anchors.fill: parent; anchors.leftMargin: 6; anchors.rightMargin: 6; spacing: 0
                                    PlainText { Layout.fillWidth: true; text: (model.name || "") + (model.version ? " " + model.version : "") + " " + (model.versionConfidence || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    PlainText { Layout.fillWidth: true; text: (model.identificationState || "") + " · " + (model.confidence || "") + ((model.conflicts || "").length > 0 ? " · CONFLICT: " + model.conflicts : ""); color: (model.conflicts || "").length > 0 ? app.theme.warning : app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                                }
                            }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { text: qsTr("SAFE EXTRACTION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                        PlainText {
                            Layout.fillWidth: true
                            text: (ext.destination || "").length > 0 ? (ext.ok ? qsTr("Extracted %1 file(s), %2 directory(ies), %3 hardlink(s) to %4. Skipped %5 symlink(s) and %6 special file(s) as metadata only. Metadata sidecar: %7").arg(ext.filesWritten || 0).arg(ext.directoriesCreated || 0).arg(ext.hardlinksCreated || 0).arg(ext.destination || "").arg(ext.skippedSymlinks || 0).arg(ext.skippedSpecial || 0).arg(ext.metadataPath || "") : qsTr("Extraction failed: %1").arg(ext.error || "unknown")) : qsTr("Extraction writes only to a newly created directory under a parent you choose. Existing destinations are refused; extracted files are non-executable regular files and hardlinks where representable.")
                            color: (ext.destination || "").length > 0 && !ext.ok ? app.theme.danger : app.theme.muted
                            font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap
                        }
                    }
                }
            }
        }
        }
    }
}
