import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property bool verifyDigests: false
    property var formats: [
        { fmt: "html", label: qsTr("Self-contained HTML"), desc: qsTr("Escaped report with inline CSS, findings, structure listing and limitations. No scripts or external resources.") },
        { fmt: "pdf", label: qsTr("PDF document"), desc: qsTr("Native FirmwareScope PDF with built-in Helvetica/Courier fonts. Latin-1 text; non-Latin glyphs are transliterated/replaced.") },
        { fmt: "json", label: qsTr("Structured JSON"), desc: qsTr("Stable firmwarescope.report.v1 machine-readable report with provenance, statistics, findings and limitations.") },
        { fmt: "csv", label: qsTr("CSV rows"), desc: qsTr("section,item,field,value rows with spreadsheet-formula injection protection and full escaping.") },
        { fmt: "txt", label: qsTr("Plain text"), desc: qsTr("Readable engineering report for terminals, tickets and archival notes.") }
    ]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("REPRODUCIBLE OUTPUT")
        title: qsTr("Reports")
        subtitle: qsTr("Reports recompute analysis from the read-only image in a background worker. Every report records image SHA-256, parser version, parameters, findings and explicit limitations.")
    }

    ScrollView {
        id: scroll
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        clip: true
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        contentWidth: availableWidth

        ColumnLayout {
            width: scroll.availableWidth - 10
            spacing: 12

            Panel {
                Layout.fillWidth: true
                implicitHeight: activeCol.implicitHeight + 28
                ColumnLayout {
                    id: activeCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    PlainText { text: qsTr("ACTIVE IMAGE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { text: page.doc ? page.doc.name : qsTr("No image open"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 18; font.weight: Font.DemiBold }
                    PlainText { visible: !!page.doc; Layout.fillWidth: true; text: page.doc ? qsTr("%1 · %2 nodes · %3 findings").arg(page.doc.detectionDescription).arg(page.doc.nodeCount).arg(page.doc.findingsSummary.total || 0) : ""; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                }
            }

            GridLayout {
                Layout.fillWidth: true
                columns: 2
                columnSpacing: 10
                rowSpacing: 10
                Repeater {
                    model: page.formats
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 360
                        Layout.preferredHeight: 112
                        radius: 5; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 14; spacing: 5
                            RowLayout {
                                Layout.fillWidth: true; spacing: 8
                                PlainText { text: modelData.label; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 14; font.weight: Font.DemiBold; Layout.fillWidth: true }
                                PlainText { text: "." + modelData.fmt; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                            }
                            PlainText { Layout.fillWidth: true; text: modelData.desc; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap; Layout.fillHeight: true }
                            RowLayout {
                                Layout.fillWidth: true
                                TechButton { text: qsTr("Export %1 report…").arg(modelData.fmt.toUpperCase()); primary: true; enabled: !!page.doc && !app.busy; onClicked: app.exportReportDialog(modelData.fmt) }
                                Item { Layout.fillWidth: true }
                                PlainText { text: qsTr("Native save dialog confirms overwrite"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            }
                        }
                    }
                }
            }

            Panel {
                Layout.fillWidth: true
                implicitHeight: bundleCol.implicitHeight + 28
                ColumnLayout {
                    id: bundleCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    PlainText { text: qsTr("INVESTIGATION BUNDLE (METADATA ONLY)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Export a self-contained JSON bundle with source hash, analysis summaries, component/security/crypto/dependency/embedded evidence links and findings. No firmware bytes or extracted file contents are embedded. Inspection validates structure only, never executes or extracts bundle content."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    RowLayout {
                        spacing: 8
                        TechButton { text: qsTr("Export investigation bundle…"); primary: true; enabled: !!page.doc && app.investigationBundleInfo.state !== "running"; onClicked: app.exportInvestigationBundleDialog() }
                        TechButton { text: qsTr("Inspect bundle…"); enabled: app.investigationBundleInfo.state !== "running"; onClicked: app.inspectInvestigationBundleDialog() }
                        Item { Layout.fillWidth: true }
                        PlainText { text: page.doc ? qsTr("State: %1").arg(app.investigationBundleInfo.state || "idle") : qsTr("No image open"); color: app.investigationBundleInfo.state === "failed" ? app.theme.danger : app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    }
                    PlainText {
                        visible: (app.investigationBundleInfo.state || "").length > 0
                        Layout.fillWidth: true
                        text: app.investigationBundleInfo.state === "done" ? qsTr("Bundle source: %1 · evidence links: %2 · components: %3 · findings: %4 · %5").arg(app.investigationBundleInfo.sourceLabel || "").arg(app.investigationBundleInfo.evidenceCount || 0).arg(app.investigationBundleInfo.componentCount || 0).arg(app.investigationBundleInfo.findingCount || 0).arg(app.investigationBundleInfo.outputPath || app.investigationBundleInfo.bundleSchema || "") : (app.investigationBundleInfo.state === "failed" ? qsTr("Bundle operation failed: %1").arg(app.investigationBundleInfo.error || "") : qsTr("Working…"))
                        color: app.investigationBundleInfo.state === "failed" ? app.theme.danger : app.theme.muted
                        font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                    }
                }
            }

            Panel {
                Layout.fillWidth: true
                implicitHeight: previewCol.implicitHeight + 28
                ColumnLayout {
                    id: previewCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        PlainText { text: qsTr("REPORT PREVIEW"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        Item { Layout.fillWidth: true }
                        TechButton { small: true; text: qsTr("Preview TXT"); enabled: !!page.doc && app.reportPreviewState !== "running"; onClicked: app.previewReport("txt") }
                        TechButton { small: true; text: qsTr("Preview JSON"); enabled: !!page.doc && app.reportPreviewState !== "running"; onClicked: app.previewReport("json") }
                        TechButton { small: true; text: qsTr("Preview HTML"); enabled: !!page.doc && app.reportPreviewState !== "running"; onClicked: app.previewReport("html") }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        text: app.reportPreviewState === "running" ? qsTr("Recomputing report content from the immutable image snapshot in a background worker…")
                              : app.reportPreviewState === "failed" ? qsTr("Preview failed: %1").arg(app.reportPreview.error || qsTr("unknown error"))
                              : app.reportPreviewState === "done" ? qsTr("%1 preview · %2 byte(s) generated%3 — deterministic recomputation from the image snapshot; export writes the complete file.")
                                     .arg((app.reportPreview.format || "").toUpperCase())
                                     .arg(Math.round(app.reportPreview.byteCount || 0))
                                     .arg(app.reportPreview.truncated ? qsTr(" · excerpt limited to 12,000 characters") : "")
                              : qsTr("Generate a bounded plain-text preview before exporting. Preview never writes a file and never substitutes for the complete exported report.")
                        color: app.reportPreviewState === "failed" ? app.theme.danger : app.theme.muted
                        font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                    }
                    Rectangle {
                        visible: app.reportPreviewState === "done" && (app.reportPreview.text || "").length > 0
                        Layout.fillWidth: true; Layout.preferredHeight: 190
                        color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                        ScrollView {
                            anchors.fill: parent; anchors.margins: 8
                            TextArea {
                                readOnly: true
                                textFormat: Text.PlainText
                                text: app.reportPreview.text || ""
                                color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                                background: null
                            }
                        }
                    }
                }
            }

            Panel {
                Layout.fillWidth: true
                implicitHeight: manifestCol.implicitHeight + 28
                ColumnLayout {
                    id: manifestCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    PlainText { text: qsTr("PROJECT MANIFESTS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Project manifests carry metadata and annotations only: image references and SHA-256 values, bookmarks, notes, user GUID labels, saved searches, reusable profiles, artifact version history and comparison history. They never contain firmware bytes, analysis cache payloads or AI conversation history. Import creates a brand-new project, refuses existing targets and rolls back on validation failure."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    RowLayout {
                        spacing: 8
                        TechButton { text: qsTr("Export project manifest…"); enabled: app.projectOpen; onClicked: app.exportManifestDialog() }
                        TechButton { text: qsTr("Import manifest as new project…"); onClicked: app.importManifestDialog() }
                        TechButton { text: qsTr("Backup database…"); enabled: app.projectOpen; onClicked: app.backupProjectDialog() }
                        TechButton { text: qsTr("Restore backup…"); onClicked: app.restoreBackupDialog() }
                        Item { Layout.fillWidth: true }
                        PlainText { text: app.projectOpen ? qsTr("Open project: %1").arg(app.projectInfo.imageCount || 0) + qsTr(" image(s)") : qsTr("No project open"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10 }
                    }
                }
            }

            Panel {
                Layout.fillWidth: true
                implicitHeight: workspaceCol.implicitHeight + 28
                ColumnLayout {
                    id: workspaceCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    PlainText { text: qsTr("WORKSPACE BACKUP & HEALTH (METADATA ONLY)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("Create consistent metadata-only snapshots of the open project and/or selected research corpus plus a SHA-256 manifest and optional non-secret settings. Firmware artifact bytes, raw logs, NVRAM values and private keys are never copied. Health inspection and backup verification are read-only; restore always creates a brand-new directory and never deletes the original workspace or backup."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11 }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        TechButton { text: app.workspaceInfo.state === "running" && app.workspaceInfo.operation === "health" ? qsTr("Inspecting…") : qsTr("Inspect workspace health"); enabled: app.workspaceInfo.state !== "running" && (app.projectOpen || app.researchCorpusDir.length > 0 || app.investigationInfo.corpusDir !== undefined); onClicked: app.workspaceInspectHealth(page.verifyDigests) }
                        CheckBox { id: verifyDigestsBox; text: qsTr("Verify image SHA-256 digests (bounded)"); checked: false; onToggled: page.verifyDigests = checked; font.family: app.theme.uiFont; font.pixelSize: 10; palette.windowText: app.theme.text }
                        TechButton { text: qsTr("Back up workspace…"); primary: true; enabled: app.workspaceInfo.state !== "running" && (app.projectOpen || app.researchCorpusDir.length > 0 || app.investigationInfo.corpusDir !== undefined); onClicked: app.workspaceBackupDialog() }
                        TechButton { text: qsTr("Verify backup…"); enabled: app.workspaceInfo.state !== "running"; onClicked: app.workspaceVerifyBackupDialog() }
                        TechButton { text: qsTr("Restore to new workspace…"); enabled: app.workspaceInfo.state !== "running"; onClicked: app.workspaceRestoreBackupDialog() }
                        TechButton { small: true; text: qsTr("Cancel"); visible: app.workspaceInfo.state === "running"; onClicked: app.workspaceCancel() }
                        Item { Layout.fillWidth: true }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: workspaceStatus.implicitHeight + 16
                        radius: 4; color: app.theme.bg; border.width: 1
                        border.color: app.workspaceInfo.state === "failed" ? app.theme.danger : (app.workspaceInfo.healthy === false ? app.theme.warning : app.theme.border)
                        PlainText {
                            id: workspaceStatus
                            anchors.fill: parent; anchors.margins: 8; wrapMode: Text.Wrap
                            text: {
                                var info = app.workspaceInfo || {}
                                if (!info.state || info.state === "idle") return info.message || qsTr("No workspace operation has been run in this session.")
                                var lines = [qsTr("Operation: %1 · State: %2").arg(info.operation || "workspace").arg(info.state)]
                                if (info.message) lines.push(info.message)
                                if (info.error) lines.push(qsTr("Error: %1").arg(info.error))
                                if (info.healthy !== undefined && info.operation === "health") {
                                    lines.push(info.healthy ? qsTr("Health: no structural issues detected.") : qsTr("Health: findings require review; no data was modified."))
                                    var errs = info.errors || []
                                    var warns = info.warnings || []
                                    if (errs.length > 0) lines.push(qsTr("Errors: %1").arg(errs.join(" | ")))
                                    if (warns.length > 0) lines.push(qsTr("Warnings: %1").arg(warns.join(" | ")))
                                }
                                if (info.operation === "backup" && info.backupDir) lines.push(qsTr("Backup: %1 · manifest SHA-256: %2").arg(info.backupDir).arg(info.manifestSha256 || ""))
                                if (info.operation === "verify" && info.valid !== undefined) lines.push(qsTr("Valid: %1 · manifest SHA-256: %2").arg(info.valid ? qsTr("yes") : qsTr("no")).arg(info.manifestSha256 || ""))
                                if (info.operation === "restore" && info.targetDir) {
                                    lines.push(qsTr("Restored target: %1").arg(info.targetDir))
                                    if (info.restoredProjectPath) lines.push(qsTr("Project: %1 (schema v%2, migrated=%3)").arg(info.restoredProjectPath).arg(info.projectSchemaVersion || "").arg(info.projectMigratedOnRestore === true ? qsTr("yes") : qsTr("no")))
                                    if (info.restoredCorpusDir) lines.push(qsTr("Corpus: %1 (schema v%2, migrated=%3)").arg(info.restoredCorpusDir).arg(info.corpusSchemaVersion || "").arg(info.corpusMigratedOnRestore === true ? qsTr("yes") : qsTr("no")))
                                }
                                if (info.redacted) lines.push(qsTr("Redacted: yes (explicit markers before digest/signature)"))
                                return lines.join("\n")
                            }
                            color: app.workspaceInfo.state === "failed" ? app.theme.danger : app.theme.muted
                            font.family: app.theme.monoFont; font.pixelSize: 9
                        }
                    }
                }
            }

            Panel {
                Layout.fillWidth: true
                implicitHeight: histCol.implicitHeight + 28
                ColumnLayout {
                    id: histCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    RowLayout {
                        Layout.fillWidth: true
                        PlainText { text: qsTr("EXPORT HISTORY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        Item { Layout.fillWidth: true }
                        PlainText { text: app.projectOpen ? qsTr("Stored in the open project when reporting from its workspace") : qsTr("Open a project to retain export history"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: Math.min(180, Math.max(46, app.exportHistoryModel.count * 27 + 28))
                        color: app.theme.bg; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                        ColumnLayout {
                            anchors.fill: parent; spacing: 0
                            Rectangle { Layout.fillWidth: true; Layout.preferredHeight: 24; color: app.theme.surface2
                                RowLayout { anchors.fill: parent; anchors.leftMargin: 8; anchors.rightMargin: 8; spacing: 8
                                    PlainText { text: qsTr("FORMAT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 56 }
                                    PlainText { text: qsTr("IMAGE SHA-256"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 160 }
                                    PlainText { text: qsTr("OUTPUT PATH"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.fillWidth: true }
                                    PlainText { text: qsTr("EXPORTED (UTC)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; Layout.preferredWidth: 150 }
                                }
                            }
                            ListView {
                                Layout.fillWidth: true; Layout.fillHeight: true
                                clip: true; model: app.projectOpen ? app.exportHistoryModel : null
                                delegate: RowLayout {
                                    width: parent ? parent.width : 0; height: 26; spacing: 8
                                    anchors.leftMargin: 8; anchors.rightMargin: 8
                                    PlainText { text: ("" + model.format).toUpperCase(); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 56 }
                                    PlainText { text: model.imageSha ? model.imageSha.substring(0, 16) + "…" : "-"; color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.preferredWidth: 160 }
                                    PlainText { text: model.path; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle; Layout.fillWidth: true }
                                    PlainText { text: model.exportedAt; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; Layout.preferredWidth: 150; elide: Text.ElideRight }
                                }
                            }
                        }
                        PlainText { visible: !app.projectOpen || app.exportHistoryModel.count === 0; anchors.centerIn: parent; text: qsTr("No export history records in the open project."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 11 }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Export history records project reports, structural comparison exports, dependency graph exports and project manifests. CLI runs do not modify projects."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                }
            }
        }
    }
}
