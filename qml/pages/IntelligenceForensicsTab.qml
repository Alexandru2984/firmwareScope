import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: root
    objectName: "intelForensicsTab"
    property var investigations: app.intelInvestigations || []
    property var investigation: app.intelInvestigation || ({})
    property var annotations: app.intelAnnotations || []
    property var timeline: app.intelTimeline || ({})
    property var reportInfo: app.intelForensicsReport || ({})
    property var selected: app.intelSelected || ({})
    property string newTitle: ""
    property string newDescription: ""
    property string annText: ""
    property string annClassification: "note"
    property string annTargetType: "module"
    property string annTargetId: ""
    property string annTargetPath: ""
    property string annTags: ""
    property string annEventTime: ""
    property string reportFormat: "json"
    property string reportPath: ""
    property bool reportOverwrite: false

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 5
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: forensicsNote.implicitHeight + 12
            color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.08)
            border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.35); radius: 4
            PlainText {
                id: forensicsNote
                anchors.fill: parent; anchors.margins: 6
                text: qsTr("Investigation workspace separates immutable evidence identities (verified SHA-256, cache key and snapshot digest) from mutable analyst annotations/notes/tags/classifications. Timeline events are derived only from parsed metadata values (filesystem mtime, PE COFF TimeDateStamp, parsed X.509 validity) or explicit analyst-supplied dates; no timestamps are invented, and metadata dates are not trusted release chronology. Certificate presence or validity never establishes trust, signature validity or compromise.")
                color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap
            }
        }
        RowLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 7
            Rectangle {
                Layout.preferredWidth: 340; Layout.fillHeight: true
                color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 7; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width; spacing: 4
                        PlainText { text: qsTr("FORENSIC INVESTIGATIONS (%1)").arg(root.investigations.length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        TextField { Layout.fillWidth: true; objectName: "intelForensicsTitleField"; text: root.newTitle; placeholderText: qsTr("New investigation title"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; onTextEdited: root.newTitle = text }
                        TextField { Layout.fillWidth: true; text: root.newDescription; placeholderText: qsTr("Description / scope (optional)"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; onTextEdited: root.newDescription = text }
                        RowLayout {
                            spacing: 4
                            TechButton { objectName: "intelForensicsCreateButton"; text: qsTr("Create investigation"); primary: true; small: true; enabled: root.newTitle.trim().length > 0; onClicked: { app.intelCreateInvestigation(root.newTitle, root.newDescription); root.newTitle = ""; root.newDescription = "" } }
                            TechButton { text: qsTr("Refresh"); small: true; onClicked: app.intelRefreshForensics() }
                        }
                        Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                        PlainText { Layout.fillWidth: true; visible: root.investigations.length === 0; text: qsTr("No forensic investigations exist in this workspace. Create one, then link a verified immutable analysis snapshot as evidence."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        Repeater {
                            model: root.investigations
                            Rectangle {
                                Layout.fillWidth: true; implicitHeight: invCol.implicitHeight + 10; radius: 3
                                color: (root.investigation.id || "") === (modelData.id || "") ? app.theme.selection : app.theme.surface
                                border.width: 1; border.color: app.theme.border
                                ColumnLayout {
                                    id: invCol
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                    PlainText { Layout.fillWidth: true; text: (modelData.title || "") + " · " + (modelData.id || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                                    PlainText { Layout.fillWidth: true; text: qsTr("updated %1 · evidence links %2").arg(modelData.updatedAt || "").arg((modelData.evidence || []).length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                    TechButton { text: qsTr("Select investigation"); small: true; onClicked: app.intelSelectInvestigation(modelData.id || "") }
                                }
                            }
                        }
                    }
                }
            }
            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true
                color: app.theme.surface2; border.width: 1; border.color: app.theme.border; radius: 4; clip: true
                ScrollView {
                    anchors.fill: parent; anchors.margins: 8; clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                    ColumnLayout {
                        width: parent.width; spacing: 5
                        PlainText { Layout.fillWidth: true; visible: (root.investigation.id || "").length === 0; text: qsTr("Select or create a forensic investigation to manage immutable evidence links, mutable analyst annotations, metadata-derived timeline events and deterministic forensic report exports."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 4; visible: (root.investigation.id || "").length > 0
                            PlainText { Layout.fillWidth: true; text: (root.investigation.title || "") + " · " + (root.investigation.id || ""); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 13; font.weight: Font.DemiBold; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Scope: %1").arg(root.investigation.description || ""); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("Immutable evidence identities are bound to verified stored analysis snapshots. Linked evidence is never modified by annotations."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            RowLayout {
                                spacing: 4
                                TechButton { objectName: "intelForensicsLinkButton"; text: qsTr("Link selected immutable analysis"); small: true; enabled: (root.selected.sha256 || "").length > 0; onClicked: app.intelLinkSelectedEvidence() }
                                PlainText { Layout.fillWidth: true; text: (root.selected.sha256 || "").length > 0 ? qsTr("Selected: %1 (%2)").arg(root.selected.imageName || "").arg(root.clip(root.selected.sha256 || "", 24)) : qsTr("Select a stored analysis first to link evidence."); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight }
                            }
                            Repeater {
                                model: root.investigation.evidence || []
                                Rectangle {
                                    Layout.fillWidth: true; implicitHeight: evCol.implicitHeight + 10; radius: 3
                                    color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                    ColumnLayout {
                                        id: evCol
                                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                        PlainText { Layout.fillWidth: true; text: (modelData.label || "") + " · role " + (modelData.role || "") + " · " + (modelData.size || 0) + " B"; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("cache %1 · SHA-256 %2 · snapshot digest %3").arg(modelData.cacheKey || "").arg(modelData.sha256 || "").arg(modelData.snapshotDigest || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.WrapAnywhere }
                                        TechButton { text: qsTr("Unlink evidence"); small: true; onClicked: app.intelUnlinkEvidence(modelData.cacheKey || "") }
                                    }
                                }
                            }
                            PlainText { Layout.fillWidth: true; visible: (root.investigation.evidence || []).length === 0; text: qsTr("No immutable evidence is linked to this investigation yet."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("MUTABLE ANALYST ANNOTATIONS (%1)").arg(root.annotations.length); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 4
                                ComboBox { Layout.preferredWidth: 120; model: ["note", "observation", "hypothesis", "conclusion", "todo"]; onActivated: root.annClassification = currentText }
                                TextField { Layout.fillWidth: true; objectName: "intelAnnotationTextField"; text: root.annText; placeholderText: qsTr("Analyst note/interpretation text (mutable; never immutable evidence)"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; onTextEdited: root.annText = text }
                            }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 4
                                TextField { Layout.preferredWidth: 120; text: root.annTargetType; placeholderText: qsTr("target type"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.annTargetType = text }
                                TextField { Layout.fillWidth: true; text: root.annTargetId; placeholderText: qsTr("target id / GUID / finding id"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.annTargetId = text }
                                TextField { Layout.fillWidth: true; text: root.annTargetPath; placeholderText: qsTr("target firmware path"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.annTargetPath = text }
                            }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 4
                                TextField { Layout.preferredWidth: 160; text: root.annTags; placeholderText: qsTr("tags (comma separated)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.annTags = text }
                                TextField { Layout.preferredWidth: 220; text: root.annEventTime; placeholderText: qsTr("analyst date (ISO-8601, optional)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.annEventTime = text }
                                TechButton { objectName: "intelAnnotationSaveButton"; text: qsTr("Save annotation"); primary: true; small: true; enabled: root.annText.trim().length > 0; onClicked: { app.intelAddAnnotation(root.annText, root.annClassification, root.annTargetType, root.annTargetId, root.annTargetPath, root.annTags, root.annEventTime); root.annText = "" } }
                            }
                            Repeater {
                                model: root.annotations
                                Rectangle {
                                    Layout.fillWidth: true; implicitHeight: annCol.implicitHeight + 10; radius: 3
                                    color: app.theme.surface; border.width: 1; border.color: app.theme.border
                                    ColumnLayout {
                                        id: annCol
                                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 5; spacing: 2
                                        PlainText { Layout.fillWidth: true; text: (modelData.classification || "") + " · " + (modelData.author || "") + " · target " + (modelData.targetType || "") + " " + (modelData.targetId || modelData.targetPath || ""); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: modelData.text || ""; color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                        PlainText { Layout.fillWidth: true; text: qsTr("tags [%1] · analyst date %2 · updated %3 · id %4").arg((modelData.tags || []).join(", ")).arg(modelData.eventTimestamp || "none").arg(modelData.updatedAt || "").arg(modelData.id || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                                        TechButton { text: qsTr("Remove annotation"); small: true; onClicked: app.intelRemoveAnnotation(modelData.id || "") }
                                    }
                                }
                            }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("TIMELINE (PARSED METADATA ONLY, SEPARATE FROM ANALYST DATES)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            PlainText { Layout.fillWidth: true; text: qsTr("Metadata-derived events: %1 · analyst-supplied date events: %2%3").arg((root.timeline.metadataEvents || []).length).arg((root.timeline.analystEvents || []).length).arg(root.timeline.truncated ? qsTr(" (truncated at bounds)") : ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            Repeater {
                                model: (root.timeline.metadataEvents || []).slice(0, 80)
                                PlainText { Layout.fillWidth: true; text: (modelData.timestamp || "") + " [" + (modelData.timestampSource || "") + " · " + (modelData.confidence || "") + "] " + (modelData.description || "") + " — " + (modelData.limitation || ""); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            }
                            Repeater {
                                model: (root.timeline.analystEvents || []).slice(0, 80)
                                PlainText { Layout.fillWidth: true; text: (modelData.timestamp || "") + " [analyst_supplied] " + (modelData.description || ""); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                            }
                            Repeater { model: (root.timeline.limitations || []).slice(0, 16); PlainText { Layout.fillWidth: true; text: "• " + modelData; color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap } }
                            Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                            PlainText { text: qsTr("DETERMINISTIC FORENSIC REPORT EXPORT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.weight: Font.DemiBold }
                            RowLayout {
                                Layout.fillWidth: true; spacing: 5
                                ComboBox { Layout.preferredWidth: 90; model: ["json", "html"]; onActivated: root.reportFormat = currentText }
                                TextField { Layout.fillWidth: true; text: root.reportPath; placeholderText: qsTr("Forensic report output path (never overwritten unless allowed)"); color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; onTextEdited: root.reportPath = text }
                                CheckBox { text: qsTr("Allow overwrite"); checked: root.reportOverwrite; onToggled: root.reportOverwrite = checked }
                                TechButton { objectName: "intelForensicReportButton"; text: qsTr("Export forensic report"); primary: true; small: true; enabled: root.reportPath.trim().length > 0 && (root.reportInfo.state || "") !== "running"; onClicked: app.intelExportForensicReport(root.reportFormat, root.reportPath, root.reportOverwrite) }
                            }
                            PlainText { Layout.fillWidth: true; visible: (root.reportInfo.message || "").length > 0; text: root.reportInfo.message || ""; color: (root.reportInfo.state || "") === "done" ? app.theme.success : ((root.reportInfo.state || "") === "failed" ? app.theme.warning : app.theme.muted); font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                            PlainText { Layout.fillWidth: true; text: qsTr("JSON/HTML reports include immutable structure inventories, UEFI module maps, semantic diffs, graph exports, Ghidra tool provenance and analyst notes. Analytical content is protected by an analyticalDigest; mutable annotations and volatile execution metadata are separated."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 8; wrapMode: Text.Wrap }
                        }
                    }
                }
            }
        }
    }
}
