import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var info: app.investigationInfo || ({})
    property var cases: app.investigationCases || []
    property var caseInfo: app.investigationCaseInfo || ({})
    property var observations: app.investigationObservations || []
    property var comparison: app.investigationComparisonInfo || ({})
    property var impact: app.investigationImpactInfo || ({})
    property var verification: app.investigationVerificationInfo || ({})
    property var reportInfo: app.investigationReportInfo || ({})
    property string corpusPath: info.corpusDir || ""
    property string caseIdField: "case-1"
    property string caseTitle: "Firmware investigation case"
    property string caseDescription: ""
    property string caseStatus: "open"
    property string caseFirmwareShas: ""
    property string caseNotes: ""
    property string templateId: "blank"
    property string evidenceId: "ev-1"
    property string evidenceKind: "firmware_artifact"
    property string evidenceDomain: "static_artifact"
    property string evidenceTitle: "Evidence reference"
    property string evidenceSha: ""
    property string evidenceSourceRef: ""
    property string evidenceAvailability: "available"
    property string hypothesisId: "hyp-1"
    property string hypothesisTitle: "Hypothesis"
    property string hypothesisStatement: ""
    property string findingId: "find-1"
    property string findingHypothesis: ""
    property string findingTitle: "Finding"
    property string findingStatement: ""
    property string findingClassification: "analyst_authored"
    property string linkSubjectKind: "hypothesis"
    property string linkSubjectId: ""
    property string linkEvidence: ""
    property string linkRelation: "supporting"
    property string linkNote: ""
    property string observationPath: ""
    property string compareLeft: "firmware:/usr/share/OVMF/OVMF_CODE_4M.fd"
    property string compareRight: ""
    property string semanticPath: ""
    property string bundleOutput: ""
    property string bundleTitle: ""
    property bool bundleRedact: true
    property bool bundleRedactNotes: false
    property string bundleSignKey: ""
    property string bundleSigner: "case-analyst"
    property bool bundleOverwrite: false
    property string bundleVerifyPath: ""
    property string bundleTrustedKey: ""
    property string reportFormat: "markdown"
    property string reportOutput: ""
    property bool reportOverwrite: false

    function clip(value, maxLength) {
        var s = (value === undefined || value === null) ? "" : ("" + value)
        return s.length > maxLength ? s.substring(0, maxLength) : s
    }

    function refreshDefaults() {
        if (app.investigationInfo && app.investigationInfo.corpusDir === undefined && page.corpusPath.length === 0 && app.researchCorpusDir && app.researchCorpusDir.length > 0)
            page.corpusPath = app.researchCorpusDir
    }
    Component.onCompleted: refreshDefaults()

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("PERSISTENT INVESTIGATION WORKBENCH · EVIDENCE-DRIVEN FORENSICS")
        title: qsTr("Investigation Workbench")
        subtitle: qsTr("Offline metadata-only cases, imported physical/virtual observations, domain-aware discrepancy matrices, hypotheses and findings, firmware change-impact projections, portable signed/redacted case bundles and deterministic reports. Temporal correlation never proves causation.")
    }

    ColumnLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom
        spacing: 6

        Rectangle {
            Layout.fillWidth: true
            height: 44
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6
            RowLayout {
                anchors.fill: parent; anchors.margins: 8; spacing: 6
                PlainText { text: qsTr("CORPUS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                TextField {
                    Layout.fillWidth: true; text: page.corpusPath
                    placeholderText: qsTr("Existing research corpus directory (metadata-only SQLite v3)")
                    font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint
                    background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                    onEditingFinished: page.corpusPath = text
                }
                TechButton { text: qsTr("Select corpus"); small: true; onClicked: app.investigationSetCorpus(page.corpusPath) }
                TechButton { text: qsTr("Refresh"); primary: true; small: true; enabled: page.info.state !== "running"; onClicked: app.investigationRefresh("", "") }
                TechButton { text: qsTr("Prepare knowledge graph"); small: true; onClicked: app.currentPage = "research" }
                PlainText {
                    Layout.fillWidth: true
                    text: page.info.state === "running" ? qsTr("Working: %1").arg(page.clip(page.info.message || "", 160))
                                                         : (page.info.error && page.info.error.length > 0 ? qsTr("Error: %1").arg(page.clip(page.info.error, 200))
                                                                          : qsTr("State: %1 · %2").arg(page.info.state || "idle").arg(page.clip(page.info.message || "", 160)))
                    color: page.info.state === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight
                }
            }
        }

        TabBar {
            id: invTabs
            Layout.fillWidth: true
            spacing: 2
            TabButton { text: qsTr("Cases & Evidence") }
            TabButton { text: qsTr("Observations, Platform & Bundles") }
        }

        StackLayout {
            Layout.fillWidth: true; Layout.fillHeight: true
            currentIndex: invTabs.currentIndex

            // Tab 0: cases, evidence, hypotheses, findings, timeline and report
            ScrollView {
                clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                ColumnLayout {
                    width: parent.width; spacing: 6

                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        PlainText { text: qsTr("CASES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        PlainText { Layout.fillWidth: true; text: qsTr("%1 case(s) in corpus").arg(page.cases.length); color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 9 }
                    }
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 128; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                        ListView {
                            anchors.fill: parent; anchors.margins: 4; clip: true; spacing: 2
                            model: page.cases
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: ListView.view.width; height: 34; radius: 3; color: page.caseInfo.case && page.caseInfo.case.id === modelData.id ? app.theme.selection : app.theme.surface2
                                RowLayout {
                                    anchors.fill: parent; anchors.margins: 4; spacing: 6
                                    PlainText { Layout.fillWidth: true; text: (modelData.id || "") + " · " + (modelData.title || "") + " [" + (modelData.status || "") + "]"; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideRight }
                                    TechButton { text: qsTr("Open"); small: true; onClicked: app.investigationOpenCase(modelData.id) }
                                }
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        PlainText { text: qsTr("CASE TEMPLATE (GUIDANCE ONLY; NEVER FABRICATES FINDINGS)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        ComboBox {
                            Layout.preferredWidth: 280
                            model: app.investigationTemplates
                            textRole: "title"
                            currentIndex: 0
                            onActivated: { page.templateId = model[index].id || "blank"; if (page.caseDescription.length === 0) page.caseDescription = model[index].description || "" }
                            Accessible.name: qsTr("Investigation template")
                        }
                        PlainText { Layout.fillWidth: true; wrapMode: Text.Wrap; text: qsTr("Templates add a checklist and suggested questions to case metadata only; evidence, hypotheses and findings remain analyst-authored."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.preferredWidth: 120; text: page.caseIdField; placeholderText: qsTr("Case id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseIdField = text }
                        TextField { Layout.preferredWidth: 190; text: page.caseTitle; placeholderText: qsTr("Case title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseTitle = text }
                        TextField { Layout.fillWidth: true; text: page.caseDescription; placeholderText: qsTr("Description (untrusted analyst text)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseDescription = text }
                        TextField { Layout.preferredWidth: 130; text: page.caseFirmwareShas; placeholderText: qsTr("Firmware SHA-256 (comma)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.caseFirmwareShas = text }
                        TechButton { text: qsTr("Create case"); primary: true; small: true; enabled: page.info.corpusDir !== undefined && page.caseIdField.length > 0 && page.caseTitle.length > 0 && page.info.state !== "running"; onClicked: app.investigationCreateCaseWithTemplate(page.caseIdField, page.caseTitle, page.caseDescription, page.caseStatus, page.caseFirmwareShas.length > 0 ? page.caseFirmwareShas.split(",").map(function(s){ return s.trim() }).filter(function(s){ return s.length > 0 }) : [], page.caseNotes.length > 0 ? [page.caseNotes] : [], page.templateId) }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("CASE OVERVIEW"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            if (!page.caseInfo.case) return qsTr("No case opened. Create or select a case above. Cases store metadata/evidence references only and never alter source firmware.")
                            var c = page.caseInfo.case
                            return qsTr("%1 — %2 [%3]\n%4\nEvidence references: %5 · Hypotheses: %6 · Findings: %7 · Timeline events: %8\nBundle verification records: %9")
                                .arg(c.id || "").arg(c.title || "").arg(c.status || "").arg(page.clip(c.description || "", 500))
                                .arg((page.caseInfo.evidence || []).length).arg((page.caseInfo.hypotheses || []).length).arg((page.caseInfo.findings || []).length)
                                .arg((page.caseInfo.timeline || []).length).arg((page.caseInfo.bundleVerifications || []).length)
                        }
                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        ComboBox { id: caseStatusBox; model: ["open", "active", "on_hold", "resolved", "closed", "archived"]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TechButton { text: qsTr("Update status"); small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationUpdateCaseStatus(page.caseInfo.case.id, caseStatusBox.currentText) }
                        PlainText { Layout.fillWidth: true; text: qsTr("Evidence availability is evaluated against this corpus; missing/moved/redacted/superseded references are not silently resolved."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("EVIDENCE BROWSER"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 128; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                        ListView {
                            anchors.fill: parent; anchors.margins: 4; clip: true; spacing: 2
                            model: page.caseInfo.evidence || []
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: ListView.view.width; height: 32; radius: 3; color: app.theme.surface2
                                PlainText {
                                    anchors.fill: parent; anchors.margins: 4; verticalAlignment: Text.AlignVCenter
                                    text: (modelData.id || "") + " · " + (modelData.kind || "") + " · " + (modelData.observationDomain || "") + " · " + (modelData.availability || "") + (modelData.resolvedInCorpus ? " (resolved)" : " (not resolved)") + " · " + page.clip(modelData.title || "", 100) + " · " + (modelData.sha256 || "").substring(0, 16)
                                    color: modelData.availability === "available" && modelData.resolvedInCorpus ? app.theme.text : app.theme.muted
                                    font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight
                                }
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.preferredWidth: 75; text: page.evidenceId; placeholderText: qsTr("Evidence id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.evidenceId = text }
                        TextField { Layout.preferredWidth: 110; text: page.evidenceKind; placeholderText: qsTr("Kind"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.evidenceKind = text }
                        ComboBox { model: ["static_artifact", "physical_hardware_observation", "virtual_machine_configuration", "virtual_runtime_observation", "synthetic_fixture", "external_tool_result", "analyst_interpretation"]; currentIndex: 0; onActivated: page.evidenceDomain = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TextField { Layout.fillWidth: true; text: page.evidenceTitle; placeholderText: qsTr("Title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.evidenceTitle = text }
                        TextField { Layout.preferredWidth: 150; text: page.evidenceSha; placeholderText: qsTr("SHA-256 (optional)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.evidenceSha = text }
                        TextField { Layout.preferredWidth: 150; text: page.evidenceSourceRef; placeholderText: qsTr("Source ref (observation:, firmware:)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.evidenceSourceRef = text }
                        TechButton { text: qsTr("Add evidence"); small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationAddEvidence(page.evidenceId, page.evidenceKind, page.evidenceDomain, page.evidenceTitle, page.evidenceSha, page.evidenceSourceRef, page.evidenceAvailability) }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("HYPOTHESES, FINDINGS & EVIDENCE LINKS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.preferredWidth: 70; text: page.hypothesisId; placeholderText: qsTr("Hyp id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.hypothesisId = text }
                        TextField { Layout.preferredWidth: 140; text: page.hypothesisTitle; placeholderText: qsTr("Hypothesis title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.hypothesisTitle = text }
                        TextField { Layout.fillWidth: true; text: page.hypothesisStatement; placeholderText: qsTr("Hypothesis statement (analyst-authored, untrusted text)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.hypothesisStatement = text }
                        TechButton { text: qsTr("Add hypothesis"); small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationAddHypothesis(page.hypothesisId, page.hypothesisTitle, page.hypothesisStatement) }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.preferredWidth: 65; text: page.findingId; placeholderText: qsTr("Finding id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.findingId = text }
                        TextField { Layout.preferredWidth: 80; text: page.findingHypothesis; placeholderText: qsTr("Hypothesis id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.findingHypothesis = text }
                        TextField { Layout.preferredWidth: 140; text: page.findingTitle; placeholderText: qsTr("Finding title"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.findingTitle = text }
                        TextField { Layout.fillWidth: true; text: page.findingStatement; placeholderText: qsTr("Finding statement (analyst-authored or derived interpretation)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.findingStatement = text }
                        ComboBox { model: ["analyst_authored", "derived_from_evidence", "parser_fact", "hypothesis_evaluation"]; onActivated: page.findingClassification = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TechButton { text: qsTr("Add finding"); small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationAddFinding(page.findingId, page.findingHypothesis, page.findingTitle, page.findingStatement, page.findingClassification) }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        ComboBox { model: ["hypothesis", "finding"]; onActivated: page.linkSubjectKind = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TextField { Layout.preferredWidth: 80; text: page.linkSubjectId; placeholderText: qsTr("Subject id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.linkSubjectId = text }
                        TextField { Layout.preferredWidth: 90; text: page.linkEvidence; placeholderText: qsTr("Evidence id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.linkEvidence = text }
                        ComboBox { model: ["supporting", "contradicting", "contextual"]; onActivated: page.linkRelation = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TextField { Layout.fillWidth: true; text: page.linkNote; placeholderText: qsTr("Analyst note (untrusted text)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.linkNote = text }
                        TechButton { text: qsTr("Link evidence"); small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationLinkEvidence(page.linkSubjectKind, page.linkSubjectId, page.linkEvidence, page.linkRelation, page.linkNote) }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            var out = []
                            var hs = page.caseInfo.hypotheses || []
                            for (var i = 0; i < hs.length; ++i) out.push("HYP " + hs[i].id + " [" + hs[i].status + "]: " + hs[i].title + " — " + page.clip(hs[i].statement, 240))
                            var fs = page.caseInfo.findings || []
                            for (var j = 0; j < fs.length; ++j) out.push("FIND " + fs[j].id + " [" + fs[j].classification + "]: " + fs[j].title + " — " + page.clip(fs[j].statement, 240))
                            var ls = page.caseInfo.evidenceLinks || []
                            for (var k = 0; k < ls.length; ++k) out.push("LINK " + ls[k].subjectKind + " " + ls[k].subjectId + " --" + ls[k].relation + "--> " + ls[k].evidenceId + " (" + ls[k].evidenceAvailability + "): " + page.clip(ls[k].note, 160))
                            return out.length > 0 ? out.join("\n") : qsTr("No hypotheses, findings or evidence links recorded in this case. Hypotheses remain distinct from established observations; findings are labelled analyst-authored or derived.")
                        }
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            var tl = page.caseInfo.timeline || []
                            if (tl.length === 0) return qsTr("Timeline: no recorded events.")
                            var out = []
                            for (var i = 0; i < tl.length && i < 16; ++i) out.push((tl[i].timestamp || "") + " · " + (tl[i].kind || "") + " · " + page.clip(tl[i].title || tl[i].id || "", 160))
                            return qsTr("TIMELINE (first %1 of %2):\n").arg(out.length).arg(tl.length) + out.join("\n") + qsTr("\nTemporal ordering is observation metadata; proximity does not prove causation.")
                        }
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("DETERMINISTIC CASE REPORT & AI CONTEXT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        ComboBox { model: ["json", "markdown", "html"]; onActivated: page.reportFormat = model[index]; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TextField { Layout.fillWidth: true; text: page.reportOutput; placeholderText: qsTr("Report output path (optional)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.reportOutput = text }
                        CheckBox { text: qsTr("Overwrite"); checked: page.reportOverwrite; onToggled: page.reportOverwrite = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                        TechButton { text: qsTr("Generate report"); primary: true; small: true; enabled: page.caseInfo.case !== undefined && page.info.state !== "running"; onClicked: app.investigationGenerateReport(page.caseInfo.case.id, page.reportFormat, page.reportOutput, page.reportOverwrite) }
                        TechButton { text: qsTr("Explain with Assistant"); small: true; enabled: !app.aiBusy; onClicked: app.askAssistant("investigation") }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: (page.reportInfo && page.reportInfo.ok === true) ? qsTr("Report generated (%1): %2 finding(s), %3 hypothesis(es), %4 missing-information item(s). Output: %5").arg(page.reportInfo.format || "").arg((page.reportInfo.findings || []).length).arg((page.reportInfo.hypotheses || []).length).arg((page.reportInfo.missingInformation || []).length).arg(page.reportInfo.output || "(not written)")
                              : qsTr("Reports include scope, evidence identities/provenance/availability, platform comparisons, change-impact projection, hypotheses/findings with supporting and contradicting evidence, verification history, missing data and limitations. HTML escapes untrusted fields.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9
                    }
                }
            }

            // Tab 1: observations, platform matrix, change impact, bundle export/verification
            ScrollView {
                clip: true; contentWidth: availableWidth; ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                ColumnLayout {
                    width: parent.width; spacing: 6

                    PlainText { text: qsTr("IMPORTED OBSERVATIONS (METADATA-ONLY EXCHANGE v1)"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        TextField { Layout.fillWidth: true; text: page.observationPath; placeholderText: qsTr("Exchange document JSON (platform_inventory, incident, telemetry, benchmark, virtual_laboratory_observation…)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.observationPath = text }
                        TechButton { text: qsTr("Validate & import"); primary: true; small: true; enabled: page.observationPath.length > 0 && page.info.state !== "running"; onClicked: app.investigationImportObservation(page.observationPath) }
                        TechButton { text: qsTr("Refresh observations"); small: true; enabled: page.info.state !== "running"; onClicked: app.investigationRefresh("", "") }
                    }
                    Rectangle {
                        Layout.fillWidth: true; Layout.preferredHeight: 120; radius: 4; color: app.theme.bg; border.width: 1; border.color: app.theme.border
                        ListView {
                            anchors.fill: parent; anchors.margins: 4; clip: true; spacing: 2
                            model: page.observations
                            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                            delegate: Rectangle {
                                width: ListView.view.width; height: 30; radius: 3; color: app.theme.surface2
                                PlainText {
                                    anchors.fill: parent; anchors.margins: 4; verticalAlignment: Text.AlignVCenter
                                    text: (modelData.sha256 || "").substring(0, 16) + " · " + (modelData.documentType || "") + " · " + (modelData.observationDomain || "") + " · " + page.clip(modelData.productName || modelData.documentId || "", 80) + " · " + (modelData.observedAt || "") + (modelData.synthetic ? " · SYNTHETIC" : "")
                                    color: modelData.synthetic ? app.theme.warning : app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight
                                }
                            }
                        }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: page.observations.length === 0 ? qsTr("No observations imported into this corpus. Imported metadata is validated (bounds, schema, capabilities, domains) before insertion and deduplicated by canonical digest; invalid documents create no partial records.") : qsTr("%1 observation document(s) stored as metadata only; duplicate imports are deduplicated by canonical digest. Source domains remain explicit.").arg(page.observations.length)
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("PLATFORM IDENTITY & DISCREPANCY MATRIX"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        TextField { Layout.fillWidth: true; text: page.compareLeft; placeholderText: qsTr("Left source spec: firmware:PATH | experiment:RESULT.json | observation:FILE | observation-sha:SHA | corpus-firmware:SHA"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.compareLeft = text }
                        TextField { Layout.fillWidth: true; text: page.compareRight; placeholderText: qsTr("Right source spec"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.compareRight = text }
                        TechButton { text: qsTr("Compare domains"); primary: true; small: true; enabled: page.compareLeft.length > 0 && page.compareRight.length > 0 && page.info.state !== "running"; onClicked: app.investigationComparePlatform(page.compareLeft, page.compareRight) }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            if (!page.comparison || page.comparison.ok !== true) return qsTr("No platform comparison loaded. Physical hardware observations, virtual laboratory observations, static firmware metadata and synthetic fixtures are compared only with explicit domain separation; differences are observations, not defects.")
                            var s = page.comparison.summary || {}
                            var c = s.counts || {}
                            return qsTr("Identity: %1 (%2) · domain relation: %3 · separated: %4\nRows: consistent %5 · different %6 · missing A %7 · missing B %8 · incomparable %9 · ambiguous %10 · unsupported %11\n%12")
                                .arg(s.identityStatus || "").arg(s.identityScope || "").arg(s.domainRelation || "").arg(s.domainSeparated ? "yes" : "no")
                                .arg(c.consistent || 0).arg(c.different || 0).arg(c.missing_source_a || 0).arg(c.missing_source_b || 0).arg(c.incomparable || 0).arg(c.ambiguous || 0).arg(c.unsupported || 0)
                                .arg((page.comparison.limitations || []).join(" "))
                        }
                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            var rows = page.comparison.rows || []
                            var out = []
                            for (var i = 0; i < rows.length && i < 32; ++i) {
                                if (rows[i].status === "consistent") continue
                                out.push(rows[i].field + " [" + rows[i].status + "] " + page.clip(rows[i].explanation || "", 200) + (rows[i].domainSeparated ? " (domain separated)" : ""))
                            }
                            return out.join("\n")
                        }
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 8
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("FIRMWARE CHANGE-IMPACT PROJECTION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        TextField { Layout.fillWidth: true; text: page.semanticPath; placeholderText: qsTr("Semantic comparison JSON (from 'compare --structural --json')"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.semanticPath = text }
                        TechButton { text: qsTr("Build change impact"); small: true; enabled: page.semanticPath.length > 0 && page.info.state !== "running"; onClicked: app.investigationBuildImpact(page.semanticPath) }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            if (!page.impact || page.impact.ok !== true) return qsTr("No change-impact projection loaded. Structural changes are separated from potential functional relevance; no vulnerability, performance, security-fix or vendor-intent conclusion is inferred.")
                            var ds = page.impact.domains || []
                            var out = []
                            for (var i = 0; i < ds.length; ++i) if ((ds[i].rowCount || 0) > 0) out.push(ds[i].title + " (" + ds[i].domain + "): " + ds[i].summary)
                            return qsTr("Change-impact rows: %1 across %2 domain(s).\n%3\n%4").arg(page.impact.totalRows || 0).arg(ds.length).arg(out.join("\n")).arg((page.impact.limitations || [])[0] || "")
                        }
                        color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("PORTABLE CASE BUNDLE · INTEGRITY · SIGNATURE · REDACTION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.fillWidth: true; text: page.bundleOutput; placeholderText: qsTr("Bundle output JSON path"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleOutput = text }
                        TextField { Layout.preferredWidth: 170; text: page.bundleTitle; placeholderText: qsTr("Bundle title (optional)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleTitle = text }
                        CheckBox { text: qsTr("Redact sensitive fields"); checked: page.bundleRedact; onToggled: page.bundleRedact = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                        CheckBox { text: qsTr("Redact notes"); checked: page.bundleRedactNotes; onToggled: page.bundleRedactNotes = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                        CheckBox { text: qsTr("Overwrite"); checked: page.bundleOverwrite; onToggled: page.bundleOverwrite = checked; font.family: app.theme.uiFont; font.pixelSize: 9; palette.windowText: app.theme.text }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.fillWidth: true; text: page.bundleSignKey; placeholderText: qsTr("Optional Ed25519 private key PEM path (never generated/stored automatically)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleSignKey = text }
                        TextField { Layout.preferredWidth: 130; text: page.bundleSigner; placeholderText: qsTr("Signer id"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleSigner = text }
                        TechButton { text: qsTr("Export metadata-only bundle"); primary: true; small: true; enabled: page.caseInfo.case !== undefined && page.bundleOutput.length > 0 && page.info.state !== "running"; onClicked: app.investigationExportBundle(page.caseInfo.case.id, page.bundleOutput, page.bundleTitle, page.bundleRedact, page.bundleRedactNotes, page.bundleSignKey, page.bundleSigner, page.bundleOverwrite) }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 4
                        TextField { Layout.fillWidth: true; text: page.bundleVerifyPath; placeholderText: qsTr("Bundle JSON to verify/inspect (read-only, no materialization)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleVerifyPath = text }
                        TextField { Layout.preferredWidth: 180; text: page.bundleTrustedKey; placeholderText: qsTr("Trusted public-key SHA-256 (optional)"); font.family: app.theme.monoFont; font.pixelSize: 9; color: app.theme.text; placeholderTextColor: app.theme.faint; background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 } onEditingFinished: page.bundleTrustedKey = text }
                        TechButton { text: qsTr("Verify bundle"); small: true; enabled: page.bundleVerifyPath.length > 0 && page.info.state !== "running"; onClicked: app.investigationVerifyBundle(page.bundleVerifyPath, page.bundleTrustedKey) }
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: {
                            if (!page.verification || Object.keys(page.verification).length === 0) return qsTr("No bundle verification result loaded. Manifest integrity, signature validity, signer trust and factual correctness are distinct states; redaction is applied before digest/signature generation.")
                            var v = page.verification.verification || ({})
                            return qsTr("Bundle: %1 · case %2 · SHA-256 %3\nIntegrity: %4 · Signature: %5 · Signer: %6\nSections %7 · evidence %8 · hypotheses %9 · findings %10 · observations %11 · bytes %12\n%13")
                                .arg(page.verification.bundleId || "").arg(page.verification.caseId || "").arg((page.verification.bundleSha256 || "").substring(0, 24))
                                .arg(v.integrityStatus || "").arg(v.signatureStatus || "").arg(v.signerStatus || "")
                                .arg(page.verification.sectionCount || 0).arg(page.verification.evidenceCount || 0).arg(page.verification.hypothesisCount || 0)
                                .arg(page.verification.findingCount || 0).arg(page.verification.observationCount || 0).arg(page.verification.bundleBytes || 0)
                                .arg(page.clip(page.verification.error || (v.errors || []).join("; "), 400))
                        }
                        color: (page.verification && page.verification.ok === false) ? app.theme.danger : app.theme.text
                        font.family: app.theme.monoFont; font.pixelSize: 9
                    }
                    PlainText {
                        Layout.fillWidth: true; wrapMode: Text.Wrap
                        text: qsTr("Privacy: default exports contain metadata/evidence references only and never embed firmware bytes, raw serial logs, NVRAM values or private keys. Redaction replaces selected fields with explicit [REDACTED:<category>] markers before manifest hashing and optional signing. Verification is structural and does not prove factual correctness.")
                        color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9
                    }
                }
            }
        }
    }
}
