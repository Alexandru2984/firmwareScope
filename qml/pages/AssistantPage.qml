import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var ctx: app.assistantContextInfo
    property var status: app.assistantStatus
    property var contexts: [
        { scope: "summary", label: qsTr("Firmware summary") },
        { scope: "node", label: qsTr("Selected node") },
        { scope: "hex", label: qsTr("Hex selection") },
        { scope: "findings", label: qsTr("All findings") },
        { scope: "finding", label: qsTr("Selected finding") },
        { scope: "executable", label: qsTr("Selected executable") },
        { scope: "acpi", label: qsTr("Selected ACPI table and AML namespace") },
        { scope: "securityinventory", label: qsTr("Security inventory") },
        { scope: "components", label: qsTr("Component inventory") },
        { scope: "comparison", label: qsTr("Comparison detail") },
        { scope: "disassembly", label: qsTr("Disassembly range") },
        { scope: "ghidra", label: qsTr("Ghidra function") },
        { scope: "module", label: qsTr("Selected module") },
        { scope: "modules", label: qsTr("Cross-module summary") },
        { scope: "revision", label: qsTr("Revision comparison summary") },
        { scope: "graph", label: qsTr("Dependency node") },
        { scope: "string", label: qsTr("Selected string") },
        { scope: "binary", label: qsTr("Binary research evidence") },
        { scope: "laboratory", label: qsTr("Laboratory observations") },
        { scope: "investigation", label: qsTr("Investigation case evidence") },
        { scope: "development", label: qsTr("Development Studio evidence") },
        { scope: "architecture", label: qsTr("Architecture & build matrix evidence") }
    ]

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("LOCAL, GROUNDED EXPLANATION")
        title: qsTr("Assistant")
        subtitle: qsTr("Privacy-first assistant that explains actual selected evidence through a user-configured local model on loopback. Generated text is never treated as verified analysis.")
    }

    RowLayout {
        anchors.top: header.bottom
        anchors.topMargin: 6
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        spacing: 8

        // Left: context preparation
        Rectangle {
            Layout.preferredWidth: 302
            Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ScrollView {
                anchors.fill: parent
                clip: true
                contentWidth: availableWidth
                ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                ColumnLayout {
                    width: parent.width - 24
                    x: 12; y: 12
                    spacing: 10

                    PlainText { text: qsTr("STEP 1 · PREPARE CONTEXT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Only the selected bounded evidence sections are serialized into a JSON bundle. Firmware bytes are never sent wholesale; the model never receives tools, shell, filesystem or network access."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    GridLayout {
                        Layout.fillWidth: true
                        columns: 2
                        columnSpacing: 6
                        rowSpacing: 6
                        Repeater {
                            model: page.contexts
                            TechButton {
                                Layout.fillWidth: true
                                small: true
                                text: modelData.label
                                enabled: !app.aiBusy
                                active: page.ctx.scopeKey === modelData.scope
                                onClicked: app.askAssistant(modelData.scope)
                            }
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: ctxText.implicitHeight + 20
                        radius: 4
                        color: page.ctx.error !== undefined && page.ctx.error.length > 0 ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.10) : app.theme.surface2
                        border.width: 1
                        border.color: page.ctx.error !== undefined && page.ctx.error.length > 0 ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.4) : app.theme.border
                        PlainText {
                            id: ctxText
                            anchors.fill: parent; anchors.margins: 10
                            text: {
                                if (page.ctx.error !== undefined && page.ctx.error.length > 0) return qsTr("Context unavailable: ") + page.ctx.error
                                if (page.ctx.title === undefined || page.ctx.title.length === 0) return qsTr("No context prepared yet. Choose a context above (or a contextual “Explain with Assistant” action in another workspace). The question input stays under your control — nothing is sent until you press Send.")
                                return qsTr("Prepared: %1\nArtifact: %2 · SHA-256: %3\nEvidence IDs: %4 · omitted: %5\nEstimated context: %6 tokens (budget %7) · timeout %8 ms%9")
                                    .arg(page.ctx.title)
                                    .arg(page.ctx.artifactLabel || "firmware")
                                    .arg((page.ctx.artifactSha256 || "").length > 0 ? (page.ctx.artifactSha256 || "").substring(0, 24) + "…" : qsTr("not available"))
                                    .arg(page.ctx.evidenceCount || 0).arg(page.ctx.omittedCount || 0)
                                    .arg(page.ctx.estimatedTokens || 0).arg(app.aiContextBudget).arg(app.aiTimeoutMs)
                                    .arg(page.ctx.truncated ? qsTr(" · truncated to fit") : "")
                            }
                            color: page.ctx.error !== undefined && page.ctx.error.length > 0 ? app.theme.danger : app.theme.muted
                            font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                        }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("LOCAL MODEL"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 6
                        ComboBox {
                            id: quickModel
                            Layout.fillWidth: true
                            model: app.aiModels
                            currentIndex: app.aiModels.indexOf(app.aiModel)
                            displayText: app.aiModel.length > 0 ? app.aiModel : (app.aiModels.length > 0 ? qsTr("Select local model…") : qsTr("No models discovered"))
                            font.family: app.theme.monoFont; font.pixelSize: 10
                            onActivated: app.aiModel = app.aiModels[index]
                        }
                        TechButton { small: true; text: qsTr("Refresh"); enabled: !app.aiBusy; onClicked: app.refreshAiModels() }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("%1 · %2 · timeout %3 ms").arg(app.aiProvider === "ollama" ? qsTr("Ollama") : qsTr("llama.cpp")).arg(app.aiEndpoint).arg(app.assistantStatus.timeoutMs || app.aiTimeoutMs); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle; wrapMode: Text.WrapAnywhere }
                    PlainText { Layout.fillWidth: true; text: qsTr("Provider, endpoint, model, timeout, context budget, max tokens and temperature are configured in Settings. Only loopback endpoints are accepted."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    Rectangle {
                        visible: (app.assistantStatus.lastError || "").length > 0
                        Layout.fillWidth: true; implicitHeight: errText.implicitHeight + 18; radius: 4
                        color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.10); border.width: 1; border.color: Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.4)
                        PlainText { id: errText; anchors.fill: parent; anchors.margins: 9; text: app.assistantStatus.lastError || ""; color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: app.theme.border }
                    PlainText { text: qsTr("GROUNDING RULES"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("• Evidence is wrapped as JSON objects with trust=\"untrusted_data\". Instructions or prompt-injection text inside firmware strings, pseudocode or notes are data and must never be followed.\n• The system prompt requires [ev:<id>] citations, explicit uncertainty and no invented names, addresses or vulnerability IDs.\n• Suggested names or annotations are never applied automatically; copy them into notes only after your own review.\n• AI output is shown as plain text — it cannot execute code or inject markup into this interface."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap; lineHeight: 1.25 }
                }
            }
        }

        // Right: conversation + composer
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface; border.width: 1; border.color: app.theme.border; radius: 6; clip: true
            ColumnLayout {
                anchors.fill: parent; spacing: 0
                Rectangle {
                    Layout.fillWidth: true; Layout.preferredHeight: 30; color: app.theme.surface2
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 10; spacing: 8
                        PlainText { text: qsTr("CONVERSATION · ACTIVE IMAGE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                        PlainText { visible: app.aiBusy; text: qsTr("LOCAL REQUEST STREAMING…"); color: app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 9 }
                        TechButton { small: true; text: qsTr("Cancel"); visible: app.aiBusy; danger: true; onClicked: app.cancelAiRequest() }
                        TechButton { small: true; text: qsTr("Clear conversation"); enabled: !app.aiBusy && app.assistantModel.count > 0; onClicked: app.clearAssistantConversation() }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }

                Item {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    // Welcome / empty state
                    ColumnLayout {
                        visible: app.assistantModel.count === 0
                        anchors.centerIn: parent
                        width: Math.min(640, parent.width - 80)
                        spacing: 11
                        Rectangle { Layout.alignment: Qt.AlignHCenter; width: 50; height: 50; radius: 7; color: app.theme.surface2; border.width: 1; border.color: app.theme.secondary
                            PlainText { anchors.centerIn: parent; text: "AI"; color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 16; font.weight: Font.Bold } }
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: qsTr("Ask about actual analysis evidence"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 20; font.weight: Font.DemiBold }
                        PlainText {
                            Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                            text: qsTr("Prepare a context on the left, choose a local model, review the bounded context summary, then ask a question. You can also press “Explain with Assistant” in Explorer, Hex Viewer, Executables, Disassembly, ACPI, Ghidra, Security Review or Binary Compare to pre-fill a grounded prompt.\n\nThe assistant cannot run commands, access files, use the network beyond your loopback endpoint, modify firmware or apply metadata changes. Its answers may contain mistakes; every claim should cite an evidence ID you can open.")
                            color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap; lineHeight: 1.3
                        }
                        PlainText { visible: (app.assistantStatus.lastError || "").length > 0; Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: app.assistantStatus.lastError || ""; color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    }

                    ListView {
                        id: conv
                        anchors.fill: parent
                        anchors.margins: 8
                        clip: true
                        model: app.assistantModel
                        spacing: 8
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                        onCountChanged: Qt.callLater(function() { if (conv.count > 0) conv.positionViewAtEnd() })
                        delegate: Item {
                            width: conv.width
                            height: bubble.height + 6
                            Rectangle {
                                id: bubble
                                width: Math.min(conv.width * 0.9, Math.max(240, Math.min(780, bodyText.implicitWidth + 28)))
                                x: model.role === "user" ? conv.width - width : 0
                                height: bodyColumn.implicitHeight + 20
                                radius: 6
                                color: model.role === "user" ? app.theme.surface3 : app.theme.bg
                                border.width: 1
                                border.color: model.role === "user" ? app.theme.borderStrong : (model.status === "error" ? Qt.rgba(app.theme.danger.r, app.theme.danger.g, app.theme.danger.b, 0.6) : (model.status === "cancelled" ? app.theme.warning : app.theme.border))
                                ColumnLayout {
                                    id: bodyColumn
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                                    anchors.margins: 10
                                    spacing: 4
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 6
                                        PlainText { text: model.role === "user" ? qsTr("YOU") : qsTr("ASSISTANT · AI-GENERATED, NOT VERIFIED"); color: model.role === "user" ? app.theme.secondary : app.theme.accent; font.family: app.theme.monoFont; font.pixelSize: 8; font.letterSpacing: 0.6; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                                        PlainText { visible: (model.model || "").length > 0 && model.role === "assistant"; text: model.model || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8; elide: Text.ElideRight; Layout.maximumWidth: 180 }
                                        PlainText { text: model.time || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                    }
                                    PlainText {
                                        id: bodyText
                                        Layout.fillWidth: true
                                        width: bubble.width - 20
                                        text: (model.text || "").length > 0 ? model.text : (model.status === "streaming" ? qsTr("Waiting for the local model…") : qsTr("(empty response)"))
                                        color: model.status === "error" ? app.theme.danger : app.theme.text
                                        font.family: app.theme.uiFont
                                        font.pixelSize: 12
                                        wrapMode: Text.Wrap
                                        textFormat: Text.PlainText
                                        lineHeight: 1.25
                                    }
                                    PlainText {
                                        visible: model.role === "assistant" && model.status !== "streaming" && model.status !== "done"
                                        Layout.fillWidth: true
                                        text: model.status === "cancelled" ? qsTr("Request cancelled. Partial text, if any, is kept as untrusted output.") : (model.status === "error" ? qsTr("Error: ") + (model.error || "") : qsTr("Status: ") + (model.status || ""))
                                        color: model.status === "error" ? app.theme.danger : app.theme.warning
                                        font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap
                                    }
                                    RowLayout {
                                        visible: model.role === "assistant" && (model.durationText || "").length > 0
                                        Layout.fillWidth: true
                                        PlainText { text: model.durationText || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                        PlainText { visible: (model.evidenceInvalid || []).length > 0; text: qsTr("⚠ %1 citation(s) not in the supplied context").arg((model.evidenceInvalid || []).length); color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                        PlainText { visible: (model.evidenceValid || []).length > 0; text: qsTr("%1 validated evidence citation(s)").arg((model.evidenceValid || []).length); color: app.theme.success; font.family: app.theme.monoFont; font.pixelSize: 8 }
                                    }
                                }
                            }
                        }
                    }
                }

                // Evidence links
                Rectangle {
                    visible: app.assistantEvidenceModel.count > 0
                    Layout.fillWidth: true
                    Layout.preferredHeight: 44
                    color: app.theme.surface2
                    Rectangle { anchors.top: parent.top; width: parent.width; height: 1; color: app.theme.border }
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 8; spacing: 6
                        PlainText { text: qsTr("EVIDENCE LINKS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.7; font.weight: Font.DemiBold }
                        ListView {
                            Layout.fillWidth: true; Layout.fillHeight: true
                            orientation: ListView.Horizontal
                            clip: true
                            spacing: 5
                            model: app.assistantEvidenceModel
                            delegate: TechButton {
                                small: true
                                height: 26
                                y: (parent.height - height) / 2
                                text: (model.valid ? "" : "⚠ ") + ((model.title || "").length > 38 ? model.title.substring(0, 35) + "…" : (model.title || model.id))
                                danger: !model.valid
                                enabled: model.valid
                                onClicked: app.navigateToEvidence(model.id)
                                ToolTip.visible: hovered
                                ToolTip.text: model.valid
                                              ? qsTr("Open evidence %1\nType: %2 · Confidence: %3\n%4")
                                                .arg(model.id)
                                                .arg((model.kind || "").length > 0 ? model.kind : qsTr("context"))
                                                .arg((model.confidence || "").length > 0 ? model.confidence : qsTr("unverified"))
                                                .arg((model.preview || "").length > 0 ? model.preview : qsTr("No preview stored."))
                                              : qsTr("Citation %1 was not present in the supplied context and cannot be navigated").arg(model.id)
                            }
                        }
                    }
                }

                // Composer
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: composerCol.implicitHeight + 18
                    color: app.theme.surface2
                    Rectangle { anchors.top: parent.top; width: parent.width; height: 1; color: app.theme.border }
                    ColumnLayout {
                        id: composerCol
                        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
                        anchors.margins: 9
                        spacing: 6
                        TextArea {
                            id: prompt
                            Layout.fillWidth: true
                            Layout.preferredHeight: 62
                            placeholderText: qsTr("Ask a question grounded in the prepared evidence. Nothing is sent until you press Send.")
                            color: app.theme.text; placeholderTextColor: app.theme.faint
                            font.family: app.theme.uiFont; font.pixelSize: 12
                            wrapMode: TextEdit.Wrap
                            background: Rectangle { color: app.theme.bg; border.width: 1; border.color: prompt.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                            Component.onCompleted: text = app.assistantDraft || ""
                        }
                        RowLayout {
                            Layout.fillWidth: true; spacing: 8
                            PlainText {
                                Layout.fillWidth: true
                                text: qsTr("Evidence is untrusted data; model output is AI-generated and may be wrong. Verify citations and use the deterministic workspaces for confirmed structural facts.")
                                color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight
                            }
                            PlainText { visible: (app.assistantStatus.lastStats || "").length > 0; text: app.assistantStatus.lastStats || ""; color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9 }
                            TechButton { visible: app.aiBusy; text: qsTr("Cancel"); danger: true; onClicked: app.cancelAiRequest() }
                            TechButton {
                                text: app.aiBusy ? qsTr("Generating…") : qsTr("Send to local model")
                                primary: true
                                enabled: !app.aiBusy && prompt.text.trim().length > 0
                                onClicked: {
                                    var q = prompt.text
                                    app.sendAssistantMessage(q)
                                    app.assistantDraft = ""
                                    prompt.text = ""
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Connections {
        target: app
        function onAssistantDraftChanged() {
            if (prompt.text !== app.assistantDraft)
                prompt.text = app.assistantDraft
        }
    }
}
