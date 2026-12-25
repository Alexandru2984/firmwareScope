import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

Item {
    id: page
    property var themeModes: ["dark", "light", "system"]
    property var themeLabels: [qsTr("Dark"), qsTr("Light"), qsTr("System")]
    property var langs: ["en", "ro"]
    property var langLabels: ["English", "Română"]
    property var providers: ["ollama", "llamacpp"]
    property var providerLabels: [qsTr("Ollama (local API)"), qsTr("llama.cpp server (OpenAI-compatible)")]
    property string layoutName: ""

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("PREFERENCES AND INTEGRATIONS")
        title: qsTr("Settings")
        subtitle: qsTr("Local preferences only. FirmwareScope never downloads or installs Ghidra, Java, models or packages automatically.")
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

            // Appearance and hex defaults
            Panel {
                Layout.fillWidth: true
                implicitHeight: appCol.implicitHeight + 28
                ColumnLayout {
                    id: appCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 10
                    PlainText { text: qsTr("APPEARANCE, LANGUAGE AND HEX VIEWER DEFAULTS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    GridLayout {
                        Layout.fillWidth: true; columns: 4; columnSpacing: 12; rowSpacing: 9
                        PlainText { text: qsTr("Theme"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        ComboBox {
                            id: themeCombo
                            Layout.preferredWidth: 190
                            model: page.themeLabels
                            currentIndex: page.themeModes.indexOf(app.themeMode)
                            onActivated: app.themeMode = page.themeModes[index]
                        }
                        PlainText { text: qsTr("Interface language"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: langCombo
                            Layout.preferredWidth: 190
                            model: page.langLabels
                            currentIndex: page.langs.indexOf(app.language)
                            onActivated: app.language = page.langs[index]
                        }
                        PlainText { text: qsTr("Bytes per hex row"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        ComboBox {
                            id: bprCombo
                            Layout.preferredWidth: 190
                            model: [8, 16, 32]
                            currentIndex: app.bytesPerRow === 8 ? 0 : app.bytesPerRow === 32 ? 2 : 1
                            onActivated: app.bytesPerRow = model[index]
                        }
                        PlainText { text: qsTr("Hex byte grouping"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: groupCombo
                            Layout.preferredWidth: 190
                            model: [1, 2, 4, 8, 16]
                            currentIndex: app.grouping === 1 ? 0 : app.grouping === 2 ? 1 : app.grouping === 4 ? 2 : app.grouping === 8 ? 3 : 4
                            onActivated: app.grouping = model[index]
                        }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Changing the language reinstalls the Qt translator and reloads the QML presentation; open documents and analysis results are preserved. The hexadecimal viewer is read-only in every theme."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                }
            }

            // Workspace layouts
            Panel {
                Layout.fillWidth: true
                implicitHeight: layoutCol.implicitHeight + 28
                ColumnLayout {
                    id: layoutCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 8
                    PlainText { text: qsTr("WORKSPACE LAYOUT PRESETS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Save the current sidebar, inspector and dock sizes as named local presets (up to 32). Image documents remain independent tabs; presets change workspace dimensions only and are stored in local application settings, not in project manifests."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        PlainText { text: qsTr("Sidebar %1 px · Inspector %2 px · Dock %3 px").arg(app.sidebarWidth).arg(app.inspectorWidth).arg(app.dockHeight); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 10; Layout.fillWidth: true }
                        TechButton { small: true; text: qsTr("Reset layout"); onClicked: app.resetLayout() }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        TextField {
                            Layout.preferredWidth: 220
                            placeholderText: qsTr("New layout preset name")
                            text: page.layoutName
                            onTextEdited: page.layoutName = text
                            font.family: app.theme.monoFont; font.pixelSize: 11
                            color: app.theme.text; placeholderTextColor: app.theme.faint
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: parent.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        TechButton { small: true; text: qsTr("Save current layout"); enabled: page.layoutName.trim().length > 0; onClicked: { app.saveLayoutPreset(page.layoutName); page.layoutName = "" } }
                        ComboBox {
                            Layout.preferredWidth: 220
                            model: app.layoutPresets
                            displayText: count > 0 ? qsTr("Apply saved preset…") : qsTr("No saved presets")
                            enabled: count > 0
                            onActivated: app.applyLayoutPreset(model[index])
                            font.family: app.theme.uiFont; font.pixelSize: 11
                        }
                    }
                    Flow {
                        Layout.fillWidth: true; spacing: 6
                        Repeater {
                            model: app.layoutPresets
                            Rectangle {
                                height: 26; radius: 3; color: app.theme.surface2; border.width: 1; border.color: app.theme.border
                                implicitWidth: presetRow.implicitWidth + 12
                                RowLayout {
                                    id: presetRow
                                    anchors.centerIn: parent; spacing: 5
                                    PlainText { text: modelData; color: app.theme.text; font.family: app.theme.monoFont; font.pixelSize: 9 }
                                    TechButton { small: true; text: qsTr("Apply"); onClicked: app.applyLayoutPreset(modelData) }
                                    TechButton { small: true; text: qsTr("×"); danger: true; onClicked: app.removeLayoutPreset(modelData) }
                                }
                            }
                        }
                    }
                }
            }

            // Managed persistent tools
            Panel {
                Layout.fillWidth: true
                implicitHeight: managedCol.implicitHeight + 28
                ColumnLayout {
                    id: managedCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 7
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        PlainText { text: qsTr("MANAGED USER-SPACE TOOLS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                        Item { Layout.fillWidth: true }
                        TechButton { small: true; text: qsTr("Refresh registry"); onClicked: app.refreshManagedTools() }
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Managed tools stay in the application-owned user data directory and are recorded with version, source, archive SHA-256, manifest SHA-256 and recorded file checksums in registry.json. Unrelated directories without a FirmwareScope manifest are never changed. Offline checks detect missing, modified, incompatible and unmanaged states; no sudo, package manager, shell startup or network access is used."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    PlainText { Layout.fillWidth: true; text: qsTr("Managed root: %1 · registry %2").arg(app.managedToolsSummary.root || qsTr("unavailable")).arg(app.managedToolsSummary.registryOk ? qsTr("valid") : qsTr("unavailable/invalid")); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle }
                    PlainText { visible: (app.managedToolsSummary.error || "").length > 0; Layout.fillWidth: true; text: app.managedToolsSummary.error || ""; color: app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                    PlainText { visible: app.managedTools.length === 0; Layout.fillWidth: true; text: qsTr("No tool directories are registered under the managed root. Install the optional portable Ghidra archive with tools/install_ghidra_portable.py or configure an existing installation above."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    Column {
                        Layout.preferredWidth: 0
                        Layout.fillWidth: true
                        spacing: 7
                        visible: managedToolsRep.count > 0
                        Repeater {
                            id: managedToolsRep
                            model: app.managedTools
                            Rectangle {
                                width: parent.width; height: managedRow.implicitHeight + 14; radius: 4
                                color: app.theme.bg; border.width: 1
                                border.color: modelData.status === "ok" ? app.theme.border : modelData.status === "unmanaged" ? app.theme.border : app.theme.warning
                                ColumnLayout {
                                    id: managedRow
                                    anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; anchors.margins: 8; spacing: 3
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 8
                                        PlainText { text: (modelData.id || "") + " · " + (modelData.version || qsTr("version unknown")); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 11; font.weight: Font.DemiBold }
                                        PlainText { text: (modelData.status || "").toUpperCase(); color: modelData.status === "ok" ? app.theme.success : modelData.status === "unmanaged" ? app.theme.faint : app.theme.warning; font.family: app.theme.monoFont; font.pixelSize: 9; Layout.fillWidth: true }
                                        PlainText { text: modelData.statusDetail || ""; color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9; elide: Text.ElideRight; Layout.maximumWidth: 420 }
                                    }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Path: %1 · manifest %2 · archive %3").arg(modelData.installPath || "").arg((modelData.manifestSha256 || "").substring(0, 12)).arg((modelData.archiveSha256 || "").substring(0, 12)); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; elide: Text.ElideMiddle }
                                    PlainText { Layout.fillWidth: true; text: qsTr("Provenance: %1 · source: %2 · installed: %3").arg(modelData.provenance || "").arg(modelData.source || "").arg(modelData.installedAt || ""); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 9; wrapMode: Text.Wrap }
                                }
                            }
                        }
                    }
                }
            }

            // Ghidra
            Panel {
                Layout.fillWidth: true
                implicitHeight: ghCol.implicitHeight + 28
                ColumnLayout {
                    id: ghCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 9
                    PlainText { text: qsTr("OPTIONAL GHIDRA HEADLESS INTEGRATION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Use an existing user-installed Ghidra distribution. FirmwareScope never downloads Ghidra or Java. The adapter validates analyzeHeadless and a Java 11+ runtime, copies the trusted packaged FirmwareScopeExport.java into an application-owned scripts directory, extracts only the explicitly selected executable into an isolated application-owned directory and invokes analyzeHeadless with an argument array (no shell)."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        PlainText { text: qsTr("Ghidra install directory"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
                        TextField {
                            id: ghidraField
                            Layout.fillWidth: true
                            text: app.ghidraInstallDir
                            placeholderText: qsTr("Explicit path, e.g. /opt/ghidra_11.3_PUBLIC (empty = discover GHIDRA_INSTALL_DIR and common paths)")
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                            onEditingFinished: { if (text !== app.ghidraInstallDir) app.ghidraInstallDir = text; app.checkGhidraInstallation() }
                            onAccepted: { app.ghidraInstallDir = text; app.checkGhidraInstallation() }
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: ghidraField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        TechButton { text: qsTr("Check installation"); onClicked: { if (ghidraField.text !== app.ghidraInstallDir) app.ghidraInstallDir = ghidraField.text; app.checkGhidraInstallation() } }
                    }
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: ghStatus.implicitHeight + 18
                        radius: 4
                        color: app.ghidraInstallation.valid ? Qt.rgba(app.theme.success.r, app.theme.success.g, app.theme.success.b, 0.10) : Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.10)
                        border.width: 1; border.color: app.ghidraInstallation.valid ? Qt.rgba(app.theme.success.r, app.theme.success.g, app.theme.success.b, 0.4) : Qt.rgba(app.theme.warning.r, app.theme.warning.g, app.theme.warning.b, 0.4)
                        PlainText {
                            id: ghStatus
                            anchors.fill: parent; anchors.margins: 9
                            text: app.ghidraInstallation.valid
                                  ? qsTr("Usable Ghidra installation: %1\nHeadless launcher: %2\nJava: %3 (%4) · Ghidra version: %5")
                                        .arg(app.ghidraInstallation.installDir || "").arg(app.ghidraInstallation.headlessScript || "").arg(app.ghidraInstallation.javaPath || "").arg(app.ghidraInstallation.javaVersion || "").arg(app.ghidraInstallation.ghidraVersion || qsTr("unknown"))
                                  : qsTr("Ghidra unavailable: %1\nAnalysis remains fully usable through built-in parsing and Capstone disassembly. You may enter an existing installation path above.").arg(app.ghidraInstallation.error || qsTr("Not checked yet."))
                            color: app.ghidraInstallation.valid ? app.theme.success : app.theme.warning
                            font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap
                        }
                    }
                }
            }

            // Local AI
            Panel {
                Layout.fillWidth: true
                implicitHeight: aiCol.implicitHeight + 28
                ColumnLayout {
                    id: aiCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 9
                    PlainText { text: qsTr("LOCAL AI ANALYSIS ASSISTANT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText { Layout.fillWidth: true; text: qsTr("Inference must stay local. Only loopback endpoints (127.0.0.0/8, ::1 or localhost) without credentials, queries or redirects are accepted. Firmware bytes are never sent wholesale: only a bounded, JSON-encoded evidence bundle with trust=untrusted_data markers and an explicit token budget is transmitted to the configured local server. FirmwareScope never starts inference servers or downloads models."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    GridLayout {
                        Layout.fillWidth: true; columns: 4; columnSpacing: 12; rowSpacing: 9
                        PlainText { text: qsTr("Local provider"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: providerCombo
                            Layout.preferredWidth: 280
                            model: page.providerLabels
                            currentIndex: page.providers.indexOf(app.aiProvider)
                            onActivated: app.aiProvider = page.providers[index]
                        }
                        PlainText { text: qsTr("Loopback endpoint"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        TextField {
                            id: endpointField
                            Layout.fillWidth: true
                            text: app.aiEndpoint
                            placeholderText: app.aiProvider === "ollama" ? "http://127.0.0.1:11434" : "http://127.0.0.1:8080"
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                            onEditingFinished: app.aiEndpoint = text
                            onAccepted: app.aiEndpoint = text
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: endpointField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        PlainText { text: qsTr("Model identifier"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        TextField {
                            id: modelField
                            Layout.fillWidth: true
                            text: app.aiModel
                            placeholderText: qsTr("Enter a locally installed model, or select after Refresh models")
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text; placeholderTextColor: app.theme.faint
                            onEditingFinished: app.aiModel = text
                            onAccepted: app.aiModel = text
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: modelField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        PlainText { text: qsTr("Discovered models"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        RowLayout {
                            Layout.fillWidth: true; Layout.columnSpan: 3; spacing: 8
                            ComboBox {
                                id: modelsCombo
                                Layout.preferredWidth: 300
                                model: app.aiModels
                                currentIndex: -1
                                displayText: app.aiModels.length > 0 ? qsTr("Select a discovered local model…") : qsTr("No models discovered yet")
                                onActivated: { app.aiModel = app.aiModels[index]; modelField.text = app.aiModels[index] }
                            }
                            TechButton { text: qsTr("Refresh models"); onClicked: app.refreshAiModels() }
                            PlainText { text: app.aiModels.length > 0 ? qsTr("%1 local model(s) advertised").arg(app.aiModels.length) : qsTr("Mock/local HTTP providers are queried only on this explicit action"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                        }
                        PlainText { text: qsTr("Context budget (tokens)"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        TextField {
                            id: budgetField
                            Layout.preferredWidth: 94
                            text: "" + app.aiContextBudget
                            validator: IntValidator { bottom: 64; top: 32768 }
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                            onEditingFinished: app.aiContextBudget = parseInt(text) || 4096
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: budgetField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        PlainText { text: qsTr("Max generated tokens"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        TextField {
                            id: maxTokField
                            Layout.preferredWidth: 94
                            text: "" + app.aiMaxTokens
                            validator: IntValidator { bottom: 1; top: 8192 }
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                            onEditingFinished: app.aiMaxTokens = parseInt(text) || 512
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: maxTokField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        PlainText { text: qsTr("Temperature"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        RowLayout {
                            Layout.columnSpan: 3; spacing: 8
                            Slider {
                                Layout.preferredWidth: 240
                                from: 0.0; to: 2.0; stepSize: 0.05
                                value: app.aiTemperature
                                onMoved: app.aiTemperature = value
                            }
                            PlainText { text: app.aiTemperature.toFixed(2); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 11 }
                            CheckBox { text: qsTr("Stream response"); checked: app.aiStreaming; onToggled: app.aiStreaming = checked }
                            CheckBox { text: qsTr("Save conversations to the open project (explicit opt-in)"); checked: app.aiSaveToProject; onToggled: app.aiSaveToProject = checked }
                        }
                        PlainText { text: qsTr("Request timeout (ms)"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        RowLayout {
                            Layout.columnSpan: 3; spacing: 8
                            TextField {
                                id: timeoutField
                                Layout.preferredWidth: 110
                                text: "" + app.aiTimeoutMs
                                validator: IntValidator { bottom: 1000; top: 600000 }
                                font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                                onEditingFinished: app.aiTimeoutMs = parseInt(text) || 180000
                                background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: timeoutField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                            }
                            PlainText { Layout.fillWidth: true; text: qsTr("1,000–600,000 ms (default 180,000) · one active chat request · 2 MiB response cap · 8 MiB request cap · 2 MiB decompressed context text budget"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        }
                    }
                    PlainText {
                        Layout.fillWidth: true
                        visible: (app.aiModel + "").trim().length === 0 || ((app.aiEndpoint + "").indexOf("127.") < 0 && (app.aiEndpoint + "").indexOf("localhost") < 0 && (app.aiEndpoint + "").indexOf("::1") < 0)
                        text: qsTr("Assistant status: no local model is selected or the endpoint is not obviously loopback. The Assistant page will report exact validation errors before any request is sent.")
                        color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                    }
                }
            }

            // Keyboard shortcuts and accessibility
            Panel {
                Layout.fillWidth: true
                implicitHeight: keysCol.implicitHeight + 28
                ColumnLayout {
                    id: keysCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 6
                    PlainText { text: qsTr("KEYBOARD SHORTCUTS AND ACCESSIBILITY"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: qsTr("Ctrl+O: open image\nCtrl+W: close active image tab\nCtrl+Tab: switch image tab\nCtrl+Shift+F: global evidence search\nCtrl+E: Firmware Explorer\nCtrl+H: Hex Viewer\nCtrl+K: Knowledge Explorer\nCtrl+B: Assistant\nCtrl+R: Relationship Graph\nF5: refresh baseline review\nF1: Settings and this shortcut list\nAlt+Left / Alt+Right: navigate back/forward through workspace history\nUp/Down/Left/Right in Firmware Explorer: move tree selection and expand/collapse\nEnter or Space on focused buttons: activate control\nMouse wheel in relationship and dependency graphs: zoom; drag: pan; double-click: expand/collapse")
                        color: app.theme.muted; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap; lineHeight: 1.25
                    }
                    PlainText { Layout.fillWidth: true; text: qsTr("Accessibility design uses native Qt controls, explicit keyboard focus, textual alternatives for painted graphs, plain-text rendering of untrusted firmware strings and high-DPI-friendly layouts. Physical desktop screen-reader and display-scaling verification is a manual checklist item in docs/accessibility.md and is not claimed as automated."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        TechButton { small: true; text: qsTr("Show first-run welcome"); onClicked: { app.resetOnboarding(); app.currentPage = "overview" } }
                        TechButton { small: true; text: qsTr("Open workspace backup & health"); onClicked: app.currentPage = "reports" }
                        Item { Layout.fillWidth: true }
                        PlainText { text: qsTr("Onboarding preference is stored locally; resetting never deletes project/corpus data."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    }
                }
            }

            // Safety and limitations
            Panel {
                Layout.fillWidth: true
                implicitHeight: safetyCol.implicitHeight + 28
                ColumnLayout {
                    id: safetyCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 6
                    PlainText { text: qsTr("SAFETY MODEL AND LIMITATIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    PlainText {
                        Layout.fillWidth: true
                        text: qsTr("FirmwareScope is an offline, read-only analysis application. It never flashes firmware, writes SPI flash, opens /dev/mem, modifies NVRAM/EFI variables or boot configuration, accesses raw block devices, installs kernel modules, executes imported modules/AML/scripts, downloads models or installs Ghidra/Java automatically. Firmware is treated as hostile binary input; offsets and sizes from headers are validated with checked arithmetic and bounds. Extraction never overwrites and rejects traversal, symlinks and unsafe names. Known limitations: LZMA-F86 and unknown GUID-defined processing are not decoded (UEFI standard and Tiano use bounded EDK2-derived decoders); no AML decoding; no signature verification; PDF uses Latin-1 built-in fonts; raw diff resynchronization is bounded by a lookahead; structural pairing of duplicate GUIDs and moved content is conservative.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap; lineHeight: 1.25
                    }
                }
            }
        }
    }
}
