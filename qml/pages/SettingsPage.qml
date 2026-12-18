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
                    Text { text: qsTr("APPEARANCE, LANGUAGE AND HEX VIEWER DEFAULTS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    GridLayout {
                        Layout.fillWidth: true; columns: 4; columnSpacing: 12; rowSpacing: 9
                        Text { text: qsTr("Theme"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        ComboBox {
                            id: themeCombo
                            Layout.preferredWidth: 190
                            model: page.themeLabels
                            currentIndex: page.themeModes.indexOf(app.themeMode)
                            onActivated: app.themeMode = page.themeModes[index]
                        }
                        Text { text: qsTr("Interface language"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: langCombo
                            Layout.preferredWidth: 190
                            model: page.langLabels
                            currentIndex: page.langs.indexOf(app.language)
                            onActivated: app.language = page.langs[index]
                        }
                        Text { text: qsTr("Bytes per hex row"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        ComboBox {
                            id: bprCombo
                            Layout.preferredWidth: 190
                            model: [8, 16, 32]
                            currentIndex: app.bytesPerRow === 8 ? 0 : app.bytesPerRow === 32 ? 2 : 1
                            onActivated: app.bytesPerRow = model[index]
                        }
                        Text { text: qsTr("Hex byte grouping"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: groupCombo
                            Layout.preferredWidth: 190
                            model: [1, 2, 4, 8, 16]
                            currentIndex: app.grouping === 1 ? 0 : app.grouping === 2 ? 1 : app.grouping === 4 ? 2 : app.grouping === 8 ? 3 : 4
                            onActivated: app.grouping = model[index]
                        }
                    }
                    Text { Layout.fillWidth: true; text: qsTr("Changing the language reinstalls the Qt translator and reloads the QML presentation; open documents and analysis results are preserved. The hexadecimal viewer is read-only in every theme."); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                }
            }

            // Ghidra
            Panel {
                Layout.fillWidth: true
                implicitHeight: ghCol.implicitHeight + 28
                ColumnLayout {
                    id: ghCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 9
                    Text { text: qsTr("OPTIONAL GHIDRA HEADLESS INTEGRATION"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Text { Layout.fillWidth: true; text: qsTr("Use an existing user-installed Ghidra distribution. FirmwareScope never downloads Ghidra or Java. The adapter validates analyzeHeadless and a Java 11+ runtime, copies the trusted packaged FirmwareScopeExport.java into an application-owned scripts directory, extracts only the explicitly selected executable into an isolated application-owned directory and invokes analyzeHeadless with an argument array (no shell)."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        Text { text: qsTr("Ghidra install directory"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12 }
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
                        Text {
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
                    Text { text: qsTr("LOCAL AI ANALYSIS ASSISTANT"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Text { Layout.fillWidth: true; text: qsTr("Inference must stay local. Only loopback endpoints (127.0.0.0/8, ::1 or localhost) without credentials, queries or redirects are accepted. Firmware bytes are never sent wholesale: only a bounded, JSON-encoded evidence bundle with trust=untrusted_data markers and an explicit token budget is transmitted to the configured local server. FirmwareScope never starts inference servers or downloads models."); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap }
                    GridLayout {
                        Layout.fillWidth: true; columns: 4; columnSpacing: 12; rowSpacing: 9
                        Text { text: qsTr("Local provider"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        ComboBox {
                            id: providerCombo
                            Layout.preferredWidth: 280
                            model: page.providerLabels
                            currentIndex: page.providers.indexOf(app.aiProvider)
                            onActivated: app.aiProvider = page.providers[index]
                        }
                        Text { text: qsTr("Loopback endpoint"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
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
                        Text { text: qsTr("Model identifier"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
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
                        Text { text: qsTr("Discovered models"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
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
                            Text { text: app.aiModels.length > 0 ? qsTr("%1 local model(s) advertised").arg(app.aiModels.length) : qsTr("Mock/local HTTP providers are queried only on this explicit action"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10 }
                        }
                        Text { text: qsTr("Context budget (tokens)"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        TextField {
                            id: budgetField
                            Layout.preferredWidth: 94
                            text: "" + app.aiContextBudget
                            validator: IntValidator { bottom: 64; top: 32768 }
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                            onEditingFinished: app.aiContextBudget = parseInt(text) || 4096
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: budgetField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        Text { text: qsTr("Max generated tokens"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 150 }
                        TextField {
                            id: maxTokField
                            Layout.preferredWidth: 94
                            text: "" + app.aiMaxTokens
                            validator: IntValidator { bottom: 1; top: 8192 }
                            font.family: app.theme.monoFont; font.pixelSize: 11; color: app.theme.text
                            onEditingFinished: app.aiMaxTokens = parseInt(text) || 512
                            background: Rectangle { color: app.theme.surface2; border.width: 1; border.color: maxTokField.activeFocus ? app.theme.accent : app.theme.border; radius: 4 }
                        }
                        Text { text: qsTr("Temperature"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
                        RowLayout {
                            Layout.columnSpan: 3; spacing: 8
                            Slider {
                                Layout.preferredWidth: 240
                                from: 0.0; to: 2.0; stepSize: 0.05
                                value: app.aiTemperature
                                onMoved: app.aiTemperature = value
                            }
                            Text { text: app.aiTemperature.toFixed(2); color: app.theme.secondary; font.family: app.theme.monoFont; font.pixelSize: 11 }
                            CheckBox { text: qsTr("Stream response"); checked: app.aiStreaming; onToggled: app.aiStreaming = checked }
                            CheckBox { text: qsTr("Save conversations to the open project (explicit opt-in)"); checked: app.aiSaveToProject; onToggled: app.aiSaveToProject = checked }
                        }
                        Text { text: qsTr("Request timeout (ms)"); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; Layout.preferredWidth: 170 }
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
                            Text { Layout.fillWidth: true; text: qsTr("1,000–600,000 ms (default 180,000) · one active chat request · 2 MiB response cap · 8 MiB request cap · 2 MiB decompressed context text budget"); color: app.theme.faint; font.family: app.theme.monoFont; font.pixelSize: 10; wrapMode: Text.Wrap }
                        }
                    }
                    Text {
                        Layout.fillWidth: true
                        visible: (app.aiModel + "").trim().length === 0 || ((app.aiEndpoint + "").indexOf("127.") < 0 && (app.aiEndpoint + "").indexOf("localhost") < 0 && (app.aiEndpoint + "").indexOf("::1") < 0)
                        text: qsTr("Assistant status: no local model is selected or the endpoint is not obviously loopback. The Assistant page will report exact validation errors before any request is sent.")
                        color: app.theme.warning; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
                    }
                }
            }

            // Safety and limitations
            Panel {
                Layout.fillWidth: true
                implicitHeight: safetyCol.implicitHeight + 28
                ColumnLayout {
                    id: safetyCol; anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top; spacing: 6
                    Text { text: qsTr("SAFETY MODEL AND LIMITATIONS"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; font.letterSpacing: 1.0; font.weight: Font.DemiBold }
                    Text {
                        Layout.fillWidth: true
                        text: qsTr("FirmwareScope is an offline, read-only analysis application. It never flashes firmware, writes SPI flash, opens /dev/mem, modifies NVRAM/EFI variables or boot configuration, accesses raw block devices, installs kernel modules, executes imported modules/AML/scripts, downloads models or installs Ghidra/Java automatically. Firmware is treated as hostile binary input; offsets and sizes from headers are validated with checked arithmetic and bounds. Extraction never overwrites and rejects traversal, symlinks and unsafe names. Known limitations: LZMA-F86 and unknown GUID-defined processing are not decoded (UEFI standard and Tiano use bounded EDK2-derived decoders); no AML decoding; no signature verification; PDF uses Latin-1 built-in fonts; raw diff resynchronization is bounded by a lookahead; structural pairing of duplicate GUIDs and moved content is conservative.")
                        color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 11; wrapMode: Text.Wrap; lineHeight: 1.25
                    }
                }
            }
        }
    }
}
