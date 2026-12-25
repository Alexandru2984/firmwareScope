import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import FirmwareScope 1.0
import "../components"

Item {
    id: page
    property var doc: app.activeDocument
    property bool ready: !!page.doc && page.doc.entropyState === "done" && page.doc.entropySummary.ok === true

    function statKey(i) {
        var keys = [qsTr("MEAN ENTROPY"), qsTr("MINIMUM"), qsTr("MAXIMUM"), qsTr("WINDOWS ≥ 7.5"), qsTr("WINDOW SIZE")]
        return keys[i] || ""
    }
    function statValue(i) {
        if (!page.doc || !page.doc.entropySummary) return ""
        var s = page.doc.entropySummary
        if (i === 0) return (s.meanEntropy || 0).toFixed(3)
        if (i === 1) return (s.minEntropy || 0).toFixed(3)
        if (i === 2) return (s.maxEntropy || 0).toFixed(3)
        if (i === 3) return "" + (s.highWindows || 0)
        return "" + (s.windowSize || 4096)
    }
    function statSub(i) {
        if (i === 4) return qsTr("bytes per point")
        if (i === 3) return qsTr("of %1 windows").arg((page.doc && page.doc.entropySummary ? page.doc.entropySummary.windowCount : 0) || 0)
        return qsTr("bits / byte")
    }
    function statColor(i) {
        if (i === 0) return app.theme.secondary
        if (i === 1) return app.theme.text
        if (i === 2) return page.doc && page.doc.entropySummary && (page.doc.entropySummary.maxEntropy || 0) >= 7.5 ? app.theme.accent : app.theme.text
        if (i === 3) return app.theme.accent
        return app.theme.muted
    }

    PageHeader {
        id: header
        anchors.left: parent.left; anchors.right: parent.right; anchors.top: parent.top
        eyebrow: qsTr("STATISTICAL OVERVIEW")
        title: qsTr("Entropy")
        subtitle: qsTr("Shannon entropy over fixed-size windows (default 4,096 bytes). High entropy may indicate compression, encryption or random data — it is not proof of encryption.")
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
            implicitHeight: 62
            RowLayout {
                anchors.fill: parent; spacing: 8
                TechButton {
                    text: page.doc && page.doc.entropyState === "running" ? qsTr("Computing entropy…") : qsTr("Compute entropy")
                    primary: true
                    enabled: !!page.doc && page.doc.entropyState !== "running"
                    onClicked: app.runEntropy()
                }
                PlainText {
                    Layout.fillWidth: true
                    text: !page.doc ? qsTr("Open an image to compute window entropy.")
                          : page.doc.entropyState === "running" ? qsTr("Computing window entropy in a background worker…")
                          : page.doc.entropyState === "failed" ? qsTr("Entropy analysis failed: %1").arg(page.doc.entropyError)
                          : page.ready ? qsTr("Analysis parameters: window size %1 bytes · mean %2 · min %3 · max %4 bits/byte · %5 window(s) at or above 7.5 bits/byte")
                              .arg(page.doc.entropySummary.windowSize || 4096).arg((page.doc.entropySummary.meanEntropy || 0).toFixed(3))
                              .arg((page.doc.entropySummary.minEntropy || 0).toFixed(3)).arg((page.doc.entropySummary.maxEntropy || 0).toFixed(3)).arg(page.doc.entropySummary.highWindows || 0)
                          : qsTr("Entropy has not been computed for this image.")
                    color: page.doc && page.doc.entropyState === "failed" ? app.theme.danger : app.theme.muted
                    font.family: app.theme.monoFont; font.pixelSize: 10; elide: Text.ElideRight
                }
                TechButton { text: qsTr("Explain with Assistant"); enabled: !!page.doc; onClicked: app.askAssistant("summary") }
            }
        }

        // Summary cards
        RowLayout {
            Layout.fillWidth: true
            visible: page.ready
            spacing: 8
            Repeater {
                model: 5
                Rectangle {
                    Layout.fillWidth: true; height: 66; radius: 5; color: app.theme.surface; border.width: 1; border.color: app.theme.border
                    Rectangle { x: 0; y: 10; width: 2; height: parent.height - 20; color: page.statColor(index) }
                    ColumnLayout { anchors.fill: parent; anchors.leftMargin: 14; anchors.topMargin: 8; spacing: 0
                        PlainText { text: page.statKey(index); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 8; font.letterSpacing: 0.8; font.weight: Font.DemiBold }
                        PlainText { text: page.statValue(index); color: page.statColor(index); font.family: app.theme.monoFont; font.pixelSize: 21; font.weight: Font.DemiBold }
                        PlainText { text: page.statSub(index); color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: app.theme.surface
            border.width: 1; border.color: app.theme.border; radius: 6; clip: true

            ColumnLayout {
                anchors.fill: parent; spacing: 0
                Rectangle {
                    Layout.fillWidth: true; Layout.preferredHeight: 28; color: app.theme.surface2
                    RowLayout { anchors.fill: parent; anchors.leftMargin: 12; anchors.rightMargin: 12
                        PlainText { text: qsTr("SHANNON ENTROPY · BITS PER BYTE"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9; font.letterSpacing: 0.9; font.weight: Font.DemiBold; Layout.fillWidth: true }
                        PlainText { visible: page.ready; text: qsTr("Wheel: zoom around cursor · Drag when zoomed: pan · Double-click: reset · Click: jump to hex offset"); color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 9 }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: app.theme.border }
                }
                Item {
                    Layout.fillWidth: true; Layout.fillHeight: true
                    EntropyChart {
                        id: chart
                        anchors.fill: parent
                        points: page.ready ? page.doc.entropyPoints : []
                        backgroundColor: app.theme.bg
                        gridColor: Qt.rgba(app.theme.border.r, app.theme.border.g, app.theme.border.b, 0.9)
                        lineColor: app.theme.secondary
                        fillColor: Qt.rgba(app.theme.secondary.r, app.theme.secondary.g, app.theme.secondary.b, 0.18)
                        textColor: app.theme.muted
                        highColor: app.theme.accent
                        onPointClicked: function(offset, length, entropy) {
                            app.goToHexOffset(offset, Math.max(64, length))
                        }
                    }
                    ColumnLayout {
                        visible: !page.ready
                        anchors.centerIn: parent
                        width: Math.min(620, parent.width - 80)
                        spacing: 9
                        PlainText { Layout.alignment: Qt.AlignHCenter; text: page.doc && page.doc.entropyState === "failed" ? qsTr("Entropy analysis could not be completed") : qsTr("No entropy profile yet"); color: app.theme.text; font.family: app.theme.uiFont; font.pixelSize: 19; font.weight: Font.DemiBold }
                        PlainText {
                            Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                            text: page.doc && page.doc.entropyState === "failed" ? page.doc.entropyError
                                  : page.doc && page.doc.entropyState === "running" ? qsTr("Computing window entropy in a background worker…")
                                  : qsTr("Run the entropy analysis to populate the chart from actual byte windows. High entropy can come from compression, already-compressed media, encryption or random data; this chart never labels a region as encrypted on its own. Clicking a point jumps to that offset in Hex Viewer.")
                            color: app.theme.muted; font.family: app.theme.uiFont; font.pixelSize: 12; wrapMode: Text.Wrap
                        }
                        TechButton { Layout.alignment: Qt.AlignHCenter; visible: !!page.doc && page.doc.entropyState !== "running"; text: qsTr("Compute entropy"); primary: true; onClicked: app.runEntropy() }
                    }
                }
            }
        }

        PlainText {
            Layout.fillWidth: true
            text: qsTr("Entropy is computed in bits/byte over non-overlapping windows. A uniformly random or strongly encrypted block approaches 8 bits/byte; low-entropy regions may contain code, tables, padding or repetitive data. Correlation with structural boundaries and hex inspection is required before drawing conclusions.")
            color: app.theme.faint; font.family: app.theme.uiFont; font.pixelSize: 10; wrapMode: Text.Wrap
        }
    }
}
