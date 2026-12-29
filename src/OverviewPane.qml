import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ScrollView {
    id: root
    contentWidth: availableWidth
    clip: true

    property var info: backend.summary

    function levelColor(level) {
        if (level === "good") return "#5be08b"
        if (level === "warn") return theme.accent
        if (level === "bad") return "#ff7b89"
        return "#8cb8ff"
    }

    function levelBg(level) {
        if (level === "good") return "#172b1f"
        if (level === "warn") return "#2d2616"
        if (level === "bad") return "#2e1a1f"
        return "#1b2434"
    }

    ColumnLayout {
        width: root.availableWidth
        spacing: 14

        Item { height: 2 }

        // Top 2-column grid: Metadata + Mitigations/Findings.
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            spacing: 14

            // Left Card: Metadata & Hashes.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredWidth: 1
                Layout.alignment: Qt.AlignTop
                implicitHeight: metaCol.implicitHeight + 28
                radius: Math.min(6, theme.radius)
                color: "#15151b"
                border.width: 1
                border.color: "#262632"

                ColumnLayout {
                    id: metaCol
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 10

                    Label {
                        textFormat: Text.PlainText
                        text: qsTr("Metadata")
                        font.pixelSize: 13
                        font.bold: true
                        color: theme.accent
                    }

                    GridLayout {
                        Layout.fillWidth: true
                        columns: 2
                        columnSpacing: 16
                        rowSpacing: 6

                        Repeater {
                            model: [
                                { k: qsTr("Format"), v: (root.info.format || "") + " • " + (root.info.architecture || "") },
                                { k: qsTr("Type"), v: root.info.fileType || "" },
                                { k: qsTr("Endianness"), v: root.info.endianness || "" },
                                { k: qsTr("Entry Point"), v: root.info.entryPointHex || "0x0", mono: true },
                                { k: qsTr("Image Base"), v: root.info.imageBaseHex || "0x0", mono: true },
                                { k: qsTr("File Size"), v: (root.info.fileSizeHuman || "") + " (" + (root.info.fileSize || 0) + " B)" },
                                { k: qsTr("Overall Entropy"), v: Number(root.info.overallEntropy || 0).toFixed(2) + " / 8.00", mono: true }
                            ]
                            delegate: RowLayout {
                                required property var modelData
                                Layout.columnSpan: 2
                                Layout.fillWidth: true
                                spacing: 8

                                Label {
                                    textFormat: Text.PlainText
                                    Layout.preferredWidth: 120
                                    text: modelData.k
                                    font.pixelSize: 12
                                    color: "#8f8fa0"
                                }
                                Label {
                                    textFormat: Text.PlainText
                                    Layout.fillWidth: true
                                    text: modelData.v
                                    font.pixelSize: 12
                                    font.family: modelData.mono ? "monospace" : ""
                                    color: "#e6e6f0"
                                    elide: Text.ElideRight
                                }
                            }
                        }
                    }

                    RowLayout {
                        visible: root.info.stripped !== undefined && root.info.stripped !== null
                        Layout.fillWidth: true
                        spacing: 8
                        Label { textFormat: Text.PlainText; Layout.preferredWidth: 120; text: qsTr("Stripped"); font.pixelSize: 12; color: "#8f8fa0" }
                        Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.info.stripped ? qsTr("Yes") : qsTr("No"); font.pixelSize: 12; color: "#e6e6f0" }
                    }

                    RowLayout {
                        visible: (root.info.interpreter || "") !== "" || (root.info.subsystem || "") !== ""
                        Layout.fillWidth: true
                        spacing: 8
                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 120
                            text: (root.info.interpreter || "") !== "" ? qsTr("Interpreter") : qsTr("Subsystem")
                            font.pixelSize: 12
                            color: "#8f8fa0"
                        }
                        Label {
                            textFormat: Text.PlainText
                            Layout.fillWidth: true
                            text: (root.info.interpreter || "") !== "" ? root.info.interpreter : (root.info.subsystem || "")
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#d4d4e0"
                            elide: Text.ElideMiddle
                        }
                    }

                    RowLayout {
                        visible: (root.info.abiTag || "") !== ""
                        Layout.fillWidth: true
                        spacing: 8
                        Label { textFormat: Text.PlainText; Layout.preferredWidth: 120; text: qsTr("ABI Tag"); font.pixelSize: 12; color: "#8f8fa0" }
                        Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.info.abiTag || ""; font.pixelSize: 12; color: "#d4d4e0" }
                    }

                    RowLayout {
                        visible: (root.info.isaLevel || "") !== ""
                        Layout.fillWidth: true
                        spacing: 8
                        Label { textFormat: Text.PlainText; Layout.preferredWidth: 120; text: qsTr("ISA Level"); font.pixelSize: 12; color: "#8f8fa0" }
                        Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.info.isaLevel || ""; font.pixelSize: 12; font.family: "monospace"; color: "#d4d4e0" }
                    }

                    RowLayout {
                        visible: (root.info.compileTime || "") !== ""
                        Layout.fillWidth: true
                        spacing: 8
                        Label { textFormat: Text.PlainText; Layout.preferredWidth: 120; text: qsTr("Compile Time"); font.pixelSize: 12; color: "#8f8fa0" }
                        Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.info.compileTime || ""; font.pixelSize: 12; font.family: "monospace"; color: "#d4d4e0" }
                    }

                    RowLayout {
                        visible: (root.info.toolchain || "") !== ""
                        Layout.fillWidth: true
                        spacing: 8
                        Label { textFormat: Text.PlainText; Layout.preferredWidth: 120; text: qsTr("Toolchain"); font.pixelSize: 12; color: "#8f8fa0" }
                        Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: root.info.toolchain || ""; font.pixelSize: 12; font.family: "monospace"; color: "#d4d4e0" }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: "#24242f" }

                    // Hashes & Build ID / Imphash (click to copy).
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4

                        RowLayout {
                            visible: (root.info.buildId || "") !== ""
                            Layout.fillWidth: true
                            spacing: 8
                            Label { textFormat: Text.PlainText; Layout.preferredWidth: 62; text: "Build ID"; font.pixelSize: 11; color: "#8f8fa0" }
                            Label {
                                textFormat: Text.PlainText
                                Layout.fillWidth: true
                                text: root.info.buildId || ""
                                font.pixelSize: 11
                                font.family: "monospace"
                                color: "#c4c4d2"
                                elide: Text.ElideMiddle
                            }
                            ToolButton {
                                text: qsTr("Copy")
                                implicitHeight: 24
                                font.pixelSize: 10
                                onClicked: backend.copyText(root.info.buildId || "", "Build ID")
                            }
                        }

                        RowLayout {
                            visible: (root.info.imphash || "") !== ""
                            Layout.fillWidth: true
                            spacing: 8
                            Label { textFormat: Text.PlainText; Layout.preferredWidth: 62; text: "Imphash"; font.pixelSize: 11; color: "#8f8fa0" }
                            Label {
                                textFormat: Text.PlainText
                                Layout.fillWidth: true
                                text: root.info.imphash || ""
                                font.pixelSize: 11
                                font.family: "monospace"
                                color: "#c4c4d2"
                                elide: Text.ElideMiddle
                            }
                            ToolButton {
                                text: qsTr("Copy")
                                implicitHeight: 24
                                font.pixelSize: 10
                                onClicked: backend.copyText(root.info.imphash || "", "Imphash")
                            }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            Label { textFormat: Text.PlainText; Layout.preferredWidth: 62; text: "SHA-256"; font.pixelSize: 11; color: "#8f8fa0" }
                            Label {
                                textFormat: Text.PlainText
                                Layout.fillWidth: true
                                text: root.info.sha256 || ""
                                font.pixelSize: 11
                                font.family: "monospace"
                                color: "#c4c4d2"
                                elide: Text.ElideMiddle
                            }
                            ToolButton {
                                text: qsTr("Copy")
                                implicitHeight: 24
                                font.pixelSize: 10
                                onClicked: backend.copyText(root.info.sha256 || "", "SHA-256")
                            }
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            Label { textFormat: Text.PlainText; Layout.preferredWidth: 62; text: "MD5"; font.pixelSize: 11; color: "#8f8fa0" }
                            Label {
                                textFormat: Text.PlainText
                                Layout.fillWidth: true
                                text: root.info.md5 || ""
                                font.pixelSize: 11
                                font.family: "monospace"
                                color: "#c4c4d2"
                                elide: Text.ElideMiddle
                            }
                            ToolButton {
                                text: qsTr("Copy")
                                implicitHeight: 24
                                font.pixelSize: 10
                                onClicked: backend.copyText(root.info.md5 || "", "MD5")
                            }
                        }
                    }

                    // Linked libraries chips.
                    ColumnLayout {
                        visible: root.info.neededLibraries && root.info.neededLibraries.length > 0
                        Layout.fillWidth: true
                        spacing: 6

                        Rectangle { Layout.fillWidth: true; height: 1; color: "#24242f" }

                        Label {
                            textFormat: Text.PlainText
                            text: qsTr("Linked Libraries")
                            font.pixelSize: 11
                            font.bold: true
                            color: "#8f8fa0"
                        }

                        Flow {
                            Layout.fillWidth: true
                            spacing: 6
                            Repeater {
                                model: root.info.neededLibraries || []
                                delegate: Rectangle {
                                    required property string modelData
                                    radius: Math.min(4, theme.radius)
                                    color: "#1f1f28"
                                    border.width: 1
                                    border.color: "#30303e"
                                    implicitWidth: libText.implicitWidth + 12
                                    implicitHeight: libText.implicitHeight + 6
                                    Label {
                                        textFormat: Text.PlainText
                                        id: libText
                                        anchors.centerIn: parent
                                        text: modelData
                                        font.pixelSize: 11
                                        font.family: "monospace"
                                        color: "#d4d4e2"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Right Column: Security Mitigations + Triage Findings.
            ColumnLayout {
                Layout.fillWidth: true
                Layout.preferredWidth: 1
                Layout.alignment: Qt.AlignTop
                spacing: 14

                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: mitCol.implicitHeight + 28
                    radius: Math.min(6, theme.radius)
                    color: "#15151b"
                    border.width: 1
                    border.color: "#262632"

                    ColumnLayout {
                        id: mitCol
                        anchors.fill: parent
                        anchors.margins: 14
                        spacing: 8

                        Label {
                            textFormat: Text.PlainText
                            text: qsTr("Security Mitigations")
                            font.pixelSize: 13
                            font.bold: true
                            color: theme.accent
                        }

                        Repeater {
                            model: backend.mitigations
                            delegate: Rectangle {
                                required property var modelData
                                Layout.fillWidth: true
                                implicitHeight: mitRow.implicitHeight + 12
                                radius: Math.min(4, theme.radius)
                                color: "#1b1b23"
                                border.width: 1
                                border.color: "#292935"

                                ColumnLayout {
                                    id: mitRow
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    spacing: 3

                                    RowLayout {
                                        Layout.fillWidth: true
                                        Label {
                                            textFormat: Text.PlainText
                                            text: modelData.name
                                            font.pixelSize: 12
                                            font.bold: true
                                            color: "#ececf2"
                                        }
                                        Item { Layout.fillWidth: true }
                                        Rectangle {
                                            radius: Math.min(4, theme.radius)
                                            color: root.levelBg(modelData.level)
                                            implicitWidth: stLabel.implicitWidth + 12
                                            implicitHeight: stLabel.implicitHeight + 4
                                            Label {
                                                textFormat: Text.PlainText
                                                id: stLabel
                                                anchors.centerIn: parent
                                                text: modelData.status
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: root.levelColor(modelData.level)
                                            }
                                        }
                                    }

                                    Label {
                                        textFormat: Text.PlainText
                                        Layout.fillWidth: true
                                        text: modelData.detail
                                        font.pixelSize: 11
                                        color: "#8f8fa0"
                                        wrapMode: Text.WordWrap
                                    }
                                }
                            }
                        }
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: findCol.implicitHeight + 28
                    radius: Math.min(6, theme.radius)
                    color: "#15151b"
                    border.width: 1
                    border.color: "#262632"

                    ColumnLayout {
                        id: findCol
                        anchors.fill: parent
                        anchors.margins: 14
                        spacing: 8

                        Label {
                            textFormat: Text.PlainText
                            text: qsTr("Triage Findings")
                            font.pixelSize: 13
                            font.bold: true
                            color: theme.accent
                        }

                        Label {
                            textFormat: Text.PlainText
                            visible: backend.findings.length === 0
                            text: qsTr("No anomalies detected")
                            font.pixelSize: 12
                            color: "#5be08b"
                        }

                        Repeater {
                            model: backend.findings
                            delegate: Rectangle {
                                required property var modelData
                                Layout.fillWidth: true
                                implicitHeight: fCol.implicitHeight + 12
                                radius: Math.min(4, theme.radius)
                                color: "#271e16"
                                border.width: 1
                                border.color: "#4a3820"

                                ColumnLayout {
                                    id: fCol
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    spacing: 2
                                    Label {
                                        textFormat: Text.PlainText
                                        text: modelData.title
                                        font.pixelSize: 12
                                        font.bold: true
                                        color: theme.accent
                                    }
                                    Label {
                                        textFormat: Text.PlainText
                                        Layout.fillWidth: true
                                        text: modelData.detail
                                        font.pixelSize: 11
                                        color: "#c8c4b8"
                                        wrapMode: Text.WordWrap
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Bottom full-width Card: File Entropy Graph & Clickable Section Map.
        Rectangle {
            Layout.fillWidth: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            implicitHeight: 200
            radius: Math.min(6, theme.radius)
            color: "#15151b"
            border.width: 1
            border.color: "#262632"

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 14
                spacing: 8

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        textFormat: Text.PlainText
                        text: qsTr("File Entropy & Section Map")
                        font.pixelSize: 13
                        font.bold: true
                        color: theme.accent
                    }
                    Item { Layout.fillWidth: true }
                    Label {
                        textFormat: Text.PlainText
                        text: qsTr("Packed threshold (7.2)")
                        font.pixelSize: 11
                        color: "#ff8c9a"
                    }
                }

                Canvas {
                    id: entropyCanvas
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    property var points: backend.entropyProfile
                    property string accentColor: theme.accent

                    onPointsChanged: requestPaint()
                    onAccentColorChanged: requestPaint()
                    onWidthChanged: requestPaint()
                    onHeightChanged: requestPaint()

                    onPaint: {
                        var ctx = getContext("2d")
                        ctx.clearRect(0, 0, width, height)
                        ctx.fillStyle = "#0e0e13"
                        ctx.fillRect(0, 0, width, height)

                        // Horizontal reference grid (2, 4, 6, 7.2).
                        ctx.strokeStyle = "#22222c"
                        ctx.lineWidth = 1
                        var marks = [2, 4, 6]
                        for (var m = 0; m < marks.length; m++) {
                            var gy = height - (marks[m] / 8.0) * height
                            ctx.beginPath()
                            ctx.moveTo(0, gy)
                            ctx.lineTo(width, gy)
                            ctx.stroke()
                        }

                        // Packed threshold line at 7.2 bits/byte.
                        var threshY = height - (7.2 / 8.0) * height
                        ctx.strokeStyle = "#aa4452"
                        ctx.setLineDash([4, 4])
                        ctx.beginPath()
                        ctx.moveTo(0, threshY)
                        ctx.lineTo(width, threshY)
                        ctx.stroke()
                        ctx.setLineDash([])

                        var data = points
                        if (!data || data.length < 2)
                            return

                        ctx.beginPath()
                        for (var i = 0; i < data.length; i++) {
                            var px = (i / (data.length - 1)) * width
                            var py = height - (Math.min(8.0, Math.max(0.0, Number(data[i]))) / 8.0) * (height - 4) - 2
                            if (i === 0) ctx.moveTo(px, py)
                            else ctx.lineTo(px, py)
                        }
                        ctx.strokeStyle = accentColor
                        ctx.lineWidth = 2
                        ctx.stroke()

                        ctx.lineTo(width, height)
                        ctx.lineTo(0, height)
                        ctx.closePath()
                        ctx.fillStyle = Qt.rgba(1.0, 0.84, 0.04, 0.14)
                        ctx.fill()
                    }
                }

                // Proportional clickable section map bar.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    visible: backend.sections.length > 0

                    Repeater {
                        model: backend.sections
                        delegate: Rectangle {
                            required property var modelData
                            visible: Number(modelData.fileSize) > 0
                            Layout.fillWidth: true
                            Layout.preferredWidth: Math.max(12, Math.sqrt(Number(modelData.fileSize)))
                            height: 24
                            radius: Math.min(3, theme.radius)
                            color: (modelData.writable && modelData.executable) ? "#59222a"
                                 : (modelData.executable ? "#1f3a2a"
                                 : (modelData.writable ? "#2e281a" : "#222536"))
                            border.width: 1
                            border.color: hoverSec.hovered ? theme.accent : "#323242"

                            HoverHandler { id: hoverSec; cursorShape: Qt.PointingHandCursor }

                            Label {
                                textFormat: Text.PlainText
                                anchors.centerIn: parent
                                width: parent.width - 6
                                text: modelData.name
                                font.pixelSize: 10
                                font.family: "monospace"
                                color: "#e0e0ec"
                                horizontalAlignment: Text.AlignHCenter
                                elide: Text.ElideRight
                            }

                            MouseArea {
                                anchors.fill: parent
                                onClicked: backend.jumpToOffset(modelData.offset)
                            }
                        }
                    }
                }

                Label {
                    textFormat: Text.PlainText
                    text: qsTr("Click any section bar to jump in Hex")
                    font.pixelSize: 10
                    color: "#7f7f90"
                }
            }
        }

        Item { height: 14 }
    }
}
