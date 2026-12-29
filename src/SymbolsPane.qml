import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    // Filter bar.
    Rectangle {
        Layout.fillWidth: true
        height: 50
        color: "#141419"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 8

            CompactField {
                Layout.fillWidth: true
                hint: qsTr("Filter symbols, libraries, sections...")
                text: backend.symbolFilter
                onTextChanged: backend.symbolFilter = text
            }

            Repeater {
                model: [
                    { key: "All", label: qsTr("All") },
                    { key: "Import", label: qsTr("Import") },
                    { key: "Export", label: qsTr("Export") },
                    { key: "Symbol", label: qsTr("Symbol") }
                ]
                delegate: Button {
                    required property var modelData
                    property bool active: backend.symbolKindFilter === modelData.key
                    text: modelData.label
                    implicitHeight: 32
                    Material.roundedScale: Math.min(4, theme.radius)
                    background: Rectangle {
                        radius: Math.min(4, theme.radius)
                        color: parent.active ? theme.accent : "#202029"
                        border.width: 1
                        border.color: parent.active ? theme.accent : "#323240"
                    }
                    contentItem: Label {
                        textFormat: Text.PlainText
                        text: parent.text
                        font.pixelSize: 11
                        font.bold: parent.active
                        color: parent.active ? theme.accentForeground : "#d6d6e2"
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                    onClicked: backend.symbolKindFilter = modelData.key
                }
            }

            Label {
                textFormat: Text.PlainText
                text: backend.filteredSymbols.length + " / " + backend.totalSymbolCount
                font.pixelSize: 11
                font.family: "monospace"
                color: "#8f8fa0"
            }
        }
    }

    ListView {
        Layout.fillWidth: true
        Layout.fillHeight: true
        clip: true
        model: backend.filteredSymbols

        delegate: Rectangle {
            required property var modelData
            required property int index

            property string pltGotText: {
                var parts = []
                if (modelData.pltHex)
                    parts.push((backend.summary.format.startsWith("PE") ? "Stub " : "PLT ") + modelData.pltHex)
                if (modelData.gotHex)
                    parts.push("GOT " + modelData.gotHex)
                return parts.join("  ")
            }

            width: ListView.view.width
            height: 34
            color: (index % 2 === 0) ? "#111116" : "#14141a"

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                spacing: 8

                Rectangle {
                    Layout.preferredWidth: 64
                    height: 20
                    radius: Math.min(4, theme.radius)
                    color: modelData.kind === "Import" ? "#1c2a3a"
                         : (modelData.kind === "Export" ? "#1b3224" : "#252530")
                    Label {
                        textFormat: Text.PlainText
                        anchors.centerIn: parent
                        text: modelData.kind
                        font.pixelSize: 10
                        font.bold: true
                        color: modelData.kind === "Import" ? "#8cc4ff"
                             : (modelData.kind === "Export" ? "#5be08b" : "#c0c0d0")
                    }
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.fillWidth: true
                    Layout.minimumWidth: 80
                    text: modelData.name
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#ededf5"
                    elide: Text.ElideRight
                }

                Rectangle {
                    visible: Boolean(modelData.risk)
                    radius: Math.min(3, theme.radius)
                    color: "#2d2414"
                    border.width: 1
                    border.color: "#5a421e"
                    implicitWidth: riskLabel.implicitWidth + 10
                    implicitHeight: 20

                    Label {
                        textFormat: Text.PlainText
                        id: riskLabel
                        anchors.centerIn: parent
                        text: modelData.risk || ""
                        font.pixelSize: 10
                        font.bold: true
                        color: "#ffb84d"
                    }
                }

                Label {
                    textFormat: Text.PlainText
                    visible: pltGotText !== ""
                    text: pltGotText
                    font.pixelSize: 10
                    font.family: "monospace"
                    color: "#8fa8c8"
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 140
                    text: modelData.library !== "" ? modelData.library : modelData.section
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#9898aa"
                    elide: Text.ElideRight
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 64
                    text: modelData.type
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#88889a"
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 120
                    text: modelData.addressHex
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#9cc2ff"
                }

                ToolButton {
                    text: qsTr("Copy")
                    implicitHeight: 26
                    font.pixelSize: 10
                    onClicked: backend.copyText(modelData.name, modelData.name)
                }

                ToolButton {
                    text: "Hex →"
                    implicitHeight: 26
                    font.pixelSize: 10
                    enabled: Number(modelData.address) > 0
                    onClicked: backend.jumpToAddress(modelData.addressHex)
                }

                ToolButton {
                    text: qsTr("Used by →")
                    implicitHeight: 26
                    font.pixelSize: 10
                    enabled: Boolean(modelData.rawName) && modelData.rawName !== ""
                    onClicked: backend.showReferences(modelData.rawName)
                }

                ToolButton {
                    text: "Code →"
                    implicitHeight: 26
                    font.pixelSize: 10
                    enabled: Boolean(modelData.pltHex)
                          || (modelData.type === "FUNC" && Boolean(modelData.addressHex) && modelData.addressHex !== "—")
                    onClicked: backend.disassemble(modelData.pltHex || modelData.addressHex)
                }
            }
        }
    }
}
