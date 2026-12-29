import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

Rectangle {
    id: root

    // Assigning visible here would destroy the binding the window sets on it.
    signal closeRequested()

    anchors.fill: parent
    color: "#cc0a0a0d"
    z: 100

    MouseArea {
        anchors.fill: parent
        onClicked: root.closeRequested()
    }

    Rectangle {
        anchors.centerIn: parent
        width: Math.min(parent.width - 64, 540)
        height: contentCol.implicitHeight + 40
        color: "#16161c"
        border.width: 1
        border.color: "#32323e"
        radius: theme.radius

        MouseArea { anchors.fill: parent }

        ColumnLayout {
            id: contentCol
            anchors.fill: parent
            anchors.margins: 20
            spacing: 12

            RowLayout {
                Layout.fillWidth: true
                Label {
                    textFormat: Text.PlainText
                    text: qsTr("Keyboard Shortcuts")
                    font.pixelSize: 16
                    font.bold: true
                    color: "#f4f4f8"
                }
                Item { Layout.fillWidth: true }
                Label {
                    textFormat: Text.PlainText
                    text: "Esc / ?"
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#8e8e9c"
                }
            }

            Rectangle { Layout.fillWidth: true; height: 1; color: "#282834" }

            Repeater {
                model: [
                    { key: "Ctrl + O", desc: qsTr("Open binary file") },
                    { key: "1 – 6", desc: qsTr("Switch tabs (Overview / Sections / Symbols / Strings / Hex / Disasm)") },
                    { key: "Ctrl + G", desc: qsTr("Jump to offset or virtual address") },
                    { key: "Ctrl + F", desc: qsTr("Search hex bytes or text in Hex view") },
                    { key: "R", desc: qsTr("Reload current file") },
                    { key: "J", desc: qsTr("Copy JSON summary") },
                    { key: "?", desc: qsTr("Toggle shortcut help") },
                    { key: "Q", desc: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: 12

                    Rectangle {
                        radius: Math.min(4, theme.radius)
                        color: "#22222c"
                        border.width: 1
                        border.color: "#343442"
                        implicitWidth: keyLabel.implicitWidth + 14
                        implicitHeight: 24

                        Label {
                            textFormat: Text.PlainText
                            id: keyLabel
                            anchors.centerIn: parent
                            text: modelData.key
                            font.pixelSize: 11
                            font.family: "monospace"
                            color: theme.accent
                        }
                    }

                    Label {
                        textFormat: Text.PlainText
                        Layout.fillWidth: true
                        text: modelData.desc
                        font.pixelSize: 12
                        color: "#d8d8e2"
                    }
                }
            }
        }
    }
}
