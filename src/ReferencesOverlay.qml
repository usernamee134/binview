import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

// Lists what calls or uses an address. A click on a row disassembles there.
Rectangle {
    id: root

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
        width: Math.min(parent.width - 64, 620)
        height: Math.min(parent.height - 80, contentCol.implicitHeight + 40)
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
                    Layout.fillWidth: true
                    text: qsTr("Used by")
                       + ((backend.referencesTitle || "") !== "" ? "  " + backend.referencesTitle : "")
                    font.pixelSize: 15
                    font.bold: true
                    font.family: "monospace"
                    color: "#f4f4f8"
                    elide: Text.ElideRight
                }
                Label {
                    textFormat: Text.PlainText
                    text: "Esc"
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#8e8e9c"
                }
            }

            Rectangle { Layout.fillWidth: true; height: 1; color: "#282834" }

            Label {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                visible: (backend.referencesError || "") !== ""
                text: backend.referencesError || ""
                wrapMode: Text.WordWrap
                font.pixelSize: 13
                color: "#ff9aa6"
            }

            Label {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                visible: (backend.referencesError || "") === "" && backend.references.length === 0
                text: qsTr("Nothing in this file refers to it.")
                font.pixelSize: 13
                color: "#9a9aac"
            }

            Label {
                textFormat: Text.PlainText
                visible: backend.references.length > 0
                text: qsTr("%n place(s)", "", backend.references.length)
                font.pixelSize: 11
                color: "#8e8e9c"
            }

            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.minimumHeight: Math.min(backend.references.length, 12) * 30
                clip: true
                model: backend.references
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                delegate: Rectangle {
                    required property var modelData
                    required property int index
                    width: ListView.view.width
                    height: 30
                    color: hover.hovered ? "#222119" : ((index % 2 === 0) ? "#141419" : "#17171e")

                    HoverHandler { id: hover; cursorShape: Qt.PointingHandCursor }
                    MouseArea {
                        anchors.fill: parent
                        onClicked: {
                            backend.disassemble(modelData.addressHex)
                            root.closeRequested()
                        }
                    }

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 12
                        anchors.rightMargin: 12
                        spacing: 12

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 150
                            text: modelData.addressHex || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#9cc2ff"
                        }
                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 80
                            text: modelData.kind || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#c8a26a"
                        }
                        Label {
                            textFormat: Text.PlainText
                            Layout.fillWidth: true
                            text: modelData.place || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#d6d6e2"
                            elide: Text.ElideRight
                        }
                        Label {
                            textFormat: Text.PlainText
                            text: "→"
                            font.pixelSize: 12
                            color: "#6a6a7a"
                        }
                    }
                }
            }
        }
    }
}
