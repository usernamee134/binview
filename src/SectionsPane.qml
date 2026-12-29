import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    property bool showSegments: false

    Connections {
        target: backend
        function onBinaryChanged() {
            if (backend.segments.length === 0)
                root.showSegments = false
        }
    }

    // Sub-toolbar: Sections vs Segments toggle.
    Rectangle {
        Layout.fillWidth: true
        height: 44
        color: "#141419"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 8

            Button {
                text: qsTr("Sections") + " (" + backend.sections.length + ")"
                implicitHeight: 30
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: !root.showSegments ? theme.accent : "#202029"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 12
                    font.bold: !root.showSegments
                    color: !root.showSegments ? theme.accentForeground : "#d6d6e2"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: root.showSegments = false
            }

            Button {
                visible: backend.segments.length > 0
                text: qsTr("Segments") + " (" + backend.segments.length + ")"
                implicitHeight: 30
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: root.showSegments ? theme.accent : "#202029"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 12
                    font.bold: root.showSegments
                    color: root.showSegments ? theme.accentForeground : "#d6d6e2"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: root.showSegments = true
            }

            Item { Layout.fillWidth: true }
        }
    }

    // Table header.
    Rectangle {
        Layout.fillWidth: true
        height: 32
        color: "#191920"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 10

            Label { textFormat: Text.PlainText; Layout.preferredWidth: 180; text: root.showSegments ? qsTr("Type") : qsTr("Name"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.preferredWidth: 110; visible: !root.showSegments; text: qsTr("Type"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.preferredWidth: 140; text: qsTr("Virtual Addr"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.preferredWidth: 110; text: qsTr("Offset"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.preferredWidth: 96; text: qsTr("Size"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.preferredWidth: 64; text: qsTr("Perms"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Label { textFormat: Text.PlainText; Layout.fillWidth: true; visible: !root.showSegments; text: qsTr("Entropy"); font.pixelSize: 11; font.bold: true; color: "#9090a2" }
            Item { Layout.preferredWidth: 64 }
        }
    }

    ListView {
        Layout.fillWidth: true
        Layout.fillHeight: true
        clip: true
        model: root.showSegments ? backend.segments : backend.sections

        delegate: Rectangle {
            required property var modelData
            required property int index

            width: ListView.view.width
            height: 36
            color: (index % 2 === 0) ? "#111116" : "#14141a"

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                spacing: 10

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 180
                    text: root.showSegments ? modelData.type : modelData.name
                    font.pixelSize: 12
                    font.family: "monospace"
                    font.bold: true
                    color: "#ededf4"
                    elide: Text.ElideRight
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 110
                    visible: !root.showSegments
                    text: modelData.type || ""
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#9898a8"
                    elide: Text.ElideRight
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 140
                    text: modelData.vaHex
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#9cc2ff"
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 110
                    text: modelData.offsetHex
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#c6c6d4"
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 96
                    text: modelData.sizeHuman
                    font.pixelSize: 12
                    color: "#c6c6d4"
                }

                Rectangle {
                    Layout.preferredWidth: 52
                    Layout.alignment: Qt.AlignVCenter
                    height: 22
                    radius: Math.min(4, theme.radius)
                    color: (modelData.writable && modelData.executable) ? "#4a1d24"
                         : (modelData.executable ? "#1b3324" : "#22222c")

                    Label {
                        textFormat: Text.PlainText
                        anchors.centerIn: parent
                        text: modelData.permissions
                        font.pixelSize: 11
                        font.family: "monospace"
                        font.bold: true
                        color: (modelData.writable && modelData.executable) ? "#ff7b89"
                             : (modelData.executable ? "#5be08b" : "#c8c8d8")
                    }
                }

                // Entropy progress bar (sections only).
                RowLayout {
                    Layout.fillWidth: true
                    visible: !root.showSegments
                    spacing: 8

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.maximumWidth: 140
                        height: 6
                        radius: 3
                        color: "#23232e"

                        Rectangle {
                            height: parent.height
                            radius: 3
                            width: Math.min(parent.width, parent.width * (Number(modelData.entropy || 0) / 8.0))
                            color: Number(modelData.entropy || 0) >= 7.2 ? "#ff7b89"
                                 : (Number(modelData.entropy || 0) >= 6.0 ? theme.accent : "#5be08b")
                        }
                    }

                    Label {
                        textFormat: Text.PlainText
                        text: Number(modelData.entropy || 0).toFixed(2)
                        font.pixelSize: 11
                        font.family: "monospace"
                        color: Number(modelData.entropy || 0) >= 7.2 ? "#ff7b89" : "#b8b8c8"
                    }
                }

                ToolButton {
                    Layout.preferredWidth: 64
                    text: "Hex →"
                    font.pixelSize: 11
                    enabled: Number(modelData.fileSize) > 0
                    onClicked: backend.jumpToOffset(modelData.offset)
                }
            }
        }
    }
}
