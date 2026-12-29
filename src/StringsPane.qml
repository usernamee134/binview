import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    // Filter toolbar.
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
                hint: qsTr("Filter strings or sections...")
                text: backend.stringFilter
                onTextChanged: backend.stringFilter = text
            }

            Repeater {
                model: ["All", "ASCII", "UTF-16LE"]
                delegate: Button {
                    required property string modelData
                    property bool active: backend.stringEncodingFilter === modelData
                    text: modelData === "All" ? qsTr("All") : modelData
                    implicitHeight: 30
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
                    onClicked: backend.stringEncodingFilter = modelData
                }
            }

            Label {
                textFormat: Text.PlainText
                text: qsTr("Min len:")
                font.pixelSize: 11
                color: "#8f8fa0"
            }

            Repeater {
                model: [4, 6, 8, 12]
                delegate: Button {
                    required property int modelData
                    property bool active: backend.minStringLength === modelData
                    text: String(modelData)
                    implicitWidth: 34
                    leftPadding: 0
                    rightPadding: 0
                    implicitHeight: 30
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
                    onClicked: backend.minStringLength = modelData
                }
            }

            Label {
                textFormat: Text.PlainText
                text: backend.filteredStrings.length + " / " + backend.totalStringCount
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
        model: backend.filteredStrings

        delegate: Rectangle {
            required property var modelData
            required property int index

            property var xrefs: modelData.xrefs || []
            property bool hasXrefs: xrefs.length > 0

            width: ListView.view.width
            height: 34
            color: (index % 2 === 0) ? "#111116" : "#14141a"

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                spacing: 10

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 96
                    text: modelData.offsetHex
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#9cc2ff"
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.preferredWidth: 96
                    text: modelData.section
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#8c8ca0"
                    elide: Text.ElideRight
                }

                Rectangle {
                    Layout.preferredWidth: 62
                    height: 18
                    radius: Math.min(3, theme.radius)
                    color: modelData.encoding === "UTF-16LE" ? "#292238" : "#22242d"
                    Label {
                        textFormat: Text.PlainText
                        anchors.centerIn: parent
                        text: modelData.encoding
                        font.pixelSize: 9
                        color: modelData.encoding === "UTF-16LE" ? "#cfa8ff" : "#a8a8b8"
                    }
                }

                Label {
                    textFormat: Text.PlainText
                    Layout.fillWidth: true
                    text: modelData.value
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#ededf5"
                    elide: Text.ElideRight
                }

                Rectangle {
                    visible: hasXrefs
                    radius: Math.min(3, theme.radius)
                    color: "#1c2432"
                    border.width: 1
                    border.color: "#2c3a50"
                    implicitWidth: xrefLabel.implicitWidth + 10
                    implicitHeight: 20

                    Label {
                        textFormat: Text.PlainText
                        id: xrefLabel
                        anchors.centerIn: parent
                        text: qsTr("Refs: %1").arg(modelData.xrefCount)
                        font.pixelSize: 10
                        font.family: "monospace"
                        color: "#8cb8ff"
                    }
                }

                ToolButton {
                    visible: hasXrefs
                    text: qsTr("Used by →")
                    implicitHeight: 26
                    font.pixelSize: 10
                    onClicked: backend.showReferences(modelData.value)
                }

                ToolButton {
                    visible: hasXrefs
                    text: "Code →"
                    implicitHeight: 26
                    font.pixelSize: 10
                    onClicked: backend.disassemble(xrefs[0])
                }

                ToolButton {
                    text: qsTr("Copy")
                    implicitHeight: 26
                    font.pixelSize: 10
                    onClicked: backend.copyText(modelData.value, "string")
                }

                ToolButton {
                    text: "Hex →"
                    implicitHeight: 26
                    font.pixelSize: 10
                    onClicked: backend.jumpToOffset(modelData.fileOffset)
                }
            }
        }
    }
}
