import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    property int selectedRow: 0

    function focusGoto() {
        gotoField.forceActiveFocus()
        gotoField.selectAll()
    }

    Connections {
        target: backend
        function onHexJumpRequested(row) {
            root.selectedRow = row
            hexList.positionViewAtIndex(row, ListView.Center)
        }
    }

    // Navigation & copy toolbar.
    Rectangle {
        Layout.fillWidth: true
        height: 58
        color: "#141419"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 8

            TextField {
                id: gotoField
                Layout.preferredWidth: 250
                placeholderText: qsTr("Go to offset or VA (e.g. 0x1000)")
                font.family: "monospace"
                font.pixelSize: 12
                Material.roundedScale: theme.radius
                onAccepted: backend.jumpToAddress(text)
            }

            Button {
                text: qsTr("Go")
                implicitHeight: 32
                leftPadding: 12
                rightPadding: 12
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: parent.hovered ? "#2c2c38" : "#22222c"
                    border.width: 1
                    border.color: "#363646"
                }
                contentItem: Label {
                    text: parent.text
                    font.pixelSize: 12
                    font.bold: true
                    color: theme.accent
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.jumpToAddress(gotoField.text)
            }

            // Quick section jump pills.
            Flickable {
                Layout.fillWidth: true
                height: 30
                contentWidth: secChips.implicitWidth
                clip: true

                RowLayout {
                    id: secChips
                    height: parent.height
                    spacing: 4

                    Repeater {
                        model: backend.sections
                        delegate: Button {
                            required property var modelData
                            visible: Number(modelData.fileSize) > 0 && modelData.name !== "(null)"
                            text: modelData.name
                            implicitHeight: 26
                            leftPadding: 8
                            rightPadding: 8
                            Material.roundedScale: Math.min(4, theme.radius)
                            background: Rectangle {
                                radius: Math.min(4, theme.radius)
                                color: parent.hovered ? "#2a2a36" : "#1d1d26"
                                border.width: 1
                                border.color: "#2f2f3d"
                            }
                            contentItem: Label {
                                text: parent.text
                                font.pixelSize: 10
                                font.family: "monospace"
                                color: "#c8c8d8"
                                horizontalAlignment: Text.AlignHCenter
                                verticalAlignment: Text.AlignVCenter
                            }
                            onClicked: backend.jumpToOffset(modelData.offset)
                        }
                    }
                }
            }

            Repeater {
                model: [
                    { style: "hex", label: qsTr("Copy Hex") },
                    { style: "c", label: qsTr("Copy C") },
                    { style: "python", label: qsTr("Copy Python") }
                ]
                delegate: Button {
                    required property var modelData
                    text: modelData.label
                    implicitHeight: 30
                    leftPadding: 10
                    rightPadding: 10
                    Material.roundedScale: Math.min(4, theme.radius)
                    background: Rectangle {
                        radius: Math.min(4, theme.radius)
                        color: parent.hovered ? "#2a2a36" : "#20202a"
                        border.width: 1
                        border.color: "#323242"
                    }
                    contentItem: Label {
                        text: parent.text
                        font.pixelSize: 11
                        color: "#dcdce8"
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                    onClicked: backend.copyHexRow(root.selectedRow, modelData.style)
                }
            }
        }
    }

    // Column header.
    Rectangle {
        Layout.fillWidth: true
        height: 28
        color: "#191920"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 16

            Label { Layout.preferredWidth: 84; text: "OFFSET"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
            Label { Layout.preferredWidth: 410; text: "00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
            Label { Layout.preferredWidth: 160; text: "ASCII"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
            Label { Layout.fillWidth: true; text: "SECTION"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
        }
    }

    // Virtualized mmap hex ListView.
    ListView {
        id: hexList
        Layout.fillWidth: true
        Layout.fillHeight: true
        clip: true
        model: backend.hexModel
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        delegate: Rectangle {
            required property int index
            required property string offsetHex
            required property string hexBytes
            required property string asciiText
            required property string sectionName
            required property bool highlighted

            property bool isCurrent: index === root.selectedRow || highlighted

            width: ListView.view.width
            height: 24
            color: isCurrent ? "#262317" : ((index % 2 === 0) ? "#0f0f14" : "#121218")

            MouseArea {
                anchors.fill: parent
                onClicked: root.selectedRow = index
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                spacing: 16

                Label {
                    Layout.preferredWidth: 84
                    text: offsetHex
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: isCurrent ? theme.accent : "#8098c0"
                }

                Label {
                    Layout.preferredWidth: 410
                    text: hexBytes
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: isCurrent ? "#f8f8fc" : "#d8d8e4"
                }

                Label {
                    Layout.preferredWidth: 160
                    text: asciiText
                    font.pixelSize: 12
                    font.family: "monospace"
                    color: "#9ad6a8"
                }

                Label {
                    Layout.fillWidth: true
                    text: sectionName
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#7f7f94"
                    elide: Text.ElideRight
                }
            }
        }
    }
}
