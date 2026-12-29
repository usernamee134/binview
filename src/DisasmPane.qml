import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    function focusAddress() {
        addressField.forceActiveFocus()
        addressField.selectAll()
    }

    function loadEntryIfEmpty() {
        if (!backend.loaded || backend.activeTab !== 5)
            return
        if ((backend.disassembly && backend.disassembly.length > 0)
            || (backend.disassemblyError && backend.disassemblyError !== ""))
            return
        var ep = backend.summary ? backend.summary.entryPointHex : ""
        if (ep && ep !== "")
            backend.disassemble(ep)
    }

    Component.onCompleted: loadEntryIfEmpty()

    Connections {
        target: backend
        function onActiveTabChanged() {
            root.loadEntryIfEmpty()
        }
        function onBinaryChanged() {
            root.loadEntryIfEmpty()
        }
    }

    // Navigation toolbar.
    Rectangle {
        Layout.fillWidth: true
        height: 54
        color: "#141419"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 8

            Button {
                text: "← " + qsTr("Back")
                enabled: backend.canDisassembleBack
                implicitHeight: 32
                leftPadding: 10
                rightPadding: 10
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: !parent.enabled ? "#191920" : (parent.hovered ? "#2c2c38" : "#20202a")
                    border.width: 1
                    border.color: parent.enabled ? "#323242" : "#24242e"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 12
                    color: parent.enabled ? "#e2e2ec" : "#5a5a6a"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.disassembleBack()
            }

            TextField {
                id: addressField
                Layout.preferredWidth: 240
                placeholderText: qsTr("Function name or address")
                font.family: "monospace"
                font.pixelSize: 12
                Material.roundedScale: theme.radius
                onAccepted: backend.disassemble(text)
            }

            Button {
                text: qsTr("Go")
                implicitHeight: 32
                leftPadding: 10
                rightPadding: 10
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: parent.hovered ? "#2c2c38" : "#22222c"
                    border.width: 1
                    border.color: "#363646"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 12
                    font.bold: true
                    color: theme.accent
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.disassemble(addressField.text)
            }

            Button {
                text: qsTr("Entry point")
                implicitHeight: 32
                leftPadding: 10
                rightPadding: 10
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: parent.hovered ? "#2c2c38" : "#20202a"
                    border.width: 1
                    border.color: "#323242"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 12
                    color: "#dcdce8"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.disassemble(backend.summary.entryPointHex || "")
            }

            Rectangle {
                visible: (backend.disassemblyTitle || "") !== ""
                width: 1
                height: 22
                color: "#2a2a36"
            }

            Label {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                text: backend.disassemblyTitle || ""
                font.pixelSize: 12
                font.family: "monospace"
                font.bold: true
                color: theme.accent
                elide: Text.ElideRight
            }
        }
    }

    // Error banner when disassembly fails.
    Rectangle {
        Layout.fillWidth: true
        visible: (backend.disassemblyError || "") !== ""
        height: visible ? Math.max(34, errLabel.implicitHeight + 14) : 0
        color: "#2d181c"

        Label {
            textFormat: Text.PlainText
            id: errLabel
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            verticalAlignment: Text.AlignVCenter
            text: backend.disassemblyError || ""
            font.pixelSize: 12
            color: "#ff9aa6"
            wrapMode: Text.WordWrap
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
            spacing: 12

            Label {
                textFormat: Text.PlainText
                Layout.preferredWidth: 140
                text: qsTr("Address")
                font.pixelSize: 10
                font.family: "monospace"
                font.bold: true
                color: "#8a8a9c"
            }
            Label {
                textFormat: Text.PlainText
                Layout.preferredWidth: 185
                text: qsTr("Bytes")
                font.pixelSize: 10
                font.family: "monospace"
                font.bold: true
                color: "#8a8a9c"
            }
            Label {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                Layout.preferredWidth: 260
                text: qsTr("Instruction")
                font.pixelSize: 10
                font.family: "monospace"
                font.bold: true
                color: "#8a8a9c"
            }
            Label {
                textFormat: Text.PlainText
                Layout.fillWidth: true
                Layout.preferredWidth: 200
                text: qsTr("Comment")
                font.pixelSize: 10
                font.family: "monospace"
                font.bold: true
                color: "#8a8a9c"
            }
        }
    }

    ListView {
        id: disasmList
        Layout.fillWidth: true
        Layout.fillHeight: true
        clip: true
        model: backend.disassembly
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        delegate: Rectangle {
            required property var modelData
            required property int index

            property bool hasLabel: (modelData.label || "") !== ""
            property bool hasTarget: (modelData.targetHex || "") !== ""

            width: ListView.view.width
            height: hasLabel ? 50 : 24
            color: (index % 2 === 0) ? "#0f0f14" : "#121218"

            HoverHandler {
                id: rowHover
                enabled: hasTarget
                cursorShape: Qt.PointingHandCursor
            }

            MouseArea {
                anchors.fill: parent
                enabled: hasTarget
                onClicked: backend.disassemble(modelData.targetHex)
            }

            ColumnLayout {
                anchors.fill: parent
                spacing: 0

                // Symbol label on its own line above the instruction.
                Rectangle {
                    visible: hasLabel
                    Layout.fillWidth: true
                    Layout.preferredHeight: hasLabel ? 26 : 0
                    color: "#171720"

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        height: 1
                        color: "#262634"
                    }

                    Label {
                        textFormat: Text.PlainText
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        verticalAlignment: Text.AlignVCenter
                        text: (modelData.label || "") + ":"
                        font.pixelSize: 12
                        font.family: "monospace"
                        font.bold: true
                        color: theme.accent
                        elide: Text.ElideRight
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 24
                    color: (hasTarget && rowHover.hovered)
                        ? "#222119"
                        : ((index % 2 === 0) ? "#0f0f14" : "#121218")

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        spacing: 12

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 140
                            text: modelData.addressHex || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#8098c0"
                            elide: Text.ElideRight
                        }

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 185
                            text: modelData.bytes || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#7f7f94"
                            elide: Text.ElideRight
                        }

                        Label {
                            textFormat: Text.PlainText
                            Layout.fillWidth: true
                            Layout.preferredWidth: 260
                            text: modelData.text || ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: hasTarget ? "#9cc2ff" : "#e2e2ee"
                            elide: Text.ElideRight
                        }

                        Label {
                            textFormat: Text.PlainText
                            Layout.fillWidth: true
                            Layout.preferredWidth: 200
                            text: (modelData.comment || "") !== "" ? ("; " + modelData.comment) : ""
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#9ad6a8"
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }
    }
}
