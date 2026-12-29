import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ColumnLayout {
    id: root
    spacing: 0

    property int selectedRow: 0
    property int binaryRevision: 0
    property bool showVaColumn: false
    property var inspectorData: (root.binaryRevision >= 0 && backend.loaded)
        ? backend.inspectOffset(root.selectedRow * 16) : ({})

    function focusGoto() {
        gotoField.forceActiveFocus()
        gotoField.selectAll()
    }

    function focusSearch() {
        searchField.forceActiveFocus()
        searchField.selectAll()
    }

    Connections {
        target: backend
        function onHexJumpRequested(row) {
            root.selectedRow = row
            hexList.positionViewAtIndex(row, ListView.Center)
        }
        function onBinaryChanged() {
            root.selectedRow = 0
            root.binaryRevision += 1
        }
    }

    // Navigation, byte search & copy toolbar.
    Rectangle {
        Layout.fillWidth: true
        height: 58
        color: "#141419"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
            spacing: 8

            CompactField {
                id: gotoField
                Layout.preferredWidth: 190
                hint: qsTr("Go to offset / VA")
                font.family: "monospace"
                font.pixelSize: 12
                onAccepted: backend.jumpToAddress(text)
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
                onClicked: backend.jumpToAddress(gotoField.text)
            }

            Rectangle { width: 1; height: 22; color: "#2a2a36" }

            CompactField {
                id: searchField
                Layout.preferredWidth: 240
                hint: qsTr("Find hex (7f 45 ??) or text")
                font.family: "monospace"
                font.pixelSize: 12
                onAccepted: backend.searchHex(text, false)
            }

            Button {
                text: "↑"
                implicitWidth: 30
                leftPadding: 0
                rightPadding: 0
                implicitHeight: 32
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
                    font.pixelSize: 13
                    color: "#e2e2ec"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.searchHex(searchField.text, true)
            }

            Button {
                text: "↓"
                implicitWidth: 30
                leftPadding: 0
                rightPadding: 0
                implicitHeight: 32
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
                    font.pixelSize: 13
                    color: "#e2e2ec"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: backend.searchHex(searchField.text, false)
            }

            Item { Layout.fillWidth: true }

            Button {
                text: root.showVaColumn ? "VA" : "Offset"
                implicitHeight: 30
                leftPadding: 10
                rightPadding: 10
                Material.roundedScale: Math.min(4, theme.radius)
                background: Rectangle {
                    radius: Math.min(4, theme.radius)
                    color: root.showVaColumn ? theme.accent : "#20202a"
                    border.width: 1
                    border.color: root.showVaColumn ? theme.accent : "#323242"
                }
                contentItem: Label {
                    textFormat: Text.PlainText
                    text: parent.text
                    font.pixelSize: 11
                    font.bold: root.showVaColumn
                    color: root.showVaColumn ? theme.accentForeground : "#dcdce8"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: root.showVaColumn = !root.showVaColumn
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
                        textFormat: Text.PlainText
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

    // Quick section jump strip.
    Rectangle {
        Layout.fillWidth: true
        height: 34
        color: "#111116"
        visible: backend.sections.length > 0

        Flickable {
            anchors.fill: parent
            anchors.leftMargin: 16
            anchors.rightMargin: 16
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
                        implicitHeight: 24
                        leftPadding: 8
                        rightPadding: 8
                        Material.roundedScale: Math.min(4, theme.radius)
                        background: Rectangle {
                            radius: Math.min(4, theme.radius)
                            color: parent.hovered ? "#2a2a36" : "#1b1b24"
                            border.width: 1
                            border.color: "#2b2b39"
                        }
                        contentItem: Label {
                            textFormat: Text.PlainText
                            text: parent.text
                            font.pixelSize: 10
                            font.family: "monospace"
                            color: "#c4c4d4"
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                        onClicked: backend.jumpToOffset(modelData.offset)
                    }
                }
            }
        }
    }

    // Split workspace: virtualized mmap Hex ListView + Data Inspector sidebar.
    RowLayout {
        Layout.fillWidth: true
        Layout.fillHeight: true
        spacing: 0

        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Column header.
            Rectangle {
                Layout.fillWidth: true
                height: 28
                color: "#191920"

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 14

                    Label { textFormat: Text.PlainText; Layout.preferredWidth: 84; text: root.showVaColumn ? "VADDR" : "OFFSET"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
                    Label { textFormat: Text.PlainText; Layout.preferredWidth: 396; text: "00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
                    Label { textFormat: Text.PlainText; Layout.preferredWidth: 145; text: "ASCII"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
                    Label { textFormat: Text.PlainText; Layout.fillWidth: true; text: "SECTION"; font.pixelSize: 10; font.family: "monospace"; font.bold: true; color: "#8a8a9c" }
                }
            }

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
                    required property string vaHex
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
                        spacing: 14

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 84
                            text: root.showVaColumn ? vaHex : offsetHex
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: isCurrent ? theme.accent : "#8098c0"
                        }

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 396
                            text: hexBytes
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: isCurrent ? "#f8f8fc" : "#d8d8e4"
                        }

                        Label {
                            textFormat: Text.PlainText
                            Layout.preferredWidth: 145
                            text: asciiText
                            font.pixelSize: 12
                            font.family: "monospace"
                            color: "#9ad6a8"
                        }

                        Label {
                            textFormat: Text.PlainText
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

        // Right sidebar: Live Data Inspector for selected row offset.
        Rectangle {
            Layout.preferredWidth: 270
            Layout.fillHeight: true
            color: "#15151b"

            Rectangle {
                anchors.top: parent.top
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                width: 1
                color: "#252530"
            }

            ScrollView {
                anchors.fill: parent
                anchors.leftMargin: 1
                contentWidth: availableWidth
                clip: true

                ColumnLayout {
                    width: parent.width
                    spacing: 8

                    Item { height: 4 }

                    Label {
                        textFormat: Text.PlainText
                        Layout.leftMargin: 14
                        Layout.rightMargin: 14
                        text: qsTr("Data Inspector")
                        font.pixelSize: 13
                        font.bold: true
                        color: theme.accent
                    }

                    Repeater {
                        model: [
                            { k: "Offset", v: root.inspectorData.offsetHex || "—" },
                            { k: "VA", v: root.inspectorData.vaHex || "—" },
                            { k: "Section", v: root.inspectorData.section || "—" },
                            { k: "uint8 / int8", v: (root.inspectorData.u8 || "—") + " / " + (root.inspectorData.i8 || "—") },
                            { k: "Binary", v: root.inspectorData.bin8 || "—" },
                            { k: "uint16 (LE)", v: root.inspectorData.u16LE || "—" },
                            { k: "int16 (LE)", v: root.inspectorData.i16LE || "—" },
                            { k: "uint16 (BE)", v: root.inspectorData.u16BE || "—" },
                            { k: "uint32 (LE)", v: root.inspectorData.u32LE || "—" },
                            { k: "int32 (LE)", v: root.inspectorData.i32LE || "—" },
                            { k: "uint32 (BE)", v: root.inspectorData.u32BE || "—" },
                            { k: "float32 (LE)", v: root.inspectorData.f32LE || "—" },
                            { k: "uint64 (LE)", v: root.inspectorData.u64LE || "—" },
                            { k: "int64 (LE)", v: root.inspectorData.i64LE || "—" },
                            { k: "uint64 (BE)", v: root.inspectorData.u64BE || "—" },
                            { k: "float64 (LE)", v: root.inspectorData.f64LE || "—" }
                        ]
                        delegate: ColumnLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            Layout.leftMargin: 14
                            Layout.rightMargin: 14
                            spacing: 1

                            Label {
                                textFormat: Text.PlainText
                                text: modelData.k
                                font.pixelSize: 10
                                color: "#858598"
                            }
                            Label {
                                textFormat: Text.PlainText
                                Layout.fillWidth: true
                                text: modelData.v
                                font.pixelSize: 12
                                font.family: "monospace"
                                color: "#e4e4ee"
                                elide: Text.ElideRight
                            }
                        }
                    }

                    Item { height: 12 }
                }
            }
        }
    }
}
