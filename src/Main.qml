import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1200
    height: 780
    minimumWidth: 880
    minimumHeight: 560
    visible: true
    title: backend.loaded ? (backend.summary.fileName + " — " + qsTr("Binview")) : qsTr("Binview")
    color: "#0e0e10"

    Material.theme: Material.Dark
    Material.accent: theme.accent
    Material.roundedScale: theme.radius

    property bool helpVisible: false
    property bool referencesVisible: false

    Shortcut { sequence: "?"; context: Qt.ApplicationShortcut; onActivated: win.helpVisible = !win.helpVisible }
    Shortcut { sequence: "Q"; context: Qt.ApplicationShortcut; onActivated: Qt.quit() }
    Shortcut { sequence: "Ctrl+O"; context: Qt.ApplicationShortcut; onActivated: backend.openFileDialog() }
    Shortcut { sequence: "R"; context: Qt.ApplicationShortcut; onActivated: backend.reload() }
    Shortcut { sequence: "J"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.copyJsonSummary() }
    Shortcut { sequence: "1"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 0 }
    Shortcut { sequence: "2"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 1 }
    Shortcut { sequence: "3"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 2 }
    Shortcut { sequence: "4"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 3 }
    Shortcut { sequence: "5"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 4 }
    Shortcut { sequence: "6"; context: Qt.ApplicationShortcut; enabled: backend.loaded; onActivated: backend.activeTab = 5 }
    Shortcut {
        sequence: "Ctrl+G"
        context: Qt.ApplicationShortcut
        enabled: backend.loaded
        onActivated: {
            if (backend.activeTab === 5) {
                disasmPane.focusAddress()
            } else {
                backend.activeTab = 4
                hexPane.focusGoto()
            }
        }
    }
    Shortcut {
        sequence: "Ctrl+F"
        context: Qt.ApplicationShortcut
        enabled: backend.loaded
        onActivated: {
            backend.activeTab = 4
            hexPane.focusSearch()
        }
    }
    Shortcut {
        sequence: "Escape"
        context: Qt.ApplicationShortcut
        onActivated: {
            if (win.referencesVisible)
                win.referencesVisible = false
            else if (win.helpVisible)
                win.helpVisible = false
        }
    }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: Qt.application.layoutDirection === Qt.RightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // Top bar.
            Rectangle {
                Layout.fillWidth: true
                height: 54
                color: "#15151a"

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: "#25252e"
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 10

                    Label {
                        textFormat: Text.PlainText
                        text: qsTr("Binview")
                        font.pixelSize: 16
                        font.bold: true
                        color: "#f4f4f8"
                    }

                    Rectangle {
                        visible: backend.loaded
                        radius: Math.min(4, theme.radius)
                        color: "#20202a"
                        border.width: 1
                        border.color: "#323242"
                        implicitWidth: filePillRow.implicitWidth + 16
                        implicitHeight: 26

                        RowLayout {
                            id: filePillRow
                            anchors.centerIn: parent
                            spacing: 8

                            Label {
                                textFormat: Text.PlainText
                                text: backend.summary.fileName || ""
                                font.pixelSize: 12
                                font.bold: true
                                font.family: "monospace"
                                color: theme.accent
                            }
                            Label {
                                textFormat: Text.PlainText
                                text: (backend.summary.format || "") + " • " + (backend.summary.architecture || "") + " • " + (backend.summary.fileSizeHuman || "")
                                font.pixelSize: 11
                                color: "#c4c4d4"
                            }
                        }
                    }

                    Item { Layout.fillWidth: true }

                    Button {
                        text: qsTr("Open")
                        implicitHeight: 34
                        leftPadding: 14
                        rightPadding: 14
                        Material.roundedScale: Math.min(4, theme.radius)
                        background: Rectangle {
                            radius: Math.min(4, theme.radius)
                            color: !backend.loaded ? theme.accent : (parent.hovered ? "#2a2a35" : "#22222b")
                            border.width: 1
                            border.color: !backend.loaded ? theme.accent : "#363644"
                        }
                        contentItem: Label {
                            textFormat: Text.PlainText
                            text: parent.text
                            font.pixelSize: 12
                            font.bold: true
                            color: !backend.loaded ? theme.accentForeground : "#e8e8f0"
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                        onClicked: backend.openFileDialog()
                    }

                    ToolButton {
                        text: qsTr("Reload")
                        font.pixelSize: 12
                        enabled: backend.loaded
                        onClicked: backend.reload()
                    }

                    ToolButton {
                        text: qsTr("JSON")
                        font.pixelSize: 12
                        enabled: backend.loaded
                        onClicked: backend.copyJsonSummary()
                    }

                    ToolButton {
                        text: "?"
                        implicitWidth: 32
                        font.bold: true
                        onClicked: win.helpVisible = !win.helpVisible
                    }
                }
            }

            // Tab bar (visible when a file is loaded).
            Rectangle {
                Layout.fillWidth: true
                visible: backend.loaded
                height: visible ? 42 : 0
                color: "#121217"

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: "#24242e"
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 6

                    Repeater {
                        model: [
                            { idx: 0, label: "1 " + qsTr("Overview") },
                            { idx: 1, label: "2 " + qsTr("Sections") + " (" + backend.sections.length + ")" },
                            { idx: 2, label: "3 " + qsTr("Symbols") + " (" + backend.totalSymbolCount + ")" },
                            { idx: 3, label: "4 " + qsTr("Strings") + " (" + backend.totalStringCount + ")" },
                            { idx: 4, label: "5 " + qsTr("Hex") },
                            { idx: 5, label: "6 " + qsTr("Disasm") }
                        ]
                        delegate: Button {
                            required property var modelData
                            property bool active: backend.activeTab === modelData.idx
                            text: modelData.label
                            implicitHeight: 30
                            leftPadding: 12
                            rightPadding: 12
                            Material.roundedScale: Math.min(4, theme.radius)
                            background: Rectangle {
                                radius: Math.min(4, theme.radius)
                                color: parent.active ? theme.accent : (parent.hovered ? "#22222c" : "transparent")
                            }
                            contentItem: Label {
                                textFormat: Text.PlainText
                                text: parent.text
                                font.pixelSize: 12
                                font.bold: parent.active
                                color: parent.active ? theme.accentForeground : "#c8c8d6"
                                horizontalAlignment: Text.AlignHCenter
                                verticalAlignment: Text.AlignVCenter
                            }
                            onClicked: backend.activeTab = modelData.idx
                        }
                    }

                    Item { Layout.fillWidth: true }

                    // Quick mitigation badges in the tab bar (compact names so all 7 fit).
                    RowLayout {
                        spacing: 4
                        Repeater {
                            model: backend.mitigations
                            delegate: Rectangle {
                                required property var modelData
                                required property int index
                                visible: index < 7 && modelData.level !== "info"
                                radius: Math.min(3, theme.radius)
                                color: modelData.level === "good" ? "#172b1f"
                                     : (modelData.level === "warn" ? "#2d2616"
                                     : (modelData.level === "bad" ? "#2e1a1f" : "#1c2432"))
                                implicitWidth: badgeTxt.implicitWidth + 10
                                implicitHeight: 20

                                Label {
                                    textFormat: Text.PlainText
                                    id: badgeTxt
                                    anchors.centerIn: parent
                                    text: {
                                        var n = modelData.name.replace("Stack ", "").replace("CET: ", "")
                                        return n + (modelData.status === "Enabled" ? "" : (": " + modelData.status))
                                    }
                                    font.pixelSize: 10
                                    font.bold: true
                                    color: modelData.level === "good" ? "#5be08b"
                                         : (modelData.level === "warn" ? theme.accent
                                         : (modelData.level === "bad" ? "#ff7b89" : "#8cb8ff"))
                                }
                            }
                        }
                    }
                }
            }

            // Feedback toast bar.
            Rectangle {
                Layout.fillWidth: true
                visible: backend.errorMessage !== "" || backend.statusMessage !== ""
                height: visible ? 32 : 0
                color: backend.errorMessage !== "" ? "#2d181c" : "#18241d"

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 12

                    Label {
                        textFormat: Text.PlainText
                        Layout.fillWidth: true
                        text: backend.errorMessage !== "" ? backend.errorMessage : backend.statusMessage
                        font.pixelSize: 12
                        color: backend.errorMessage !== "" ? "#ff9aa6" : "#9ae6b4"
                        elide: Text.ElideRight
                    }

                    ToolButton {
                        text: "×"
                        implicitWidth: 24
                        implicitHeight: 24
                        onClicked: backend.clearFeedback()
                    }
                }
            }

            // Welcome / drop state when no file is loaded.
            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true
                visible: !backend.loaded

                ColumnLayout {
                    anchors.centerIn: parent
                    spacing: 14

                    Label {
                        textFormat: Text.PlainText
                        Layout.alignment: Qt.AlignHCenter
                        text: qsTr("Drop a binary here or press Ctrl+O")
                        font.pixelSize: 20
                        font.bold: true
                        color: "#ececf4"
                    }

                    Label {
                        textFormat: Text.PlainText
                        Layout.alignment: Qt.AlignHCenter
                        Layout.maximumWidth: 520
                        text: qsTr("Supports ELF32/64, PE32/PE32+ (.exe/.dll), Mach-O, and raw binaries natively")
                        font.pixelSize: 13
                        color: "#8e8ea0"
                        wrapMode: Text.WordWrap
                        horizontalAlignment: Text.AlignHCenter
                    }

                    Button {
                        Layout.alignment: Qt.AlignHCenter
                        text: qsTr("Open Binary")
                        implicitHeight: 38
                        leftPadding: 20
                        rightPadding: 20
                        Material.roundedScale: Math.min(4, theme.radius)
                        background: Rectangle {
                            radius: Math.min(4, theme.radius)
                            color: theme.accent
                        }
                        contentItem: Label {
                            textFormat: Text.PlainText
                            text: parent.text
                            font.pixelSize: 13
                            font.bold: true
                            color: theme.accentForeground
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                        onClicked: backend.openFileDialog()
                    }

                    // Clickable recent files list.
                    ColumnLayout {
                        visible: backend.recentFiles.length > 0
                        Layout.alignment: Qt.AlignHCenter
                        Layout.topMargin: 12
                        Layout.preferredWidth: 460
                        spacing: 6

                        Label {
                            textFormat: Text.PlainText
                            text: qsTr("Recent files")
                            font.pixelSize: 11
                            font.bold: true
                            color: "#8a8a9c"
                        }

                        Repeater {
                            model: backend.recentFiles
                            delegate: Rectangle {
                                required property string modelData
                                Layout.fillWidth: true
                                height: 32
                                radius: Math.min(4, theme.radius)
                                color: recentHover.hovered ? "#22222c" : "#16161d"
                                border.width: 1
                                border.color: recentHover.hovered ? theme.accent : "#272733"

                                HoverHandler { id: recentHover; cursorShape: Qt.PointingHandCursor }

                                Label {
                                    textFormat: Text.PlainText
                                    anchors.fill: parent
                                    anchors.leftMargin: 12
                                    anchors.rightMargin: 12
                                    verticalAlignment: Text.AlignVCenter
                                    text: modelData
                                    font.pixelSize: 11
                                    font.family: "monospace"
                                    color: "#d4d4e2"
                                    elide: Text.ElideMiddle
                                }

                                MouseArea {
                                    anchors.fill: parent
                                    onClicked: backend.openFile(modelData)
                                }
                            }
                        }
                    }
                }
            }

            // Tab workspace when a file is loaded.
            StackLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                visible: backend.loaded
                currentIndex: backend.activeTab

                OverviewPane {}
                SectionsPane {}
                SymbolsPane {}
                StringsPane {}
                HexPane { id: hexPane }
                DisasmPane { id: disasmPane }
            }
        }

        // Window-wide Drag & Drop target.
        DropArea {
            id: dropArea
            anchors.fill: parent
            onDropped: function(drop) {
                if (drop.hasUrls && drop.urls.length > 0)
                    backend.openUrl(drop.urls[0].toString())
            }
        }

        Rectangle {
            anchors.fill: parent
            visible: dropArea.containsDrag
            color: "#bb0d0d12"
            border.width: 3
            border.color: theme.accent
            z: 90

            Label {
                textFormat: Text.PlainText
                anchors.centerIn: parent
                text: qsTr("Drop file to inspect")
                font.pixelSize: 22
                font.bold: true
                color: theme.accent
            }
        }

        HelpOverlay {
            visible: win.helpVisible
            onCloseRequested: win.helpVisible = false
        }

        ReferencesOverlay {
            visible: win.referencesVisible
            onCloseRequested: win.referencesVisible = false
        }

        Connections {
            target: backend
            function onReferencesReady() { win.referencesVisible = true }
            function onBinaryChanged() { win.referencesVisible = false }
        }
    }
}
