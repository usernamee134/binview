import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material

// A text field that fits a toolbar. The Material one is 56 px tall and floats
// its placeholder above the frame, which a 50 px toolbar cuts off.
TextField {
    id: field

    property string hint

    implicitHeight: 32
    topPadding: 0
    bottomPadding: 0
    leftPadding: 10
    rightPadding: 10
    font.pixelSize: 13
    verticalAlignment: TextInput.AlignVCenter
    selectByMouse: true
    Accessible.name: hint

    background: Rectangle {
        radius: Math.min(4, theme.radius)
        color: "#1b1b22"
        border.width: 1
        border.color: field.activeFocus ? field.Material.accentColor : "#3a3a46"
    }

    Text {
        textFormat: Text.PlainText
        anchors.fill: parent
        anchors.leftMargin: field.leftPadding
        anchors.rightMargin: field.rightPadding
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
        visible: field.length === 0 && field.preeditText.length === 0
        text: field.hint
        font: field.font
        color: "#7a7a88"
    }
}
