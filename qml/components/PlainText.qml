import QtQuick

// Text defaults to AutoText, which renders firmware-derived strings containing markup as rich
// text and fetches <img> sources over the network. Everything the interface shows is therefore
// plain text unless a page explicitly opts in to escaped rich text.
Text {
    textFormat: Text.PlainText
}
