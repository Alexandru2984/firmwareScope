#include "app/SourceEditor.h"

#include <QJsonDocument>
#include <QTextDocument>

namespace fs {
namespace {

QTextCharFormat makeFormat(const QColor &color, bool bold = false, bool italic = false)
{
    QTextCharFormat f;
    f.setForeground(color);
    if (bold)
        f.setFontWeight(QFont::DemiBold);
    if (italic)
        f.setFontItalic(true);
    return f;
}

} // namespace

SourceCodeHighlighter::SourceCodeHighlighter(QObject *parent)
    : QSyntaxHighlighter(parent)
{
    commentFormat_ = makeFormat(QColor(0x6A, 0x99, 0x55), false, true);
    stringFormat_ = makeFormat(QColor(0xCE, 0x91, 0x78));
    keywordFormat_ = makeFormat(QColor(0x7C, 0xC4, 0xFF), true);
    typeFormat_ = makeFormat(QColor(0x4E, 0xC9, 0xB0));
    numberFormat_ = makeFormat(QColor(0xB5, 0xCE, 0xA8));
    preprocessorFormat_ = makeFormat(QColor(0xC5, 0x86, 0xC0));
    sectionFormat_ = makeFormat(QColor(0xE5, 0xC0, 0x7B), true);
    keyFormat_ = makeFormat(QColor(0x9C, 0xDC, 0xFE));
    headingFormat_ = makeFormat(QColor(0x7C, 0xC4, 0xFF), true);
    rebuildRules();
}

SourceCodeHighlighter::~SourceCodeHighlighter() = default;

void SourceCodeHighlighter::setTextDocument(QQuickTextDocument *document)
{
    if (document_ == document)
        return;
    if (document_)
        document_->disconnect(this);
    document_ = document;
    setDocument(document ? document->textDocument() : nullptr);
    if (document_) {
        connect(document_, &QObject::destroyed, this, [this]() {
            document_ = nullptr;
            setDocument(nullptr);
            emit textDocumentChanged();
        });
    }
    emit textDocumentChanged();
}

void SourceCodeHighlighter::setLanguage(const QString &language)
{
    const QString normalized = language.trimmed().toLower().left(24);
    if (language_ == normalized)
        return;
    language_ = normalized.isEmpty() ? QStringLiteral("plain") : normalized;
    rebuildRules();
    rehighlight();
    emit languageChanged();
}

void SourceCodeHighlighter::rebuildRules()
{
    rules_.clear();
    if (language_ == QStringLiteral("c") || language_ == QStringLiteral("header")) {
        rules_.append({QRegularExpression(QStringLiteral("\\b(?:if|else|for|while|return|break|continue|switch|case|default|static|const|void|struct|typedef|sizeof|extern|volatile|register)\\b")), keywordFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\b(?:EFI_STATUS|EFI_HANDLE|EFI_SYSTEM_TABLE|EFI_SUCCESS|EFI_DEVICE_ERROR|EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL|CHAR16|UINTN|UINT32|UINT64|INT32|INT64|uint8_t|uint16_t|uint32_t|uint64_t|size_t|int|char|unsigned|signed|define|include)\\b")), typeFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\b(?:0x[0-9A-Fa-f]+|[0-9]+)\\b")), numberFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\"(?:\\\\.|[^\"\\\\])*\"")), stringFormat_});
        rules_.append({QRegularExpression(QStringLiteral("'(?:\\\\.|[^'\\\\])*'")), stringFormat_});
        rules_.append({QRegularExpression(QStringLiteral("^\\s*#\\s*[A-Za-z_][A-Za-z0-9_]*.*$")), preprocessorFormat_});
    } else if (language_ == QStringLiteral("edk2") || language_ == QStringLiteral("inf") || language_ == QStringLiteral("dec") ||
               language_ == QStringLiteral("dsc") || language_ == QStringLiteral("fdf")) {
        rules_.append({QRegularExpression(QStringLiteral("^\\s*\\[[^\\]]+\\]\\s*$")), sectionFormat_});
        rules_.append({QRegularExpression(QStringLiteral("^\\s*!.*$")), preprocessorFormat_});
        rules_.append({QRegularExpression(QStringLiteral("^\\s*[A-Za-z0-9_.|-]+(?=\\s*=)")), keyFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\b(?:0x[0-9A-Fa-f]+|TRUE|FALSE|NULL)\\b")), numberFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\"[^\"]*\"")), stringFormat_});
    } else if (language_ == QStringLiteral("json")) {
        rules_.append({QRegularExpression(QStringLiteral("\"(?:\\\\.|[^\"\\\\])*\"\\s*:")), keyFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\"(?:\\\\.|[^\"\\\\])*\"")), stringFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\b(?:true|false|null)\\b")), keywordFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\b-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\\b")), numberFormat_});
    } else if (language_ == QStringLiteral("markdown")) {
        rules_.append({QRegularExpression(QStringLiteral("^#{1,6}\\s+.*$")), headingFormat_});
        rules_.append({QRegularExpression(QStringLiteral("`[^`]*`")), stringFormat_});
        rules_.append({QRegularExpression(QStringLiteral("\\*\\*[^*]+\\*\\*")), keywordFormat_});
    }
}

void SourceCodeHighlighter::applyRules(const QString &text, const QVector<QPair<QRegularExpression, QTextCharFormat>> &rules)
{
    for (const auto &rule : rules) {
        QRegularExpressionMatchIterator it = rule.first.globalMatch(text);
        while (it.hasNext()) {
            const QRegularExpressionMatch match = it.next();
            if (match.capturedLength() > 0)
                setFormat(match.capturedStart(), match.capturedLength(), rule.second);
        }
    }
}

void SourceCodeHighlighter::highlightBlock(const QString &text)
{
    if (language_.isEmpty() || language_ == QStringLiteral("plain"))
        return;
    setCurrentBlockState(0);
    if (language_ == QStringLiteral("c") || language_ == QStringLiteral("header")) {
        // Multi-line comment handling with bounded text block state.
        int start = 0;
        if (previousBlockState() == 1) {
            const int end = text.indexOf(QStringLiteral("*/"));
            if (end < 0) {
                setFormat(0, text.length(), commentFormat_);
                setCurrentBlockState(1);
                return;
            }
            setFormat(0, end + 2, commentFormat_);
            start = end + 2;
        }
        const int lineComment = text.indexOf(QStringLiteral("//"), start);
        int codeEnd = lineComment >= 0 ? lineComment : text.length();
        const int blockOpen = text.indexOf(QStringLiteral("/*"), start);
        if (blockOpen >= 0 && blockOpen < codeEnd) {
            const int blockClose = text.indexOf(QStringLiteral("*/"), blockOpen + 2);
            if (blockClose < 0) {
                setFormat(blockOpen, text.length() - blockOpen, commentFormat_);
                setCurrentBlockState(1);
                codeEnd = blockOpen;
            } else {
                setFormat(blockOpen, blockClose - blockOpen + 2, commentFormat_);
                // Only highlight preceding code segment conservatively; remaining tokens still use rules below.
                const QString prefix = text.left(blockOpen);
                applyRules(prefix, rules_);
                if (lineComment >= 0)
                    setFormat(lineComment, text.length() - lineComment, commentFormat_);
                return;
            }
        }
        if (codeEnd > 0)
            applyRules(text.left(codeEnd), rules_);
        if (lineComment >= 0) {
            // Do not highlight a '//' that appears inside a quoted string on this line.
            int quoteCount = 0;
            for (int i = start; i < lineComment; ++i) {
                if (text.at(i) == QLatin1Char('"') && (i == 0 || text.at(i - 1) != QLatin1Char('\\')))
                    ++quoteCount;
            }
            if (quoteCount % 2 == 0)
                setFormat(lineComment, text.length() - lineComment, commentFormat_);
        }
    } else if (language_ == QStringLiteral("edk2") || language_ == QStringLiteral("inf") || language_ == QStringLiteral("dec") ||
               language_ == QStringLiteral("dsc") || language_ == QStringLiteral("fdf")) {
        const int hashPos = text.indexOf(QLatin1Char('#'));
        const int codeEnd = hashPos >= 0 ? hashPos : text.length();
        applyRules(text.left(codeEnd), rules_);
        if (hashPos >= 0)
            setFormat(hashPos, text.length() - hashPos, commentFormat_);
    } else {
        applyRules(text, rules_);
    }
}

} // namespace fs
