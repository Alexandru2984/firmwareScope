#pragma once

#include <QObject>
#include <QPointer>
#include <QQuickTextDocument>
#include <QRegularExpression>
#include <QSyntaxHighlighter>
#include <QTextCharFormat>

namespace fs {

/// Read-only syntax highlighter bound to a QML TextArea/TextEdit document. It only paints tokens
/// and never parses/executes source semantics.
class SourceCodeHighlighter : public QSyntaxHighlighter {
    Q_OBJECT
    Q_PROPERTY(QQuickTextDocument *textDocument READ textDocument WRITE setTextDocument NOTIFY textDocumentChanged)
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY languageChanged)
public:
    explicit SourceCodeHighlighter(QObject *parent = nullptr);
    ~SourceCodeHighlighter() override;

    QQuickTextDocument *textDocument() const { return document_; }
    void setTextDocument(QQuickTextDocument *document);
    QString language() const { return language_; }
    void setLanguage(const QString &language);

signals:
    void textDocumentChanged();
    void languageChanged();

protected:
    void highlightBlock(const QString &text) override;

private:
    void applyRules(const QString &text, const QVector<QPair<QRegularExpression, QTextCharFormat>> &rules);
    void rebuildRules();

    QPointer<QQuickTextDocument> document_;
    QString language_ = QStringLiteral("plain");
    QTextCharFormat commentFormat_;
    QTextCharFormat stringFormat_;
    QTextCharFormat keywordFormat_;
    QTextCharFormat typeFormat_;
    QTextCharFormat numberFormat_;
    QTextCharFormat preprocessorFormat_;
    QTextCharFormat sectionFormat_;
    QTextCharFormat keyFormat_;
    QTextCharFormat headingFormat_;
    QVector<QPair<QRegularExpression, QTextCharFormat>> rules_;
};

} // namespace fs
