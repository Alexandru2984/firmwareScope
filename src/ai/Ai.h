#pragma once

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QMetaType>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>

class QNetworkAccessManager;
class QNetworkReply;

namespace fs {

struct AiSettings {
    QString provider = QStringLiteral("ollama"); // ollama | llamacpp
    QString endpoint = QStringLiteral("http://127.0.0.1:11434");
    QString model;
    int contextBudgetTokens = 4096;
    int maxTokens = 512;
    double temperature = 0.2;
    int timeoutMs = 180000;
    bool streaming = true;
};

struct AiChatMessage {
    QString role; // system | user | assistant
    QString content;
};

struct AiRequest {
    QString model;
    QList<AiChatMessage> messages;
    int maxTokens = 512;
    double temperature = 0.2;
    bool stream = true;
};

struct AiResponse {
    bool ok = false;
    bool cancelled = false;
    QString error;
    QString content;
    QString model;
    int promptTokens = -1;
    int completionTokens = -1;
    qint64 durationMs = 0;
};

struct AiContextSection {
    QString id;
    QString title;
    QString content;
    int priority = 50; // smaller values are included first
    QString locator; // optional bounded offset/address descriptor for citation grounding
    QString address; // optional function/virtual address descriptor
    QString evidenceType = QStringLiteral("context"); // parser_fact | ghidra_interpretation | comparison_result | heuristic_observation | disassembly_interpretation | parser_finding | user_context
    QString confidence = QStringLiteral("unverified"); // confirmed | probable | heuristic | tool_interpretation | unverified
    QString preview; // optional short human-readable preview; derived from content when empty
};

struct AiContextBundle {
    QString text;
    QStringList evidenceIds;
    QHash<QString, QString> evidenceTitles;
    QHash<QString, QString> evidenceTypes;
    QHash<QString, QString> evidenceConfidences;
    QHash<QString, QString> evidencePreviews;
    QStringList includedIds;
    QStringList omittedIds;
    int estimatedTokens = 0;
    bool truncated = false;
};

/// Only loopback HTTP(S) endpoints without credentials, query or fragment are accepted.
[[nodiscard]] bool isLoopbackEndpoint(const QUrl &url, QString *error = nullptr);
[[nodiscard]] bool validateAiSettings(const AiSettings &settings, QString *error = nullptr);

/// Local-only OpenAI-compatible and Ollama client. Never follows redirects, never uses a proxy,
/// never sends to non-loopback hosts. Only one chat request is active at a time.
class AiClient : public QObject {
    Q_OBJECT
public:
    explicit AiClient(QObject *parent = nullptr);
    ~AiClient() override;

    [[nodiscard]] bool isBusy() const noexcept { return reply_ != nullptr; }
    void send(const AiSettings &settings, const AiRequest &request);
    void cancel();
    void requestModels(const AiSettings &settings);

signals:
    void busyChanged(bool busy);
    void streamDelta(const QString &delta);
    void finished(const fs::AiResponse &response);
    void modelsFetched(const QStringList &models, const QString &error);

private slots:
    void onChatReadyRead();
    void onChatFinished();
    void onChatTimeout();
    void onModelsReadyRead();
    void onModelsFinished();
    void onModelsTimeout();

private:
    void processStreamBytes(const QByteArray &bytes, bool finalChunk);
    void processLine(const QByteArray &rawLine, bool finalChunk);
    bool processOllamaLine(const QByteArray &line);
    bool processLlamaLine(const QByteArray &line);
    void failAndAbort(const QString &error);
    void emitResponse(bool ok, bool cancelled, const QString &error);
    QUrl chatUrl(const AiSettings &settings) const;
    QUrl modelsUrl(const AiSettings &settings) const;

    QNetworkAccessManager *manager_ = nullptr;
    QNetworkReply *reply_ = nullptr;
    QNetworkReply *modelsReply_ = nullptr;
    QTimer *timeoutTimer_ = nullptr;
    QTimer *modelsTimer_ = nullptr;
    AiSettings settings_;
    AiRequest request_;
    bool streamingMode_ = false;
    bool cancelled_ = false;
    bool timedOut_ = false;
    bool finishedEmitted_ = false;
    bool doneFlag_ = false;
    bool llamaSse_ = false;
    QString failureMessage_;
    QString content_;
    QString responseModel_;
    int promptTokens_ = -1;
    int completionTokens_ = -1;
    qint64 startMs_ = 0;
    QByteArray lineBuffer_;
    QByteArray rawBuffer_;
};

// ---------------------------------------------------------------------------
// Context construction and evidence grounding
// ---------------------------------------------------------------------------

/// Build a bounded, JSON-encoded evidence bundle. Every section is untrusted data and is JSON-escaped.
[[nodiscard]] AiContextBundle buildAssistantContext(const QString &scope, const QString &imageLabel, const QString &imageSha256,
                                                    const QList<AiContextSection> &sections, int budgetTokens);

/// Extract [ev:id] citations and validate them against the bundle's evidence IDs.
[[nodiscard]] QStringList validateEvidenceReferences(const QString &responseText, const AiContextBundle &bundle,
                                                     QStringList *invalidOut = nullptr);

[[nodiscard]] QString buildAssistantSystemPrompt(bool romanian);
[[nodiscard]] QString buildAssistantUserMessage(const QString &question, const AiContextBundle &bundle);
[[nodiscard]] QString buildAssistantUserMessage(const QString &question, const AiContextBundle &bundle, bool romanian);

} // namespace fs

Q_DECLARE_METATYPE(fs::AiResponse)
