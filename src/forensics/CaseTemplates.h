#pragma once

#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace fs {

inline constexpr const char *kCaseTemplateSchema = "firmwarescope.investigation.template.v1";

/// Reusable investigation template guidance. Templates contain checklist/questions and limitations
/// only; applying one never fabricates evidence, observations, hypotheses or findings.
struct InvestigationTemplate {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kCaseTemplateSchema);
    int formatVersion = 1;
    QString id;
    QString title;
    QString description;
    QString version;
    QString scope;
    QStringList checklist;
    QStringList suggestedQuestions;
    QStringList limitations;
    QJsonObject metadata;
};

[[nodiscard]] QVector<InvestigationTemplate> builtInInvestigationTemplates();
[[nodiscard]] std::optional<InvestigationTemplate> investigationTemplateById(const QString &id);
[[nodiscard]] QJsonObject investigationTemplateToJson(const InvestigationTemplate &t);
[[nodiscard]] bool investigationTemplateFromJson(const QJsonObject &object, InvestigationTemplate &out, QString *error = nullptr);
[[nodiscard]] bool loadInvestigationTemplateFile(const QString &path, InvestigationTemplate &out, QString *error = nullptr);
/// Adds template metadata/checklist/questions to the case and fills an empty description. It never
/// adds evidence, hypotheses or findings.
[[nodiscard]] bool applyInvestigationTemplateToCase(const InvestigationTemplate &t, InvestigationCaseRecord &caseRecord,
                                                    QString *error = nullptr);

} // namespace fs
