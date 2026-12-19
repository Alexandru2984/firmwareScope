#include "forensics/CaseTemplates.h"

#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>

#include <algorithm>

namespace fs {
namespace {

QString trTemplate(const char *text)
{
    return QCoreApplication::translate("CaseTemplates", text);
}

void setErr(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

bool isToken(const QString &value, int maxLen)
{
    if (value.isEmpty() || value.size() > maxLen)
        return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.' || u == ':'))
            return false;
    }
    return true;
}

bool jsonWithinBounds(const QJsonValue &v, int depth, int &nodes)
{
    if (depth > 16 || ++nodes > 20000)
        return false;
    if (v.isObject()) {
        const QJsonObject o = v.toObject();
        if (o.size() > 512)
            return false;
        for (auto it = o.begin(); it != o.end(); ++it) {
            if (it.key().size() > 128 || !jsonWithinBounds(it.value(), depth + 1, nodes))
                return false;
        }
    } else if (v.isArray()) {
        const QJsonArray a = v.toArray();
        if (a.size() > 512)
            return false;
        for (const QJsonValue &item : a) {
            if (!jsonWithinBounds(item, depth + 1, nodes))
                return false;
        }
    } else if (v.isString() && v.toString().size() > 16384) {
        return false;
    }
    return true;
}

QStringList arrayStrings(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 64)
            break;
        const QString s = item.toString().trimmed();
        if (!s.isEmpty())
            out.append(s.left(2048));
    }
    return out;
}

bool validateTemplate(const InvestigationTemplate &t, QString *error)
{
    auto fail = [&](const QString &message) {
        setErr(error, message);
        return false;
    };
    if (!isToken(t.id, 96))
        return fail(trTemplate("Template identifier is missing or contains unsupported characters."));
    if (t.title.trimmed().isEmpty() || t.title.size() > 256)
        return fail(trTemplate("Template title is missing or exceeds its bound."));
    if (t.description.size() > 8192)
        return fail(trTemplate("Template description exceeds its bound."));
    if (t.version.trimmed().isEmpty() || t.version.size() > 64)
        return fail(trTemplate("Template version is missing or exceeds its bound."));
    if (t.scope.size() > 512)
        return fail(trTemplate("Template scope exceeds its bound."));
    if (t.checklist.size() > 32 || t.suggestedQuestions.size() > 32 || t.limitations.size() > 32)
        return fail(trTemplate("Template contains too many checklist/question/limitation entries."));
    if (QJsonDocument(t.metadata).toJson(QJsonDocument::Compact).size() > 64 * 1024)
        return fail(trTemplate("Template metadata exceeds its bound."));
    if (error)
        error->clear();
    return true;
}

InvestigationTemplate makeTemplate(const QString &id, const QString &title, const QString &description,
                                   const QString &scope, const QStringList &checklist, const QStringList &questions,
                                   const QStringList &limitations)
{
    InvestigationTemplate t;
    t.ok = true;
    t.id = id;
    t.title = title;
    t.description = description;
    t.version = QStringLiteral("1.0");
    t.scope = scope;
    t.checklist = checklist;
    t.suggestedQuestions = questions;
    t.limitations = limitations;
    return t;
}

} // namespace

QVector<InvestigationTemplate> builtInInvestigationTemplates()
{
    QVector<InvestigationTemplate> out;
    out.append(makeTemplate(
        QStringLiteral("blank"), trTemplate("Blank investigation"),
        trTemplate("Start an analyst-driven investigation from explicitly supplied metadata/evidence only. No findings, hypotheses or evidence are pre-populated."),
        QStringLiteral("general"),
        {trTemplate("Record the case scope and explicit source artifact SHA-256 references."),
         trTemplate("Add evidence references only from authorized/read-only sources."),
         trTemplate("Document missing, redacted or unavailable references explicitly.")},
        {trTemplate("What evidence is available, missing or redacted?"),
         trTemplate("Which conclusions remain unproven?")},
        {trTemplate("Template guidance is not evidence. Evidence, hypotheses and findings remain analyst-authored and must be linked explicitly.")}));
    out.append(makeTemplate(
        QStringLiteral("firmware-revision-review"), trTemplate("Firmware revision review"),
        trTemplate("Compare two or more firmware revisions using static semantic comparison, impact projection and explicit supporting/contradicting evidence without asserting behavior or vulnerability."),
        QStringLiteral("firmware comparison"),
        {trTemplate("Reference each firmware revision by SHA-256 and source provenance."),
         trTemplate("Generate/import a semantic or structural comparison JSON as evidence."),
         trTemplate("Record confirmed structural deltas separately from potential functional relevance."),
         trTemplate("Link each hypothesis to supporting and contradicting evidence."),
         trTemplate("State missing observations, parser limits and unproven behavioral impact.")},
        {trTemplate("Which structural changes are confirmed by parser evidence?"),
         trTemplate("Which items are only potential relevance flags requiring investigation?"),
         trTemplate("What evidence contradicts a suggested explanation?")},
        {trTemplate("Structural changes do not prove vulnerability, vendor intent, behavior, compatibility or improved performance. No hypothesis or finding is created automatically.")}));
    out.append(makeTemplate(
        QStringLiteral("hardware-platform-check"), trTemplate("Hardware/platform discrepancy check"),
        trTemplate("Compare imported physical hardware observations, virtual-runtime observations and static metadata with explicit observation domains and unresolved discrepancies."),
        QStringLiteral("platform discrepancy"),
        {trTemplate("Import validated metadata-only exchange observations with explicit provenance/domain."),
         trTemplate("Resolve platform identity from strong fields; never infer from product names alone."),
         trTemplate("Mark physical, virtual, synthetic and analyst domains separately."),
         trTemplate("Record discrepancies as unresolved observations, not defects.")},
        {trTemplate("Do the sources describe the same platform identity or only similar names?"),
         trTemplate("Which fields are conflicting, missing, redacted or unavailable?"),
         trTemplate("Could differences be explained by virtual/configuration domains rather than hardware defects?")},
        {trTemplate("Physical hardware observations were not collected by FirmwareScope. Imported metadata is untrusted and does not establish compatibility or hardware fault.")}));
    out.append(makeTemplate(
        QStringLiteral("virtual-experiment-review"), trTemplate("Virtual laboratory experiment review"),
        trTemplate("Review trusted isolated QEMU/OVMF virtual experiments and campaigns, separating guest/virtual observations from physical hardware and checking artifact trust/provenance."),
        QStringLiteral("virtual laboratory"),
        {trTemplate("Record trusted artifact provenance and experiment/campaign identifiers."),
         trTemplate("Attach experiment results via explicit metadata references; never execute untrusted firmware."),
         trTemplate("Distinguish virtual-runtime observations from static and physical observations."),
         trTemplate("Review cache reuse, regression classification and explicit isolation limitations.")},
        {trTemplate("Which observations are virtual guest/QEMU metadata rather than physical hardware?"),
         trTemplate("Did the experiment complete with trusted artifacts and verified cleanup?"),
         trTemplate("Are observed differences configuration-related, nondeterministic or semantic?")},
        {trTemplate("Virtualization is not an absolute isolation proof. Virtual laboratory results cover only validated configurations and owner-trusted artifacts.")}));
    out.append(makeTemplate(
        QStringLiteral("incident-review"), trTemplate("Incident metadata review"),
        trTemplate("Review analyst-supplied incident metadata and timeline references while avoiding claims that temporal correlation proves causation."),
        QStringLiteral("incident review"),
        {trTemplate("Record incident/reference identifiers and observed timestamps."),
         trTemplate("Separate confirmed structural observations from hypotheses."),
         trTemplate("Document alternative explanations and missing evidence."),
         trTemplate("Label any causal claim as unconfirmed until controlled evidence exists.")},
        {trTemplate("Which facts are directly observed versus analyst interpretation?"),
         trTemplate("Does temporal proximity establish causation (why or why not)?"),
         trTemplate("What additional evidence would test each hypothesis?")},
        {trTemplate("Temporal ordering/correlation recorded in metadata does not prove causation. No root cause or compromise is fabricated by this template.")}));
    return out;
}

std::optional<InvestigationTemplate> investigationTemplateById(const QString &id)
{
    const QString wanted = id.trimmed();
    for (const InvestigationTemplate &t : builtInInvestigationTemplates()) {
        if (t.id == wanted)
            return t;
    }
    return std::nullopt;
}

QJsonObject investigationTemplateToJson(const InvestigationTemplate &t)
{
    return QJsonObject{{QStringLiteral("schema"), t.schema},
                       {QStringLiteral("formatVersion"), t.formatVersion},
                       {QStringLiteral("id"), t.id},
                       {QStringLiteral("title"), t.title},
                       {QStringLiteral("description"), t.description},
                       {QStringLiteral("version"), t.version},
                       {QStringLiteral("scope"), t.scope},
                       {QStringLiteral("checklist"), QJsonArray::fromStringList(t.checklist)},
                       {QStringLiteral("suggestedQuestions"), QJsonArray::fromStringList(t.suggestedQuestions)},
                       {QStringLiteral("limitations"), QJsonArray::fromStringList(t.limitations)},
                       {QStringLiteral("metadata"), t.metadata}};
}

bool investigationTemplateFromJson(const QJsonObject &object, InvestigationTemplate &out, QString *error)
{
    if (QJsonDocument(object).toJson(QJsonDocument::Compact).size() > 256 * 1024) {
        setErr(error, trTemplate("Template JSON exceeds the 256 KiB bound."));
        return false;
    }
    int nodes = 0;
    if (!jsonWithinBounds(object, 0, nodes)) {
        setErr(error, trTemplate("Template JSON exceeds bounded depth, node, key or string limits."));
        return false;
    }
    if (object.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kCaseTemplateSchema)) {
        setErr(error, trTemplate("Unsupported investigation template schema."));
        return false;
    }
    if (object.value(QStringLiteral("formatVersion")).toInt(-1) != 1) {
        setErr(error, trTemplate("Unsupported investigation template format version."));
        return false;
    }
    InvestigationTemplate t;
    t.schema = QString::fromLatin1(kCaseTemplateSchema);
    t.formatVersion = 1;
    t.id = object.value(QStringLiteral("id")).toString().trimmed();
    t.title = object.value(QStringLiteral("title")).toString().trimmed();
    t.description = object.value(QStringLiteral("description")).toString().trimmed();
    t.version = object.value(QStringLiteral("version")).toString().trimmed();
    t.scope = object.value(QStringLiteral("scope")).toString().trimmed();
    t.checklist = arrayStrings(object.value(QStringLiteral("checklist")));
    t.suggestedQuestions = arrayStrings(object.value(QStringLiteral("suggestedQuestions")));
    t.limitations = arrayStrings(object.value(QStringLiteral("limitations")));
    t.metadata = object.value(QStringLiteral("metadata")).isObject() ? object.value(QStringLiteral("metadata")).toObject() : QJsonObject{};
    if (!validateTemplate(t, error))
        return false;
    t.ok = true;
    out = t;
    if (error)
        error->clear();
    return true;
}

bool loadInvestigationTemplateFile(const QString &path, InvestigationTemplate &out, QString *error)
{
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(path, 256 * 1024, bytes, &err)) {
        setErr(error, err);
        return false;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        setErr(error, trTemplate("Template file is not a valid JSON object: %1").arg(pe.errorString()));
        return false;
    }
    return investigationTemplateFromJson(doc.object(), out, error);
}

bool applyInvestigationTemplateToCase(const InvestigationTemplate &t, InvestigationCaseRecord &caseRecord, QString *error)
{
    if (!t.ok) {
        setErr(error, trTemplate("Cannot apply an invalid investigation template."));
        return false;
    }
    if (!validateTemplate(t, error))
        return false;
    QJsonObject meta = caseRecord.metadata;
    if (QJsonDocument(meta).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024 - 128 * 1024) {
        setErr(error, trTemplate("Case metadata is too large to apply the template."));
        return false;
    }
    if (caseRecord.description.trimmed().isEmpty() || caseRecord.description == t.description)
        caseRecord.description = t.description.left(16384);
    const QString appliedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonObject applied = investigationTemplateToJson(t);
    applied.insert(QStringLiteral("appliedAt"), appliedAt);
    applied.insert(QStringLiteral("fabricatedEvidence"), false);
    meta.insert(QStringLiteral("template"), applied);
    meta.insert(QStringLiteral("templateId"), t.id);
    meta.insert(QStringLiteral("templateVersion"), t.version);
    meta.insert(QStringLiteral("templateChecklist"), QJsonArray::fromStringList(t.checklist));
    meta.insert(QStringLiteral("templateSuggestedQuestions"), QJsonArray::fromStringList(t.suggestedQuestions));
    meta.insert(QStringLiteral("templateLimitations"), QJsonArray::fromStringList(t.limitations));
    if (!t.suggestedQuestions.isEmpty()) {
        QJsonArray uq = meta.value(QStringLiteral("unresolvedQuestions")).toArray();
        for (const QString &q : t.suggestedQuestions) {
            if (uq.size() >= 64)
                break;
            if (!uq.contains(QJsonValue(q)))
                uq.append(q);
        }
        meta.insert(QStringLiteral("unresolvedQuestions"), uq);
    }
    caseRecord.metadata = meta;
    if (error)
        error->clear();
    return true;
}

} // namespace fs
