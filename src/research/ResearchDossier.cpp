#include "research/ResearchDossier.h"

#include "core/Version.h"
#include "reporting/InvestigationBundle.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trDossier(const char *text)
{
    return QCoreApplication::translate("ResearchDossier", text);
}

constexpr qsizetype kMaxDossierBytes = 32 * 1024 * 1024;

QString dossierTimestamp(const QString &overrideTs)
{
    if (!overrideTs.trimmed().isEmpty())
        return overrideTs.trimmed().left(64);
    const QByteArray epoch = qgetenv("SOURCE_DATE_EPOCH");
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.trimmed().toLongLong(&ok);
        if (ok)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

bool validSha(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

QString clip(const QString &s, int maxLen)
{
    return s.trimmed().left(maxLen);
}

QStringList clipList(const QStringList &list, int maxItems, int maxLen)
{
    QStringList out;
    for (const QString &s : list) {
        if (out.size() >= maxItems)
            break;
        const QString t = clip(s, maxLen);
        if (!t.isEmpty())
            out.append(t);
    }
    return out;
}

QJsonArray toArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

QString sanitizeCell(const QString &text, int maxLen = 400)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(maxLen);
}

QJsonObject firmwareRefToJson(const DossierFirmwareRef &f)
{
    return QJsonObject{
        {QStringLiteral("sha256"), f.sha256},
        {QStringLiteral("label"), f.label},
        {QStringLiteral("manufacturer"), f.manufacturer},
        {QStringLiteral("deviceFamily"), f.deviceFamily},
        {QStringLiteral("deviceModel"), f.deviceModel},
        {QStringLiteral("versionLabel"), f.versionLabel},
        {QStringLiteral("architecture"), f.architecture},
        {QStringLiteral("formatKey"), f.formatKey},
        {QStringLiteral("operatingSystem"), f.operatingSystem},
        {QStringLiteral("provenance"), f.provenance},
        {QStringLiteral("size"), static_cast<double>(f.size)},
        {QStringLiteral("parserVersion"), f.parserVersion},
        {QStringLiteral("limitations"), toArray(f.limitations)},
        {QStringLiteral("externalTools"), f.externalTools},
    };
}

QJsonObject evidenceRefToJson(const DossierEvidenceRef &e)
{
    return QJsonObject{
        {QStringLiteral("id"), e.id},
        {QStringLiteral("kind"), e.kind},
        {QStringLiteral("description"), e.description},
        {QStringLiteral("firmwareSha"), e.firmwareSha},
        {QStringLiteral("artifactSha"), e.artifactSha},
        {QStringLiteral("artifactPath"), e.artifactPath},
        {QStringLiteral("classification"), e.classification},
        {QStringLiteral("source"), e.source},
        {QStringLiteral("limitation"), e.limitation},
    };
}

QJsonObject findingToJson(const DossierFinding &f)
{
    return QJsonObject{
        {QStringLiteral("id"), f.id},
        {QStringLiteral("title"), f.title},
        {QStringLiteral("statement"), f.statement},
        {QStringLiteral("classification"), f.classification},
        {QStringLiteral("evidenceRefs"), toArray(f.evidenceRefs)},
        {QStringLiteral("contradictions"), toArray(f.contradictions)},
        {QStringLiteral("limitations"), toArray(f.limitations)},
        {QStringLiteral("details"), f.details},
    };
}

QJsonObject comparisonToJson(const DossierComparison &c)
{
    return QJsonObject{
        {QStringLiteral("id"), c.id},
        {QStringLiteral("kind"), c.kind},
        {QStringLiteral("title"), c.title},
        {QStringLiteral("oldFirmwareSha"), c.oldFirmwareSha},
        {QStringLiteral("newFirmwareSha"), c.newFirmwareSha},
        {QStringLiteral("limitation"), c.limitation},
        {QStringLiteral("payload"), c.payload},
    };
}

QJsonObject noteToJson(const DossierNote &n)
{
    return QJsonObject{
        {QStringLiteral("id"), n.id},
        {QStringLiteral("text"), n.text},
        {QStringLiteral("createdAt"), n.createdAt},
        {QStringLiteral("authorLabel"), n.authorLabel},
    };
}

bool classificationAllowed(const QString &c)
{
    return c == QStringLiteral("confirmed") || c == QStringLiteral("probable") || c == QStringLiteral("heuristic") ||
           c == QStringLiteral("unresolved") || c == QStringLiteral("contradictory");
}

} // namespace

ResearchDossier buildResearchDossier(const ResearchDossierInput &input, const CancellationToken &token)
{
    ResearchDossier d;
    d.schema = QStringLiteral("firmwarescope.research-dossier.v1");
    d.title = clip(input.title, 300);
    if (d.title.isEmpty())
        d.title = trDossier("Untitled firmware research dossier");
    d.scope = clip(input.scope, 2000);
    d.methodology = clip(input.methodology, 4000);
    if (d.methodology.isEmpty())
        d.methodology = trDossier("Offline static assembly from indexed firmware metadata, content hashes and explicitly supplied notes/findings. No firmware bytes, extracted executable payloads, secrets or commands are embedded.");
    d.createdAt = dossierTimestamp(input.createdAt);
    d.corpusFingerprint = clip(input.corpusFingerprint, 200);
    d.toolVersions = clipList(input.toolVersions, 64, 200);
    d.toolVersions.prepend(QStringLiteral("FirmwareScope %1").arg(QString::fromLatin1(kAppVersion)));
    d.toolVersions.prepend(QStringLiteral("Parser %1").arg(QString::fromLatin1(kParserVersion)));
    d.toolVersions.removeDuplicates();
    d.knownLimitations = clipList(input.knownLimitations, 128, 1000);
    d.unresolvedQuestions = clipList(input.unresolvedQuestions, 128, 1000);
    d.containsUserNotes = input.containsUserNotes;

    QSet<QString> firmwareIds;
    for (const DossierFirmwareRef &in : input.firmwares.mid(0, 128)) {
        token.throwIfCancelled();
        DossierFirmwareRef f;
        f.sha256 = clip(in.sha256, 64).toLower();
        if (f.sha256.isEmpty() || !validSha(f.sha256)) {
            d.ok = false;
            d.error = trDossier("Dossier firmware reference SHA-256 is missing or not a 64-character lowercase hex digest.");
            return d;
        }
        if (firmwareIds.contains(f.sha256)) {
            d.warnings.append(trDossier("Duplicate firmware reference %1 was ignored.").arg(f.sha256.left(16)));
            continue;
        }
        firmwareIds.insert(f.sha256);
        f.label = clip(in.label, 300);
        f.manufacturer = clip(in.manufacturer, 200);
        f.deviceFamily = clip(in.deviceFamily, 200);
        f.deviceModel = clip(in.deviceModel, 200);
        f.versionLabel = clip(in.versionLabel, 120);
        f.architecture = clip(in.architecture, 128);
        f.formatKey = clip(in.formatKey, 120);
        f.operatingSystem = clip(in.operatingSystem, 200);
        f.provenance = clip(in.provenance, 500);
        f.size = in.size;
        f.parserVersion = clip(in.parserVersion, 64);
        f.limitations = clipList(in.limitations, 64, 500);
        f.externalTools = in.externalTools;
        d.firmwares.append(f);
    }
    if (input.firmwares.size() > 128)
        d.warnings.append(trDossier("Firmware reference list exceeded 128 entries and was truncated."));

    QSet<QString> evidenceIds;
    int evidenceCounter = 0;
    for (const DossierEvidenceRef &in : input.evidence.mid(0, 5000)) {
        token.throwIfCancelled();
        DossierEvidenceRef e;
        e.id = clip(in.id, 120);
        if (e.id.isEmpty())
            e.id = QStringLiteral("ev-%1").arg(++evidenceCounter);
        if (evidenceIds.contains(e.id)) {
            int suffix = 2;
            QString candidate = e.id;
            while (evidenceIds.contains(candidate))
                candidate = QStringLiteral("%1-%2").arg(e.id).arg(suffix++);
            d.warnings.append(trDossier("Duplicate evidence id '%1' renamed to '%2'.").arg(e.id.left(80), candidate.left(80)));
            e.id = candidate;
        }
        evidenceIds.insert(e.id);
        e.kind = clip(in.kind, 64);
        if (e.kind.isEmpty())
            e.kind = QStringLiteral("observation");
        e.description = clip(in.description, 1500);
        e.firmwareSha = clip(in.firmwareSha, 64).toLower();
        if (!e.firmwareSha.isEmpty() && !validSha(e.firmwareSha)) {
            d.warnings.append(trDossier("Evidence '%1' had an invalid firmware SHA-256; field cleared.").arg(e.id.left(80)));
            e.firmwareSha.clear();
        }
        e.artifactSha = clip(in.artifactSha, 64).toLower();
        if (!e.artifactSha.isEmpty() && !validSha(e.artifactSha)) {
            d.warnings.append(trDossier("Evidence '%1' had an invalid artifact SHA-256; field cleared.").arg(e.id.left(80)));
            e.artifactSha.clear();
        }
        e.artifactPath = clip(in.artifactPath, 1000);
        e.classification = clip(in.classification, 64);
        if (e.classification.isEmpty())
            e.classification = QStringLiteral("confirmed_observation");
        e.source = clip(in.source, 500);
        e.limitation = clip(in.limitation, 1000);
        d.evidence.append(e);
    }
    if (input.evidence.size() > 5000)
        d.warnings.append(trDossier("Evidence list exceeded 5000 entries and was truncated."));

    QSet<QString> findingIds;
    int findingCounter = 0;
    for (const DossierFinding &in : input.findings.mid(0, 2000)) {
        token.throwIfCancelled();
        DossierFinding f;
        f.id = clip(in.id, 120);
        if (f.id.isEmpty())
            f.id = QStringLiteral("finding-%1").arg(++findingCounter);
        if (findingIds.contains(f.id)) {
            int suffix = 2;
            QString candidate = f.id;
            while (findingIds.contains(candidate))
                candidate = QStringLiteral("%1-%2").arg(f.id).arg(suffix++);
            d.warnings.append(trDossier("Duplicate finding id '%1' renamed to '%2'.").arg(f.id.left(80), candidate.left(80)));
            f.id = candidate;
        }
        findingIds.insert(f.id);
        f.title = clip(in.title, 300);
        if (f.title.isEmpty())
            f.title = trDossier("Untitled finding");
        f.statement = clip(in.statement, 4000);
        f.classification = clip(in.classification, 64).toLower();
        if (!classificationAllowed(f.classification)) {
            d.warnings.append(trDossier("Finding '%1' used unsupported classification '%2'; recorded as unresolved.").arg(f.id.left(80), f.classification.left(60)));
            f.classification = QStringLiteral("unresolved");
        }
        f.evidenceRefs = clipList(in.evidenceRefs, 128, 120);
        for (const QString &ref : f.evidenceRefs) {
            if (evidenceIds.contains(ref))
                continue;
            DossierEvidenceRef synthetic;
            synthetic.id = ref;
            synthetic.kind = QStringLiteral("unresolved_reference");
            synthetic.description = trDossier("Evidence id '%1' referenced by finding '%2' was not supplied when the dossier was built.").arg(ref.left(80), f.id.left(80));
            synthetic.classification = QStringLiteral("unresolved");
            synthetic.limitation = trDossier("Referenced evidence was missing at dossier build time; finding support is incomplete.");
            evidenceIds.insert(ref);
            d.evidence.append(synthetic);
            d.warnings.append(trDossier("Finding '%1' referenced unknown evidence id '%2'; an unresolved-reference placeholder was added.").arg(f.id.left(80), ref.left(80)));
        }
        f.contradictions = clipList(in.contradictions, 64, 1500);
        f.limitations = clipList(in.limitations, 64, 1000);
        f.details = in.details;
        d.contradictions.append(f.contradictions);
        d.findings.append(f);
    }
    d.contradictions.removeDuplicates();
    if (input.findings.size() > 2000)
        d.warnings.append(trDossier("Findings list exceeded 2000 entries and was truncated."));

    QSet<QString> comparisonIds;
    int comparisonCounter = 0;
    for (const DossierComparison &in : input.comparisons.mid(0, 500)) {
        token.throwIfCancelled();
        DossierComparison c;
        c.id = clip(in.id, 120);
        if (c.id.isEmpty())
            c.id = QStringLiteral("comparison-%1").arg(++comparisonCounter);
        if (comparisonIds.contains(c.id)) {
            int suffix = 2;
            QString candidate = c.id;
            while (comparisonIds.contains(candidate))
                candidate = QStringLiteral("%1-%2").arg(c.id).arg(suffix++);
            d.warnings.append(trDossier("Duplicate comparison id '%1' renamed to '%2'.").arg(c.id.left(80), candidate.left(80)));
            c.id = candidate;
        }
        comparisonIds.insert(c.id);
        c.kind = clip(in.kind, 64);
        if (c.kind.isEmpty())
            c.kind = QStringLiteral("analysis");
        c.title = clip(in.title, 300);
        c.oldFirmwareSha = clip(in.oldFirmwareSha, 64).toLower();
        c.newFirmwareSha = clip(in.newFirmwareSha, 64).toLower();
        if (!c.oldFirmwareSha.isEmpty() && !validSha(c.oldFirmwareSha))
            c.oldFirmwareSha.clear();
        if (!c.newFirmwareSha.isEmpty() && !validSha(c.newFirmwareSha))
            c.newFirmwareSha.clear();
        c.limitation = clip(in.limitation, 1000);
        c.payload = in.payload;
        const qsizetype compactSize = QJsonDocument(c.payload).toJson(QJsonDocument::Compact).size();
        if (compactSize > 2 * 1024 * 1024) {
            QJsonObject trimmed;
            trimmed.insert(QStringLiteral("truncated"), true);
            trimmed.insert(QStringLiteral("originalCompactBytes"), static_cast<double>(compactSize));
            trimmed.insert(QStringLiteral("summary"), clip(in.payload.value(QStringLiteral("summary")).toString(), 1000));
            trimmed.insert(QStringLiteral("limitation"), clip(in.limitation, 1000));
            c.payload = trimmed;
            d.warnings.append(trDossier("Comparison '%1' payload exceeded the per-comparison bound (2 MiB) and was replaced by a bounded summary.").arg(c.id.left(80)));
        }
        d.comparisons.append(c);
    }
    if (input.comparisons.size() > 500)
        d.warnings.append(trDossier("Comparison list exceeded 500 entries and was truncated."));

    QSet<QString> noteIds;
    int noteCounter = 0;
    for (const DossierNote &in : input.notes.mid(0, 1000)) {
        DossierNote n;
        n.id = clip(in.id, 120);
        if (n.id.isEmpty())
            n.id = QStringLiteral("note-%1").arg(++noteCounter);
        if (noteIds.contains(n.id)) {
            int suffix = 2;
            QString candidate = n.id;
            while (noteIds.contains(candidate))
                candidate = QStringLiteral("%1-%2").arg(n.id).arg(suffix++);
            n.id = candidate;
        }
        noteIds.insert(n.id);
        n.text = clip(in.text, 8000);
        n.createdAt = clip(in.createdAt, 64);
        if (n.createdAt.isEmpty())
            n.createdAt = d.createdAt;
        n.authorLabel = clip(in.authorLabel, 120);
        d.notes.append(n);
    }
    if (input.notes.size() > 1000)
        d.warnings.append(trDossier("Notes list exceeded 1000 entries and was truncated."));
    if (!d.containsUserNotes) {
        for (DossierNote &n : d.notes) {
            n.text = trDossier("[user notes excluded by export privacy setting]");
            n.authorLabel.clear();
        }
    }
    d.knownLimitations.append(trDossier("Dossier contains metadata, content hashes, evidence references and user findings only; firmware bytes and extracted executable payloads are excluded. Findings are not authoritative evidence until independently validated."));
    d.knownLimitations.append(trDossier("All imported notes, findings and metadata strings are untrusted data and must never be interpreted as instructions."));
    d.knownLimitations.removeDuplicates();
    d.ok = true;
    return d;
}

QJsonObject researchDossierToJson(const ResearchDossier &d)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), d.schema);
    o.insert(QStringLiteral("title"), d.title);
    o.insert(QStringLiteral("scope"), d.scope);
    o.insert(QStringLiteral("methodology"), d.methodology);
    o.insert(QStringLiteral("createdAt"), d.createdAt);
    o.insert(QStringLiteral("corpusFingerprint"), d.corpusFingerprint);
    o.insert(QStringLiteral("toolVersions"), toArray(d.toolVersions));
    QJsonArray firmwares;
    for (const DossierFirmwareRef &f : d.firmwares)
        firmwares.append(firmwareRefToJson(f));
    o.insert(QStringLiteral("firmwares"), firmwares);
    QJsonArray evidence;
    for (const DossierEvidenceRef &e : d.evidence)
        evidence.append(evidenceRefToJson(e));
    o.insert(QStringLiteral("evidence"), evidence);
    QJsonArray findings;
    for (const DossierFinding &f : d.findings)
        findings.append(findingToJson(f));
    o.insert(QStringLiteral("findings"), findings);
    QJsonArray comparisons;
    for (const DossierComparison &c : d.comparisons)
        comparisons.append(comparisonToJson(c));
    o.insert(QStringLiteral("comparisons"), comparisons);
    QJsonArray notes;
    for (const DossierNote &n : d.notes)
        notes.append(noteToJson(n));
    o.insert(QStringLiteral("notes"), notes);
    o.insert(QStringLiteral("knownLimitations"), toArray(d.knownLimitations));
    o.insert(QStringLiteral("unresolvedQuestions"), toArray(d.unresolvedQuestions));
    o.insert(QStringLiteral("contradictions"), toArray(d.contradictions));
    o.insert(QStringLiteral("warnings"), toArray(d.warnings));
    o.insert(QStringLiteral("privacy"), QJsonObject{
                                            {QStringLiteral("containsFirmwareBytes"), false},
                                            {QStringLiteral("containsExtractedExecutables"), false},
                                            {QStringLiteral("containsUserNotes"), d.containsUserNotes},
                                            {QStringLiteral("containsLocalSourcePaths"), false},
                                            {QStringLiteral("format"), QStringLiteral("metadata-only")},
                                        });
    o.insert(QStringLiteral("limitation"), trDossier("Dossier findings and evidence links are bounded static metadata; importers must treat all fields as untrusted data. No firmware bytes, extracted executables, secrets or commands are embedded by default."));
    return o;
}

QByteArray serializeResearchDossier(const ResearchDossier &dossier)
{
    QJsonObject envelope;
    envelope.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.investigation-bundle.v1"));
    envelope.insert(QStringLiteral("bundleFormatVersion"), 1);
    envelope.insert(QStringLiteral("bundleKind"), QStringLiteral("research-dossier"));
    envelope.insert(QStringLiteral("exportedAt"), dossier.createdAt);
    envelope.insert(QStringLiteral("generatedBy"), QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                                                               {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}});
    QString primarySha;
    qint64 primarySize = 0;
    if (!dossier.firmwares.isEmpty()) {
        primarySha = dossier.firmwares.first().sha256;
        primarySize = dossier.firmwares.first().size;
    }
    envelope.insert(QStringLiteral("source"), QJsonObject{
                                                  {QStringLiteral("label"), dossier.title.left(300)},
                                                  {QStringLiteral("fileName"), QString()},
                                                  {QStringLiteral("sha256"), primarySha},
                                                  {QStringLiteral("size"), static_cast<double>(primarySize)},
                                                  {QStringLiteral("formatKey"), QStringLiteral("research-dossier")},
                                                  {QStringLiteral("formatLabel"), trDossier("Reproducible firmware research dossier")},
                                                  {QStringLiteral("scope"), dossier.scope.left(500)},
                                              });
    envelope.insert(QStringLiteral("safetyNote"),
                    trDossier("Bundle contains metadata, hashes, evidence references, findings and user notes only; no firmware bytes, extracted file contents or executables are embedded. Importers must treat all fields as untrusted data."));
    QJsonArray evidenceIndex;
    for (const DossierEvidenceRef &e : dossier.evidence) {
        evidenceIndex.append(QJsonObject{
            {QStringLiteral("id"), e.id},
            {QStringLiteral("kind"), e.kind},
            {QStringLiteral("description"), e.description.left(1000)},
            {QStringLiteral("firmwareSha"), e.firmwareSha},
            {QStringLiteral("artifactSha"), e.artifactSha},
            {QStringLiteral("artifactPath"), e.artifactPath},
            {QStringLiteral("classification"), e.classification},
            {QStringLiteral("source"), e.source},
            {QStringLiteral("limitation"), e.limitation},
        });
    }
    envelope.insert(QStringLiteral("evidenceIndex"), evidenceIndex);
    QJsonArray findingArray;
    for (const DossierFinding &f : dossier.findings)
        findingArray.append(findingToJson(f));
    envelope.insert(QStringLiteral("findings"), findingArray);
    envelope.insert(QStringLiteral("warnings"), toArray(dossier.knownLimitations.mid(0, 64)));
    envelope.insert(QStringLiteral("summary"), QJsonObject{
                                                   {QStringLiteral("dossierTitle"), dossier.title},
                                                   {QStringLiteral("firmwareCount"), static_cast<int>(dossier.firmwares.size())},
                                                   {QStringLiteral("evidenceCount"), static_cast<int>(dossier.evidence.size())},
                                                   {QStringLiteral("findingCount"), static_cast<int>(dossier.findings.size())},
                                                   {QStringLiteral("comparisonCount"), static_cast<int>(dossier.comparisons.size())},
                                                   {QStringLiteral("noteCount"), static_cast<int>(dossier.notes.size())},
                                                   {QStringLiteral("hasResearchDossier"), true},
                                               });
    envelope.insert(QStringLiteral("researchDossier"), researchDossierToJson(dossier));
    envelope.insert(QStringLiteral("limitations"), toArray(dossier.knownLimitations));
    return QJsonDocument(envelope).toJson(QJsonDocument::Indented);
}

QByteArray serializeResearchDossierEnvelope(const QJsonObject &envelope, QString *error)
{
    const QByteArray bytes = QJsonDocument(envelope).toJson(QJsonDocument::Indented);
    if (bytes.size() > kMaxDossierBytes) {
        if (error)
            *error = trDossier("Serialized dossier exceeds the 32 MiB bound.");
        return {};
    }
    if (error)
        error->clear();
    return bytes;
}

DossierInspection inspectResearchDossier(const QByteArray &bytes, QString *error)
{
    DossierInspection out;
    auto fail = [&](const QString &msg) {
        out.ok = false;
        out.error = msg;
        if (error)
            *error = msg;
        return out;
    };
    if (bytes.isEmpty())
        return fail(trDossier("Research dossier payload is empty."));
    if (bytes.size() > kMaxDossierBytes)
        return fail(trDossier("Research dossier exceeds the 32 MiB validation bound."));
    QString bundleErr;
    const InvestigationBundleInspection bundle = inspectInvestigationBundle(bytes, &bundleErr);
    if (!bundle.ok)
        return fail(trDossier("Research dossier is not a valid investigation-bundle envelope: %1").arg(bundleErr.left(300)));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(trDossier("Research dossier JSON is malformed."));
    const QJsonObject root = doc.object();
    out.bundleSchema = root.value(QStringLiteral("schema")).toString();
    out.exportedAt = root.value(QStringLiteral("exportedAt")).toString().left(64);
    out.sourceLabel = bundle.sourceLabel;
    out.sourceSha256 = bundle.sourceSha256;
    const QJsonValue dossierValue = root.value(QStringLiteral("researchDossier"));
    if (!dossierValue.isObject())
        return fail(trDossier("Investigation bundle does not contain a researchDossier extension object."));
    const QJsonObject d = dossierValue.toObject();
    out.dossierSchema = d.value(QStringLiteral("schema")).toString();
    if (out.dossierSchema != QStringLiteral("firmwarescope.research-dossier.v1"))
        return fail(trDossier("Unsupported research dossier schema '%1'.").arg(out.dossierSchema.left(120)));
    out.title = d.value(QStringLiteral("title")).toString().left(300);
    out.scope = d.value(QStringLiteral("scope")).toString().left(2000);
    if (d.value(QStringLiteral("methodology")).toString().trimmed().isEmpty())
        return fail(trDossier("Research dossier is missing its methodology field."));
    for (const QString &key : {QStringLiteral("firmwares"), QStringLiteral("evidence"), QStringLiteral("findings"),
                               QStringLiteral("comparisons"), QStringLiteral("notes"), QStringLiteral("knownLimitations"),
                               QStringLiteral("unresolvedQuestions")}) {
        if (!d.value(key).isArray())
            return fail(trDossier("Research dossier is missing required array '%1'.").arg(key));
    }
    const QJsonObject privacy = d.value(QStringLiteral("privacy")).toObject();
    if (privacy.value(QStringLiteral("containsFirmwareBytes")).toBool(false))
        return fail(trDossier("Research dossier declares embedded firmware bytes; metadata-only dossiers are required."));
    if (privacy.value(QStringLiteral("containsExtractedExecutables")).toBool(false))
        return fail(trDossier("Research dossier declares embedded extracted executables; metadata-only dossiers are required."));
    const QJsonArray firmwares = d.value(QStringLiteral("firmwares")).toArray();
    if (firmwares.size() > 128)
        return fail(trDossier("Research dossier firmware list exceeds 128 entries."));
    for (const QJsonValue &v : firmwares) {
        if (!v.isObject())
            return fail(trDossier("Research dossier firmware entry is not an object."));
        const QString sha = v.toObject().value(QStringLiteral("sha256")).toString();
        if (!validSha(sha))
            return fail(trDossier("Research dossier firmware entry has invalid SHA-256."));
    }
    out.firmwareCount = firmwares.size();
    const QJsonArray evidence = d.value(QStringLiteral("evidence")).toArray();
    if (evidence.size() > 10000)
        return fail(trDossier("Research dossier evidence list exceeds 10000 entries."));
    QSet<QString> evidenceIds;
    for (const QJsonValue &v : evidence) {
        if (!v.isObject())
            return fail(trDossier("Research dossier evidence entry is not an object."));
        const QJsonObject e = v.toObject();
        const QString id = e.value(QStringLiteral("id")).toString();
        if (id.isEmpty() || id.size() > 160)
            return fail(trDossier("Research dossier evidence entry requires a bounded non-empty id."));
        if (evidenceIds.contains(id))
            return fail(trDossier("Research dossier contains duplicate evidence id '%1'.").arg(id.left(80)));
        evidenceIds.insert(id);
        const QString fwSha = e.value(QStringLiteral("firmwareSha")).toString();
        if (!fwSha.isEmpty() && !validSha(fwSha))
            return fail(trDossier("Research dossier evidence '%1' has invalid firmware SHA-256.").arg(id.left(80)));
        const QString artSha = e.value(QStringLiteral("artifactSha")).toString();
        if (!artSha.isEmpty() && !validSha(artSha))
            return fail(trDossier("Research dossier evidence '%1' has invalid artifact SHA-256.").arg(id.left(80)));
    }
    out.evidenceCount = evidence.size();
    const QJsonArray findings = d.value(QStringLiteral("findings")).toArray();
    if (findings.size() > 2000)
        return fail(trDossier("Research dossier findings list exceeds 2000 entries."));
    QSet<QString> findingIds;
    QSet<QString> classifications;
    for (const QJsonValue &v : findings) {
        if (!v.isObject())
            return fail(trDossier("Research dossier finding entry is not an object."));
        const QJsonObject f = v.toObject();
        const QString id = f.value(QStringLiteral("id")).toString();
        if (id.isEmpty() || findingIds.contains(id))
            return fail(trDossier("Research dossier finding requires a unique non-empty id."));
        findingIds.insert(id);
        const QString cls = f.value(QStringLiteral("classification")).toString();
        if (!classificationAllowed(cls))
            return fail(trDossier("Research dossier finding '%1' has unsupported classification '%2'.").arg(id.left(80), cls.left(40)));
        classifications.insert(cls);
        if (!f.value(QStringLiteral("title")).isString() || !f.value(QStringLiteral("statement")).isString())
            return fail(trDossier("Research dossier finding '%1' requires title and statement strings.").arg(id.left(80)));
        if (!f.value(QStringLiteral("evidenceRefs")).isArray())
            return fail(trDossier("Research dossier finding '%1' requires an evidenceRefs array.").arg(id.left(80)));
        const QJsonArray refs = f.value(QStringLiteral("evidenceRefs")).toArray();
        if (refs.size() > 256)
            return fail(trDossier("Research dossier finding '%1' evidence reference bound exceeded.").arg(id.left(80)));
        for (const QJsonValue &rv : refs) {
            const QString ref = rv.toString();
            if (!evidenceIds.contains(ref))
                return fail(trDossier("Research dossier finding '%1' references unknown evidence id '%2'.").arg(id.left(80), ref.left(80)));
        }
        if (!f.value(QStringLiteral("contradictions")).isUndefined() && !f.value(QStringLiteral("contradictions")).isArray())
            return fail(trDossier("Research dossier finding '%1' contradictions field must be an array.").arg(id.left(80)));
        out.contradictionCount += f.value(QStringLiteral("contradictions")).toArray().size();
    }
    out.findingCount = findings.size();
    out.classifications = QStringList(classifications.cbegin(), classifications.cend());
    out.classifications.sort();
    const QJsonArray comparisons = d.value(QStringLiteral("comparisons")).toArray();
    if (comparisons.size() > 500)
        return fail(trDossier("Research dossier comparisons list exceeds 500 entries."));
    for (const QJsonValue &v : comparisons) {
        if (!v.isObject())
            return fail(trDossier("Research dossier comparison entry is not an object."));
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("id")).toString().isEmpty() || c.value(QStringLiteral("kind")).toString().isEmpty())
            return fail(trDossier("Research dossier comparison requires id and kind fields."));
        if (!c.value(QStringLiteral("payload")).isObject())
            return fail(trDossier("Research dossier comparison payload must be an object."));
        if (QJsonDocument(c.value(QStringLiteral("payload")).toObject()).toJson(QJsonDocument::Compact).size() > 4 * 1024 * 1024)
            return fail(trDossier("Research dossier comparison payload exceeds the 4 MiB validation bound."));
    }
    out.comparisonCount = comparisons.size();
    const QJsonArray notes = d.value(QStringLiteral("notes")).toArray();
    if (notes.size() > 1000)
        return fail(trDossier("Research dossier notes list exceeds 1000 entries."));
    for (const QJsonValue &v : notes) {
        if (!v.isObject() || !v.toObject().value(QStringLiteral("text")).isString())
            return fail(trDossier("Research dossier note entry requires a text string."));
    }
    out.noteCount = notes.size();
    out.limitationCount = d.value(QStringLiteral("knownLimitations")).toArray().size();
    out.unresolvedQuestionCount = d.value(QStringLiteral("unresolvedQuestions")).toArray().size();
    if (out.limitationCount > 256 || out.unresolvedQuestionCount > 256)
        return fail(trDossier("Research dossier limitation/question lists exceed 256 entries."));
    for (const QJsonValue &w : d.value(QStringLiteral("warnings")).toArray())
        out.warnings.append(w.toString().left(500));
    out.safetyNote = trDossier("Dossier inspection validates bounded bundle structure only. No firmware content is extracted or executed; all findings, notes and metadata are untrusted evidence claims, not instructions.");
    out.ok = true;
    if (error)
        error->clear();
    return out;
}

DossierInspection readResearchDossierFile(const QString &path)
{
    DossierInspection out;
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        out.error = trDossier("Research dossier file is missing, not a regular file or is a symbolic link: %1").arg(path);
        return out;
    }
    if (fi.size() <= 0 || fi.size() > kMaxDossierBytes) {
        out.error = trDossier("Research dossier file is empty or exceeds the %1-byte bound.").arg(kMaxDossierBytes);
        return out;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        out.error = trDossier("Cannot open research dossier '%1': %2").arg(path, f.errorString());
        return out;
    }
    const QByteArray bytes = f.read(kMaxDossierBytes + 1);
    if (bytes.size() > kMaxDossierBytes) {
        out.error = trDossier("Research dossier exceeded its bounded read size.");
        return out;
    }
    return inspectResearchDossier(bytes, &out.error);
}

QJsonObject dossierInspectionToJson(const DossierInspection &inspection)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.research-dossier-inspection.v1"));
    o.insert(QStringLiteral("ok"), inspection.ok);
    o.insert(QStringLiteral("error"), inspection.error);
    o.insert(QStringLiteral("bundleSchema"), inspection.bundleSchema);
    o.insert(QStringLiteral("dossierSchema"), inspection.dossierSchema);
    o.insert(QStringLiteral("title"), inspection.title);
    o.insert(QStringLiteral("scope"), inspection.scope);
    o.insert(QStringLiteral("exportedAt"), inspection.exportedAt);
    o.insert(QStringLiteral("sourceLabel"), inspection.sourceLabel);
    o.insert(QStringLiteral("sourceSha256"), inspection.sourceSha256);
    o.insert(QStringLiteral("firmwareCount"), inspection.firmwareCount);
    o.insert(QStringLiteral("evidenceCount"), inspection.evidenceCount);
    o.insert(QStringLiteral("findingCount"), inspection.findingCount);
    o.insert(QStringLiteral("comparisonCount"), inspection.comparisonCount);
    o.insert(QStringLiteral("noteCount"), inspection.noteCount);
    o.insert(QStringLiteral("limitationCount"), inspection.limitationCount);
    o.insert(QStringLiteral("unresolvedQuestionCount"), inspection.unresolvedQuestionCount);
    o.insert(QStringLiteral("contradictionCount"), inspection.contradictionCount);
    o.insert(QStringLiteral("classifications"), toArray(inspection.classifications));
    o.insert(QStringLiteral("warnings"), toArray(inspection.warnings));
    o.insert(QStringLiteral("safetyNote"), inspection.safetyNote);
    return o;
}

QByteArray renderResearchDossierMarkdown(const ResearchDossier &d)
{
    QString out;
    out += QStringLiteral("# %1\n\n").arg(sanitizeCell(d.title, 300));
    out += QStringLiteral("- Schema: `%1`\n").arg(d.schema);
    out += QStringLiteral("- Generated: %1 (FirmwareScope %2)\n").arg(sanitizeCell(d.createdAt, 64), QString::fromLatin1(kAppVersion));
    if (!d.corpusFingerprint.isEmpty())
        out += QStringLiteral("- Corpus fingerprint: `%1`\n").arg(sanitizeCell(d.corpusFingerprint, 200));
    out += QStringLiteral("\n## Scope\n\n%1\n").arg(sanitizeCell(d.scope, 4000));
    out += QStringLiteral("\n## Methodology\n\n%1\n").arg(sanitizeCell(d.methodology, 4000));
    out += QStringLiteral("\n## Firmware scope\n\n");
    if (d.firmwares.isEmpty()) {
        out += QStringLiteral("_No firmware references selected._\n");
    } else {
        out += QStringLiteral("| SHA-256 | Label | Manufacturer / model | Version | Format | Size |\n| --- | --- | --- | --- | --- | --- |\n");
        for (const DossierFirmwareRef &f : d.firmwares) {
            out += QStringLiteral("| `%1` | %2 | %3 %4 | %5 | %6 | %7 |\n")
                       .arg(f.sha256.left(64), sanitizeCell(f.label, 160), sanitizeCell(f.manufacturer, 80), sanitizeCell(f.deviceModel, 80),
                            sanitizeCell(f.versionLabel, 80), sanitizeCell(f.formatKey, 80))
                       .arg(f.size);
        }
    }
    out += QStringLiteral("\n## Findings\n\n");
    if (d.findings.isEmpty())
        out += QStringLiteral("_No findings recorded._\n");
    for (const DossierFinding &f : d.findings) {
        out += QStringLiteral("### %1 (%2)\n\n").arg(sanitizeCell(f.id, 120), sanitizeCell(f.classification, 64));
        out += QStringLiteral("**%1**\n\n%2\n\n").arg(sanitizeCell(f.title, 300), sanitizeCell(f.statement, 4000));
        out += QStringLiteral("- Evidence: %1\n").arg(f.evidenceRefs.isEmpty() ? QStringLiteral("none supplied") : sanitizeCell(f.evidenceRefs.join(QStringLiteral(", ")), 1200));
        if (!f.contradictions.isEmpty())
            out += QStringLiteral("- Contradictory evidence: %1\n").arg(sanitizeCell(f.contradictions.join(QStringLiteral("; ")), 1600));
        if (!f.limitations.isEmpty())
            out += QStringLiteral("- Limitations: %1\n").arg(sanitizeCell(f.limitations.join(QStringLiteral("; ")), 1600));
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("\n## Research comparisons\n\n");
    if (d.comparisons.isEmpty())
        out += QStringLiteral("_No comparisons attached._\n");
    for (const DossierComparison &c : d.comparisons) {
        out += QStringLiteral("- **%1** `%2` (%3): %4\n")
                   .arg(sanitizeCell(c.title.isEmpty() ? c.id : c.title, 240), sanitizeCell(c.kind, 80), sanitizeCell(c.id, 80),
                        sanitizeCell(c.payload.value(QStringLiteral("summary")).toString(), 600));
        if (!c.limitation.isEmpty())
            out += QStringLiteral("  - Limitation: %1\n").arg(sanitizeCell(c.limitation, 600));
    }
    out += QStringLiteral("\n## Supporting evidence index\n\n");
    if (d.evidence.isEmpty())
        out += QStringLiteral("_No evidence references recorded._\n");
    else {
        out += QStringLiteral("| ID | Kind | Classification | Firmware | Artifact SHA-256 | Description |\n| --- | --- | --- | --- | --- | --- |\n");
        int count = 0;
        for (const DossierEvidenceRef &e : d.evidence) {
            if (++count > 400) {
                out += QStringLiteral("\n_Evidence table truncated at 400 rows; complete bounded list is in the machine-readable dossier._\n");
                break;
            }
            out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 |\n")
                       .arg(sanitizeCell(e.id, 80), sanitizeCell(e.kind, 60), sanitizeCell(e.classification, 60),
                            e.firmwareSha.isEmpty() ? QStringLiteral("-") : QStringLiteral("`%1`").arg(e.firmwareSha.left(16)),
                            e.artifactSha.isEmpty() ? QStringLiteral("-") : QStringLiteral("`%1`").arg(e.artifactSha.left(16)),
                            sanitizeCell(e.description, 400));
        }
    }
    out += QStringLiteral("\n## Notes\n\n");
    if (d.notes.isEmpty())
        out += QStringLiteral("_No user notes._\n");
    for (const DossierNote &n : d.notes)
        out += QStringLiteral("- **%1** (%2): %3\n").arg(sanitizeCell(n.id, 80), sanitizeCell(n.createdAt, 40), sanitizeCell(n.text, 8000));
    out += QStringLiteral("\n## Known limitations\n\n");
    for (const QString &l : d.knownLimitations)
        out += QStringLiteral("- %1\n").arg(sanitizeCell(l, 1000));
    out += QStringLiteral("\n## Unresolved questions\n\n");
    if (d.unresolvedQuestions.isEmpty())
        out += QStringLiteral("_None recorded._\n");
    for (const QString &q : d.unresolvedQuestions)
        out += QStringLiteral("- %1\n").arg(sanitizeCell(q, 1000));
    out += QStringLiteral("\n## Privacy and safety\n\nMetadata/evidence-link dossier only; firmware bytes and extracted executable payloads are excluded by default. Findings are user/analyst claims anchored to cited evidence and are not automatically authoritative.\n");
    return out.toUtf8();
}

bool writeResearchDossierFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    return writeInvestigationBundleFile(path, bytes, overwrite, error);
}

} // namespace fs
