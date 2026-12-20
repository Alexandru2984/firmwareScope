#include "cli/ForensicsCli.h"

#include "cli/Cli.h"
#include "core/Cancellation.h"
#include "core/Version.h"
#include "firmware/FirmwareParser.h"
#include "forensics/CaseWorkflow.h"
#include "forensics/ResearchCaseIntegration.h"
#include "forensics/ChangeImpact.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "lab/LabCampaign.h"
#include "lab/LabCommon.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"
#include "forensics/CaseTemplates.h"
#include "projects/ProjectStore.h"
#include "workspace/GlobalSearch.h"
#include "workspace/WorkspaceTools.h"
#include "workspace/DemoWorkspace.h"
#include "research/CorpusIndex.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QSet>
#include <QStringList>

#include <algorithm>
#include <iostream>

namespace fs {
namespace {

constexpr int kOk = 0;
constexpr int kInput = 2;
constexpr int kAnalysis = 3;
constexpr int kExport = 5;
constexpr int kUsage = 64;

CancellationToken gForensicsToken;

struct ParsedArgs {
    QStringList positional;
    QMap<QString, QStringList> values;
    QSet<QString> flags;
    bool json = false;
    QString last(const QString &name, const QString &def = {}) const
    {
        const QStringList l = values.value(name);
        return l.isEmpty() ? def : l.last();
    }
    QStringList all(const QString &name) const { return values.value(name); }
    bool has(const QString &name) const { return values.contains(name); }
    bool flag(const QString &name) const { return flags.contains(name); }
};

void outLine(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void outJson(const QJsonObject &o)
{
    outLine(QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented)));
}

int fail(const QString &message, bool json, int code = kAnalysis)
{
    if (json) {
        QJsonObject o{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message}};
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
    return code;
}

QJsonObject toolObj()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                       {QStringLiteral("version"), QString::fromLatin1(kAppVersion)},
                       {QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion)}};
}

bool parseArgs(const QStringList &args, const QSet<QString> &valueOpts, const QSet<QString> &flagOpts,
               ParsedArgs &out, QString *error)
{
    for (int i = 0; i < args.size(); ++i) {
        const QString a = args[i];
        if (a == QStringLiteral("--json")) {
            out.json = true;
            continue;
        }
        if (a == QStringLiteral("--help") || a == QStringLiteral("-h"))
            continue;
        if (valueOpts.contains(a)) {
            if (i + 1 >= args.size()) {
                if (error)
                    *error = QStringLiteral("Option %1 requires a value.").arg(a);
                return false;
            }
            out.values[a].append(args[++i]);
            continue;
        }
        if (flagOpts.contains(a)) {
            out.flags.insert(a);
            continue;
        }
        if (a.startsWith(QStringLiteral("--"))) {
            if (error)
                *error = QStringLiteral("Unknown option %1.").arg(a.left(80));
            return false;
        }
        out.positional.append(a);
        if (out.positional.size() > 512) {
            if (error)
                *error = QStringLiteral("Too many positional arguments.");
            return false;
        }
    }
    if (error)
        error->clear();
    return true;
}

bool readJsonFile(const QString &path, QJsonObject &out, QString *error, int maxBytes = 64 * 1024 * 1024)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, maxBytes, bytes, error))
        return false;
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject()) {
        if (error)
            *error = QStringLiteral("File '%1' is not a JSON object: %2").arg(path.left(200), pe.errorString());
        return false;
    }
    out = d.object();
    if (error)
        error->clear();
    return true;
}

bool writeOutFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    if (path.trimmed().isEmpty()) {
        if (error)
            *error = QStringLiteral("Output path is empty.");
        return false;
    }
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

bool openCorpus(const QString &dir, CorpusIndex &idx, QString *error)
{
    if (dir.trimmed().isEmpty()) {
        if (error)
            *error = QStringLiteral("--corpus DIR is required.");
        return false;
    }
    return idx.open(dir, error);
}

bool parseVariantSpecs(const ParsedArgs &cli, QVector<LabCampaignVariant> &variants, QString *error)
{
    for (const QString &spec : cli.all(QStringLiteral("--variant"))) {
        const QStringList p = spec.split(QLatin1Char(':'));
        if (p.isEmpty() || p.size() > 10) {
            if (error)
                *error = QStringLiteral("Invalid --variant spec; expected label[:appVariant[:cpuCount[:memoryMiB[:repeats[:timeoutMs[:machine[:acceleration[:cpuModel[:entryMode]]]]]]]]]");
            return false;
        }
        LabCampaignVariant v;
        v.label = p.value(0).trimmed();
        bool ok = true;
        if (p.size() >= 2 && !p.at(1).isEmpty())
            v.appVariant = p.at(1).trimmed();
        if (p.size() >= 3 && !p.at(2).isEmpty()) {
            v.cpuCount = p.at(2).toInt(&ok);
            if (!ok)
                break;
        }
        if (p.size() >= 4 && !p.at(3).isEmpty()) {
            v.memoryMiB = p.at(3).toInt(&ok);
            if (!ok)
                break;
        }
        if (p.size() >= 5 && !p.at(4).isEmpty()) {
            v.repeats = p.at(4).toInt(&ok);
            if (!ok)
                break;
        }
        if (p.size() >= 6 && !p.at(5).isEmpty()) {
            v.timeoutMs = p.at(5).toInt(&ok);
            if (!ok)
                break;
        }
        if (p.size() >= 7 && !p.at(6).isEmpty())
            v.machine = p.at(6).trimmed();
        if (p.size() >= 8 && !p.at(7).isEmpty())
            v.acceleration = p.at(7).trimmed();
        if (p.size() >= 9 && !p.at(8).isEmpty())
            v.cpuModel = p.at(8).trimmed();
        if (p.size() >= 10 && !p.at(9).isEmpty())
            v.entryMode = p.at(9).trimmed();
        if (!ok) {
            if (error)
                *error = QStringLiteral("Invalid numeric value in --variant spec '%1'.").arg(spec.left(120));
            return false;
        }
        variants.append(v);
    }
    if (variants.isEmpty()) {
        LabCampaignVariant v;
        v.label = QStringLiteral("reference");
        variants.append(v);
    }
    if (error)
        error->clear();
    return true;
}

QStringList splitList(const QString &s)
{
    QStringList out;
    for (const QString &p : s.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString t = p.trimmed();
        if (!t.isEmpty())
            out.append(t);
    }
    return out;
}

bool writeJsonOrText(const ParsedArgs &cli, const QJsonObject &json, const QString &text, const QString &format, QString *error)
{
    const QString outPath = cli.last(QStringLiteral("--output"));
    const bool force = cli.flag(QStringLiteral("--force"));
    QByteArray bytes;
    if (format == QStringLiteral("markdown"))
        bytes = text.toUtf8();
    else if (format == QStringLiteral("html"))
        bytes = text.toUtf8();
    else
        bytes = QJsonDocument(json).toJson(QJsonDocument::Indented);
    if (!outPath.isEmpty()) {
        if (!writeOutFile(outPath, bytes, force, error))
            return false;
    }
    if (!cli.json) {
        if (outPath.isEmpty())
            outLine(format == QStringLiteral("json") ? QString::fromUtf8(bytes) : text);
        else
            outLine(QStringLiteral("Wrote %1 (%2 bytes).").arg(outPath, QString::number(bytes.size())));
    } else if (!outPath.isEmpty()) {
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("output"), outPath}, {QStringLiteral("format"), format}, {QStringLiteral("bytes"), bytes.size()}});
    }
    return true;
}

int runInterop(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("interop requires a subcommand: catalog|validate|export."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    if (sub == QStringLiteral("catalog")) {
        QJsonObject o = exchangeCatalogJson();
        o.insert(QStringLiteral("ok"), true);
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("validate")) {
        const QString path = cli.positional.value(1);
        if (path.isEmpty())
            return fail(QStringLiteral("interop validate requires a document path."), cli.json, kUsage);
        ExchangeDocument doc;
        QString err;
        const bool ok = loadExchangeDocumentFile(path, doc, &err, gForensicsToken);
        QJsonObject o = exchangeDocumentToJson(doc);
        o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.interop-validate.v1"));
        o.insert(QStringLiteral("ok"), ok);
        o.insert(QStringLiteral("error"), ok ? QString() : err);
        o.insert(QStringLiteral("path"), QFileInfo(path).fileName());
        o.insert(QStringLiteral("tool"), toolObj());
        if (ok) {
            if (cli.json)
                outJson(o);
            else
                outLine(QStringLiteral("Valid exchange document: %1 (%2)").arg(doc.documentType, doc.documentId));
            return kOk;
        }
        if (cli.json)
            outJson(o);
        return kInput;
    }
    if (sub == QStringLiteral("export")) {
        const QString exp = cli.last(QStringLiteral("--experiment"));
        if (exp.isEmpty())
            return fail(QStringLiteral("interop export requires --experiment RESULT.json."), cli.json, kUsage);
        LabExperimentResult result;
        QString err;
        if (!loadLabExperimentResultFile(exp, result, &err))
            return fail(err.isEmpty() ? QStringLiteral("Cannot load experiment result.") : err, cli.json, kInput);
        ExchangeProvenance prov;
        prov.sourceId = result.experimentId;
        prov.sourceKind = QStringLiteral("lab_experiment");
        prov.collectionMethod = QStringLiteral("firmwarescope_laboratory_experiment_result");
        prov.createdAt = result.finishedAt;
        const QByteArray bytes = buildVirtualExperimentExchange(result, prov, &err);
        if (bytes.isEmpty())
            return fail(err.isEmpty() ? QStringLiteral("Cannot build exchange document.") : err, cli.json, kAnalysis);
        const QString outPath = cli.last(QStringLiteral("--output"));
        if (!outPath.isEmpty()) {
            if (!writeOutFile(outPath, bytes, cli.flag(QStringLiteral("--force")), &err))
                return fail(err, cli.json, kExport);
            if (cli.json) {
                const ExchangeDocument parsed = parseExchangeDocument(bytes);
                QJsonObject o = exchangeDocumentToJson(parsed);
                o.insert(QStringLiteral("ok"), true);
                o.insert(QStringLiteral("output"), outPath);
                o.insert(QStringLiteral("bytes"), bytes.size());
                o.insert(QStringLiteral("tool"), toolObj());
                outJson(o);
            } else {
                outLine(QStringLiteral("Wrote exchange document %1.").arg(outPath));
            }
        } else {
            outLine(QString::fromUtf8(bytes));
        }
        return kOk;
    }
    return fail(QStringLiteral("Unknown interop subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runObservation(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("observation requires a subcommand: import|export|list|show|convert."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    const QString corpusDir = cli.last(QStringLiteral("--corpus"));
    if (sub == QStringLiteral("convert")) {
        const QString inPath = cli.positional.value(1);
        if (inPath.isEmpty())
            return fail(QStringLiteral("observation convert requires INPUT_FILE."), cli.json, kUsage);
        ExchangeDocument doc;
        QString err;
        if (!loadExchangeDocumentFile(inPath, doc, &err, gForensicsToken))
            return fail(err, cli.json, kInput);
        QByteArray bytes;
        if (doc.fromLegacySchema && !doc.convertedDocument.isEmpty()) {
            bytes = QJsonDocument(doc.convertedDocument).toJson(QJsonDocument::Indented);
        } else if (doc.fromLegacySchema) {
            const QJsonObject envelope = makeExchangeEnvelope(QStringLiteral("virtual_laboratory_observation"), QStringLiteral("virtual_runtime_observation"), doc.documentId, doc.provenance, doc.payload, {QStringLiteral("virtual.laboratory")});
            bytes = QJsonDocument(envelope).toJson(QJsonDocument::Indented);
        } else {
            bytes = QJsonDocument(doc.raw).toJson(QJsonDocument::Indented);
        }
        const QString outPath = cli.last(QStringLiteral("--output"));
        if (!outPath.isEmpty()) {
            if (!writeOutFile(outPath, bytes, cli.flag(QStringLiteral("--force")), &err))
                return fail(err, cli.json, kExport);
            if (cli.json)
                outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("output"), outPath}, {QStringLiteral("bytes"), bytes.size()}});
            else
                outLine(QStringLiteral("Wrote exchange document %1.").arg(outPath));
        } else {
            outLine(QString::fromUtf8(bytes));
        }
        return kOk;
    }
    CorpusIndex corpus;
    if (!openCorpus(corpusDir, corpus, nullptr)) {
        QString err;
        if (!openCorpus(corpusDir, corpus, &err))
            return fail(err, cli.json, kInput);
    }
    if (sub == QStringLiteral("import")) {
        const QString input = cli.last(QStringLiteral("--input"));
        if (input.isEmpty())
            return fail(QStringLiteral("observation import requires --input FILE and --corpus DIR."), cli.json, kUsage);
        QByteArray bytes;
        QString err;
        if (!labReadRegularFile(input, 16 * 1024 * 1024, bytes, &err))
            return fail(err, cli.json, kInput);
        const ExchangeDocument doc = parseExchangeDocument(bytes, gForensicsToken);
        if (!doc.ok) {
            QJsonObject o{{QStringLiteral("ok"), false}, {QStringLiteral("error"), doc.error}, {QStringLiteral("diagnostics"), exchangeDiagnosticsToJson(doc.diagnostics)}};
            if (cli.json)
                outJson(o);
            return fail(doc.error, cli.json, kInput);
        }
        bool inserted = false;
        if (!corpus.importObservationBytes(bytes, &inserted, &err, gForensicsToken))
            return fail(err, cli.json, kAnalysis);
        const auto rec = corpus.observation(doc.canonicalSha256, nullptr);
        QJsonObject o{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.observation-import.v1")}, {QStringLiteral("inserted"), inserted}, {QStringLiteral("deduplicated"), !inserted}, {QStringLiteral("sha256"), doc.canonicalSha256}, {QStringLiteral("documentType"), doc.documentType}, {QStringLiteral("observationDomain"), doc.observationDomain}, {QStringLiteral("synthetic"), doc.synthetic}};
        if (rec)
            o.insert(QStringLiteral("observation"), corpusObservationToJson(*rec));
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("export")) {
        const QString sha = cli.last(QStringLiteral("--sha256"), cli.positional.value(1));
        QString err;
        const QByteArray bytes = corpus.observationDocumentBytes(sha, &err);
        if (bytes.isEmpty())
            return fail(err.isEmpty() ? QStringLiteral("Observation not found.") : err, cli.json, kInput);
        const QString outPath = cli.last(QStringLiteral("--output"));
        if (outPath.isEmpty()) {
            outLine(QString::fromUtf8(bytes));
            return kOk;
        }
        if (!writeOutFile(outPath, bytes, cli.flag(QStringLiteral("--force")), &err))
            return fail(err, cli.json, kExport);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("output"), outPath}, {QStringLiteral("sha256"), sha}, {QStringLiteral("bytes"), bytes.size()}});
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        QString err;
        const QVector<CorpusObservationRecord> records = corpus.observations(cli.last(QStringLiteral("--document-type")),
                                                                             cli.last(QStringLiteral("--domain")),
                                                                             cli.last(QStringLiteral("--text")),
                                                                             cli.last(QStringLiteral("--limit"), QStringLiteral("200")).toInt(), 0, &err);
        if (!err.isEmpty())
            return fail(err, cli.json, kInput);
        QJsonArray arr;
        for (const CorpusObservationRecord &r : records)
            arr.append(corpusObservationToJson(r));
        QJsonObject o{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.observation-list.v1")}, {QStringLiteral("count"), arr.size()}, {QStringLiteral("observations"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outJson(o);
        else {
            for (const CorpusObservationRecord &r : records)
                outLine(QStringLiteral("%1 %2 [%3] %4").arg(r.sha256.left(16), r.documentType, r.observationDomain, r.documentId));
        }
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        const QString sha = cli.last(QStringLiteral("--sha256"), cli.positional.value(1));
        QString err;
        const auto rec = corpus.observation(sha, &err);
        if (!rec)
            return fail(err.isEmpty() ? QStringLiteral("Observation not found.") : err, cli.json, kInput);
        const QByteArray docBytes = corpus.observationDocumentBytes(sha, &err);
        QJsonObject o{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.observation-show.v1")}, {QStringLiteral("observation"), corpusObservationToJson(*rec)}, {QStringLiteral("tool"), toolObj()}};
        if (!docBytes.isEmpty()) {
            const ExchangeDocument doc = parseExchangeDocument(docBytes);
            o.insert(QStringLiteral("documentSha256"), doc.canonicalSha256);
            o.insert(QStringLiteral("documentOk"), doc.ok);
            o.insert(QStringLiteral("payload"), doc.payload);
            o.insert(QStringLiteral("diagnostics"), exchangeDiagnosticsToJson(doc.diagnostics));
        }
        outJson(o);
        return kOk;
    }
    return fail(QStringLiteral("Unknown observation subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

bool snapshotFromSpec(CorpusIndex *corpus, const QString &spec, const QString &iaslPath, bool noIasl, PlatformSnapshot &out, QString *error)
{
    return platformSnapshotFromSourceSpec(corpus, spec, iaslPath, noIasl, out, error);
}

int runPlatform(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("platform requires a subcommand: compare|resolve."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    const QString corpusDir = cli.last(QStringLiteral("--corpus"));
    CorpusIndex corpus;
    CorpusIndex *idx = nullptr;
    if (!corpusDir.isEmpty()) {
        QString err;
        if (!corpus.open(corpusDir, &err))
            return fail(err, cli.json, kInput);
        idx = &corpus;
    }
    if (sub == QStringLiteral("compare")) {
        if (cli.positional.size() < 3)
            return fail(QStringLiteral("platform compare requires LEFT_SOURCE RIGHT_SOURCE."), cli.json, kUsage);
        PlatformSnapshot left, right;
        QString err;
        if (!snapshotFromSpec(idx, cli.positional.at(1), cli.last(QStringLiteral("--iasl")), cli.flag(QStringLiteral("--no-acpi-iasl")), left, &err))
            return fail(QStringLiteral("Left source: %1").arg(err), cli.json, kInput);
        if (!snapshotFromSpec(idx, cli.positional.at(2), cli.last(QStringLiteral("--iasl")), cli.flag(QStringLiteral("--no-acpi-iasl")), right, &err))
            return fail(QStringLiteral("Right source: %1").arg(err), cli.json, kInput);
        QVector<QString> fields;
        for (const QString &f : splitList(cli.last(QStringLiteral("--fields"))))
            fields.append(f);
        const PlatformDiscrepancyReport report = comparePlatformEvidence(left, right, fields);
        if (!report.ok)
            return fail(report.error, cli.json, kAnalysis);
        QJsonObject o = platformDiscrepancyReportToJson(report);
        o.insert(QStringLiteral("tool"), toolObj());
        const QString outPath = cli.last(QStringLiteral("--output"));
        if (!outPath.isEmpty()) {
            if (!writeOutFile(outPath, QJsonDocument(o).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("--force")), &err))
                return fail(err, cli.json, kExport);
        }
        if (!outPath.isEmpty() && !cli.json)
            outLine(QStringLiteral("Wrote platform comparison to %1.").arg(outPath));
        else if (!outPath.isEmpty())
            outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("output"), outPath}, {QStringLiteral("summary"), report.summary}});
        else
            outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("resolve")) {
        if (cli.positional.size() < 3)
            return fail(QStringLiteral("platform resolve requires at least two sources."), cli.json, kUsage);
        QVector<PlatformSnapshot> snapshots;
        QString err;
        for (int i = 1; i < cli.positional.size() && i <= 16; ++i) {
            PlatformSnapshot s;
            if (!snapshotFromSpec(idx, cli.positional.at(i), cli.last(QStringLiteral("--iasl")), cli.flag(QStringLiteral("--no-acpi-iasl")), s, &err))
                return fail(QStringLiteral("Source '%1': %2").arg(cli.positional.at(i).left(160), err), cli.json, kInput);
            snapshots.append(s);
        }
        const QVector<PlatformIdentityMatch> matches = resolvePlatformIdentities(snapshots, 128);
        QJsonArray arr;
        for (const PlatformIdentityMatch &m : matches)
            arr.append(platformIdentityMatchToJson(m));
        QJsonArray snaps;
        for (const PlatformSnapshot &s : snapshots)
            snaps.append(platformSnapshotToJson(s));
        QJsonObject o{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.platform.identity-resolution.v1")}, {QStringLiteral("snapshots"), snaps}, {QStringLiteral("matches"), arr}, {QStringLiteral("matchCount"), arr.size()}, {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Identity resolution is explainable matching over normalized recorded metadata and SHA-256 digests. Product-name similarity alone is insufficient; physical and virtual domains remain separated. Manual/user associations are recorded metadata, not automatically verified identity.")}}, {QStringLiteral("tool"), toolObj()}};
        outJson(o);
        return kOk;
    }
    return fail(QStringLiteral("Unknown platform subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runImpact(const ParsedArgs &cli)
{
    const QString semanticPath = cli.last(QStringLiteral("--semantic"));
    QJsonObject semantic;
    QString err;
    if (!semanticPath.isEmpty()) {
        if (!readJsonFile(semanticPath, semantic, &err))
            return fail(err, cli.json, kInput);
        if (semantic.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.cli.compare.v1") && semantic.value(QStringLiteral("semantic")).isObject())
            semantic = semantic.value(QStringLiteral("semantic")).toObject();
    }
    QJsonArray embedded, components, expComparisons;
    for (const QString &v : cli.all(QStringLiteral("--embedded-delta")))
        embedded.append(v);
    for (const QString &v : cli.all(QStringLiteral("--component-delta")))
        components.append(v);
    for (const QString &path : cli.all(QStringLiteral("--experiment-comparison"))) {
        QJsonObject c;
        if (!readJsonFile(path, c, &err))
            return fail(err, cli.json, kInput);
        expComparisons.append(c);
    }
    FirmwareChangeImpact impact = buildFirmwareChangeImpact(semantic, cli.last(QStringLiteral("--old-label")), cli.last(QStringLiteral("--new-label")),
                                                            embedded, components, expComparisons, cli.all(QStringLiteral("--evidence-ref")));
    if (!impact.ok)
        return fail(impact.error, cli.json, kAnalysis);
    QJsonObject o = firmwareChangeImpactToJson(impact);
    o.insert(QStringLiteral("tool"), toolObj());
    const QString outPath = cli.last(QStringLiteral("--output"));
    if (!outPath.isEmpty()) {
        if (!writeOutFile(outPath, QJsonDocument(o).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("--force")), &err))
            return fail(err, cli.json, kExport);
    }
    outJson(o);
    return kOk;
}

bool loadComparisonFiles(const ParsedArgs &cli, const QString &opt, QJsonArray &arr, QString *error)
{
    for (const QString &path : cli.all(opt)) {
        QJsonObject o;
        if (!readJsonFile(path, o, error))
            return false;
        arr.append(o);
    }
    return true;
}

RedactionPolicy policyFromCli(const ParsedArgs &cli)
{
    RedactionPolicy p;
    if (cli.flag(QStringLiteral("--redact-notes")))
        p.redactNotes = true;
    if (cli.flag(QStringLiteral("--redact-telemetry-values")))
        p.redactTelemetryValues = true;
    if (cli.flag(QStringLiteral("--redact-software")))
        p.redactSoftware = true;
    if (cli.flag(QStringLiteral("--no-redact-paths")))
        p.redactPaths = false;
    if (cli.flag(QStringLiteral("--no-redact-serial")))
        p.redactSerialNumbers = false;
    if (cli.flag(QStringLiteral("--no-redact-hostnames")))
        p.redactHostnames = false;
    return p;
}

int runCase(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("case requires a subcommand: create|list|show|update|delete|add-evidence|add-research-evidence|add-hypothesis|add-finding|link-evidence|unlink-evidence|hypothesis-status|timeline|report|bundle."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    // Bundle verification and inspection are standalone read-only operations on a portable bundle file
    // and do not require an open corpus.
    if (sub == QStringLiteral("bundle") && (cli.positional.value(1) == QStringLiteral("verify") || cli.positional.value(1) == QStringLiteral("inspect"))) {
        const QString bsub = cli.positional.value(1);
        const QString inPath = cli.positional.value(2);
        if (inPath.isEmpty())
            return fail(QStringLiteral("case bundle %1 requires BUNDLE_FILE.").arg(bsub.left(32)), cli.json, kUsage);
        QByteArray bytes;
        QString derr;
        if (!loadCaseBundleFile(inPath, bytes, &derr))
            return fail(derr, cli.json, kInput);
        CaseBundleVerificationOptions vopt;
        for (const QString &s : cli.all(QStringLiteral("--trusted-key-sha256")))
            vopt.trustedPublicKeySha256.append(s);
        for (const QString &s : cli.all(QStringLiteral("--known-key-sha256")))
            vopt.knownPublicKeySha256.append(s);
        vopt.requireSignature = cli.flag(QStringLiteral("--require-signature"));
        vopt.requireTrustedSigner = cli.flag(QStringLiteral("--require-trusted-signer"));
        const CaseBundleVerification v = verifyCaseBundleBytes(bytes, bsub == QStringLiteral("inspect") ? CaseBundleVerificationOptions{} : vopt, &derr);
        QJsonObject o = caseBundleVerificationToJson(v);
        o.insert(QStringLiteral("inspectionOnly"), bsub == QStringLiteral("inspect"));
        o.insert(QStringLiteral("rawSha256"), qualitySha256Hex(bytes));
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return v.ok ? kOk : kInput;
    }
    if (sub == QStringLiteral("templates")) {
        const QString requestedId = cli.last(QStringLiteral("--id"));
        QJsonArray templates;
        if (!requestedId.isEmpty()) {
            const auto t = investigationTemplateById(requestedId);
            if (!t)
                return fail(QStringLiteral("Unknown built-in investigation template '%1'.").arg(requestedId.left(80)), cli.json, kInput);
            templates.append(investigationTemplateToJson(*t));
        } else {
            for (const InvestigationTemplate &t : builtInInvestigationTemplates())
                templates.append(investigationTemplateToJson(t));
        }
        outJson(QJsonObject{{QStringLiteral("ok"), true},
                            {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.case-templates.v1")},
                            {QStringLiteral("count"), templates.size()},
                            {QStringLiteral("templates"), templates},
                            {QStringLiteral("fabricatedEvidence"), false},
                            {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Templates contain checklist guidance and questions only; applying a template never creates evidence, hypotheses or findings.")}},
                            {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    const QString corpusDir = cli.last(QStringLiteral("--corpus"));
    CorpusIndex corpus;
    QString err;
    if (!openCorpus(corpusDir, corpus, &err))
        return fail(err, cli.json, kInput);
    const QString caseId = cli.last(QStringLiteral("--case"), cli.last(QStringLiteral("--id")));
    if (sub == QStringLiteral("create")) {
        InvestigationCaseRecord c;
        c.id = cli.last(QStringLiteral("--id"));
        c.title = cli.last(QStringLiteral("--title"));
        c.description = cli.last(QStringLiteral("--description"));
        c.status = cli.last(QStringLiteral("--status"), QStringLiteral("open"));
        c.createdAt = cli.last(QStringLiteral("--created-at"));
        QJsonObject meta;
        QJsonArray fws = QJsonArray::fromStringList(cli.all(QStringLiteral("--firmware-sha256")) + cli.all(QStringLiteral("--firmware")));
        QJsonArray exps = QJsonArray::fromStringList(cli.all(QStringLiteral("--experiment")));
        QJsonArray camps = QJsonArray::fromStringList(cli.all(QStringLiteral("--campaign")));
        QJsonArray notes = QJsonArray::fromStringList(cli.all(QStringLiteral("--note")));
        QJsonArray obs = QJsonArray::fromStringList(cli.all(QStringLiteral("--observation")));
        if (!fws.isEmpty())
            meta.insert(QStringLiteral("firmwareSha256List"), fws);
        if (!exps.isEmpty())
            meta.insert(QStringLiteral("experimentIds"), exps);
        if (!camps.isEmpty())
            meta.insert(QStringLiteral("campaignIds"), camps);
        if (!notes.isEmpty())
            meta.insert(QStringLiteral("notes"), notes);
        if (!obs.isEmpty())
            meta.insert(QStringLiteral("observationSha256List"), obs);
        for (const QString &p : cli.all(QStringLiteral("--project-path")))
            if (meta.value(QStringLiteral("projectPaths")).toArray().size() < 32) {
                QJsonArray a = meta.value(QStringLiteral("projectPaths")).toArray();
                a.append(p);
                meta.insert(QStringLiteral("projectPaths"), a);
            }
        const QString templateId = cli.last(QStringLiteral("--template"));
        const QString templateFile = cli.last(QStringLiteral("--template-file"));
        if (!templateId.isEmpty() && !templateFile.isEmpty())
            return fail(QStringLiteral("Specify only one of --template or --template-file."), cli.json, kUsage);
        if (!templateId.isEmpty() || !templateFile.isEmpty()) {
            InvestigationTemplate t;
            if (!templateFile.isEmpty()) {
                if (!loadInvestigationTemplateFile(templateFile, t, &err))
                    return fail(err, cli.json, kInput);
            } else {
                const auto found = investigationTemplateById(templateId);
                if (!found)
                    return fail(QStringLiteral("Unknown built-in investigation template '%1'.").arg(templateId.left(80)), cli.json, kInput);
                t = *found;
            }
            c.metadata = meta;
            if (!applyInvestigationTemplateToCase(t, c, &err))
                return fail(err, cli.json, kInput);
            meta = c.metadata;
        }
        c.metadata = meta;
        if (!corpus.addInvestigationCase(c, &err))
            return fail(err, cli.json, kInput);
        const auto saved = corpus.investigationCase(c.id, &err);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.case-create.v1")}, {QStringLiteral("case"), saved ? investigationCaseToJson(*saved) : QJsonObject{}}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        const QVector<InvestigationCaseRecord> cases = corpus.investigationCases(cli.last(QStringLiteral("--status")), cli.last(QStringLiteral("--text")), cli.last(QStringLiteral("--limit"), QStringLiteral("200")).toInt(), 0, &err);
        if (!err.isEmpty())
            return fail(err, cli.json, kInput);
        QJsonArray arr;
        for (const InvestigationCaseRecord &c : cases)
            arr.append(investigationCaseToJson(c));
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.case-list.v1")}, {QStringLiteral("count"), arr.size()}, {QStringLiteral("cases"), arr}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        if (caseId.isEmpty())
            return fail(QStringLiteral("case show requires --case ID."), cli.json, kUsage);
        const QJsonObject full = buildCaseFullJson(corpus, caseId, &err);
        if (!full.value(QStringLiteral("ok")).toBool(false))
            return fail(err.isEmpty() ? QStringLiteral("Case not found.") : err, cli.json, kInput);
        QJsonObject o = full;
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("update")) {
        const auto c = corpus.investigationCase(caseId, &err);
        if (!c)
            return fail(err.isEmpty() ? QStringLiteral("Case not found.") : err, cli.json, kInput);
        QJsonObject meta = c->metadata;
        auto appendUnique = [&](const QString &key, const QStringList &vals) {
            QJsonArray a = meta.value(key).toArray();
            for (const QString &v : vals) {
                if (a.size() >= 256)
                    break;
                if (!a.contains(QJsonValue(v)))
                    a.append(v);
            }
            meta.insert(key, a);
        };
        appendUnique(QStringLiteral("firmwareSha256List"), cli.all(QStringLiteral("--add-firmware-sha256")));
        appendUnique(QStringLiteral("experimentIds"), cli.all(QStringLiteral("--add-experiment")));
        appendUnique(QStringLiteral("campaignIds"), cli.all(QStringLiteral("--add-campaign")));
        appendUnique(QStringLiteral("observationSha256List"), cli.all(QStringLiteral("--add-observation")));
        appendUnique(QStringLiteral("notes"), cli.all(QStringLiteral("--add-note")));
        const QString newDesc = cli.has(QStringLiteral("--description")) ? cli.last(QStringLiteral("--description")) : c->description;
        if (!corpus.updateInvestigationCase(caseId, cli.last(QStringLiteral("--title"), c->title), newDesc,
                                            cli.last(QStringLiteral("--status"), c->status), meta, &err))
            return fail(err, cli.json, kInput);
        const auto saved = corpus.investigationCase(caseId, &err);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("case"), saved ? investigationCaseToJson(*saved) : QJsonObject{}}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("delete")) {
        if (!cli.flag(QStringLiteral("--yes")))
            return fail(QStringLiteral("case delete requires explicit --yes."), cli.json, kUsage);
        if (!corpus.deleteInvestigationCase(caseId, &err))
            return fail(err, cli.json, kInput);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("deletedCaseId"), caseId}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("add-research-evidence")) {
        const QString kind = cli.last(QStringLiteral("--kind"));
        const QString inputPath = cli.last(QStringLiteral("--input"));
        if (caseId.isEmpty() || kind.isEmpty() || inputPath.isEmpty())
            return fail(QStringLiteral("case add-research-evidence requires --case ID, --kind KIND and --input FILE."), cli.json, kUsage);
        const ResearchCaseEvidenceResult result = recordResearchReportFileInCase(
            corpus, caseId, kind, inputPath, cli.last(QStringLiteral("--title")), cli.last(QStringLiteral("--created-at")));
        if (!result.ok)
            return fail(result.error, cli.json, kInput);
        QJsonObject o{{QStringLiteral("ok"), true},
                      {QStringLiteral("schema"), QString::fromLatin1(kResearchCaseEvidenceSchema)},
                      {QStringLiteral("evidence"), caseEvidenceToJson(result.evidence)},
                      {QStringLiteral("reportSchema"), result.reportSchema},
                      {QStringLiteral("reportSha256"), result.reportSha256},
                      {QStringLiteral("autoGeneratedFinding"), false},
                      {QStringLiteral("limitations"), QJsonArray::fromStringList(result.limitations)},
                      {QStringLiteral("tool"), toolObj()}};
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("add-evidence")) {
        CaseEvidenceRecord e;
        e.id = cli.last(QStringLiteral("--evidence-id"), cli.last(QStringLiteral("--evidence")));
        e.caseId = caseId;
        e.kind = cli.last(QStringLiteral("--kind"));
        e.domain = cli.last(QStringLiteral("--domain"));
        e.title = cli.last(QStringLiteral("--title"));
        e.description = cli.last(QStringLiteral("--description"));
        e.sha256 = cli.last(QStringLiteral("--sha256"), cli.last(QStringLiteral("--sha")));
        e.sourceRef = cli.last(QStringLiteral("--source-ref"));
        e.availability = cli.last(QStringLiteral("--availability"), QStringLiteral("available"));
        e.createdAt = cli.last(QStringLiteral("--created-at"));
        const QString obsSha = cli.last(QStringLiteral("--observation"));
        if (!obsSha.isEmpty()) {
            const auto rec = corpus.observation(obsSha, &err);
            if (!rec)
                return fail(err.isEmpty() ? QStringLiteral("Observation not found in corpus.") : err, cli.json, kInput);
            if (e.sha256.isEmpty())
                e.sha256 = rec->sha256;
            if (e.domain.isEmpty())
                e.domain = rec->observationDomain;
            if (e.kind.isEmpty())
                e.kind = rec->documentType;
            if (e.title.isEmpty())
                e.title = rec->productName.isEmpty() ? rec->documentId : rec->productName;
            if (e.sourceRef.isEmpty())
                e.sourceRef = QStringLiteral("observation:") + rec->sha256;
        }
        const QString fwSha = cli.last(QStringLiteral("--firmware-sha256"));
        if (!fwSha.isEmpty()) {
            if (e.sha256.isEmpty())
                e.sha256 = fwSha;
            if (e.domain.isEmpty())
                e.domain = QStringLiteral("static_artifact");
            if (e.kind.isEmpty())
                e.kind = QStringLiteral("firmware_artifact");
            if (e.title.isEmpty())
                e.title = QStringLiteral("Firmware %1").arg(fwSha.left(16));
            if (e.sourceRef.isEmpty())
                e.sourceRef = QStringLiteral("firmware:") + fwSha;
        }
        if (e.id.isEmpty())
            e.id = QStringLiteral("ev-") + qualitySha256Hex((e.caseId + e.kind + e.sha256 + e.title).toUtf8()).left(12);
        if (!corpus.addCaseEvidence(e, &err))
            return fail(err, cli.json, kInput);
        const auto saved = corpus.caseEvidenceItem(e.id, &err);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("evidence"), saved ? caseEvidenceToJson(*saved) : QJsonObject{}}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("add-hypothesis")) {
        CaseHypothesisRecord h;
        h.id = cli.last(QStringLiteral("--hypothesis-id"), cli.last(QStringLiteral("--hypothesis")));
        h.caseId = caseId;
        h.title = cli.last(QStringLiteral("--title"));
        h.statement = cli.last(QStringLiteral("--statement"));
        h.status = cli.last(QStringLiteral("--status"), QStringLiteral("proposed"));
        h.createdAt = cli.last(QStringLiteral("--created-at"));
        if (!corpus.addCaseHypothesis(h, &err))
            return fail(err, cli.json, kInput);
        const QVector<CaseHypothesisRecord> hs = corpus.caseHypotheses(caseId, &err);
        QJsonObject found;
        for (const CaseHypothesisRecord &x : hs)
            if (x.id == h.id)
                found = caseHypothesisToJson(x);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("hypothesis"), found}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("add-finding")) {
        CaseFindingRecord f;
        f.id = cli.last(QStringLiteral("--finding-id"), cli.last(QStringLiteral("--finding")));
        f.caseId = caseId;
        f.hypothesisId = cli.last(QStringLiteral("--hypothesis"));
        f.title = cli.last(QStringLiteral("--title"));
        f.statement = cli.last(QStringLiteral("--statement"));
        f.classification = cli.last(QStringLiteral("--classification"), QStringLiteral("analyst_authored"));
        f.createdAt = cli.last(QStringLiteral("--created-at"));
        if (!corpus.addCaseFinding(f, &err))
            return fail(err, cli.json, kInput);
        const QVector<CaseFindingRecord> fs = corpus.caseFindings(caseId, &err);
        QJsonObject found;
        for (const CaseFindingRecord &x : fs)
            if (x.id == f.id)
                found = caseFindingToJson(x);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("finding"), found}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("link-evidence")) {
        CaseEvidenceLinkRecord l;
        l.subjectKind = cli.last(QStringLiteral("--subject-kind"));
        l.subjectId = cli.last(QStringLiteral("--subject"));
        l.evidenceId = cli.last(QStringLiteral("--evidence"));
        l.relation = cli.last(QStringLiteral("--relation"));
        l.note = cli.last(QStringLiteral("--note"));
        l.createdAt = cli.last(QStringLiteral("--created-at"));
        if (!corpus.addCaseEvidenceLink(l, &err))
            return fail(err, cli.json, kInput);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("linked"), caseEvidenceLinkToJson(l)}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("unlink-evidence")) {
        if (!corpus.removeCaseEvidenceLink(cli.last(QStringLiteral("--subject-kind")), cli.last(QStringLiteral("--subject")),
                                           cli.last(QStringLiteral("--evidence")), cli.last(QStringLiteral("--relation")), &err))
            return fail(err, cli.json, kInput);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("unlinked"), true}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("hypothesis-status")) {
        if (!corpus.updateCaseHypothesisStatus(cli.last(QStringLiteral("--hypothesis")), cli.last(QStringLiteral("--status")), &err))
            return fail(err, cli.json, kInput);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("hypothesisId"), cli.last(QStringLiteral("--hypothesis"))}, {QStringLiteral("status"), cli.last(QStringLiteral("--status"))}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    if (sub == QStringLiteral("timeline")) {
        const QJsonObject tl = buildCaseEvidenceTimeline(corpus, caseId, &err);
        if (!tl.value(QStringLiteral("ok")).toBool(false))
            return fail(err.isEmpty() ? QStringLiteral("Case not found.") : err, cli.json, kInput);
        QJsonObject o = tl;
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("report")) {
        CaseReportOptions opts;
        opts.title = cli.last(QStringLiteral("--title"));
        opts.generatedAt = cli.last(QStringLiteral("--generated-at"));
        if (!loadComparisonFiles(cli, QStringLiteral("--platform-comparison"), opts.platformComparisons, &err))
            return fail(err, cli.json, kInput);
        for (const QString &path : cli.all(QStringLiteral("--change-impact"))) {
            if (!readJsonFile(path, opts.changeImpact, &err))
                return fail(err, cli.json, kInput);
        }
        if (!loadComparisonFiles(cli, QStringLiteral("--experiment-comparison"), opts.experimentComparisons, &err))
            return fail(err, cli.json, kInput);
        const CaseReportResult report = generateCaseReport(corpus, caseId, opts);
        if (!report.ok)
            return fail(report.error, cli.json, kInput);
        const QString format = cli.last(QStringLiteral("--format"), QStringLiteral("json"));
        QJsonObject json = report.report;
        json.insert(QStringLiteral("ok"), true);
        json.insert(QStringLiteral("tool"), toolObj());
        json.insert(QStringLiteral("markdown"), report.markdown);
        json.insert(QStringLiteral("html"), QString::fromUtf8(report.html));
        QString text = report.markdown;
        if (format == QStringLiteral("html"))
            text = QString::fromUtf8(report.html);
        else if (format == QStringLiteral("json")) {
            text = QString::fromUtf8(QJsonDocument(json).toJson(QJsonDocument::Indented));
        }
        const QString outPath = cli.last(QStringLiteral("--output"));
        const QByteArray bytes = format == QStringLiteral("json") || cli.json
                                     ? QByteArray()
                                     : (format == QStringLiteral("html") ? report.html : report.markdown.toUtf8());
        Q_UNUSED(bytes);
        if (!writeJsonOrText(cli, json, format == QStringLiteral("html") ? QString::fromUtf8(report.html) : (format == QStringLiteral("markdown") ? report.markdown : text),
                             format, &err))
            return fail(err, cli.json, kExport);
        if (!cli.json && outPath.isEmpty())
            outLine(format == QStringLiteral("json") ? QString::fromUtf8(QJsonDocument(json).toJson(QJsonDocument::Indented)) : text);
        return kOk;
    }
    if (sub == QStringLiteral("bundle")) {
        const QString bsub = cli.positional.value(1);
        if (bsub == QStringLiteral("export")) {
            CaseBundleExportOptions opts;
            opts.title = cli.last(QStringLiteral("--title"));
            opts.bundleId = cli.last(QStringLiteral("--bundle-id"));
            opts.exportedAt = cli.last(QStringLiteral("--exported-at"));
            opts.exportedBy = cli.last(QStringLiteral("--exported-by"));
            opts.applyRedaction = cli.flag(QStringLiteral("--redact"));
            opts.redactionPolicy = policyFromCli(cli);
            if (!loadComparisonFiles(cli, QStringLiteral("--platform-comparison"), opts.platformComparisons, &err))
                return fail(err, cli.json, kInput);
            for (const QString &path : cli.all(QStringLiteral("--change-impact")))
                if (!readJsonFile(path, opts.changeImpact, &err))
                    return fail(err, cli.json, kInput);
            if (!loadComparisonFiles(cli, QStringLiteral("--experiment-comparison"), opts.experimentComparisons, &err))
                return fail(err, cli.json, kInput);
            const QString signKeyPath = cli.last(QStringLiteral("--sign-key"));
            if (!signKeyPath.isEmpty()) {
                QByteArray keyBytes;
                if (!labReadRegularFile(signKeyPath, 64 * 1024, keyBytes, &err))
                    return fail(err, cli.json, kInput);
                opts.signingPrivateKeyPem = QString::fromUtf8(keyBytes);
                opts.signerId = cli.last(QStringLiteral("--signer"), QStringLiteral("case-analyst"));
                opts.signedAt = cli.last(QStringLiteral("--signed-at"));
            }
            const QString outPath = cli.last(QStringLiteral("--output"));
            if (outPath.isEmpty())
                return fail(QStringLiteral("case bundle export requires --output FILE."), cli.json, kUsage);
            QByteArray bytes;
            CaseBundleVerification verification;
            if (!exportCaseBundle(corpus, caseId, opts, bytes, verification, &err)) {
                QJsonObject bad = caseBundleVerificationToJson(verification);
                bad.insert(QStringLiteral("ok"), false);
                bad.insert(QStringLiteral("error"), err);
                if (cli.json)
                    outJson(bad);
                return fail(err, cli.json, kAnalysis);
            }
            if (!writeOutFile(outPath, bytes, cli.flag(QStringLiteral("--force")), &err))
                return fail(err, cli.json, kExport);
            const QJsonObject verificationJsonObj = caseBundleVerificationToJson(verification);
            const QString recordId = QStringLiteral("verify-") + verification.bundleSha256.left(16);
            const QString verifiedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
            corpus.recordBundleVerification(recordId, caseId, verification.bundleSha256, verification.bundleSchema,
                                            verification.verification.integrityStatus, verification.verification.signatureStatus,
                                            verification.verification.signerStatus, verifiedAt, verificationJsonObj, nullptr);
            QJsonObject o = verificationJsonObj;
            o.insert(QStringLiteral("ok"), true);
            o.insert(QStringLiteral("output"), outPath);
            o.insert(QStringLiteral("bundleBytes"), bytes.size());
            o.insert(QStringLiteral("rawSha256"), qualitySha256Hex(bytes));
            o.insert(QStringLiteral("verificationRecordId"), recordId);
            o.insert(QStringLiteral("tool"), toolObj());
            if (cli.json)
                outJson(o);
            else
                outLine(QStringLiteral("Wrote metadata-only case bundle %1 (%2 bytes, SHA-256 %3).").arg(outPath, QString::number(bytes.size()), verification.bundleSha256));
            return kOk;
        }
        const QString inPath = cli.positional.value(2);
        if (inPath.isEmpty())
            return fail(QStringLiteral("case bundle %1 requires BUNDLE_FILE.").arg(bsub.left(32)), cli.json, kUsage);
        QByteArray bytes;
        if (!loadCaseBundleFile(inPath, bytes, &err))
            return fail(err, cli.json, kInput);
        CaseBundleVerificationOptions vopt;
        for (const QString &s : cli.all(QStringLiteral("--trusted-key-sha256")))
            vopt.trustedPublicKeySha256.append(s);
        for (const QString &s : cli.all(QStringLiteral("--known-key-sha256")))
            vopt.knownPublicKeySha256.append(s);
        vopt.requireSignature = cli.flag(QStringLiteral("--require-signature"));
        vopt.requireTrustedSigner = cli.flag(QStringLiteral("--require-trusted-signer"));
        if (bsub == QStringLiteral("verify") || bsub == QStringLiteral("inspect")) {
            const CaseBundleVerification v = verifyCaseBundleBytes(bytes, bsub == QStringLiteral("inspect") ? CaseBundleVerificationOptions{} : vopt, &err);
            QJsonObject o = caseBundleVerificationToJson(v);
            o.insert(QStringLiteral("inspectionOnly"), bsub == QStringLiteral("inspect"));
            o.insert(QStringLiteral("rawSha256"), qualitySha256Hex(bytes));
            o.insert(QStringLiteral("tool"), toolObj());
            outJson(o);
            return v.ok ? kOk : kInput;
        }
        if (bsub == QStringLiteral("import")) {
            QJsonObject imported;
            if (!importCaseBundle(corpus, bytes, vopt, &imported, &err)) {
                QJsonObject bad{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}};
                if (cli.json)
                    outJson(bad);
                return fail(err, cli.json, kInput);
            }
            QJsonObject o = imported;
            o.insert(QStringLiteral("tool"), toolObj());
            outJson(o);
            return kOk;
        }
        return fail(QStringLiteral("Unknown case bundle subcommand '%1'.").arg(bsub.left(32)), cli.json, kUsage);
    }
    return fail(QStringLiteral("Unknown case subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runCampaign(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("campaign requires a subcommand: create|run|status|list|reconcile|compare|regression."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    const QString workspace = cli.last(QStringLiteral("--workspace"));
    QString err;
    if (sub == QStringLiteral("create")) {
        LabCampaignManifest manifest;
        const QString manifestFile = cli.last(QStringLiteral("--manifest"));
        if (!manifestFile.isEmpty()) {
            if (!loadLabCampaignManifestFile(manifestFile, manifest, &err))
                return fail(err, cli.json, kInput);
            if (cli.has(QStringLiteral("--id")))
                manifest.id = cli.last(QStringLiteral("--id"));
            if (cli.has(QStringLiteral("--name")))
                manifest.name = cli.last(QStringLiteral("--name"));
        } else {
            const QString profilePath = cli.last(QStringLiteral("--profile"));
            if (profilePath.isEmpty())
                return fail(QStringLiteral("campaign create requires --profile PROFILE.json or --manifest FILE."), cli.json, kUsage);
            if (!loadLabExperimentProfileFile(profilePath, manifest.baseProfile, &err))
                return fail(err, cli.json, kInput);
            manifest.id = cli.last(QStringLiteral("--id"));
            manifest.name = cli.last(QStringLiteral("--name"), manifest.id);
            manifest.description = cli.last(QStringLiteral("--description"));
            manifest.createdAt = cli.last(QStringLiteral("--created-at"));
            if (!parseVariantSpecs(cli, manifest.variants, &err))
                return fail(err, cli.json, kUsage);
        }
        if (workspace.isEmpty())
            return fail(QStringLiteral("campaign create requires --workspace DIR."), cli.json, kUsage);
        if (cli.has(QStringLiteral("--max-concurrency")))
            manifest.maxConcurrency = cli.last(QStringLiteral("--max-concurrency")).toInt();
        if (cli.has(QStringLiteral("--memory-budget-mib")))
            manifest.memoryBudgetMiB = cli.last(QStringLiteral("--memory-budget-mib")).toInt();
        if (cli.has(QStringLiteral("--timeout-budget-ms")))
            manifest.timeoutBudgetMs = cli.last(QStringLiteral("--timeout-budget-ms")).toLongLong();
        if (cli.has(QStringLiteral("--disk-budget-bytes")))
            manifest.diskBudgetBytes = cli.last(QStringLiteral("--disk-budget-bytes")).toLongLong();
        if (cli.flag(QStringLiteral("--no-cache")))
            manifest.useCache = false;
        if (cli.flag(QStringLiteral("--force-rerun")))
            manifest.forceRerun = true;
        QString mpath, rpath;
        if (!createLabCampaignWorkspace(workspace, manifest, &mpath, &rpath, &err))
            return fail(err, cli.json, kInput);
        const QJsonObject estimate = estimateLabCampaignResources(manifest, &err);
        QJsonObject o{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.campaign-create.v1")}, {QStringLiteral("campaignId"), manifest.id}, {QStringLiteral("manifestPath"), mpath}, {QStringLiteral("resultPath"), rpath}, {QStringLiteral("manifestSha256"), campaignManifestSha256(manifest)}, {QStringLiteral("estimate"), estimate}, {QStringLiteral("manifest"), labCampaignManifestToJson(manifest)}, {QStringLiteral("tool"), toolObj()}};
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("run")) {
        const QString campaignDir = cli.last(QStringLiteral("--campaign-dir"));
        if (campaignDir.isEmpty())
            return fail(QStringLiteral("campaign run requires --campaign-dir DIR."), cli.json, kUsage);
        LabCampaignManifest manifest;
        if (!loadLabCampaignManifestFile(QDir(campaignDir).absoluteFilePath(QStringLiteral("campaign-manifest.json")), manifest, &err))
            return fail(err, cli.json, kInput);
        if (workspace.isEmpty())
            return fail(QStringLiteral("campaign run requires --workspace DIR."), cli.json, kUsage);
        LabCampaignRunOptions ro;
        ro.workspaceDir = workspace;
        ro.campaignDir = campaignDir;
        ro.qemuExecutable = cli.last(QStringLiteral("--qemu"));
        ro.allowExplicitUserFirmware = cli.flag(QStringLiteral("--trust-user-firmware"));
        ro.explicitUserTrustReason = cli.last(QStringLiteral("--trust-firmware"));
        ro.forceRerun = cli.flag(QStringLiteral("--force-rerun")) || cli.flag(QStringLiteral("--force"));
        ro.dryRun = cli.flag(QStringLiteral("--dry-run"));
        if (cli.has(QStringLiteral("--concurrency")))
            ro.maxConcurrencyOverride = cli.last(QStringLiteral("--concurrency")).toInt();
        if (cli.has(QStringLiteral("--min-free-disk-bytes")))
            ro.minFreeDiskBytes = cli.last(QStringLiteral("--min-free-disk-bytes")).toInt();
        LabCampaignResult result = runLabCampaign(manifest, ro, gForensicsToken);
        if (cli.json) {
            QJsonObject o = labCampaignResultToJson(result);
            o.insert(QStringLiteral("tool"), toolObj());
            o.insert(QStringLiteral("plannedItems"), result.items.size());
            outJson(o);
        } else {
            outLine(QStringLiteral("Campaign %1 finished with state %2: %3 completed, %4 failed, %5 cached, %6 cancelled (duration %7 ms).")
                        .arg(manifest.id, result.state)
                        .arg(result.completedExperiments)
                        .arg(result.failedExperiments)
                        .arg(result.cachedExperiments)
                        .arg(result.cancelledExperiments)
                        .arg(result.durationMs));
            if (!result.error.isEmpty())
                outLine(result.error);
        }
        const QString corpusDir = cli.last(QStringLiteral("--corpus"));
        if (!corpusDir.isEmpty()) {
            CorpusIndex corpus;
            if (!openCorpus(corpusDir, corpus, &err))
                return fail(QStringLiteral("Campaign ran, but corpus indexing failed: %1").arg(err), cli.json, kAnalysis);
            CorpusCampaignRecord rec;
            rec.id = manifest.id;
            rec.schema = manifest.schema;
            rec.name = manifest.name;
            rec.state = result.state;
            rec.workspace = QDir(workspace).absolutePath();
            rec.createdAt = manifest.createdAt;
            rec.updatedAt = result.finishedAt.isEmpty() ? QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) : result.finishedAt;
            rec.manifestSha256 = result.manifestSha256;
            rec.manifest = labCampaignManifestToJson(manifest);
            rec.result = labCampaignResultToJson(result);
            rec.metadata = QJsonObject{{QStringLiteral("source"), QStringLiteral("campaign_run")}};
            if (!corpus.upsertCampaign(rec, &err))
                return fail(QStringLiteral("Campaign ran, but corpus indexing failed: %1").arg(err), cli.json, kAnalysis);
        }
        if (result.state == QStringLiteral("cancelled"))
            return 130;
        return result.ok ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("reconcile")) {
        const QString dir = cli.last(QStringLiteral("--campaign-dir"));
        const QJsonObject o = reconcileInterruptedCampaign(dir, &err);
        if (!o.value(QStringLiteral("ok")).toBool(false))
            return fail(err, cli.json, kInput);
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("regression")) {
        const QString dir = cli.last(QStringLiteral("--campaign-dir"));
        LabCampaignManifest manifest;
        if (!loadLabCampaignManifestFile(QDir(dir).absoluteFilePath(QStringLiteral("campaign-manifest.json")), manifest, &err))
            return fail(err, cli.json, kInput);
        LabCampaignResult result;
        if (!loadLabCampaignResultFile(QDir(dir).absoluteFilePath(QStringLiteral("campaign-result.json")), result, &err))
            return fail(err, cli.json, kInput);
        QJsonObject o = analyzeLabCampaignRegression(manifest, result);
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("compare")) {
        if (cli.positional.size() < 3)
            return fail(QStringLiteral("campaign compare requires LEFT_RESULT RIGHT_RESULT."), cli.json, kUsage);
        LabCampaignResult left, right;
        if (!loadLabCampaignResultFile(cli.positional.at(1), left, &err))
            return fail(err, cli.json, kInput);
        if (!loadLabCampaignResultFile(cli.positional.at(2), right, &err))
            return fail(err, cli.json, kInput);
        QJsonObject o = compareLabCampaignResults(left, right);
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("status") || sub == QStringLiteral("list")) {
        if (workspace.isEmpty())
            return fail(QStringLiteral("campaign %1 requires --workspace DIR.").arg(sub.left(16)), cli.json, kUsage);
        const QString campaignId = cli.last(QStringLiteral("--campaign"));
        const QString campaignsRoot = QDir(workspace).absoluteFilePath(QStringLiteral("campaigns"));
        QJsonArray arr;
        const QFileInfoList dirs = QDir(campaignsRoot).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDir::Name);
        for (const QFileInfo &di : dirs) {
            if (!campaignId.isEmpty() && di.fileName() != campaignId)
                continue;
            if (arr.size() >= 128)
                break;
            LabCampaignResult r;
            if (!loadLabCampaignResultFile(di.absoluteFilePath() + QStringLiteral("/campaign-result.json"), r, nullptr))
                continue;
            arr.append(QJsonObject{{QStringLiteral("campaignId"), r.campaignId}, {QStringLiteral("state"), r.state}, {QStringLiteral("ok"), r.ok}, {QStringLiteral("totalExperiments"), r.totalExperiments}, {QStringLiteral("completedExperiments"), r.completedExperiments}, {QStringLiteral("failedExperiments"), r.failedExperiments}, {QStringLiteral("cachedExperiments"), r.cachedExperiments}, {QStringLiteral("startedAt"), r.startedAt}, {QStringLiteral("finishedAt"), r.finishedAt}, {QStringLiteral("error"), r.error}, {QStringLiteral("campaignDir"), di.absoluteFilePath()}});
        }
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.campaign-list.v1")}, {QStringLiteral("count"), arr.size()}, {QStringLiteral("campaigns"), arr}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    return fail(QStringLiteral("Unknown campaign subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runEvidence(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("evidence requires a subcommand: digest."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    if (sub == QStringLiteral("digest")) {
        const QString path = cli.positional.value(1);
        if (path.isEmpty())
            return fail(QStringLiteral("evidence digest requires INPUT_FILE."), cli.json, kUsage);
        QString sha;
        qint64 size = 0;
        QString err;
        if (!labSha256File(path, 512LL * 1024 * 1024, sha, &size, &err))
            return fail(err, cli.json, kInput);
        outJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.evidence-digest.v1")}, {QStringLiteral("sha256"), sha}, {QStringLiteral("bytes"), static_cast<double>(size)}, {QStringLiteral("inputName"), QFileInfo(path).fileName()}, {QStringLiteral("tool"), toolObj()}});
        return kOk;
    }
    return fail(QStringLiteral("Unknown evidence subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runWorkspace(const ParsedArgs &cli)
{
    if (cli.positional.isEmpty())
        return fail(QStringLiteral("workspace requires a subcommand: health|backup|verify|restore."), cli.json, kUsage);
    const QString sub = cli.positional.first();
    QString err;
    if (sub == QStringLiteral("demo")) {
        const QString outDir = cli.last(QStringLiteral("--output"));
        if (outDir.trimmed().isEmpty())
            return fail(QStringLiteral("workspace demo requires --output DIR (brand-new path)."), cli.json, kUsage);
        const QJsonObject created = createSyntheticDemoWorkspace(outDir, &err);
        if (!created.value(QStringLiteral("ok")).toBool()) {
            if (cli.json)
                outJson(created);
            return fail(err.isEmpty() ? QStringLiteral("Cannot create synthetic demo workspace.") : err, cli.json, kInput);
        }
        QJsonObject o = created;
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("health")) {
        const QString project = cli.last(QStringLiteral("--project"));
        const QString corpus = cli.last(QStringLiteral("--corpus"));
        if (project.trimmed().isEmpty() && corpus.trimmed().isEmpty())
            return fail(QStringLiteral("workspace health requires --project FILE and/or --corpus DIR."), cli.json, kUsage);
        const QJsonObject report = inspectWorkspaceHealth(project, corpus, cli.flag(QStringLiteral("--verify-digests")), &err);
        if (!report.value(QStringLiteral("ok")).toBool()) {
            if (cli.json)
                outJson(report);
            return fail(err.isEmpty() ? QStringLiteral("Workspace health inspection failed.") : err, cli.json, kInput);
        }
        outJson(report);
        return report.value(QStringLiteral("healthy")).toBool() ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("backup")) {
        const QString outDir = cli.last(QStringLiteral("--output"));
        if (outDir.trimmed().isEmpty())
            return fail(QStringLiteral("workspace backup requires --output DIR."), cli.json, kUsage);
        WorkspaceBackupOptions opts;
        opts.projectPath = cli.last(QStringLiteral("--project"));
        opts.corpusDir = cli.last(QStringLiteral("--corpus"));
        opts.note = cli.last(QStringLiteral("--note"));
        const QString settingsPath = cli.last(QStringLiteral("--settings"));
        if (!settingsPath.isEmpty()) {
            QJsonObject settings;
            if (!readJsonFile(settingsPath, settings, &err, 256 * 1024))
                return fail(err, cli.json, kInput);
            opts.settings = settings;
        }
        const QJsonObject result = createWorkspaceBackup(outDir, opts, &err);
        if (!result.value(QStringLiteral("ok")).toBool()) {
            if (cli.json)
                outJson(result);
            return fail(err.isEmpty() ? QStringLiteral("Workspace backup failed.") : err, cli.json, kInput);
        }
        QJsonObject o = result;
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return kOk;
    }
    if (sub == QStringLiteral("verify")) {
        const QString backupDir = cli.positional.value(1);
        if (backupDir.isEmpty())
            return fail(QStringLiteral("workspace verify requires BACKUP_DIR."), cli.json, kUsage);
        const QJsonObject result = verifyWorkspaceBackup(backupDir, &err);
        QJsonObject o = result;
        o.insert(QStringLiteral("tool"), toolObj());
        outJson(o);
        return result.value(QStringLiteral("ok")).toBool() && result.value(QStringLiteral("valid")).toBool() ? kOk : kInput;
    }
    if (sub == QStringLiteral("restore")) {
        const QString backupDir = cli.positional.value(1);
        const QString targetDir = cli.positional.value(2);
        if (backupDir.isEmpty() || targetDir.isEmpty())
            return fail(QStringLiteral("workspace restore requires BACKUP_DIR TARGET_DIR."), cli.json, kUsage);
        const QJsonObject result = restoreWorkspaceBackup(backupDir, targetDir, &err);
        QJsonObject o = result;
        o.insert(QStringLiteral("tool"), toolObj());
        if (!result.value(QStringLiteral("ok")).toBool()) {
            if (cli.json)
                outJson(o);
            return fail(err.isEmpty() ? QStringLiteral("Workspace restore failed.") : err, cli.json, kInput);
        }
        outJson(o);
        return kOk;
    }
    return fail(QStringLiteral("Unknown workspace subcommand '%1'.").arg(sub.left(40)), cli.json, kUsage);
}

int runGlobalSearch(const ParsedArgs &cli)
{
    const QString text = cli.positional.join(QLatin1Char(' ')).trimmed();
    if (text.isEmpty())
        return fail(QStringLiteral("search requires non-empty query text."), cli.json, kUsage);
    GlobalSearchQuery q;
    q.text = text;
    q.scope = cli.last(QStringLiteral("--scope"), QStringLiteral("all"));
    bool limitOk = true, offsetOk = true;
    q.limit = cli.has(QStringLiteral("--limit")) ? cli.last(QStringLiteral("--limit")).toInt(&limitOk) : 50;
    q.offset = cli.has(QStringLiteral("--offset")) ? cli.last(QStringLiteral("--offset")).toInt(&offsetOk) : 0;
    if (!limitOk || !offsetOk)
        return fail(QStringLiteral("search --limit and --offset must be integers."), cli.json, kUsage);
    const QString projectPath = cli.last(QStringLiteral("--project"));
    const QString corpusDir = cli.last(QStringLiteral("--corpus"));
    ProjectStore project;
    QString err;
    if (!projectPath.isEmpty()) {
        if (!project.openReadOnly(projectPath, &err))
            return fail(err, cli.json, kInput);
    }
    const QJsonObject result = searchWorkspace(projectPath.isEmpty() ? nullptr : &project, corpusDir, q, &err);
    if (!projectPath.isEmpty())
        project.close();
    if (!result.value(QStringLiteral("ok")).toBool()) {
        if (cli.json)
            outJson(result);
        return fail(err.isEmpty() ? QStringLiteral("Global search failed.") : err, cli.json, kInput);
    }
    QJsonObject o = result;
    o.insert(QStringLiteral("tool"), toolObj());
    outJson(o);
    return kOk;
}

} // namespace

const char *forensicsCliHelp()
{
    return "  interop catalog [--json]\n"
           "  interop validate <exchange.json> [--json]\n"
           "  interop export --experiment <result.json> [--output FILE] [--force] [--json]\n"
           "  observation import --corpus DIR --input <exchange.json> [--json]\n"
           "  observation export --corpus DIR --sha256 SHA --output FILE [--force] [--json]\n"
           "  observation list --corpus DIR [--document-type T] [--domain D] [--text T] [--json]\n"
           "  observation show --corpus DIR --sha256 SHA [--json]\n"
           "  observation convert <input.json> [--output FILE] [--force]\n"
           "  platform compare <kind:value> <kind:value> [--corpus DIR] [--iasl PATH] [--no-acpi-iasl]\n"
           "                 [--fields a,b] [--output FILE] [--force] [--json]\n"
           "  platform resolve <kind:value>... [--corpus DIR] [--json]\n"
           "  impact --semantic <semantic-comparison.json> [--old-label T] [--new-label T]\n"
           "         [--embedded-delta T]... [--component-delta T]... [--experiment-comparison FILE]... [--output FILE] [--json]\n"
           "  evidence digest <FILE> [--json]\n"
           "  case create --corpus DIR --id ID --title T [--description D] [--status open]\n"
           "              [--firmware-sha256 SHA]... [--observation SHA]... [--experiment ID]... [--campaign ID]... [--note T]... [--json]\n"
           "  case list --corpus DIR [--status S] [--text T] [--json]\n"
           "  case show --corpus DIR --case ID [--json]\n"
           "  case update --corpus DIR --case ID [--title T] [--description D] [--status S] [--add-note T]... [--add-firmware-sha256 SHA]... [--json]\n"
           "  case delete --corpus DIR --case ID --yes [--json]\n"
           "  case add-evidence --corpus DIR --case ID --evidence-id EID --kind K --domain DOMAIN --title T\n"
           "  case add-research-evidence --corpus DIR --case ID --kind KIND --input REPORT.json [--title T] [--created-at TS] [--json]\n"
           "                    [--observation SHA | --firmware-sha256 SHA | --sha256 SHA --source-ref REF] [--availability available] [--json]\n"
           "  case add-hypothesis --corpus DIR --case ID --hypothesis HID --title T --statement S [--status proposed] [--json]\n"
           "  case add-finding --corpus DIR --case ID --finding FID --title T --statement S [--hypothesis HID] [--classification analyst_authored] [--json]\n"
           "  case link-evidence --corpus DIR --case ID --subject-kind hypothesis|finding --subject ID --evidence EID --relation supporting|contradicting|contextual [--note T] [--json]\n"
           "  case unlink-evidence --corpus DIR --case ID --subject-kind K --subject ID --evidence EID --relation R [--json]\n"
           "  case hypothesis-status --corpus DIR --case ID --hypothesis HID --status S [--json]\n"
           "  case timeline --corpus DIR --case ID [--json]\n"
           "  case report --corpus DIR --case ID [--title T] [--format json|markdown|html] [--platform-comparison FILE]...\n"
           "              [--change-impact FILE]... [--experiment-comparison FILE]... [--output FILE] [--force] [--json]\n"
           "  case bundle export --corpus DIR --case ID --output FILE [--title T] [--redact] [--redact-notes] [--redact-telemetry-values]\n"
           "                     [--redact-software] [--platform-comparison FILE]... [--change-impact FILE]... [--experiment-comparison FILE]...\n"
           "                     [--sign-key PEM --signer ID] [--force] [--json]\n"
           "  case bundle verify <bundle.json> [--trusted-key-sha256 SHA]... [--known-key-sha256 SHA]... [--require-signature] [--require-trusted-signer] [--json]\n"
           "  case bundle inspect <bundle.json> [--json]\n"
           "  case bundle import <bundle.json> --corpus DIR [--require-signature] [--require-trusted-signer] [--trusted-key-sha256 SHA]... [--json]\n"
           "  campaign create --workspace DIR --profile PROFILE.json --id ID --name NAME [--variant LABEL[:appVariant[:cpus[:memMiB[:repeats[:timeoutMs[:machine[:accel[:cpuModel[:entryMode]]]]]]]]]]...\n"
           "                  [--max-concurrency N] [--memory-budget-mib N] [--timeout-budget-ms N] [--disk-budget-bytes N] [--no-cache] [--force-rerun] [--json]\n"
           "  campaign create --workspace DIR --manifest FILE [--id ID] [--name NAME] [--json]\n"
           "  campaign run --workspace DIR --campaign-dir DIR [--qemu PATH] [--concurrency N] [--force-rerun] [--dry-run] [--corpus DIR]\n"
           "               [--trust-user-firmware --trust-firmware REASON] [--json]\n"
           "  campaign status|list --workspace DIR [--campaign ID] [--json]\n"
           "  campaign reconcile --campaign-dir DIR [--json]\n"
           "  campaign regression --campaign-dir DIR [--json]\n"
           "  campaign compare LEFT_RESULT.json RIGHT_RESULT.json [--json]\n"
           "  case templates [--id ID] [--json]\n"
           "  workspace demo --output NEW_DIR [--json]\n"
           "  workspace health --project FILE [--corpus DIR] [--verify-digests] [--json]\n"
           "  workspace backup --output DIR [--project FILE] [--corpus DIR] [--settings FILE] [--note T] [--json]\n"
           "  workspace verify BACKUP_DIR [--json]\n"
           "  workspace restore BACKUP_DIR TARGET_DIR [--json]\n"
           "  search QUERY... [--project FILE] [--corpus DIR] [--scope S] [--limit N] [--offset N] [--json]\n";
}

int runForensicsCli(const QString &command, const QStringList &args)
{
    ParsedArgs cli;
    QString err;
    const QSet<QString> valueOpts = {
        QStringLiteral("--experiment"), QStringLiteral("--output"), QStringLiteral("--corpus"), QStringLiteral("--input"),
        QStringLiteral("--sha256"), QStringLiteral("--sha"), QStringLiteral("--document-type"), QStringLiteral("--domain"),
        QStringLiteral("--text"), QStringLiteral("--limit"), QStringLiteral("--iasl"), QStringLiteral("--fields"),
        QStringLiteral("--semantic"), QStringLiteral("--old-label"), QStringLiteral("--new-label"), QStringLiteral("--embedded-delta"),
        QStringLiteral("--component-delta"), QStringLiteral("--experiment-comparison"), QStringLiteral("--evidence-ref"),
        QStringLiteral("--id"), QStringLiteral("--name"), QStringLiteral("--case"), QStringLiteral("--title"), QStringLiteral("--description"), QStringLiteral("--status"),
        QStringLiteral("--created-at"), QStringLiteral("--firmware-sha256"), QStringLiteral("--firmware"), QStringLiteral("--observation"),
        QStringLiteral("--experiment"), QStringLiteral("--campaign"), QStringLiteral("--note"), QStringLiteral("--project-path"),
        QStringLiteral("--add-firmware-sha256"), QStringLiteral("--add-experiment"), QStringLiteral("--add-campaign"), QStringLiteral("--add-observation"),
        QStringLiteral("--add-note"), QStringLiteral("--evidence-id"), QStringLiteral("--evidence"), QStringLiteral("--kind"), QStringLiteral("--source-ref"),
        QStringLiteral("--availability"), QStringLiteral("--hypothesis-id"), QStringLiteral("--hypothesis"), QStringLiteral("--statement"),
        QStringLiteral("--finding-id"), QStringLiteral("--finding"), QStringLiteral("--classification"), QStringLiteral("--subject-kind"), QStringLiteral("--subject"),
        QStringLiteral("--relation"), QStringLiteral("--generated-at"), QStringLiteral("--platform-comparison"), QStringLiteral("--change-impact"),
        QStringLiteral("--format"), QStringLiteral("--bundle-id"), QStringLiteral("--exported-at"), QStringLiteral("--exported-by"),
        QStringLiteral("--sign-key"), QStringLiteral("--signer"), QStringLiteral("--signed-at"), QStringLiteral("--workspace"),
        QStringLiteral("--manifest"), QStringLiteral("--profile"), QStringLiteral("--variant"), QStringLiteral("--max-concurrency"),
        QStringLiteral("--memory-budget-mib"), QStringLiteral("--timeout-budget-ms"), QStringLiteral("--disk-budget-bytes"),
        QStringLiteral("--campaign-dir"), QStringLiteral("--qemu"), QStringLiteral("--trust-firmware"), QStringLiteral("--concurrency"),
        QStringLiteral("--min-free-disk-bytes"), QStringLiteral("--campaign"), QStringLiteral("--trusted-key-sha256"), QStringLiteral("--known-key-sha256"),
        QStringLiteral("--project"), QStringLiteral("--settings"), QStringLiteral("--template"), QStringLiteral("--template-file"),
        QStringLiteral("--scope"), QStringLiteral("--offset")};
    const QSet<QString> flags = {
        QStringLiteral("--force"), QStringLiteral("--json"), QStringLiteral("--no-acpi-iasl"), QStringLiteral("--redact"),
        QStringLiteral("--redact-notes"), QStringLiteral("--redact-telemetry-values"), QStringLiteral("--redact-software"),
        QStringLiteral("--no-redact-paths"), QStringLiteral("--no-redact-serial"), QStringLiteral("--no-redact-hostnames"),
        QStringLiteral("--yes"), QStringLiteral("--require-signature"), QStringLiteral("--require-trusted-signer"),
        QStringLiteral("--no-cache"), QStringLiteral("--force-rerun"), QStringLiteral("--dry-run"), QStringLiteral("--trust-user-firmware"),
        QStringLiteral("--verify-digests")};
    if (!parseArgs(args, valueOpts, flags, cli, &err))
        return fail(err, false, kUsage);
    // Preserve explicit --json inside parse since flag set is checked before assignment.
    cli.json = cli.json || cli.flag(QStringLiteral("--json"));
    if (cli.positional.contains(QStringLiteral("--help")) || cli.positional.contains(QStringLiteral("-h"))) {
        outLine(QString::fromLatin1(forensicsCliHelp()));
        return kOk;
    }
    if (command == QStringLiteral("interop"))
        return runInterop(cli);
    if (command == QStringLiteral("observation"))
        return runObservation(cli);
    if (command == QStringLiteral("platform"))
        return runPlatform(cli);
    if (command == QStringLiteral("impact"))
        return runImpact(cli);
    if (command == QStringLiteral("case"))
        return runCase(cli);
    if (command == QStringLiteral("campaign"))
        return runCampaign(cli);
    if (command == QStringLiteral("evidence"))
        return runEvidence(cli);
    if (command == QStringLiteral("workspace"))
        return runWorkspace(cli);
    if (command == QStringLiteral("search"))
        return runGlobalSearch(cli);
    return fail(QStringLiteral("Unknown forensics command."), cli.json, kUsage);
}

} // namespace fs
