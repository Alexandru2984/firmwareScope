#include "cli/ResearchCli.h"

#include "cli/Cli.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "formats/EmbeddedFirmware.h"
#include "reporting/InvestigationBundle.h"
#include "reporting/Reporting.h"
#include "research/AdvisoryResearch.h"
#include "research/BinaryEvaluation.h"
#include "research/BinaryResearch.h"
#include "research/ComponentLineage.h"
#include "research/DependencyResearch.h"
#include "research/CorpusIndex.h"
#include "research/ExecutableSimilarity.h"
#include "research/FilesystemEvolution.h"
#include "research/FunctionCompare.h"
#include "research/ResearchDossier.h"
#include "research/ResearchGraph.h"
#include "research/ResearchQueries.h"
#include "research/SbomEvolution.h"
#include "research/SupplyChainEvaluation.h"
#include "research/SourceProvenance.h"

#include <QCoreApplication>
#include <QCryptographicHash>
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

void outLine(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void errorOut(const QString &message, bool json)
{
    if (json) {
        QJsonObject o;
        o.insert(QStringLiteral("ok"), false);
        o.insert(QStringLiteral("error"), message);
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QString prettyJson(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}

QJsonObject toolObj()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}, {QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion)}};
}

QJsonObject withTool(QJsonObject object)
{
    object.insert(QStringLiteral("tool"), toolObj());
    return object;
}

struct ParsedCli {
    QStringList positional;
    QMap<QString, QStringList> options;
    QSet<QString> flags;
    bool json = false;

    QString last(const QString &name, const QString &def = {}) const
    {
        const QStringList v = options.value(name);
        return v.isEmpty() ? def : v.last();
    }
    QStringList all(const QString &name) const { return options.value(name); }
    bool has(const QString &name) const { return options.contains(name); }
    bool flag(const QString &name) const { return flags.contains(name); }
};

const QSet<QString> &valueOptions()
{
    static const QSet<QString> s = {
        QStringLiteral("corpus"),
        QStringLiteral("label"),
        QStringLiteral("manufacturer"),
        QStringLiteral("family"),
        QStringLiteral("model"),
        QStringLiteral("hardware-rev"),
        QStringLiteral("version-label"),
        QStringLiteral("release-date"),
        QStringLiteral("architecture"),
        QStringLiteral("os"),
        QStringLiteral("provenance"),
        QStringLiteral("collection"),
        QStringLiteral("tag"),
        QStringLiteral("parent-sha"),
        QStringLiteral("project"),
        QStringLiteral("tool"),
        QStringLiteral("max-artifacts"),
        QStringLiteral("max-strings"),
        QStringLiteral("max-symbols"),
        QStringLiteral("mode"),
        QStringLiteral("text"),
        QStringLiteral("kind"),
        QStringLiteral("firmware"),
        QStringLiteral("component-id"),
        QStringLiteral("component-name"),
        QStringLiteral("layer"),
        QStringLiteral("evidence-class"),
        QStringLiteral("direction"),
        QStringLiteral("sha"),
        QStringLiteral("path"),
        QStringLiteral("guid"),
        QStringLiteral("library"),
        QStringLiteral("acpi-method"),
        QStringLiteral("symbol"),
        QStringLiteral("limit"),
        QStringLiteral("offset"),
        QStringLiteral("artifact-type"),
        QStringLiteral("format-key"),
        QStringLiteral("format"),
        QStringLiteral("output"),
        QStringLiteral("target"),
        QStringLiteral("max-candidates"),
        QStringLiteral("max-pairs"),
        QStringLiteral("min-shared"),
        QStringLiteral("max-entries"),
        QStringLiteral("max-text-bytes"),
        QStringLiteral("max-diff-lines"),
        QStringLiteral("max-functions"),
        QStringLiteral("references"),
        QStringLiteral("max-matches"),
        QStringLiteral("focus"),
        QStringLiteral("depth"),
        QStringLiteral("node-type"),
        QStringLiteral("edge-type"),
        QStringLiteral("start"),
        QStringLiteral("title"),
        QStringLiteral("scope"),
        QStringLiteral("methodology"),
        QStringLiteral("note"),
        QStringLiteral("unresolved-question"),
        QStringLiteral("limitation"),
        QStringLiteral("artifact-sha"),
        QStringLiteral("findings-file"),
        QStringLiteral("notes-file"),
        QStringLiteral("evidence-file"),
        QStringLiteral("comparison-file"),
        QStringLiteral("old"),
        QStringLiteral("new"),
        QStringLiteral("fixture-dir"),
        QStringLiteral("advisory-db"),
        QStringLiteral("impact"),
        QStringLiteral("min-size-ratio"),
    };
    return s;
}

const QSet<QString> &flagOptions()
{
    static const QSet<QString> s = {
        QStringLiteral("json"),
        QStringLiteral("force"),
        QStringLiteral("yes"),
        QStringLiteral("deterministic-timestamps"),
        QStringLiteral("unresolved"),
        QStringLiteral("include-references"),
        QStringLiteral("approximate"),
        QStringLiteral("pairs"),
        QStringLiteral("include-same-firmware"),
        QStringLiteral("only-authoritative"),
        QStringLiteral("include-lineage"),
        QStringLiteral("include-similarity"),
        QStringLiteral("include-sbom-diff"),
        QStringLiteral("include-graph"),
        QStringLiteral("no-notes"),
        QStringLiteral("include-cross-architecture"),
    };
    return s;
}

bool parseArgs(const QStringList &args, ParsedCli &out, QString &error)
{
    for (int i = 0; i < args.size(); ++i) {
        const QString &a = args[i];
        if (a.startsWith(QStringLiteral("--"))) {
            QString name = a.mid(2);
            QString value;
            bool hasEq = false;
            const qsizetype eq = name.indexOf(QLatin1Char('='));
            if (eq >= 0) {
                value = name.mid(eq + 1);
                name = name.left(eq);
                hasEq = true;
            }
            if (flagOptions().contains(name)) {
                if (hasEq) {
                    error = QStringLiteral("Option --%1 is a flag and does not take a value.").arg(name);
                    return false;
                }
                out.flags.insert(name);
                continue;
            }
            if (!valueOptions().contains(name)) {
                error = QStringLiteral("Unknown option '--%1'.").arg(name.left(80));
                return false;
            }
            if (!hasEq) {
                if (i + 1 >= args.size()) {
                    error = QStringLiteral("Option --%1 requires a value.").arg(name);
                    return false;
                }
                value = args[++i];
            }
            if (value.size() > 4096) {
                error = QStringLiteral("Option --%1 value exceeds supported length.").arg(name);
                return false;
            }
            out.options[name].append(value);
        } else {
            out.positional.append(a);
        }
    }
    out.json = out.flags.contains(QStringLiteral("json"));
    return true;
}

bool intOption(const ParsedCli &cli, const QString &name, int minV, int maxV, int &out, QString &error, bool *provided = nullptr)
{
    if (!cli.has(name)) {
        if (provided)
            *provided = false;
        return true;
    }
    bool ok = false;
    const int v = cli.last(name).toInt(&ok);
    if (!ok || v < minV || v > maxV) {
        error = QStringLiteral("Option --%1 must be an integer between %2 and %3.").arg(name).arg(minV).arg(maxV);
        return false;
    }
    out = v;
    if (provided)
        *provided = true;
    return true;
}

bool readSmallFile(const QString &path, qsizetype maxBytes, QByteArray &bytes, QString &error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        error = QStringLiteral("File is missing, not a regular file or is a symbolic link: %1").arg(path);
        return false;
    }
    if (fi.size() < 0 || fi.size() > maxBytes) {
        error = QStringLiteral("File exceeds the %1-byte read bound: %2").arg(maxBytes).arg(path);
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        error = QStringLiteral("Cannot open '%1' read-only: %2").arg(path, f.errorString());
        return false;
    }
    bytes = f.read(maxBytes + 1);
    f.close();
    if (bytes.size() > maxBytes) {
        error = QStringLiteral("File exceeded its bounded read size: %1").arg(path);
        return false;
    }
    return true;
}

bool writeOutput(const QString &path, const QByteArray &bytes, bool force, QString &error)
{
    return writeReportFile(path, bytes, force, &error);
}

QByteArray compactJson(const QJsonObject &o)
{
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

QJsonObject loadJsonObjectFile(const QString &path, QString &error)
{
    QByteArray bytes;
    if (!readSmallFile(path, 8 * 1024 * 1024, bytes, error))
        return {};
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError) {
        error = QStringLiteral("JSON parse error in '%1': %2").arg(path, pe.errorString());
        return {};
    }
    return doc.isObject() ? doc.object() : QJsonObject{};
}

QJsonArray loadJsonArrayFile(const QString &path, const QString &rootKey, QString &error)
{
    QByteArray bytes;
    if (!readSmallFile(path, 8 * 1024 * 1024, bytes, error))
        return {};
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError) {
        error = QStringLiteral("JSON parse error in '%1': %2").arg(path, pe.errorString());
        return {};
    }
    if (doc.isArray()) {
        if (doc.array().size() > 5000) {
            error = QStringLiteral("JSON array exceeds 5000 entries in '%1'.").arg(path);
            return {};
        }
        return doc.array();
    }
    if (doc.isObject()) {
        const QJsonValue v = doc.object().value(rootKey);
        if (v.isArray()) {
            if (v.toArray().size() > 5000) {
                error = QStringLiteral("JSON array exceeds 5000 entries in '%1'.").arg(path);
                return {};
            }
            return v.toArray();
        }
    }
    error = QStringLiteral("JSON file '%1' must contain an array or an object with '%2' array.").arg(path, rootKey);
    return {};
}

CorpusAddOptions corpusOptions(const ParsedCli &cli)
{
    CorpusAddOptions o;
    o.label = cli.last(QStringLiteral("label"));
    o.manufacturer = cli.last(QStringLiteral("manufacturer"));
    o.deviceFamily = cli.last(QStringLiteral("family"));
    o.deviceModel = cli.last(QStringLiteral("model"));
    o.hardwareRevision = cli.last(QStringLiteral("hardware-rev"));
    o.versionLabel = cli.last(QStringLiteral("version-label"));
    o.releaseDate = cli.last(QStringLiteral("release-date"));
    o.architecture = cli.last(QStringLiteral("architecture"));
    o.operatingSystem = cli.last(QStringLiteral("os"));
    o.provenance = cli.last(QStringLiteral("provenance"));
    o.collection = cli.last(QStringLiteral("collection"));
    o.tags = cli.all(QStringLiteral("tag"));
    o.parentSha = cli.last(QStringLiteral("parent-sha"));
    o.linkedProjects = cli.all(QStringLiteral("project"));
    for (const QString &kv : cli.all(QStringLiteral("tool"))) {
        const qsizetype eq = kv.indexOf(QLatin1Char('='));
        if (eq > 0)
            o.externalTools.insert(kv.left(eq).trimmed().left(64), kv.mid(eq + 1).trimmed().left(160));
    }
    o.forceReindex = cli.flag(QStringLiteral("force"));
    o.deterministicTimestamp = cli.flag(QStringLiteral("deterministic-timestamps"));
    QString err;
    int v = o.maxArtifacts;
    if (cli.has(QStringLiteral("max-artifacts")) && intOption(cli, QStringLiteral("max-artifacts"), 1, 500000, v, err))
        o.maxArtifacts = v;
    if (cli.has(QStringLiteral("max-strings")) && intOption(cli, QStringLiteral("max-strings"), 0, 500000, v, err))
        o.maxStrings = v;
    if (cli.has(QStringLiteral("max-symbols")) && intOption(cli, QStringLiteral("max-symbols"), 1, 1000000, v, err))
        o.maxSymbols = v;
    return o;
}

QJsonObject firmwareListJson(const QVector<CorpusFirmwareRecord> &list)
{
    QJsonArray arr;
    for (const CorpusFirmwareRecord &f : list)
        arr.append(corpusFirmwareToJson(f));
    return QJsonObject{{QStringLiteral("firmwareCount"), static_cast<int>(list.size())}, {QStringLiteral("firmwares"), arr}};
}

QJsonObject corpusFailure(const QString &action, const QString &error)
{
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.corpus.v1")},
                       {QStringLiteral("tool"), toolObj()},
                       {QStringLiteral("ok"), false},
                       {QStringLiteral("action"), action},
                       {QStringLiteral("error"), error}};
}

int runCorpus(const ParsedCli &cli)
{
    const QString sub = cli.positional.isEmpty() ? QString() : cli.positional[0].toLower();
    if (sub.isEmpty()) {
        errorOut(QStringLiteral("corpus requires a subcommand (create|add|update|remove|list|show|summary|verify|rebuild|integrity|query)."), cli.json);
        return kUsage;
    }
    auto finishOk = [&](const QString &action, const QJsonObject &payload) {
        QJsonObject o = payload;
        o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.corpus.v1"));
        o.insert(QStringLiteral("tool"), toolObj());
        o.insert(QStringLiteral("ok"), true);
        o.insert(QStringLiteral("action"), action);
        if (cli.json)
            outLine(prettyJson(o));
        return kOk;
    };
    if (sub == QStringLiteral("create")) {
        if (cli.positional.size() != 2) {
            errorOut(QStringLiteral("corpus create requires exactly one directory path."), cli.json);
            return kUsage;
        }
        CorpusIndex idx;
        QString err;
        if (!idx.createNew(cli.positional[1], &err)) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        const CorpusSummary s = idx.summary();
        QJsonObject payload = corpusSummaryToJson(s);
        payload.insert(QStringLiteral("rootPath"), idx.rootPath());
        if (!cli.json)
            outLine(QStringLiteral("Created corpus %1 (schema %2).").arg(idx.rootPath()).arg(idx.schemaVersion()));
        return finishOk(QStringLiteral("create"), payload);
    }
    if (sub == QStringLiteral("list") || sub == QStringLiteral("show") || sub == QStringLiteral("summary") ||
        sub == QStringLiteral("verify") || sub == QStringLiteral("integrity") || sub == QStringLiteral("query") ||
        sub == QStringLiteral("add") || sub == QStringLiteral("update") || sub == QStringLiteral("remove") ||
        sub == QStringLiteral("rebuild")) {
        if (cli.positional.size() < 2) {
            errorOut(QStringLiteral("corpus %1 requires a corpus directory path.").arg(sub), cli.json);
            return kUsage;
        }
    }
    const QString dir = cli.positional.size() > 1 ? cli.positional[1] : QString();
    CorpusIndex idx;
    QString err;
    if (!idx.open(dir, &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    if (sub == QStringLiteral("list")) {
        const QVector<CorpusFirmwareRecord> list = idx.firmwares(&err);
        if (!err.isEmpty()) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        if (!cli.json) {
            outLine(QStringLiteral("Corpus %1: %2 firmware image(s)").arg(idx.rootPath()).arg(list.size()));
            for (const CorpusFirmwareRecord &f : list)
                outLine(QStringLiteral("%1  %2  %3  %4  size=%5  %6").arg(f.sha256.left(16), f.label.left(40), f.manufacturer.left(20), f.versionLabel.left(20)).arg(f.size).arg(f.formatKey));
        }
        return finishOk(sub, firmwareListJson(list));
    }
    if (sub == QStringLiteral("show")) {
        if (cli.positional.size() != 3) {
            errorOut(QStringLiteral("corpus show requires a corpus directory and firmware SHA-256."), cli.json);
            return kUsage;
        }
        const auto f = idx.firmware(cli.positional[2], &err);
        if (!f) {
            errorOut(err.isEmpty() ? QStringLiteral("Firmware is not registered in corpus.") : err, cli.json);
            return kAnalysis;
        }
        const QJsonObject record = corpusFirmwareToJson(*f);
        const QJsonObject analyses = idx.analysesForFirmware(f->sha256);
        if (!cli.json) {
            outLine(QStringLiteral("Firmware %1").arg(f->sha256));
            outLine(QStringLiteral("Label: %1; manufacturer: %2; family: %3; model: %4; version: %5").arg(f->label, f->manufacturer, f->deviceFamily, f->deviceModel, f->versionLabel));
            outLine(QStringLiteral("Format: %1 (%2); size: %3 bytes; provenance: %4").arg(f->formatKey, f->formatLabel).arg(f->size).arg(f->provenance));
            outLine(QStringLiteral("Artifacts: %1; symbols: %2; components: %3; packages: %4; certificates: %5; status: %6")
                        .arg(f->artifactCount)
                        .arg(f->symbolCount)
                        .arg(f->componentCount)
                        .arg(f->packageCount)
                        .arg(f->certificateCount)
                        .arg(f->importStatus));
            for (const QString &lim : f->limitations)
                outLine(QStringLiteral("Limitation: %1").arg(lim));
        }
        return finishOk(sub, QJsonObject{{QStringLiteral("firmware"), record}, {QStringLiteral("analyses"), analyses}});
    }
    if (sub == QStringLiteral("summary")) {
        const CorpusSummary s = idx.summary(&err);
        if (!s.ok) {
            errorOut(s.error.isEmpty() ? err : s.error, cli.json);
            return kAnalysis;
        }
        if (!cli.json) {
            outLine(QStringLiteral("Corpus summary: firmware=%1 uniqueArtifacts=%2 artifactOccurrences=%3 sharedArtifacts=%4 sharedOccurrences=%5 components=%6 symbols=%7 strings=%8 db=%9 bytes")
                        .arg(s.firmwareCount)
                        .arg(s.uniqueArtifactCount)
                        .arg(s.artifactOccurrenceCount)
                        .arg(s.sharedArtifactCount)
                        .arg(s.sharedArtifactOccurrences)
                        .arg(s.componentCount)
                        .arg(s.symbolCount)
                        .arg(s.stringCount)
                        .arg(s.databaseSizeBytes));
        }
        return finishOk(sub, corpusSummaryToJson(s));
    }
    if (sub == QStringLiteral("integrity")) {
        QString ierr;
        const bool ok = idx.integrityCheck(&ierr);
        QJsonObject payload = corpusSummaryToJson(idx.summary());
        payload.insert(QStringLiteral("integrityOk"), ok);
        payload.insert(QStringLiteral("integrityError"), ierr);
        if (!cli.json)
            outLine(ok ? QStringLiteral("Corpus integrity check passed.") : QStringLiteral("Corpus integrity check failed: %1").arg(ierr));
        finishOk(sub, payload);
        return ok ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("verify")) {
        QVector<CorpusVerifyResult> results;
        QString verr;
        if (cli.has(QStringLiteral("sha"))) {
            const CorpusVerifyResult r = idx.verifyFirmware(cli.last(QStringLiteral("sha")), cliCancellationToken());
            results.append(r);
        } else {
            (void)idx.verifyAll(&results, cliCancellationToken());
        }
        QJsonArray arr;
        int okCount = 0;
        for (const CorpusVerifyResult &r : results) {
            arr.append(corpusVerifyToJson(r));
            if (r.ok)
                ++okCount;
        }
        QJsonObject payload{{QStringLiteral("firmwareCount"), static_cast<int>(results.size())}, {QStringLiteral("okCount"), okCount}, {QStringLiteral("results"), arr}};
        if (!cli.json) {
            for (const CorpusVerifyResult &r : results)
                outLine(QStringLiteral("[%1] %2 %3 %4").arg(r.status, r.sha256.left(16), r.path.left(60), r.detail));
        }
        finishOk(sub, payload);
        return okCount == results.size() ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("query")) {
        CorpusQuery q;
        q.mode = cli.last(QStringLiteral("mode"));
        q.text = cli.last(QStringLiteral("text"));
        q.kind = cli.last(QStringLiteral("kind"));
        q.firmwareSha = cli.last(QStringLiteral("firmware"));
        q.manufacturer = cli.last(QStringLiteral("manufacturer"));
        q.deviceFamily = cli.last(QStringLiteral("family"));
        q.deviceModel = cli.last(QStringLiteral("model"));
        q.versionLabel = cli.last(QStringLiteral("version-label"));
        q.architecture = cli.last(QStringLiteral("architecture"));
        q.formatKey = cli.last(QStringLiteral("format-key"));
        q.collection = cli.last(QStringLiteral("collection"));
        q.tag = cli.last(QStringLiteral("tag"));
        q.artifactType = cli.last(QStringLiteral("artifact-type"));
        q.componentId = cli.last(QStringLiteral("component-id"));
        q.componentName = cli.last(QStringLiteral("component-name"));
        q.componentLayer = cli.last(QStringLiteral("layer"));
        q.evidenceClass = cli.last(QStringLiteral("evidence-class"));
        q.direction = cli.last(QStringLiteral("direction"));
        q.sha256 = cli.last(QStringLiteral("sha"));
        q.path = cli.last(QStringLiteral("path"));
        q.guid = cli.last(QStringLiteral("guid"));
        q.libraryName = cli.last(QStringLiteral("library"));
        q.acpiMethod = cli.last(QStringLiteral("acpi-method"));
        q.symbol = cli.last(QStringLiteral("symbol"));
        q.unresolvedOnly = cli.flag(QStringLiteral("unresolved"));
        q.includeReferences = cli.flag(QStringLiteral("include-references"));
        int limit = 200;
        int offset = 0;
        if (!intOption(cli, QStringLiteral("limit"), 1, 5000, limit, err) || !intOption(cli, QStringLiteral("offset"), 0, 1000000, offset, err)) {
            errorOut(err, cli.json);
            return kUsage;
        }
        q.limit = limit;
        q.offset = offset;
        const CorpusQueryResult qr = idx.query(q, &err, cliCancellationToken());
        if (!qr.ok) {
            errorOut(qr.error.isEmpty() ? err : qr.error, cli.json);
            return kAnalysis;
        }
        if (!cli.json) {
            outLine(QStringLiteral("Query mode %1 returned %2 of %3 result(s).").arg(qr.mode).arg(qr.total).arg(qr.hasMore ? QStringLiteral("more than %1").arg(qr.offset + qr.limit) : QString::number(qr.total)));
            for (const CorpusArtifactRecord &a : qr.artifacts.mid(0, 50))
                outLine(QStringLiteral("artifact %1 [%2] %3 %4").arg(a.sha256.left(16), a.kind.left(30), a.firmwareSha.left(12), a.path.left(120)));
            for (const CorpusComponentRecord &c : qr.components.mid(0, 50))
                outLine(QStringLiteral("component %1 layer=%2 name=%3 version=%4 state=%5 firmware=%6").arg(c.componentId.left(40), c.layer.left(10), c.name.left(40), c.version.left(30), c.identificationState.left(30), c.firmwareSha.left(12)));
            for (const CorpusSymbolRecord &s : qr.symbols.mid(0, 50))
                outLine(QStringLiteral("symbol %1 direction=%2 kind=%3 artifact=%4 firmware=%5").arg(s.name.left(60), s.direction.left(12), s.kind.left(20), s.artifactSha.left(12), s.firmwareSha.left(12)));
            for (const CorpusStringRecord &s : qr.strings.mid(0, 50))
                outLine(QStringLiteral("string [%1] %2 artifact=%3").arg(s.kind.left(16), s.value.left(120), s.artifactSha.left(12)));
            for (const CorpusFirmwareRecord &f : qr.firmwares.mid(0, 50))
                outLine(QStringLiteral("firmware %1 %2 %3").arg(f.sha256.left(16), f.label.left(40), f.versionLabel.left(30)));
        } else {
            outLine(prettyJson(corpusQueryResultToJson(qr)));
        }
        return kOk;
    }
    // Mutating operations.
    if (sub == QStringLiteral("add") || sub == QStringLiteral("rebuild")) {
        const bool rebuild = sub == QStringLiteral("rebuild");
        if (cli.positional.size() < (rebuild ? 3 : 3)) {
            errorOut(QStringLiteral("corpus %1 requires a corpus directory and %2.").arg(sub, rebuild ? QStringLiteral("a firmware SHA-256") : QStringLiteral("an image path")), cli.json);
            return kUsage;
        }
        const CorpusAddOptions options = corpusOptions(cli);
        if (rebuild) {
            const QString sha = cli.positional[2];
            QString rerr;
            const bool ok = idx.rebuildFirmware(sha, options, &rerr, cliCancellationToken());
            if (!ok) {
                errorOut(rerr, cli.json);
                return kAnalysis;
            }
            const auto rec = idx.firmware(sha, &rerr);
            if (!rec) {
                errorOut(rerr.isEmpty() ? QStringLiteral("Firmware was not found after rebuild.") : rerr, cli.json);
                return kAnalysis;
            }
            if (!cli.json)
                outLine(QStringLiteral("Rebuilt corpus firmware %1: %2 artifacts, %3 components, status %4.").arg(rec->sha256.left(16)).arg(rec->artifactCount).arg(rec->componentCount).arg(rec->importStatus));
            return finishOk(sub, QJsonObject{{QStringLiteral("firmware"), corpusFirmwareToJson(*rec)}, {QStringLiteral("rebuilt"), true}});
        }
        const QString imagePath = cli.positional[2];
        CorpusFirmwareRecord rec;
        bool inserted = false;
        QString aerr;
        if (!idx.addFirmware(imagePath, options, &rec, &inserted, &aerr, cliCancellationToken())) {
            errorOut(aerr, cli.json);
            return kAnalysis;
        }
        if (!cli.json)
            outLine(QStringLiteral("%1 firmware %2 in corpus: %3 artifacts, %4 components, %5 packages, format %6, status %7.")
                        .arg(inserted ? QStringLiteral("Indexed") : QStringLiteral("Updated"))
                        .arg(rec.sha256)
                        .arg(rec.artifactCount)
                        .arg(rec.componentCount)
                        .arg(rec.packageCount)
                        .arg(rec.formatKey)
                        .arg(rec.importStatus));
        return finishOk(QStringLiteral("add"), QJsonObject{{QStringLiteral("inserted"), inserted}, {QStringLiteral("firmware"), corpusFirmwareToJson(rec)}});
    }
    if (sub == QStringLiteral("update")) {
        if (cli.positional.size() != 3) {
            errorOut(QStringLiteral("corpus update requires a corpus directory and firmware SHA-256."), cli.json);
            return kUsage;
        }
        const QString sha = cli.positional[2].trimmed().toLower();
        if (!idx.updateFirmwareMetadata(sha, corpusOptions(cli), &err)) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        const auto rec = idx.firmware(sha, &err);
        if (!rec) {
            errorOut(err.isEmpty() ? QStringLiteral("Firmware was not found after update.") : err, cli.json);
            return kAnalysis;
        }
        if (!cli.json)
            outLine(QStringLiteral("Updated explicit metadata for %1.").arg(sha.left(16)));
        return finishOk(sub, QJsonObject{{QStringLiteral("firmware"), corpusFirmwareToJson(*rec)}});
    }
    if (sub == QStringLiteral("remove")) {
        if (cli.positional.size() != 3) {
            errorOut(QStringLiteral("corpus remove requires a corpus directory and firmware SHA-256."), cli.json);
            return kUsage;
        }
        if (!cli.flag(QStringLiteral("yes"))) {
            errorOut(QStringLiteral("Corpus removal is explicit and requires --yes. Original firmware files are never deleted."), cli.json);
            return kUsage;
        }
        const QString sha = cli.positional[2].trimmed().toLower();
        if (!idx.removeFirmware(sha, &err)) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        if (!cli.json)
            outLine(QStringLiteral("Removed firmware index entry %1 from corpus; original source file was left untouched.").arg(sha.left(16)));
        return finishOk(sub, QJsonObject{{QStringLiteral("removedSha256"), sha}, {QStringLiteral("sourceFileDeleted"), false}});
    }
    errorOut(QStringLiteral("Unknown corpus subcommand '%1'.").arg(sub.left(40)), cli.json);
    return kUsage;
}

int runResearch(const ParsedCli &cli)
{
    if (cli.positional.isEmpty() || cli.positional[0].toLower() != QStringLiteral("query")) {
        errorOut(QStringLiteral("research requires the 'query' subcommand: research query <corpusDir> <queryKind> <value>."), cli.json);
        return kUsage;
    }
    if (cli.positional.size() < 4) {
        errorOut(QStringLiteral("research query requires <corpusDir> <queryKind> <value>."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(cli.positional[1], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    ResearchQueryRequest req;
    req.kind = cli.positional[2];
    req.value = cli.positional[3];
    req.firmwareSha = cli.last(QStringLiteral("firmware"));
    req.componentId = cli.last(QStringLiteral("component-id"));
    req.manufacturer = cli.last(QStringLiteral("manufacturer"));
    req.deviceFamily = cli.last(QStringLiteral("family"));
    req.architecture = cli.last(QStringLiteral("architecture"));
    req.formatKey = cli.last(QStringLiteral("format-key"));
    req.versionLabel = cli.last(QStringLiteral("version-label"));
    req.artifactType = cli.last(QStringLiteral("artifact-type"));
    req.evidenceClass = cli.last(QStringLiteral("evidence-class"));
    req.path = cli.last(QStringLiteral("path"));
    req.approximate = cli.flag(QStringLiteral("approximate"));
    int limit = 200;
    int offset = 0;
    if (!intOption(cli, QStringLiteral("limit"), 1, 5000, limit, err) || !intOption(cli, QStringLiteral("offset"), 0, 1000000, offset, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    req.limit = limit;
    req.offset = offset;
    const ResearchQueryResponse resp = executeResearchQuery(idx, req, cliCancellationToken());
    if (!resp.ok) {
        errorOut(resp.error, cli.json);
        return kAnalysis;
    }
    if (cli.json) {
        outLine(prettyJson(researchQueryResponseToJson(resp)));
    } else {
        outLine(resp.summary);
        outLine(prettyJson(resp.result));
    }
    return kOk;
}

int runSimilar(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("similar requires a corpus directory and --target SHA256 or --pairs."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    ExecutableSimilarityOptions opts;
    if (!intOption(cli, QStringLiteral("max-candidates"), 1, 2000, opts.maxCandidates, err) ||
        !intOption(cli, QStringLiteral("max-pairs"), 1, 10000, opts.maxPairs, err) ||
        !intOption(cli, QStringLiteral("limit"), 1, 2000, opts.maxResults, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    if (cli.flag(QStringLiteral("include-same-firmware")))
        opts.crossFirmwareOnly = false;
    QVector<ExecutableSimilarityResult> results;
    const bool pairs = cli.flag(QStringLiteral("pairs"));
    if (pairs) {
        results = findSimilarExecutablePairs(idx, opts, &err, cliCancellationToken());
    } else {
        const QString target = cli.last(QStringLiteral("target")).trimmed().toLower();
        if (target.isEmpty()) {
            errorOut(QStringLiteral("similar requires --target SHA256 or --pairs."), cli.json);
            return kUsage;
        }
        results = findSimilarExecutables(idx, target, opts, &err, cliCancellationToken());
    }
    if (!err.isEmpty()) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    const QJsonObject report = executableSimilarityReportToJson(results, QStringLiteral("firmwarescope.executable-similarity.v1"));
    const QByteArray bytes = QJsonDocument(report).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (cli.json) {
            QJsonObject o{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.similar.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), true}, {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()}, {QStringLiteral("resultCount"), static_cast<int>(results.size())}, {QStringLiteral("levelCounts"), report.value(QStringLiteral("levelCounts"))}};
            outLine(prettyJson(o));
        } else {
            outLine(QStringLiteral("Wrote %1 executable similarity result(s) to %2").arg(results.size()).arg(QFileInfo(path).absoluteFilePath()));
        }
        return kOk;
    }
    if (cli.json) {
        outLine(prettyJson(report));
    } else {
        outLine(QStringLiteral("Executable similarity: %1 evidence-backed result(s).").arg(results.size()));
        for (const ExecutableSimilarityResult &r : results.mid(0, 60))
            outLine(QStringLiteral("[%1] %2 (%3) -> %4 (%5): %6 evidence item(s)").arg(r.levelKey, r.oldFirmwareSha.left(12), r.oldPath.left(60), r.newFirmwareSha.left(12), r.newPath.left(60)).arg(r.evidenceDetails.size()));
        outLine(QStringLiteral("Levels are explicit static evidence classes; matching content/symbols does not prove behavioral equivalence or source identity."));
    }
    return kOk;
}

int runFunctionCompare(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("function-compare requires two executable paths."), cli.json);
        return kUsage;
    }
    QByteArray oldBytes;
    QByteArray newBytes;
    QString err;
    if (!readSmallFile(cli.positional[0], 128 * 1024 * 1024, oldBytes, err) || !readSmallFile(cli.positional[1], 128 * 1024 * 1024, newBytes, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    FunctionCompareOptions opts;
    if (!intOption(cli, QStringLiteral("max-functions"), 1, 5000, opts.maxFunctions, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const FunctionCompareResult result = compareFunctions(oldBytes, newBytes, opts, cliCancellationToken());
    const QJsonObject root = functionCompareToJson(result);
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    const bool markdown = format == QStringLiteral("markdown") || format == QStringLiteral("md");
    if (format != QStringLiteral("json") && !markdown) {
        errorOut(QStringLiteral("Unsupported function-compare format '%1' (use json or markdown).").arg(format.left(30)), cli.json);
        return kUsage;
    }
    const QByteArray bytes = markdown ? renderFunctionCompareMarkdown(result) : QJsonDocument(withTool(root)).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (cli.json) {
            outLine(prettyJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.output.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), true}, {QStringLiteral("format"), markdown ? QStringLiteral("markdown") : QStringLiteral("json")}, {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()}, {QStringLiteral("bytes"), static_cast<int>(bytes.size())}}));
        } else {
            outLine(QStringLiteral("Wrote function comparison to %1").arg(QFileInfo(path).absoluteFilePath()));
        }
        return result.ok ? kOk : kAnalysis;
    }
    if (cli.json || markdown) {
        outLine(QString::fromUtf8(bytes));
    } else {
        outLine(result.ok ? QStringLiteral("Function comparison: old %1 function(s), new %2 function(s); exact content %3, exact normalized %4, plausible %5, ambiguous %6, only-old %7, only-new %8.")
                                .arg(result.oldFunctionCount)
                                .arg(result.newFunctionCount)
                                .arg(result.exactContentMatches)
                                .arg(result.exactNormalizedMatches)
                                .arg(result.plausibleMatches)
                                .arg(result.ambiguousCandidates)
                                .arg(result.onlyOld)
                                .arg(result.onlyNew)
                          : QStringLiteral("Function comparison unavailable: %1").arg(result.error));
        for (const FunctionMatch &m : result.entries.mid(0, 60))
            outLine(QStringLiteral("[%1] %2 -> %3: %4").arg(functionMatchKindKey(m.kind), m.oldName.left(60), m.newName.left(60), m.evidence.isEmpty() ? m.limitation.left(160) : m.evidence.first().left(160)));
        if (!result.limitation.isEmpty())
            outLine(result.limitation);
    }
    return result.ok ? kOk : kAnalysis;
}

int runLineage(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("lineage requires a corpus directory."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    LineageOptions opts;
    if (!intOption(cli, QStringLiteral("min-shared"), 1, 100000, opts.minSharedArtifactsForCandidate, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const ComponentLineageResult result = analyzeComponentLineage(idx, opts, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = componentLineageToJson(result);
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (!cli.json)
            outLine(QStringLiteral("Wrote component lineage report to %1").arg(QFileInfo(path).absoluteFilePath()));
    }
    if (cli.json) {
        outLine(prettyJson(root));
    } else {
        outLine(result.summary);
        for (const FirmwareTimelineEntry &t : result.timeline)
            outLine(QStringLiteral("timeline[%1] %2 %3 version=%4 basis=%5").arg(t.order).arg(t.sha256.left(16), t.label.left(40), t.versionLabel.left(20), t.chronologyBasis));
        for (const LineageComponentHistory &h : result.components.mid(0, 60))
            outLine(QStringLiteral("component %1 (%2): %3 [%4] firmware observations=%5 evidence=%6").arg(h.componentId.left(40), h.name.left(40), h.state, h.confidence).arg(h.appearances.size()).arg(h.evidence.size()));
        for (const LineageRelation &rel : result.relations.mid(0, 40))
            outLine(QStringLiteral("relation %1 -> %2: %3/%4 (inferredAncestry=%5)").arg(rel.parentSha.left(12), rel.childSha.left(12), rel.relation, rel.confidence).arg(rel.inferredAncestry));
        outLine(result.limitation);
    }
    return kOk;
}

int runFsDiff(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("fs-diff requires two image paths."), cli.json);
        return kUsage;
    }
    FilesystemEvolutionOptions opts;
    QString err;
    if (!intOption(cli, QStringLiteral("max-entries"), 1, 30000, opts.maxEntries, err) ||
        !intOption(cli, QStringLiteral("max-text-bytes"), 1024, 16 * 1024 * 1024, opts.maxTextDiffBytes, err) ||
        !intOption(cli, QStringLiteral("max-diff-lines"), 10, 5000, opts.maxDiffLines, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    auto loadEmbedded = [&](const QString &path, EmbeddedImageResult &image, EmbeddedAnalysisResult &analysis) -> bool {
        const QFileInfo fi(path);
        if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
            err = QStringLiteral("Image is missing, not a regular file or is a symbolic link: %1").arg(path);
            return false;
        }
        std::shared_ptr<FileByteSource> source;
        try {
            source = FileByteSource::open(path);
        } catch (const std::exception &e) {
            err = QStringLiteral("Cannot open embedded image '%1': %2").arg(path, QString::fromUtf8(e.what()));
            return false;
        }
        EmbeddedProbeOptions eopts;
        image = analyzeEmbeddedImage(source, eopts, cliCancellationToken());
        if (!image.ok) {
            err = QStringLiteral("Embedded image could not be parsed: %1").arg(image.error);
            return false;
        }
        analysis = analyzeEmbeddedLinux(image, eopts.limits, cliCancellationToken());
        return true;
    };
    EmbeddedImageResult oldImage;
    EmbeddedImageResult newImage;
    EmbeddedAnalysisResult oldAnalysis;
    EmbeddedAnalysisResult newAnalysis;
    if (!loadEmbedded(cli.positional[0], oldImage, oldAnalysis) || !loadEmbedded(cli.positional[1], newImage, newAnalysis)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    const FilesystemEvolutionResult result = compareEmbeddedFilesystems(oldImage, newImage, opts, cliCancellationToken(), &oldAnalysis, &newAnalysis);
    if (!result.ok) {
        errorOut(result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = filesystemEvolutionToJson(result);
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (!cli.json)
            outLine(QStringLiteral("Wrote filesystem evolution report to %1").arg(QFileInfo(path).absoluteFilePath()));
    }
    if (cli.json) {
        outLine(prettyJson(root));
    } else {
        outLine(result.summary);
        for (const FsEntryChange &c : result.entries.mid(0, 80)) {
            if (c.change == QStringLiteral("unchanged"))
                continue;
            outLine(QStringLiteral("[%1/%2] %3 -> %4%5%6").arg(c.change, c.category, c.oldPath.left(100), c.newPath.left(100), c.executableClassification.isEmpty() ? QString() : QStringLiteral(" exec=%1").arg(c.executableClassification), c.libraryChanges.isEmpty() ? QString() : QStringLiteral(" libs=%1").arg(c.libraryChanges.join(QStringLiteral(",")).left(120))));
        }
        for (const QString &p : result.addedPackages.mid(0, 30))
            outLine(QStringLiteral("package + %1").arg(p));
        for (const QString &p : result.removedPackages.mid(0, 30))
            outLine(QStringLiteral("package - %1").arg(p));
        for (const QString &p : result.changedPackages.mid(0, 30))
            outLine(QStringLiteral("package ~ %1").arg(p));
        outLine(result.limitation);
    }
    return kOk;
}

int runSbomDiff(const ParsedCli &cli)
{
    if (cli.positional.size() != 3) {
        errorOut(QStringLiteral("sbom-diff requires <corpusDir> <oldSha256> <newSha256>."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    SbomEvolutionOptions opts;
    if (!intOption(cli, QStringLiteral("max-entries"), 1, 20000, opts.maxEntries, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const SbomEvolutionResult result = compareCorpusSbomEvolution(idx, cli.positional[1], cli.positional[2], opts, cliCancellationToken(), &err);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? err : result.error, cli.json);
        return kAnalysis;
    }
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    QByteArray document;
    if (format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        document = renderSbomEvolutionMarkdown(result);
    } else if (format == QStringLiteral("json")) {
        document = QJsonDocument(sbomEvolutionToJson(result)).toJson(QJsonDocument::Indented);
        QString verr;
        if (!validateSbomEvolutionDocument(document, &verr)) {
            errorOut(QStringLiteral("Internal comparative SBOM validation failed: %1").arg(verr), cli.json);
            return kAnalysis;
        }
    } else {
        errorOut(QStringLiteral("Unsupported sbom-diff format '%1' (use json or markdown).").arg(format.left(30)), cli.json);
        return kUsage;
    }
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, document, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (cli.json) {
            QJsonObject summary = sbomEvolutionToJson(result);
            summary.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.sbom-diff.v1"));
            summary.insert(QStringLiteral("tool"), toolObj());
            summary.insert(QStringLiteral("output"), QFileInfo(path).absoluteFilePath());
            summary.insert(QStringLiteral("format"), format);
            outLine(prettyJson(summary));
        } else {
            outLine(QStringLiteral("Wrote comparative SBOM report (%1 bytes) to %2").arg(document.size()).arg(QFileInfo(path).absoluteFilePath()));
            outLine(result.summary);
        }
        return kOk;
    }
    if (format == QStringLiteral("json") && cli.json) {
        outLine(prettyJson(sbomEvolutionToJson(result)));
    } else {
        outLine(QString::fromUtf8(document));
    }
    return kOk;
}

int runSourceMatch(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("source-match requires a corpus directory and --references FILE."), cli.json);
        return kUsage;
    }
    const QString refPath = cli.last(QStringLiteral("references"));
    if (refPath.isEmpty()) {
        errorOut(QStringLiteral("source-match requires --references FILE."), cli.json);
        return kUsage;
    }
    SourceReferenceDatabase refs;
    QString err;
    refs = loadSourceReferencesFile(refPath, &err);
    if (!refs.ok) {
        errorOut(refs.error.isEmpty() ? err : refs.error, cli.json);
        return kInput;
    }
    CorpusIndex idx;
    if (!idx.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    SourceMatchOptions opts;
    if (!intOption(cli, QStringLiteral("max-matches"), 1, 10000, opts.maxMatches, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const SourceProvenanceResult result = matchSourceReferences(idx, refs, opts, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = sourceProvenanceResultToJson(result);
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (!cli.json)
            outLine(QStringLiteral("Wrote source provenance matches to %1").arg(QFileInfo(path).absoluteFilePath()));
    }
    if (cli.json) {
        outLine(prettyJson(root));
    } else {
        outLine(result.summary);
        for (const SourceEvidenceMatch &m : result.matches.mid(0, 80))
            outLine(QStringLiteral("[%1] ref=%2 project=%3 firmware=%4 artifact=%5 path=%6").arg(m.associationKey, m.referenceId.left(40), m.referenceProject.left(40), m.firmwareSha.left(12), m.artifactSha.left(12), m.artifactPath.left(80)));
        for (const QString &w : result.warnings.mid(0, 20))
            outLine(QStringLiteral("[warning] %1").arg(w));
        outLine(result.limitation);
    }
    return kOk;
}

int runGraph(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("graph requires a corpus directory."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    ResearchGraphOptions opts;
    QString errOpt;
    int depth = 1;
    if (!intOption(cli, QStringLiteral("depth"), 0, 6, depth, errOpt)) {
        errorOut(errOpt, cli.json);
        return kUsage;
    }
    int limit = 0;
    if (!intOption(cli, QStringLiteral("limit"), 1, 5000, limit, errOpt)) {
        errorOut(errOpt, cli.json);
        return kUsage;
    }
    const QString focus = cli.last(QStringLiteral("focus"));
    if (!focus.isEmpty()) {
        opts.focusNodeId = focus;
        opts.focusDepth = depth;
    }
    if (limit > 0) {
        opts.maxNodes = limit;
        opts.maxEdges = std::min(60000, limit * 3);
    }
    ResearchGraphInputs inputs;
    inputs.corpus = &idx;
    ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, opts, cliCancellationToken());
    if (!graph.ok) {
        errorOut(graph.error, cli.json);
        return kAnalysis;
    }
    if (!cli.last(QStringLiteral("start")).isEmpty() || cli.has(QStringLiteral("node-type")) ||
        cli.has(QStringLiteral("text")) || cli.has(QStringLiteral("edge-type"))) {
        ResearchGraphQuery q;
        q.startNodeId = cli.last(QStringLiteral("start"));
        q.nodeType = cli.last(QStringLiteral("node-type"));
        q.text = cli.last(QStringLiteral("text"));
        q.edgeType = cli.last(QStringLiteral("edge-type"));
        q.depth = depth;
        q.maxNodes = limit > 0 ? limit : 200;
        q.maxEdges = limit > 0 ? std::min(12000, limit * 3) : 400;
        q.onlyAuthoritative = cli.flag(QStringLiteral("only-authoritative"));
        graph = queryResearchKnowledgeGraph(graph, q, cliCancellationToken());
        if (!graph.ok) {
            errorOut(graph.error, cli.json);
            return kAnalysis;
        }
    }
    const QJsonObject root = researchKnowledgeGraphToJson(graph);
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (!cli.json)
            outLine(QStringLiteral("Wrote research knowledge graph to %1").arg(QFileInfo(path).absoluteFilePath()));
    }
    if (cli.json) {
        outLine(prettyJson(root));
    } else {
        outLine(graph.summary);
        for (const ResearchGraphNode &n : graph.nodes.mid(0, 80))
            outLine(QStringLiteral("node [%1] %2: %3").arg(n.type.left(20), n.id.left(90), n.label.left(80)));
        for (const ResearchGraphEdge &e : graph.edges.mid(0, 80))
            outLine(QStringLiteral("edge %1 -[%2/%3]-> %4 (%5)").arg(e.source.left(60), e.type.left(30), e.evidenceClass.left(24), e.target.left(60), e.provenance.left(120)));
        for (const QString &w : graph.warnings.mid(0, 20))
            outLine(QStringLiteral("[warning] %1").arg(w));
        outLine(graph.limitation);
    }
    return kOk;
}

bool parseFindingsJson(const QString &path, QVector<DossierFinding> &out, QString &error)
{
    const QJsonArray arr = loadJsonArrayFile(path, QStringLiteral("findings"), error);
    if (!error.isEmpty())
        return false;
    for (const QJsonValue &v : arr) {
        if (!v.isObject()) {
            error = QStringLiteral("Finding entry in '%1' is not an object.").arg(path);
            return false;
        }
        const QJsonObject o = v.toObject();
        DossierFinding f;
        f.id = o.value(QStringLiteral("id")).toString().left(120);
        f.title = o.value(QStringLiteral("title")).toString().left(300);
        f.statement = o.value(QStringLiteral("statement")).toString().left(4000);
        f.classification = o.value(QStringLiteral("classification")).toString().left(64);
        for (const QJsonValue &r : o.value(QStringLiteral("evidenceRefs")).toArray()) {
            if (f.evidenceRefs.size() >= 128)
                break;
            f.evidenceRefs.append(r.toString().left(120));
        }
        for (const QJsonValue &r : o.value(QStringLiteral("contradictions")).toArray()) {
            if (f.contradictions.size() >= 64)
                break;
            f.contradictions.append(r.toString().left(1500));
        }
        for (const QJsonValue &r : o.value(QStringLiteral("limitations")).toArray()) {
            if (f.limitations.size() >= 64)
                break;
            f.limitations.append(r.toString().left(1000));
        }
        if (o.value(QStringLiteral("details")).isObject())
            f.details = o.value(QStringLiteral("details")).toObject();
        out.append(f);
    }
    return true;
}

bool parseEvidenceJson(const QString &path, QVector<DossierEvidenceRef> &out, QString &error)
{
    const QJsonArray arr = loadJsonArrayFile(path, QStringLiteral("evidence"), error);
    if (!error.isEmpty())
        return false;
    for (const QJsonValue &v : arr) {
        if (!v.isObject()) {
            error = QStringLiteral("Evidence entry in '%1' is not an object.").arg(path);
            return false;
        }
        const QJsonObject o = v.toObject();
        DossierEvidenceRef e;
        e.id = o.value(QStringLiteral("id")).toString().left(120);
        e.kind = o.value(QStringLiteral("kind")).toString().left(64);
        e.description = o.value(QStringLiteral("description")).toString().left(1500);
        e.firmwareSha = o.value(QStringLiteral("firmwareSha")).toString().left(64).toLower();
        e.artifactSha = o.value(QStringLiteral("artifactSha")).toString().left(64).toLower();
        e.artifactPath = o.value(QStringLiteral("artifactPath")).toString().left(1000);
        e.classification = o.value(QStringLiteral("classification")).toString().left(64);
        e.source = o.value(QStringLiteral("source")).toString().left(500);
        e.limitation = o.value(QStringLiteral("limitation")).toString().left(1000);
        out.append(e);
    }
    return true;
}

bool parseComparisonsJson(const QString &path, QVector<DossierComparison> &out, QString &error)
{
    const QJsonArray arr = loadJsonArrayFile(path, QStringLiteral("comparisons"), error);
    if (!error.isEmpty())
        return false;
    for (const QJsonValue &v : arr) {
        if (!v.isObject()) {
            error = QStringLiteral("Comparison entry in '%1' is not an object.").arg(path);
            return false;
        }
        const QJsonObject o = v.toObject();
        DossierComparison c;
        c.id = o.value(QStringLiteral("id")).toString().left(120);
        c.kind = o.value(QStringLiteral("kind")).toString().left(64);
        c.title = o.value(QStringLiteral("title")).toString().left(300);
        c.oldFirmwareSha = o.value(QStringLiteral("oldFirmwareSha")).toString().left(64).toLower();
        c.newFirmwareSha = o.value(QStringLiteral("newFirmwareSha")).toString().left(64).toLower();
        c.limitation = o.value(QStringLiteral("limitation")).toString().left(1000);
        if (o.value(QStringLiteral("payload")).isObject())
            c.payload = o.value(QStringLiteral("payload")).toObject();
        else
            c.payload = o;
        if (c.kind.isEmpty()) {
            error = QStringLiteral("Comparison entry in '%1' is missing kind.").arg(path);
            return false;
        }
        out.append(c);
    }
    return true;
}

bool emitJsonResult(const ParsedCli &cli, const QJsonObject &object, const QByteArray &preRendered = {})
{
    const QByteArray bytes = preRendered.isEmpty() ? QJsonDocument(withTool(object)).toJson(QJsonDocument::Indented) : preRendered;
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, bytes, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return false;
        }
        if (cli.json) {
            QJsonObject summary = object;
            summary.insert(QStringLiteral("tool"), toolObj());
            summary.insert(QStringLiteral("output"), QFileInfo(path).absoluteFilePath());
            if (summary.contains(QStringLiteral("schema")))
                summary.insert(QStringLiteral("resultSchema"), summary.value(QStringLiteral("schema")));
            summary.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.output.v1"));
            outLine(prettyJson(summary));
        } else {
            outLine(QStringLiteral("Wrote result (%1 bytes) to %2").arg(bytes.size()).arg(QFileInfo(path).absoluteFilePath()));
        }
        return true;
    }
    if (cli.json)
        outLine(prettyJson(withTool(object)));
    return true;
}

int emitFormattedReport(const ParsedCli &cli, const QJsonObject &object, const QByteArray &markdown, const QString &format,
                        const QString &label)
{
    const bool useMarkdown = format == QStringLiteral("markdown") || format == QStringLiteral("md");
    if (format != QStringLiteral("json") && !useMarkdown) {
        errorOut(QStringLiteral("Unsupported %1 format '%2' (use json or markdown).").arg(label, format.left(30)), cli.json);
        return kUsage;
    }
    const QByteArray document = useMarkdown ? markdown : QJsonDocument(withTool(object)).toJson(QJsonDocument::Indented);
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, document, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (cli.json) {
            outLine(prettyJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.output.v1")},
                                           {QStringLiteral("tool"), toolObj()},
                                           {QStringLiteral("ok"), true},
                                           {QStringLiteral("format"), useMarkdown ? QStringLiteral("markdown") : QStringLiteral("json")},
                                           {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()},
                                           {QStringLiteral("bytes"), static_cast<int>(document.size())}}));
        } else {
            outLine(QStringLiteral("Wrote %1 report (%2 bytes) to %3").arg(label).arg(document.size()).arg(QFileInfo(path).absoluteFilePath()));
        }
        return kOk;
    }
    if (useMarkdown) {
        outLine(QString::fromUtf8(document));
        return kOk;
    }
    if (cli.json) {
        outLine(QString::fromUtf8(document));
        return kOk;
    }
    return kOk; // caller prints human summary when JSON text was not requested
}

int runBinaryFeatures(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("binary-features requires one executable path."), cli.json);
        return kUsage;
    }
    QByteArray bytes;
    QString err;
    if (!readSmallFile(cli.positional[0], 128 * 1024 * 1024, bytes, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const BinaryFeatureRecord feature = extractBinaryFeaturesFromPayload(bytes, cliCancellationToken());
    if (!feature.ok) {
        errorOut(feature.error.isEmpty() ? QStringLiteral("Binary feature extraction failed.") : feature.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = binaryFeaturesToJson(feature);
    if (cli.json || cli.has(QStringLiteral("output")))
        return emitJsonResult(cli, root) ? kOk : kExport;
    outLine(QStringLiteral("Binary features: artifact %1, format %2, architecture %3 (%4-bit %5), %6 bytes, %7 section(s), %8 imported symbol(s), %9 exported symbol(s), %10 library reference(s).")
                .arg(feature.artifactSha.left(16), feature.formatKey, feature.architecture)
                .arg(feature.bits)
                .arg(feature.endianness)
                .arg(feature.size)
                .arg(feature.sections.size())
                .arg(feature.importedSymbols.size())
                .arg(feature.exportedSymbols.size())
                .arg(feature.dependencyLibraries.size()));
    outLine(QStringLiteral("Schema %1; algorithm %2; normalized content %3").arg(feature.schemaVersion, feature.extractionAlgorithm, feature.normalizedContentSha256.left(16)));
    outLine(QStringLiteral("Normalized structural features are deterministic static evidence, not cryptographic identities of source code or behavior."));
    return kOk;
}

int runBinarySimilar(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("binary-similar requires two executable paths."), cli.json);
        return kUsage;
    }
    QByteArray oldBytes, newBytes;
    QString err;
    if (!readSmallFile(cli.positional[0], 128 * 1024 * 1024, oldBytes, err) || !readSmallFile(cli.positional[1], 128 * 1024 * 1024, newBytes, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const BinarySimilarityResult result = compareBinaryPayloads(oldBytes, newBytes, {}, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Binary similarity comparison failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = binarySimilarityResultToJson(result);
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        const int rc = emitFormattedReport(cli, root, renderBinarySimilarityMarkdown(result), format, QStringLiteral("binary similarity"));
        if (rc != kOk)
            return rc;
        if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md"))
            return kOk;
    }
    outLine(QStringLiteral("Binary similarity [%1]: %2; weighted Jaccard %3, feature coverage %4, threshold %5.")
                .arg(result.relation, result.relationLabel, QString::number(result.score, 'f', 4), QString::number(result.featureCoverage, 'f', 2), QString::number(result.thresholdUsed, 'f', 2)));
    outLine(result.explanation);
    for (const BinarySimilarityDimension &d : result.dimensions) {
        if (d.compared)
            outLine(QStringLiteral("  dimension %1: score %2 (%3 shared/%4 old/%5 new; weight %6)").arg(d.key, QString::number(d.score, 'f', 4)).arg(d.shared).arg(d.oldCount).arg(d.newCount).arg(QString::number(d.weight, 'f', 2)));
        else
            outLine(QStringLiteral("  dimension %1: not compared (%2)").arg(d.key, d.explanation));
    }
    outLine(result.limitation);
    return kOk;
}

int runBinarySearch(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("binary-search requires <corpusDir> --target SHA-256."), cli.json);
        return kUsage;
    }
    const QString target = cli.last(QStringLiteral("target")).trimmed().toLower();
    if (target.size() != 64) {
        errorOut(QStringLiteral("binary-search requires --target SHA-256."), cli.json);
        return kUsage;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    const QVector<CorpusBinaryFeatureRecord> stored = corpus.allBinaryFeatures(50000, &err);
    if (!err.isEmpty()) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    QVector<BinaryFeatureRecord> features;
    int invalid = 0;
    for (const CorpusBinaryFeatureRecord &rec : stored) {
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(rec.featureJson.toUtf8(), &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            ++invalid;
            continue;
        }
        BinaryFeatureRecord f = binaryFeaturesFromJson(doc.object());
        if (f.ok)
            features.append(f);
        else
            ++invalid;
    }
    BinaryCandidateOptions opts;
    if (!intOption(cli, QStringLiteral("max-candidates"), 1, 5000, opts.maxCandidates, err) ||
        !intOption(cli, QStringLiteral("max-comparisons"), 1, 10000, opts.maxComparisons, err) ||
        !intOption(cli, QStringLiteral("limit"), 1, 2000, opts.maxResults, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    if (cli.has(QStringLiteral("min-size-ratio"))) {
        bool ok = false;
        const double ratio = cli.last(QStringLiteral("min-size-ratio")).toDouble(&ok);
        if (!ok || ratio < 0.0 || ratio > 1.0) {
            errorOut(QStringLiteral("--min-size-ratio must be a number between 0 and 1."), cli.json);
            return kUsage;
        }
        opts.minSizeRatio = ratio;
    }
    opts.includeCrossArchitectureMetadata = cli.flag(QStringLiteral("include-cross-architecture"));
    // Candidate search defaults to including same-firmware matches; --cross-firmware-only is not needed.
    const BinaryFeatureIndex index(features);
    const BinaryCandidateSearchResult result = index.search(target, opts, cli.last(QStringLiteral("firmware")).trimmed().toLower(),
                                                            cli.last(QStringLiteral("path")), cliCancellationToken());
    QJsonObject root = binaryCandidateSearchToJson(result);
    if (invalid > 0)
        root.insert(QStringLiteral("invalidFeatureRecordsSkipped"), invalid);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Binary candidate search failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        const int rc = emitFormattedReport(cli, root, renderBinaryCandidateSearchMarkdown(result), format, QStringLiteral("binary candidate search"));
        if (rc != kOk)
            return rc;
        if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md"))
            return kOk;
    }
    outLine(result.explanation);
    for (const BinarySimilarityResult &r : result.results.mid(0, 60))
        outLine(QStringLiteral("[%1] %2 score=%3 coverage=%4 candidate=%5 (%6 bytes) firmware=%7 path=%8")
                    .arg(r.relation, r.relationLabel, QString::number(r.score, 'f', 4), QString::number(r.featureCoverage, 'f', 2), r.newArtifactSha256.left(16))
                    .arg(r.newSize)
                    .arg(r.newFirmwareSha.left(12), r.newPath.left(80)));
    if (result.truncated) {
        for (const QString &reason : result.truncationReasons)
            outLine(QStringLiteral("[truncated] %1").arg(reason));
    }
    outLine(result.limitation);
    return kOk;
}

int runBinaryExact(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("binary-exact requires <corpusDir> <artifactSha256>."), cli.json);
        return kUsage;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    const BinaryExactMatchResult result = findExactBinaryMatches(corpus, cli.positional[1], cli.last(QStringLiteral("firmware")).trimmed().toLower(),
                                                                 cli.last(QStringLiteral("path")), cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Exact binary matching failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = binaryExactMatchToJson(result);
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        const int rc = emitFormattedReport(cli, root, renderBinaryExactMatchMarkdown(result), format, QStringLiteral("exact binary match"));
        if (rc != kOk)
            return rc;
        if (cli.has(QStringLiteral("output")) || cli.json || format == QStringLiteral("markdown") || format == QStringLiteral("md"))
            return kOk;
    }
    outLine(QStringLiteral("Exact binary match research for artifact %1: %2 group(s).").arg(result.targetArtifactSha256.left(16)).arg(result.groups.size()));
    for (const BinaryExactMatchGroup &g : result.groups) {
        outLine(QStringLiteral("  [%1] %2 occurrence(s): %3").arg(g.identityClass).arg(g.occurrences.size()).arg(g.explanation));
        for (const BinaryExactMatchOccurrence &o : g.occurrences.mid(0, 20))
            outLine(QStringLiteral("    firmware=%1 artifact=%2 path=%3 provenance=%4").arg(o.firmwareSha.left(12), o.artifactSha256.left(16), o.path.left(100), o.provenance.left(120)));
    }
    outLine(result.limitation);
    return kOk;
}

int runBinaryDeps(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("binary-deps requires <corpusDir> <firmwareSha256>."), cli.json);
        return kUsage;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    DependencyResearchOptions opts;
    if (!intOption(cli, QStringLiteral("limit"), 1, 100000, opts.maxEdges, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    if (!cli.last(QStringLiteral("impact")).isEmpty()) {
        const DependencyResearchResult base = analyzeCorpusDependencies(corpus, cli.positional[1], opts, cliCancellationToken());
        if (!base.ok) {
            errorOut(base.error.isEmpty() ? QStringLiteral("Dependency research failed.") : base.error, cli.json);
            return kAnalysis;
        }
        int depth = 3;
        if (!intOption(cli, QStringLiteral("depth"), 1, 12, depth, err)) {
            errorOut(err, cli.json);
            return kUsage;
        }
        const DependencyImpactProjection impact = projectDependencyImpact(base, cli.last(QStringLiteral("impact")), depth, 200);
        if (!impact.ok) {
            errorOut(impact.error, cli.json);
            return kAnalysis;
        }
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.binary-dependency-impact.v1"));
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("firmwareSha"), base.firmwareSha);
        root.insert(QStringLiteral("graph"), dependencyResearchToJson(base));
        root.insert(QStringLiteral("impact"), dependencyImpactToJson(impact));
        const QString impactFormat = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
        if (cli.has(QStringLiteral("output")) || cli.json || impactFormat == QStringLiteral("markdown") || impactFormat == QStringLiteral("md")) {
            const int rc = emitFormattedReport(cli, root, renderDependencyImpactMarkdown(impact), impactFormat, QStringLiteral("dependency impact"));
            if (rc != kOk)
                return rc;
            if (cli.has(QStringLiteral("output")) || cli.json || impactFormat == QStringLiteral("markdown") || impactFormat == QStringLiteral("md"))
                return kOk;
        }
        outLine(impact.explanation);
        for (const QString &id : impact.affectedNodeIds.mid(0, 80))
            outLine(QStringLiteral("  affected declared dependent: %1").arg(id));
        outLine(impact.limitation);
        return kOk;
    }
    const DependencyResearchResult result = analyzeCorpusDependencies(corpus, cli.positional[1], opts, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Dependency research failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = dependencyResearchToJson(result);
    const QString depFormat = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    if (cli.has(QStringLiteral("output")) || cli.json || depFormat == QStringLiteral("markdown") || depFormat == QStringLiteral("md")) {
        const int rc = emitFormattedReport(cli, root, renderDependencyResearchMarkdown(result), depFormat, QStringLiteral("dependency research"));
        if (rc != kOk)
            return rc;
        if (cli.has(QStringLiteral("output")) || cli.json || depFormat == QStringLiteral("markdown") || depFormat == QStringLiteral("md"))
            return kOk;
    }
    outLine(result.summary);
    for (const DependencyDeclarationEdge &e : result.edges.mid(0, 80))
        outLine(QStringLiteral("[%1] %2 -> %3 (%4)%5").arg(e.stateKey, e.fromNodeId.left(60), e.targetName.left(100), e.declarationKind, e.toNodeId.isEmpty() ? QString() : QStringLiteral(" => ") + e.toNodeId.left(60)));
    outLine(result.limitation);
    return kOk;
}

int runAdvisoryMatch(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("advisory-match requires <corpusDir> --advisory-db FILE."), cli.json);
        return kUsage;
    }
    const QString advisoryPath = cli.last(QStringLiteral("advisory-db"));
    if (advisoryPath.isEmpty()) {
        errorOut(QStringLiteral("advisory-match requires --advisory-db FILE."), cli.json);
        return kUsage;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(cli.positional[0], &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    const AdvisoryDataset dataset = loadOfflineAdvisoryDataset(advisoryPath, {}, cliCancellationToken());
    if (!dataset.ok) {
        errorOut(dataset.error.isEmpty() ? QStringLiteral("Advisory dataset load failed.") : dataset.error, cli.json);
        return kInput;
    }
    AdvisoryResearchOptions opts;
    opts.firmwareSha = cli.last(QStringLiteral("firmware")).trimmed().toLower();
    if (!intOption(cli, QStringLiteral("limit"), 1, 10000, opts.maxObservations, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const AdvisoryResearchResult result = matchAdvisoriesAgainstCorpus(corpus, dataset, opts, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Advisory matching failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = advisoryResearchToJson(result);
    if (cli.json || cli.has(QStringLiteral("output")))
        return emitJsonResult(cli, root) ? kOk : kExport;
    outLine(result.summary);
    for (const AdvisoryObservation &m : result.matches.mid(0, 60))
        outLine(QStringLiteral("  [%1] advisory=%2 component=%3 version=%4 firmware=%5 basis=%6").arg(m.matchState, m.advisoryId.left(40), m.componentName.left(80), m.observedVersion.left(40), m.firmwareSha.left(12), m.matchBasis));
    for (const QString &w : dataset.warnings.mid(0, 8))
        outLine(QStringLiteral("[warning] %1").arg(w));
    outLine(result.limitation);
    return kOk;
}

int runSbomCompare(const ParsedCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(QStringLiteral("sbom-compare requires <oldSbom.json> <newSbom.json>."), cli.json);
        return kUsage;
    }
    QByteArray oldBytes, newBytes;
    QString err;
    if (!readSmallFile(cli.positional[0], 32 * 1024 * 1024, oldBytes, err) || !readSmallFile(cli.positional[1], 32 * 1024 * 1024, newBytes, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const SbomDocumentCompareResult result = compareSbomDocuments(oldBytes, newBytes, {}, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("SBOM document comparison failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    QByteArray document;
    if (format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        document = renderSbomDocumentCompareMarkdown(result);
    } else if (format == QStringLiteral("json")) {
        document = QJsonDocument(withTool(sbomDocumentCompareToJson(result))).toJson(QJsonDocument::Indented);
    } else {
        errorOut(QStringLiteral("Unsupported sbom-compare format '%1' (use json or markdown).").arg(format.left(30)), cli.json);
        return kUsage;
    }
    if (cli.has(QStringLiteral("output"))) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, document, cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
        if (!cli.json)
            outLine(QStringLiteral("Wrote SBOM comparison (%1 bytes) to %2").arg(document.size()).arg(QFileInfo(path).absoluteFilePath()));
        else
            outLine(prettyJson(withTool(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.sbom-compare-summary.v1")},
                                                    {QStringLiteral("ok"), true},
                                                    {QStringLiteral("format"), format},
                                                    {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()},
                                                    {QStringLiteral("summary"), result.summary}})));
        return kOk;
    }
    if (format == QStringLiteral("markdown") || !cli.json) {
        outLine(QString::fromUtf8(document));
    } else {
        outLine(prettyJson(withTool(sbomDocumentCompareToJson(result))));
    }
    return kOk;
}

int runSupplyChainEval(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("supply-chain-eval requires <dataset-manifest.json>."), cli.json);
        return kUsage;
    }
    SupplyChainEvalOptions opts;
    QString err;
    if (!intOption(cli, QStringLiteral("limit"), 1, 256, opts.maxCases, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const SupplyChainEvaluationResult result = evaluateSupplyChainDataset(cli.positional[0], cli.last(QStringLiteral("fixture-dir")), opts, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Supply-chain evaluation failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = supplyChainEvaluationToJson(result);
    if (cli.json || cli.has(QStringLiteral("output")))
        return emitJsonResult(cli, root) ? kOk : kExport;
    outLine(QStringLiteral("Supply-chain evaluation '%1': component precision=%2 recall=%3 F1=%4 (TP %5/FP %6/FN %7; %8 cases); dependency precision=%9 recall=%10 F1=%11 (TP %12/FP %13/FN %14; %15 cases); ambiguity detected %16/%17.")
                .arg(result.datasetName.left(80))
                .arg(QString::number(result.componentPrecision, 'f', 4), QString::number(result.componentRecall, 'f', 4), QString::number(result.componentF1, 'f', 4))
                .arg(result.componentTruePositive)
                .arg(result.componentFalsePositive)
                .arg(result.componentFalseNegative)
                .arg(result.componentCaseCount)
                .arg(QString::number(result.dependencyPrecision, 'f', 4), QString::number(result.dependencyRecall, 'f', 4), QString::number(result.dependencyF1, 'f', 4))
                .arg(result.dependencyTruePositive)
                .arg(result.dependencyFalsePositive)
                .arg(result.dependencyFalseNegative)
                .arg(result.dependencyCaseCount)
                .arg(result.ambiguityDetected)
                .arg(result.ambiguityCaseCount));
    for (const ComponentEvalCaseResult &c : result.componentResults)
        outLine(QStringLiteral("  component %1: %2 expected=%3 TP=%4 FP=%5 FN=%6").arg(c.id.left(50), c.exactCaseMatch ? QStringLiteral("exact") : QStringLiteral("delta")).arg(c.expectedPositives).arg(c.truePositive).arg(c.falsePositive).arg(c.falseNegative));
    for (const DependencyEvalCaseResult &d : result.dependencyResults)
        outLine(QStringLiteral("  dependency %1: expected=%2 TP=%3 FP=%4 FN=%5 ambiguous=%6").arg(d.id.left(50)).arg(d.expectedCount).arg(d.truePositive).arg(d.falsePositive).arg(d.falseNegative).arg(d.ambiguousEdgeCount));
    for (const AmbiguityEvalCaseResult &a : result.ambiguityResults)
        outLine(QStringLiteral("  ambiguity %1 (%2): %3 [%4/%5] %6").arg(a.id.left(50), a.kind).arg(a.detected ? QStringLiteral("detected") : QStringLiteral("missed")).arg(a.detectedCandidates).arg(a.expectedCandidates).arg(a.detail.left(180)));
    for (const QString &w : result.warnings.mid(0, 20))
        outLine(QStringLiteral("[warning] %1").arg(w));
    outLine(result.limitation);
    return kOk;
}

int runBinaryEval(const ParsedCli &cli)
{
    if (cli.positional.size() != 1) {
        errorOut(QStringLiteral("binary-eval requires <dataset-manifest.json>."), cli.json);
        return kUsage;
    }
    int maxEntries = 128;
    int maxPairs = 4096;
    QString err;
    if (!intOption(cli, QStringLiteral("limit"), 1, 512, maxEntries, err) ||
        !intOption(cli, QStringLiteral("max-pairs"), 1, 20000, maxPairs, err)) {
        errorOut(err, cli.json);
        return kUsage;
    }
    const BinaryEvaluationResult result = evaluateBinaryDataset(cli.positional[0], cli.last(QStringLiteral("fixture-dir")), maxEntries, maxPairs, cliCancellationToken());
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Binary evaluation failed.") : result.error, cli.json);
        return kAnalysis;
    }
    const QJsonObject root = binaryEvaluationToJson(result);
    if (cli.json || cli.has(QStringLiteral("output")))
        return emitJsonResult(cli, root) ? kOk : kExport;
    outLine(QStringLiteral("Binary evaluation dataset '%1' (%2 entries, %3 pairs): precision=%4 recall=%5 F1=%6 accuracy=%7; exact full precision=%8 recall=%9; candidate retrieval recall=%10/%11 (%12); function correspondence precision=%13 recall=%14 F1=%15.")
                .arg(result.datasetName.left(80))
                .arg(result.entryCount)
                .arg(result.pairCount)
                .arg(QString::number(result.precision, 'f', 4), QString::number(result.recall, 'f', 4), QString::number(result.f1, 'f', 4), QString::number(result.accuracy, 'f', 4))
                .arg(QString::number(result.exactPrecision, 'f', 4), QString::number(result.exactRecall, 'f', 4))
                .arg(result.candidateHits)
                .arg(result.candidateQueries)
                .arg(QString::number(result.candidateRetrievalRecall, 'f', 4))
                .arg(QString::number(result.functionMetrics.precision, 'f', 4), QString::number(result.functionMetrics.recall, 'f', 4), QString::number(result.functionMetrics.f1, 'f', 4)));
    for (const BinaryEvalPairResult &p : result.pairs)
        outLine(QStringLiteral("  %1 -> %2 [%3/%4] => %5 (score %6)").arg(p.oldId.left(40), p.newId.left(40), p.groundTruth, p.transformation.left(40), p.relation, QString::number(p.score, 'f', 3)));
    for (const QString &w : result.warnings.mid(0, 20))
        outLine(QStringLiteral("[warning] %1").arg(w));
    outLine(result.limitation);
    return kOk;
}

int runDossier(const ParsedCli &cli)
{
    const QString sub = cli.positional.isEmpty() ? QString() : cli.positional[0].toLower();
    if (sub == QStringLiteral("inspect")) {
        if (cli.positional.size() != 2) {
            errorOut(QStringLiteral("dossier inspect requires a dossier file path."), cli.json);
            return kUsage;
        }
        const DossierInspection inspection = readResearchDossierFile(cli.positional[1]);
        if (cli.json) {
            outLine(prettyJson(dossierInspectionToJson(inspection)));
        } else {
            if (!inspection.ok) {
                errorOut(inspection.error, false);
            } else {
                outLine(QStringLiteral("Research dossier: %1").arg(inspection.title));
                outLine(QStringLiteral("Schema: %1 in %2; exported %3").arg(inspection.dossierSchema, inspection.bundleSchema, inspection.exportedAt));
                outLine(QStringLiteral("Scope: %1").arg(inspection.scope.left(240)));
                outLine(QStringLiteral("Firmware=%1 evidence=%2 findings=%3 comparisons=%4 notes=%5 limitations=%6 unresolvedQuestions=%7 contradictions=%8")
                            .arg(inspection.firmwareCount)
                            .arg(inspection.evidenceCount)
                            .arg(inspection.findingCount)
                            .arg(inspection.comparisonCount)
                            .arg(inspection.noteCount)
                            .arg(inspection.limitationCount)
                            .arg(inspection.unresolvedQuestionCount)
                            .arg(inspection.contradictionCount));
                if (!inspection.classifications.isEmpty())
                    outLine(QStringLiteral("Finding classifications: %1").arg(inspection.classifications.join(QStringLiteral(", "))));
                for (const QString &w : inspection.warnings.mid(0, 20))
                    outLine(QStringLiteral("[warning] %1").arg(w));
                outLine(inspection.safetyNote);
            }
        }
        return inspection.ok ? kOk : kAnalysis;
    }
    if (sub != QStringLiteral("export")) {
        errorOut(QStringLiteral("dossier requires subcommand export or inspect."), cli.json);
        return kUsage;
    }
    const QString corpusDir = cli.last(QStringLiteral("corpus")).isEmpty()
                                  ? (cli.positional.size() > 1 ? cli.positional[1] : QString())
                                  : cli.last(QStringLiteral("corpus"));
    QStringList firmwareShas;
    for (const QString &v : cli.all(QStringLiteral("firmware"))) {
        for (const QString &part : v.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
            const QString sha = part.trimmed().toLower();
            if (!firmwareShas.contains(sha))
                firmwareShas.append(sha);
        }
    }
    if (corpusDir.isEmpty() || firmwareShas.isEmpty() || !cli.has(QStringLiteral("output"))) {
        errorOut(QStringLiteral("dossier export requires --corpus DIR, at least one --firmware SHA256 and --output FILE."), cli.json);
        return kUsage;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(corpusDir, &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    ResearchDossierInput input;
    input.title = cli.last(QStringLiteral("title"));
    input.scope = cli.last(QStringLiteral("scope"));
    input.methodology = cli.last(QStringLiteral("methodology"));
    input.containsUserNotes = !cli.flag(QStringLiteral("no-notes"));
    QJsonArray fingerprintMaterial;
    QStringList autoToolVersions;
    for (const QString &sha : firmwareShas) {
        const auto f = idx.firmware(sha, &err);
        if (!f) {
            errorOut(QStringLiteral("Selected firmware SHA-256 is not registered in corpus: %1").arg(sha.left(16)), cli.json);
            return kAnalysis;
        }
        DossierFirmwareRef ref;
        ref.sha256 = f->sha256;
        ref.label = f->label;
        ref.manufacturer = f->manufacturer;
        ref.deviceFamily = f->deviceFamily;
        ref.deviceModel = f->deviceModel;
        ref.versionLabel = f->versionLabel;
        ref.architecture = f->architecture;
        ref.formatKey = f->formatKey;
        ref.operatingSystem = f->operatingSystem;
        ref.provenance = f->provenance;
        ref.size = f->size;
        ref.parserVersion = f->parserVersion;
        ref.limitations = f->limitations;
        ref.externalTools = f->externalTools;
        input.firmwares.append(ref);
        fingerprintMaterial.append(f->sha256 + QLatin1Char('|') + f->label + QLatin1Char('|') + f->versionLabel);
        DossierEvidenceRef ev;
        ev.id = QStringLiteral("firmware:") + f->sha256.left(16);
        ev.kind = QStringLiteral("firmware_image");
        ev.description = QStringLiteral("Indexed firmware '%1' (%2, %3 %4 %5 %6), format %7, %8 bytes, provenance: %9")
                             .arg(f->label.left(160), f->sha256, f->manufacturer.left(60), f->deviceFamily.left(60), f->deviceModel.left(60), f->versionLabel.left(60), f->formatKey.left(60))
                             .arg(f->size)
                             .arg(f->provenance.left(200));
        ev.firmwareSha = f->sha256;
        ev.classification = QStringLiteral("confirmed_observation");
        ev.source = QStringLiteral("FirmwareScope corpus firmware record (metadata only)");
        ev.limitation = QStringLiteral("Firmware hash and metadata only; original firmware bytes are not embedded in the dossier.");
        input.evidence.append(ev);
        for (auto it = f->externalTools.constBegin(); it != f->externalTools.constEnd(); ++it)
            autoToolVersions.append(QStringLiteral("%1: %2").arg(it.key().left(64), it.value().toString().left(160)));
        if (input.title.isEmpty())
            input.title = QStringLiteral("Research dossier: %1").arg(f->label.left(120));
        if (input.scope.isEmpty())
            input.scope = QStringLiteral("Static offline analysis of indexed firmware metadata and comparisons selected for this dossier.");
    }
    input.corpusFingerprint = QString::fromLatin1(QCryptographicHash::hash(QJsonDocument(fingerprintMaterial).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    input.toolVersions = autoToolVersions;
    input.toolVersions.removeDuplicates();
    input.notes = [&]() {
        QVector<DossierNote> notes;
        int n = 0;
        for (const QString &text : cli.all(QStringLiteral("note"))) {
            DossierNote note;
            note.id = QStringLiteral("note-%1").arg(++n);
            note.text = text;
            notes.append(note);
        }
        for (const QString &path : cli.all(QStringLiteral("notes-file"))) {
            QByteArray bytes;
            if (!readSmallFile(path, 2 * 1024 * 1024, bytes, err))
                return notes; // reported once below after the lambda returns
            QJsonParseError pe;
            const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
            if (pe.error == QJsonParseError::NoError) {
                QJsonArray arr;
                if (doc.isArray())
                    arr = doc.array();
                else if (doc.isObject() && doc.object().value(QStringLiteral("notes")).isArray())
                    arr = doc.object().value(QStringLiteral("notes")).toArray();
                for (int ai = 0; ai < arr.size() && ai < 1000; ++ai) {
                    const QJsonValue v = arr.at(ai);
                    DossierNote note;
                    note.id = QStringLiteral("note-file-%1").arg(++n);
                    if (v.isString())
                        note.text = v.toString();
                    else if (v.isObject()) {
                        note.id = v.toObject().value(QStringLiteral("id")).toString(QStringLiteral("note-file-%1").arg(n));
                        note.text = v.toObject().value(QStringLiteral("text")).toString();
                        note.authorLabel = v.toObject().value(QStringLiteral("authorLabel")).toString();
                        note.createdAt = v.toObject().value(QStringLiteral("createdAt")).toString();
                    }
                    notes.append(note);
                }
            } else {
                notes.append(DossierNote{QStringLiteral("note-file-%1").arg(++n), QString::fromUtf8(bytes).left(8000), {}, {}});
            }
        }
        return notes;
    }();
    if (!err.isEmpty()) {
        errorOut(err, cli.json);
        return kInput;
    }
    for (const QString &path : cli.all(QStringLiteral("evidence-file"))) {
        if (!parseEvidenceJson(path, input.evidence, err)) {
            errorOut(err, cli.json);
            return kInput;
        }
    }
    for (const QString &path : cli.all(QStringLiteral("findings-file"))) {
        if (!parseFindingsJson(path, input.findings, err)) {
            errorOut(err, cli.json);
            return kInput;
        }
    }
    for (const QString &sha : cli.all(QStringLiteral("artifact-sha"))) {
        const QString clean = sha.trimmed().toLower();
        const QVector<CorpusArtifactRecord> occ = idx.occurrencesForHash(clean, &err);
        if (!err.isEmpty() || occ.isEmpty()) {
            errorOut(QStringLiteral("Artifact SHA-256 is invalid or not indexed in corpus: %1").arg(clean.left(80)), cli.json);
            return kAnalysis;
        }
        int i = 0;
        for (const CorpusArtifactRecord &a : occ.mid(0, 32)) {
            DossierEvidenceRef ev;
            ev.id = QStringLiteral("artifact:%1:%2").arg(clean.left(16)).arg(++i);
            ev.kind = QStringLiteral("artifact");
            ev.description = QStringLiteral("Indexed %1 artifact '%2' at path '%3' in firmware %4 (size %5 bytes).")
                                 .arg(a.kind.left(40), a.name.left(100), a.path.left(240), a.firmwareSha.left(16))
                                 .arg(a.size);
            ev.firmwareSha = a.firmwareSha;
            ev.artifactSha = a.sha256;
            ev.artifactPath = a.path;
            ev.classification = QStringLiteral("confirmed_observation");
            ev.source = QStringLiteral("FirmwareScope content-addressed artifact index (metadata only)");
            ev.limitation = QStringLiteral("Artifact content hash and occurrence metadata only; no artifact bytes are embedded.");
            input.evidence.append(ev);
        }
    }
    for (const QString &q : cli.all(QStringLiteral("unresolved-question")))
        input.unresolvedQuestions.append(q);
    for (const QString &l : cli.all(QStringLiteral("limitation")))
        input.knownLimitations.append(l);
    for (const QString &path : cli.all(QStringLiteral("comparison-file"))) {
        if (!parseComparisonsJson(path, input.comparisons, err)) {
            errorOut(err, cli.json);
            return kInput;
        }
    }
    const CancellationToken token = cliCancellationToken();
    ComponentLineageResult lineageResult;
    bool haveLineage = false;
    if (cli.flag(QStringLiteral("include-lineage"))) {
        lineageResult = analyzeComponentLineage(idx, LineageOptions{}, token);
        if (!lineageResult.ok) {
            errorOut(lineageResult.error, cli.json);
            return kAnalysis;
        }
        haveLineage = true;
        DossierComparison c;
        c.id = QStringLiteral("auto-component-lineage");
        c.kind = QStringLiteral("component_lineage");
        c.title = QStringLiteral("Component lineage and observed firmware revision timeline");
        c.limitation = lineageResult.limitation;
        c.payload = componentLineageToJson(lineageResult);
        input.comparisons.append(c);
    }
    if (cli.flag(QStringLiteral("include-similarity"))) {
        ExecutableSimilarityOptions sopts;
        QString serr;
        const QVector<ExecutableSimilarityResult> sim = findSimilarExecutablePairs(idx, sopts, &serr, token);
        if (!serr.isEmpty()) {
            errorOut(serr, cli.json);
            return kAnalysis;
        }
        DossierComparison c;
        c.id = QStringLiteral("auto-executable-similarity");
        c.kind = QStringLiteral("executable_similarity");
        c.title = QStringLiteral("Bounded cross-firmware executable similarity candidates");
        c.limitation = QStringLiteral("Similarity levels are explainable static evidence classes; identical content or shared symbols do not prove behavioral equivalence or source identity.");
        c.payload = executableSimilarityReportToJson(sim, QStringLiteral("firmwarescope.executable-similarity.v1"));
        input.comparisons.append(c);
    }
    if (cli.flag(QStringLiteral("include-sbom-diff"))) {
        QString oldSha = cli.last(QStringLiteral("old")).trimmed().toLower();
        QString newSha = cli.last(QStringLiteral("new")).trimmed().toLower();
        if (oldSha.isEmpty() || newSha.isEmpty()) {
            if (firmwareShas.size() >= 2) {
                oldSha = firmwareShas[0];
                newSha = firmwareShas[1];
            }
        }
        if (oldSha.isEmpty() || newSha.isEmpty()) {
            errorOut(QStringLiteral("dossier --include-sbom-diff requires --old and --new firmware SHA-256 (or two selected firmwares)."), cli.json);
            return kUsage;
        }
        const SbomEvolutionResult sbom = compareCorpusSbomEvolution(idx, oldSha, newSha, SbomEvolutionOptions{}, token, &err);
        if (!sbom.ok) {
            errorOut(sbom.error.isEmpty() ? err : sbom.error, cli.json);
            return kAnalysis;
        }
        DossierComparison c;
        c.id = QStringLiteral("auto-sbom-evolution");
        c.kind = QStringLiteral("sbom_evolution");
        c.title = QStringLiteral("SBOM component/package metadata evolution");
        c.oldFirmwareSha = oldSha;
        c.newFirmwareSha = newSha;
        c.limitation = sbom.limitation;
        c.payload = sbomEvolutionToJson(sbom);
        input.comparisons.append(c);
    }
    SourceProvenanceResult provenanceResult;
    bool haveProvenance = false;
    if (cli.has(QStringLiteral("references"))) {
        const SourceReferenceDatabase refs = loadSourceReferencesFile(cli.last(QStringLiteral("references")), &err);
        if (!refs.ok) {
            errorOut(refs.error.isEmpty() ? err : refs.error, cli.json);
            return kInput;
        }
        provenanceResult = matchSourceReferences(idx, refs, SourceMatchOptions{}, token);
        if (!provenanceResult.ok) {
            errorOut(provenanceResult.error, cli.json);
            return kAnalysis;
        }
        haveProvenance = true;
        input.toolVersions.append(QStringLiteral("source references: %1").arg(refs.sourceLabel.isEmpty() ? QFileInfo(cli.last(QStringLiteral("references"))).fileName() : refs.sourceLabel.left(160)));
        DossierComparison c;
        c.id = QStringLiteral("auto-source-provenance");
        c.kind = QStringLiteral("source_provenance");
        c.title = QStringLiteral("Authorized source-reference evidence matching");
        c.limitation = provenanceResult.limitation;
        c.payload = sourceProvenanceResultToJson(provenanceResult);
        input.comparisons.append(c);
    }
    if (cli.flag(QStringLiteral("include-graph"))) {
        ResearchGraphInputs gi;
        gi.corpus = &idx;
        gi.findings = &input.findings;
        gi.evidence = &input.evidence;
        if (haveLineage)
            gi.lineage = &lineageResult;
        if (haveProvenance)
            gi.sourceProvenance = &provenanceResult;
        ResearchGraphResult graph = buildResearchKnowledgeGraph(gi, ResearchGraphOptions{}, token);
        if (!graph.ok) {
            errorOut(graph.error, cli.json);
            return kAnalysis;
        }
        DossierComparison c;
        c.id = QStringLiteral("auto-research-graph");
        c.kind = QStringLiteral("research_graph");
        c.title = QStringLiteral("Bounded corpus knowledge graph snapshot");
        c.limitation = graph.limitation;
        c.payload = researchKnowledgeGraphToJson(graph);
        input.comparisons.append(c);
    }
    const ResearchDossier dossier = buildResearchDossier(input, token);
    if (!dossier.ok) {
        errorOut(dossier.error, cli.json);
        return kAnalysis;
    }
    const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
    QByteArray bytes;
    DossierInspection inspection;
    if (format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
        bytes = renderResearchDossierMarkdown(dossier);
    } else if (format == QStringLiteral("json")) {
        bytes = serializeResearchDossier(dossier);
        inspection = inspectResearchDossier(bytes, &err);
        if (!inspection.ok) {
            errorOut(QStringLiteral("Internal dossier validation failed: %1").arg(err), cli.json);
            return kAnalysis;
        }
    } else {
        errorOut(QStringLiteral("Unsupported dossier format '%1' (use json or markdown).").arg(format.left(30)), cli.json);
        return kUsage;
    }
    const QString outputPath = cli.last(QStringLiteral("output"));
    QString werr;
    if (!writeResearchDossierFile(outputPath, bytes, cli.flag(QStringLiteral("force")), &werr)) {
        errorOut(werr, cli.json);
        return kExport;
    }
    const QString writtenSha = QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
    QJsonObject summaryResult{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dossier.v1")},
        {QStringLiteral("tool"), toolObj()},
        {QStringLiteral("ok"), true},
        {QStringLiteral("action"), QStringLiteral("export")},
        {QStringLiteral("format"), format},
        {QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath()},
        {QStringLiteral("bytes"), static_cast<int>(bytes.size())},
        {QStringLiteral("sha256"), writtenSha},
        {QStringLiteral("firmwareCount"), static_cast<int>(dossier.firmwares.size())},
        {QStringLiteral("evidenceCount"), static_cast<int>(dossier.evidence.size())},
        {QStringLiteral("findingCount"), static_cast<int>(dossier.findings.size())},
        {QStringLiteral("comparisonCount"), static_cast<int>(dossier.comparisons.size())},
        {QStringLiteral("noteCount"), static_cast<int>(dossier.notes.size())},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(dossier.warnings.mid(0, 64))},
        {QStringLiteral("containsFirmwareBytes"), false},
        {QStringLiteral("containsExtractedExecutables"), false},
    };
    if (inspection.ok)
        summaryResult.insert(QStringLiteral("inspection"), dossierInspectionToJson(inspection));
    if (cli.json) {
        outLine(prettyJson(summaryResult));
    } else {
        outLine(QStringLiteral("Wrote research dossier (%1 bytes, SHA-256 %2) to %3").arg(bytes.size()).arg(writtenSha).arg(QFileInfo(outputPath).absoluteFilePath()));
        outLine(QStringLiteral("Firmware=%1 evidence=%2 findings=%3 comparisons=%4 notes=%5; firmware bytes and extracted executables excluded by default.")
                    .arg(dossier.firmwares.size())
                    .arg(dossier.evidence.size())
                    .arg(dossier.findings.size())
                    .arg(dossier.comparisons.size())
                    .arg(dossier.notes.size()));
        for (const QString &w : dossier.warnings.mid(0, 20))
            outLine(QStringLiteral("[warning] %1").arg(w));
    }
    return kOk;
}

} // namespace

int runResearchCli(const QString &command, const QStringList &args)
{
    ParsedCli cli;
    QString parseError;
    if (!parseArgs(args, cli, parseError)) {
        const bool jsonWanted = args.contains(QStringLiteral("--json"));
        errorOut(parseError, jsonWanted);
        return kUsage;
    }
    try {
        if (command == QStringLiteral("corpus"))
            return runCorpus(cli);
        if (command == QStringLiteral("research"))
            return runResearch(cli);
        if (command == QStringLiteral("similar"))
            return runSimilar(cli);
        if (command == QStringLiteral("function-compare"))
            return runFunctionCompare(cli);
        if (command == QStringLiteral("lineage"))
            return runLineage(cli);
        if (command == QStringLiteral("fs-diff"))
            return runFsDiff(cli);
        if (command == QStringLiteral("sbom-diff"))
            return runSbomDiff(cli);
        if (command == QStringLiteral("source-match"))
            return runSourceMatch(cli);
        if (command == QStringLiteral("graph"))
            return runGraph(cli);
        if (command == QStringLiteral("dossier"))
            return runDossier(cli);
        if (command == QStringLiteral("binary-features"))
            return runBinaryFeatures(cli);
        if (command == QStringLiteral("binary-similar"))
            return runBinarySimilar(cli);
        if (command == QStringLiteral("binary-search"))
            return runBinarySearch(cli);
        if (command == QStringLiteral("binary-exact"))
            return runBinaryExact(cli);
        if (command == QStringLiteral("binary-deps"))
            return runBinaryDeps(cli);
        if (command == QStringLiteral("advisory-match"))
            return runAdvisoryMatch(cli);
        if (command == QStringLiteral("sbom-compare"))
            return runSbomCompare(cli);
        if (command == QStringLiteral("binary-eval"))
            return runBinaryEval(cli);
        if (command == QStringLiteral("supply-chain-eval"))
            return runSupplyChainEval(cli);
    } catch (const Cancelled &) {
        errorOut(QStringLiteral("Operation cancelled."), cli.json);
        return 130;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Unexpected failure: %1").arg(QString::fromUtf8(e.what())), cli.json);
        return kAnalysis;
    }
    errorOut(QStringLiteral("Unknown research command '%1'.").arg(command.left(40)), cli.json);
    return kUsage;
}

} // namespace fs
