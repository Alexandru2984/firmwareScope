#include "cli/IntelligenceCli.h"

#include "cli/Cli.h"
#include "core/Version.h"
#include "intelligence/FirmwareIntelligenceService.h"
#include "intelligence/IntelligenceReport.h"
#include "intelligence/SecurityAnalysis.h"
#include "reporting/Reporting.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSet>

#include <algorithm>
#include <iostream>

namespace fs {
namespace {

constexpr int kExitOk = 0;
constexpr int kExitInput = 2;
constexpr int kExitAnalysis = 3;
constexpr int kExitCompare = 4;
constexpr int kExitExport = 5;
constexpr int kExitUsage = 64;
constexpr int kExitCancelled = 130;

struct IntelArgs {
    QStringList positionals;
    QMap<QString, QStringList> values;
    QSet<QString> flags;
    bool json = false;
    bool help = false;

    [[nodiscard]] QString last(const QString &name) const
    {
        const auto it = values.constFind(name);
        if (it == values.constEnd() || it->isEmpty())
            return {};
        return it->last();
    }
    [[nodiscard]] bool has(const QString &name) const { return values.contains(name) || flags.contains(name); }
    [[nodiscard]] QStringList all(const QString &name) const { return values.value(name); }
};

const QStringList &valueOptions()
{
    static const QStringList opts = {
        QStringLiteral("workspace"), QStringLiteral("component-db"), QStringLiteral("advisory-db"),
        QStringLiteral("rules"), QStringLiteral("format"), QStringLiteral("output"), QStringLiteral("sbom"),
        QStringLiteral("sbom-output"), QStringLiteral("severity"), QStringLiteral("confidence"),
        QStringLiteral("category"), QStringLiteral("query"), QStringLiteral("max-nodes"),
        QStringLiteral("max-depth"), QStringLiteral("max-findings"), QStringLiteral("max-input-bytes"),
        QStringLiteral("timeout-ms"), QStringLiteral("max-bytes"), QStringLiteral("sha"),
        QStringLiteral("node"), QStringLiteral("enable-rule"), QStringLiteral("disable-rule")};
    return opts;
}

const QStringList &flagOptions()
{
    static const QStringList opts = {QStringLiteral("json"), QStringLiteral("force"), QStringLiteral("no-entropy"),
                                     QStringLiteral("no-binary"), QStringLiteral("no-heuristics"),
                                     QStringLiteral("help")};
    return opts;
}

QString usageText()
{
    return QStringLiteral(
        "FirmwareScope Firmware Intelligence commands:\n"
        "  intel analyze <image> [--workspace DIR] [--component-db FILE] [--advisory-db FILE] [--rules FILE]\n"
        "        [--format json|html] [--output FILE [--force]] [--sbom spdx|cyclonedx --sbom-output FILE [--force]]\n"
        "        [--max-nodes N] [--max-depth N] [--max-findings N] [--max-input-bytes N] [--timeout-ms N]\n"
        "        [--enable-rule ID]... [--disable-rule ID]... [--no-entropy] [--no-binary] [--no-heuristics] [--json]\n"
        "      Read-only ingestion, recursive inspection, binary/component/security analysis, reports and SBOM.\n"
        "  intel report (<image>|<sha256>|<cache-key>) [--workspace DIR] [--format json|html] [--output FILE [--force]]\n"
        "  intel findings (<image>|<sha256>|<cache-key>) [--workspace DIR] [--severity S] [--confidence C] [--category C]\n"
        "        [--query TEXT] [--json]\n"
        "  intel compare <baseline> <target> [--workspace DIR] [--component-db FILE] [--advisory-db FILE] [--rules FILE]\n"
        "        [--format json|html] [--output FILE [--force]] [--json] [analysis limit options]\n"
        "  intel sbom (<image>|<sha256>|<cache-key>) --format spdx|cyclonedx --output FILE [--force] [--workspace DIR] [--json]\n"
        "  intel preview <image> --node N [--sha SHA256] [--max-bytes N] [--workspace DIR] [--json]\n"
        "  intel list|comparisons [--workspace DIR] [--json]\n"
        "  intel show (<sha256>|<cache-key>) [--workspace DIR] [--json]\n"
        "  intel show-comparison <id> [--workspace DIR] [--json]\n"
        "  intel rules [--rules FILE] [--json]\n"
        "      Offline static intelligence only; all workspace state/temp files are project-local disk-backed.\n");
}

void printJson(const QJsonObject &o)
{
    std::cout << QJsonDocument(o).toJson(QJsonDocument::Indented).constData();
    std::cout.flush();
}

void printError(const QString &message, bool json)
{
    if (json) {
        const QJsonObject o{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message}};
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QJsonObject toolObject()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}};
}

bool parseArgs(const QStringList &raw, IntelArgs &out, QString &error)
{
    const QStringList &values = valueOptions();
    const QStringList &flags = flagOptions();
    for (int i = 0; i < raw.size(); ++i) {
        const QString &a = raw.at(i);
        if (!a.startsWith(QLatin1Char('-'))) {
            if (out.positionals.size() >= 8) {
                error = QStringLiteral("Too many positional arguments.");
                return false;
            }
            out.positionals.append(a.left(2048));
            continue;
        }
        if (!a.startsWith(QStringLiteral("--")) || a.size() < 3) {
            error = QStringLiteral("Unknown option '%1'.").arg(a.left(80));
            return false;
        }
        QString name = a.mid(2);
        QString inlineValue;
        bool hasInline = false;
        const qsizetype eq = name.indexOf(QLatin1Char('='));
        if (eq >= 0) {
            inlineValue = name.mid(eq + 1);
            name = name.left(eq);
            hasInline = true;
        }
        if (flags.contains(name)) {
            if (hasInline) {
                error = QStringLiteral("Flag --%1 does not take a value.").arg(name);
                return false;
            }
            out.flags.insert(name);
            if (name == QStringLiteral("json"))
                out.json = true;
            if (name == QStringLiteral("help"))
                out.help = true;
            continue;
        }
        if (!values.contains(name)) {
            error = QStringLiteral("Unknown option '--%1'.").arg(name.left(80));
            return false;
        }
        QString value;
        if (hasInline) {
            value = inlineValue;
        } else {
            if (i + 1 >= raw.size()) {
                error = QStringLiteral("Option --%1 requires a value.").arg(name);
                return false;
            }
            value = raw.at(++i);
        }
        if (value.size() > 4096) {
            error = QStringLiteral("Option --%1 value exceeds 4096 characters.").arg(name);
            return false;
        }
        out.values[name].append(value);
    }
    return true;
}

bool parsePositiveList(const IntelArgs &args, const QString &name, qint64 minV, qint64 maxV, qint64 defaultValue, qint64 &out, QString &error)
{
    if (!args.has(name))
        return false;
    const QString raw = args.last(name);
    bool ok = false;
    const qint64 v = raw.toLongLong(&ok);
    if (!ok || v < minV || v > maxV) {
        error = QStringLiteral("Option --%1 must be an integer between %2 and %3.").arg(name).arg(minV).arg(maxV);
        return false;
    }
    out = v;
    return true;
}

FirmwareIntelligenceServiceOptions serviceOptionsFrom(const IntelArgs &args, QString &error)
{
    FirmwareIntelligenceServiceOptions opts;
    opts.workspaceDir = args.last(QStringLiteral("workspace"));
    opts.scan.componentReferenceDbPath = args.last(QStringLiteral("component-db"));
    opts.scan.advisoryDbPath = args.last(QStringLiteral("advisory-db"));
    opts.scan.rulePackPath = args.last(QStringLiteral("rules"));
    opts.scan.includeEntropy = !args.flags.contains(QStringLiteral("no-entropy"));
    opts.scan.includeBinaryInspection = !args.flags.contains(QStringLiteral("no-binary"));
    opts.scan.includeHeuristics = !args.flags.contains(QStringLiteral("no-heuristics"));
    opts.scan.enabledRules = args.all(QStringLiteral("enable-rule"));
    opts.scan.disabledRules = args.all(QStringLiteral("disable-rule"));
    qint64 v = 0;
    if (parsePositiveList(args, QStringLiteral("max-nodes"), 1, kMaxIntelligenceNodes, kMaxIntelligenceNodes, v, error))
        opts.scan.maxNodes = static_cast<int>(v);
    else if (!error.isEmpty())
        return {};
    if (parsePositiveList(args, QStringLiteral("max-depth"), 1, 64, 12, v, error))
        opts.scan.maxDepth = static_cast<int>(v);
    else if (!error.isEmpty())
        return {};
    if (parsePositiveList(args, QStringLiteral("max-findings"), 1, 10000, kMaxIntelligenceFindings, v, error))
        opts.scan.maxFindings = static_cast<int>(v);
    else if (!error.isEmpty())
        return {};
    if (parsePositiveList(args, QStringLiteral("max-input-bytes"), 1, 4294967296LL, 512LL * 1024 * 1024, v, error))
        opts.scan.maxInputBytes = static_cast<uint64_t>(v);
    else if (!error.isEmpty())
        return {};
    if (parsePositiveList(args, QStringLiteral("timeout-ms"), 1000, 3600000, 120000, v, error))
        opts.scan.timeoutMs = static_cast<uint64_t>(v);
    else if (!error.isEmpty())
        return {};
    return opts;
}

bool isHex64(const QString &s)
{
    if (s.size() != 64)
        return false;
    for (const QChar c : s) {
        const ushort u = c.unicode();
        const bool digit = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
        if (!digit)
            return false;
    }
    return true;
}

bool resolveAnalysis(const IntelArgs &args, const QString &target, const FirmwareIntelligenceServiceOptions &opts,
                     FirmwareAnalysisResult &out, QString &error, bool &cancelled, bool &usageError)
{
    usageError = false;
    cancelled = false;
    if (target.trimmed().isEmpty()) {
        error = QStringLiteral("An image path, SHA-256 or analysis cache key is required.");
        usageError = true;
        return false;
    }
    const QFileInfo fi(target);
    if (fi.exists()) {
        out = analyzeFirmwareIntelligence(target, opts, cliCancellationToken());
        if (!out.ok) {
            cancelled = out.cancelled;
            error = out.error;
            return false;
        }
        return true;
    }
    const QString ws = opts.workspaceDir;
    if (isHex64(target)) {
        QString e1;
        if (loadIntelligenceAnalysisBySha(ws, target, &out, &e1))
            return true;
        QString e2;
        if (loadIntelligenceAnalysis(ws, target, &out, &e2))
            return true;
        error = QStringLiteral("Stored analysis could not be loaded for '%1': %2").arg(target.left(80), e2.isEmpty() ? e1.left(160) : e2.left(160));
        return false;
    }
    error = QStringLiteral("Input image '%1' does not exist and is not a stored SHA-256/cache key.").arg(target.left(240));
    return false;
}

QJsonObject analysisSummaryObject(const FirmwareAnalysisResult &r)
{
    const FirmwareAnalysisSnapshot &s = r.snapshot;
    QJsonObject summary;
    summary.insert(QStringLiteral("imageName"), s.imageName);
    summary.insert(QStringLiteral("sha256"), s.sha256);
    summary.insert(QStringLiteral("imageSize"), static_cast<double>(s.imageSize));
    summary.insert(QStringLiteral("formatKey"), s.formatKey);
    summary.insert(QStringLiteral("formatLabel"), s.formatLabel);
    summary.insert(QStringLiteral("supportStatus"), s.supportStatus);
    summary.insert(QStringLiteral("architecture"), s.primaryArchitecture);
    summary.insert(QStringLiteral("nodeCount"), static_cast<double>(s.nodeCount));
    summary.insert(QStringLiteral("fileCount"), static_cast<double>(s.fileCount));
    summary.insert(QStringLiteral("filesystemCount"), static_cast<double>(s.filesystemCount));
    summary.insert(QStringLiteral("executableCount"), static_cast<double>(s.executableCount));
    summary.insert(QStringLiteral("componentCount"), s.components.size());
    summary.insert(QStringLiteral("binaryCount"), s.binaries.size());
    summary.insert(QStringLiteral("findingCount"), s.findings.size());
    summary.insert(QStringLiteral("findingSummary"), s.findingSummary);
    summary.insert(QStringLiteral("analyticalDigest"), s.analyticalDigest());
    summary.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(s.warnings.mid(0, 64)));
    summary.insert(QStringLiteral("errors"), QJsonArray::fromStringList(s.errors.mid(0, 32)));
    summary.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(s.limitations.mid(0, 32)));
    return summary;
}

QJsonObject analysisEnvelope(const FirmwareAnalysisResult &r, const FirmwareIntelligenceServiceOptions &opts, const QString &schema)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), schema);
    o.insert(QStringLiteral("ok"), true);
    o.insert(QStringLiteral("tool"), toolObject());
    o.insert(QStringLiteral("workspace"), opts.workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QFileInfo(opts.workspaceDir).absoluteFilePath());
    o.insert(QStringLiteral("cacheHit"), r.cacheHit);
    o.insert(QStringLiteral("cacheKey"), r.cacheKey);
    o.insert(QStringLiteral("analysisTimestamp"), r.analysisTimestamp);
    o.insert(QStringLiteral("sourcePath"), r.sourcePath);
    o.insert(QStringLiteral("analyticalDigest"), r.snapshot.analyticalDigest());
    o.insert(QStringLiteral("summary"), analysisSummaryObject(r));
    o.insert(QStringLiteral("analysis"), r.snapshot.toAnalyticalJson());
    if (!r.error.isEmpty())
        o.insert(QStringLiteral("persistenceWarning"), r.error);
    return o;
}

void printAnalysisText(const FirmwareAnalysisResult &r, const FirmwareIntelligenceServiceOptions &opts)
{
    const FirmwareAnalysisSnapshot &s = r.snapshot;
    const QJsonObject bySev = s.findingSummary.value(QStringLiteral("bySeverity")).toObject();
    const QJsonObject byConf = s.findingSummary.value(QStringLiteral("byConfidence")).toObject();
    std::cout << "FirmwareScope Intelligence analysis\n";
    std::cout << "  Image: " << s.imageName.toUtf8().constData() << " (" << s.imageSize << " bytes)\n";
    std::cout << "  SHA-256: " << s.sha256.toUtf8().constData() << "\n";
    std::cout << "  Format: " << (s.formatLabel.isEmpty() ? s.formatKey : s.formatLabel).toUtf8().constData()
              << " [" << s.formatKey.toUtf8().constData() << "; " << s.supportStatus.toUtf8().constData() << "]\n";
    std::cout << "  Architecture: " << (s.primaryArchitecture.isEmpty() ? QStringLiteral("not determined") : s.primaryArchitecture).toUtf8().constData() << "\n";
    std::cout << "  Structures: nodes=" << s.nodeCount << " files=" << s.fileCount << " filesystems=" << s.filesystemCount
              << " executables=" << s.executableCount << " artifacts=" << s.artifacts.size() << " inventory=" << s.inventory.size() << "\n";
    if (s.entropyComputed)
        std::cout << "  Entropy: mean=" << s.entropyMean << " max=" << s.entropyMax << " highWindows=" << s.highEntropyWindows << "\n";
    std::cout << "  Components: " << s.components.size() << " (reference DB " << s.componentReferenceDbVersion.toUtf8().constData() << "); advisories=" << s.advisories.size() << "\n";
    std::cout << "  Binaries: " << s.binaries.size() << "\n";
    std::cout << "  Findings: " << s.findings.size() << " (high " << bySev.value(QStringLiteral("high")).toInt()
              << ", medium " << bySev.value(QStringLiteral("medium")).toInt()
              << ", low " << bySev.value(QStringLiteral("low")).toInt()
              << ", info " << bySev.value(QStringLiteral("info")).toInt()
              << "; confirmed " << byConf.value(QStringLiteral("confirmed")).toInt()
              << ", probable " << byConf.value(QStringLiteral("probable")).toInt()
              << ", heuristic " << byConf.value(QStringLiteral("heuristic")).toInt() << ")\n";
    for (int i = 0; i < static_cast<int>(std::min<qsizetype>(s.findings.size(), 20)); ++i) {
        const FirmwareFinding &f = s.findings.at(i);
        std::cout << "    " << f.severity.toUtf8().constData() << " " << f.id.toUtf8().constData() << " [" << f.ruleId.toUtf8().constData() << "] "
                  << f.title.toUtf8().constData() << " — " << f.affectedPath.toUtf8().constData() << "\n";
    }
    if (s.findings.size() > 20)
        std::cout << "    ... " << (s.findings.size() - 20) << " more finding(s)\n";
    if (!s.errors.isEmpty())
        std::cout << "  Errors: " << s.errors.join(QStringLiteral(" | ")).left(800).toUtf8().constData() << "\n";
    if (!s.warnings.isEmpty())
        std::cout << "  Warnings: " << s.warnings.join(QStringLiteral(" | ")).left(800).toUtf8().constData() << "\n";
    std::cout << "  Workspace: " << (opts.workspaceDir.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QFileInfo(opts.workspaceDir).absoluteFilePath()).toUtf8().constData()
              << " (cache " << (r.cacheHit ? "hit" : "miss") << ", key " << r.cacheKey.left(16).toUtf8().constData() << "...)\n";
    std::cout << "  Static evidence only; absence of findings does not establish that the firmware image is secure.\n";
    std::cout.flush();
}

int writeOutput(const QString &path, const QByteArray &bytes, bool force, QString &error)
{
    if (!writeReportFile(path, bytes, force, &error)) {
        if (error.isEmpty())
            error = QStringLiteral("Could not write output file.");
        return kExitExport;
    }
    return kExitOk;
}

int cmdAnalyze(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel analyze requires exactly one image path."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    const QString format = args.last(QStringLiteral("format")).trimmed().toLower();
    if (!format.isEmpty() && format != QStringLiteral("json") && format != QStringLiteral("html")) {
        printError(QStringLiteral("--format must be json or html for intel analyze."), args.json);
        return kExitUsage;
    }
    const QString sbomFormat = args.last(QStringLiteral("sbom")).trimmed().toLower();
    if (!sbomFormat.isEmpty() && sbomFormat != QStringLiteral("spdx") && sbomFormat != QStringLiteral("cyclonedx")) {
        printError(QStringLiteral("--sbom must be spdx or cyclonedx."), args.json);
        return kExitUsage;
    }
    if (!sbomFormat.isEmpty() && args.last(QStringLiteral("sbom-output")).trimmed().isEmpty()) {
        printError(QStringLiteral("--sbom requires --sbom-output FILE."), args.json);
        return kExitUsage;
    }
    if (!args.last(QStringLiteral("output")).trimmed().isEmpty() && format.isEmpty() && !args.json) {
        // Default report format is JSON; explicit CLI behavior documented.
    }
    const FirmwareAnalysisResult result = analyzeFirmwareIntelligence(args.positionals.front(), opts, cliCancellationToken());
    if (!result.ok) {
        if (result.cancelled)
            return kExitCancelled;
        printError(result.error.isEmpty() ? QStringLiteral("Firmware intelligence analysis failed.") : result.error, args.json);
        return kExitAnalysis;
    }
    QJsonObject envelope = analysisEnvelope(result, opts, QStringLiteral("firmwarescope.cli.intel.analyze.v1"));
    QJsonArray outputs;
    const QString outPath = args.last(QStringLiteral("output")).trimmed();
    if (!outPath.isEmpty()) {
        const QString fmt = format.isEmpty() ? QStringLiteral("json") : format;
        IntelligenceReportOptions ropts;
        const QByteArray bytes = fmt == QStringLiteral("html") ? renderFirmwareAnalysisReportHtml(result, ropts)
                                                               : renderFirmwareAnalysisReportJson(result, ropts);
        QString werr;
        const int rc = writeOutput(outPath, bytes, args.flags.contains(QStringLiteral("force")), werr);
        if (rc != kExitOk) {
            printError(werr, args.json);
            return rc;
        }
        outputs.append(QJsonObject{{QStringLiteral("kind"), QStringLiteral("report")}, {QStringLiteral("format"), fmt}, {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()}, {QStringLiteral("bytes"), static_cast<double>(bytes.size())}, {QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex())}});
    }
    if (!sbomFormat.isEmpty()) {
        const QString sbomPath = args.last(QStringLiteral("sbom-output")).trimmed();
        QString serr;
        const QByteArray sbom = buildFirmwareSbom(result.snapshot, sbomFormat, SbomOptions{}, &serr);
        if (sbom.isEmpty()) {
            printError(serr.isEmpty() ? QStringLiteral("SBOM export failed.") : serr, args.json);
            return kExitExport;
        }
        const int rc = writeOutput(sbomPath, sbom, args.flags.contains(QStringLiteral("force")), serr);
        if (rc != kExitOk) {
            printError(serr, args.json);
            return rc;
        }
        outputs.append(QJsonObject{{QStringLiteral("kind"), QStringLiteral("sbom")}, {QStringLiteral("format"), sbomFormat}, {QStringLiteral("path"), QFileInfo(sbomPath).absoluteFilePath()}, {QStringLiteral("bytes"), static_cast<double>(sbom.size())}, {QStringLiteral("validated"), true}, {QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(sbom, QCryptographicHash::Sha256).toHex())}});
    }
    if (!outputs.isEmpty())
        envelope.insert(QStringLiteral("outputs"), outputs);
    if (args.json) {
        printJson(envelope);
    } else if (!outPath.isEmpty() || !sbomFormat.isEmpty()) {
        for (const QJsonValue &v : outputs) {
            const QJsonObject o = v.toObject();
            std::cout << "Wrote " << o.value(QStringLiteral("kind")).toString().toUtf8().constData() << " ("
                      << o.value(QStringLiteral("format")).toString().toUtf8().constData() << ", "
                      << static_cast<qint64>(o.value(QStringLiteral("bytes")).toDouble()) << " bytes) to "
                      << o.value(QStringLiteral("path")).toString().toUtf8().constData() << "\n";
        }
        std::cout.flush();
    } else {
        printAnalysisText(result, opts);
    }
    return kExitOk;
}

int cmdReport(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel report requires exactly one image path, SHA-256 or cache key."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    const QString format = args.last(QStringLiteral("format")).trimmed().isEmpty() ? QStringLiteral("json") : args.last(QStringLiteral("format")).trimmed().toLower();
    if (format != QStringLiteral("json") && format != QStringLiteral("html")) {
        printError(QStringLiteral("--format must be json or html."), args.json);
        return kExitUsage;
    }
    FirmwareAnalysisResult result;
    QString rerr;
    bool cancelled = false;
    bool usage = false;
    if (!resolveAnalysis(args, args.positionals.front(), opts, result, rerr, cancelled, usage)) {
        if (cancelled)
            return kExitCancelled;
        printError(rerr, args.json);
        return usage ? kExitUsage : kExitInput;
    }
    IntelligenceReportOptions ropts;
    const QByteArray bytes = format == QStringLiteral("html") ? renderFirmwareAnalysisReportHtml(result, ropts)
                                                              : renderFirmwareAnalysisReportJson(result, ropts);
    const QString outPath = args.last(QStringLiteral("output")).trimmed();
    if (!outPath.isEmpty()) {
        QString werr;
        const int rc = writeOutput(outPath, bytes, args.flags.contains(QStringLiteral("force")), werr);
        if (rc != kExitOk) {
            printError(werr, args.json);
            return rc;
        }
        if (args.json) {
            printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.report.v1")},
                                  {QStringLiteral("ok"), true},
                                  {QStringLiteral("format"), format},
                                  {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                                  {QStringLiteral("bytes"), static_cast<double>(bytes.size())},
                                  {QStringLiteral("analyticalDigest"), result.snapshot.analyticalDigest()}});
        } else {
            std::cout << "Wrote " << format.toUtf8().constData() << " report (" << bytes.size() << " bytes) to "
                      << QFileInfo(outPath).absoluteFilePath().toUtf8().constData() << "\n";
            std::cout.flush();
        }
    } else {
        std::cout.write(bytes.constData(), bytes.size());
        if (!bytes.endsWith('\n'))
            std::cout << '\n';
        std::cout.flush();
    }
    return kExitOk;
}

int cmdFindings(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel findings requires exactly one image path, SHA-256 or cache key."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    FirmwareAnalysisResult result;
    QString rerr;
    bool cancelled = false;
    bool usage = false;
    if (!resolveAnalysis(args, args.positionals.front(), opts, result, rerr, cancelled, usage)) {
        if (cancelled)
            return kExitCancelled;
        printError(rerr, args.json);
        return usage ? kExitUsage : kExitInput;
    }
    const QString sev = args.last(QStringLiteral("severity")).trimmed().toLower();
    const QString conf = args.last(QStringLiteral("confidence")).trimmed().toLower();
    const QString cat = args.last(QStringLiteral("category")).trimmed().toLower();
    const QString query = args.last(QStringLiteral("query")).trimmed().toLower();
    if (!sev.isEmpty() && sev != QStringLiteral("high") && sev != QStringLiteral("medium") && sev != QStringLiteral("low") && sev != QStringLiteral("info")) {
        printError(QStringLiteral("--severity must be high, medium, low or info."), args.json);
        return kExitUsage;
    }
    if (!conf.isEmpty() && conf != QStringLiteral("confirmed") && conf != QStringLiteral("probable") && conf != QStringLiteral("heuristic")) {
        printError(QStringLiteral("--confidence must be confirmed, probable or heuristic."), args.json);
        return kExitUsage;
    }
    QJsonArray findings;
    for (const FirmwareFinding &f : result.snapshot.findings) {
        if (!sev.isEmpty() && f.severity != sev)
            continue;
        if (!conf.isEmpty() && f.confidence != conf)
            continue;
        if (!cat.isEmpty() && f.category != cat)
            continue;
        if (!query.isEmpty()) {
            const QString hay = (f.id + QLatin1Char(' ') + f.ruleId + QLatin1Char(' ') + f.title + QLatin1Char(' ') + f.category +
                                 QLatin1Char(' ') + f.affectedPath + QLatin1Char(' ') + f.explanation + QLatin1Char(' ') + f.remediation)
                                    .toLower();
            if (!hay.contains(query))
                continue;
        }
        findings.append(f.toJson());
    }
    if (args.json) {
        printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.findings.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("sha256"), result.snapshot.sha256},
                              {QStringLiteral("cacheKey"), result.cacheKey},
                              {QStringLiteral("total"), result.snapshot.findings.size()},
                              {QStringLiteral("filtered"), findings.size()},
                              {QStringLiteral("findingSummary"), result.snapshot.findingSummary},
                              {QStringLiteral("findings"), findings}});
    } else {
        std::cout << "Findings for " << result.snapshot.imageName.toUtf8().constData() << " (" << findings.size() << " of "
                  << result.snapshot.findings.size() << "):\n";
        for (const QJsonValue &v : findings) {
            const QJsonObject o = v.toObject();
            std::cout << "  " << o.value(QStringLiteral("severity")).toString().toUtf8().constData() << " "
                      << o.value(QStringLiteral("id")).toString().toUtf8().constData() << " ["
                      << o.value(QStringLiteral("ruleId")).toString().toUtf8().constData() << "] "
                      << o.value(QStringLiteral("title")).toString().toUtf8().constData() << " — "
                      << o.value(QStringLiteral("affectedPath")).toString().toUtf8().constData() << " ("
                      << o.value(QStringLiteral("confidence")).toString().toUtf8().constData() << ")\n";
        }
        std::cout.flush();
    }
    return kExitOk;
}

int cmdList(const IntelArgs &args, bool comparisons)
{
    QString err;
    const QString ws = args.last(QStringLiteral("workspace"));
    const QVector<QJsonObject> rows = comparisons ? listIntelligenceComparisons(ws, &err) : listIntelligenceHistory(ws, &err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitAnalysis;
    }
    if (args.json) {
        QJsonArray arr;
        for (const QJsonObject &o : rows)
            arr.append(o);
        printJson(QJsonObject{{QStringLiteral("schema"), comparisons ? QStringLiteral("firmwarescope.cli.intel.comparisons.v1") : QStringLiteral("firmwarescope.cli.intel.list.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("workspace"), ws.trimmed().isEmpty() ? defaultIntelligenceWorkspace() : QFileInfo(ws).absoluteFilePath()},
                              {QStringLiteral("count"), arr.size()},
                              {comparisons ? QStringLiteral("comparisons") : QStringLiteral("analyses"), arr}});
    } else {
        if (rows.isEmpty())
            std::cout << "No stored intelligence " << (comparisons ? "comparisons" : "analyses") << ".\n";
        for (const QJsonObject &o : rows) {
            if (comparisons) {
                std::cout << o.value(QStringLiteral("id")).toString().toUtf8().constData() << "  "
                          << o.value(QStringLiteral("baselineName")).toString().toUtf8().constData() << " -> "
                          << o.value(QStringLiteral("targetName")).toString().toUtf8().constData() << "  findings +"
                          << o.value(QStringLiteral("findingsIntroduced")).toInt() << "/-"
                          << o.value(QStringLiteral("findingsResolved")).toInt() << "  "
                          << o.value(QStringLiteral("createdAt")).toString().toUtf8().constData() << "\n";
            } else {
                std::cout << o.value(QStringLiteral("cacheKey")).toString().toUtf8().constData() << "  "
                          << o.value(QStringLiteral("imageName")).toString().toUtf8().constData() << "  "
                          << o.value(QStringLiteral("sha256")).toString().toUtf8().constData() << "  "
                          << o.value(QStringLiteral("formatKey")).toString().toUtf8().constData() << "  "
                          << o.value(QStringLiteral("architecture")).toString().toUtf8().constData() << "  findings="
                          << o.value(QStringLiteral("findingsCount")).toInt() << " components="
                          << o.value(QStringLiteral("componentCount")).toInt() << "  "
                          << o.value(QStringLiteral("createdAt")).toString().toUtf8().constData() << "\n";
            }
        }
        std::cout.flush();
    }
    return kExitOk;
}

int cmdShow(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel show requires exactly one SHA-256 or cache key."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    FirmwareAnalysisResult result;
    QString rerr;
    bool cancelled = false;
    bool usage = false;
    if (!resolveAnalysis(args, args.positionals.front(), opts, result, rerr, cancelled, usage)) {
        if (cancelled)
            return kExitCancelled;
        printError(rerr, args.json);
        return usage ? kExitUsage : kExitInput;
    }
    if (args.json)
        printJson(analysisEnvelope(result, opts, QStringLiteral("firmwarescope.cli.intel.show.v1")));
    else
        printAnalysisText(result, opts);
    return kExitOk;
}

int cmdCompare(const IntelArgs &args)
{
    if (args.positionals.size() != 2) {
        printError(QStringLiteral("intel compare requires baseline and target image paths."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    const QString format = args.last(QStringLiteral("format")).trimmed().toLower();
    if (!format.isEmpty() && format != QStringLiteral("json") && format != QStringLiteral("html")) {
        printError(QStringLiteral("--format must be json or html."), args.json);
        return kExitUsage;
    }
    const FirmwareComparisonRunResult run = compareFirmwareIntelligence(args.positionals.at(0), args.positionals.at(1), opts, cliCancellationToken());
    if (!run.ok) {
        if (run.cancelled)
            return kExitCancelled;
        printError(run.error.isEmpty() ? QStringLiteral("Firmware comparison failed.") : run.error, args.json);
        return kExitCompare;
    }
    const QString outPath = args.last(QStringLiteral("output")).trimmed();
    QJsonObject envelope;
    envelope.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.compare.v1"));
    envelope.insert(QStringLiteral("ok"), true);
    envelope.insert(QStringLiteral("tool"), toolObject());
    envelope.insert(QStringLiteral("comparisonId"), run.comparisonId);
    envelope.insert(QStringLiteral("baselineSha256"), run.baseline.snapshot.sha256);
    envelope.insert(QStringLiteral("targetSha256"), run.target.snapshot.sha256);
    envelope.insert(QStringLiteral("baselineCacheHit"), run.baseline.cacheHit);
    envelope.insert(QStringLiteral("targetCacheHit"), run.target.cacheHit);
    envelope.insert(QStringLiteral("analyticalDigest"), run.comparison.analyticalDigest());
    envelope.insert(QStringLiteral("summary"), run.comparison.summary.toJson());
    envelope.insert(QStringLiteral("comparison"), run.comparison.toAnalyticalJson());
    envelope.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(run.comparison.limitations));
    if (!outPath.isEmpty()) {
        const QString fmt = format.isEmpty() ? QStringLiteral("json") : format;
        IntelligenceReportOptions ropts;
        const QByteArray bytes = fmt == QStringLiteral("html") ? renderFirmwareComparisonReportHtml(run.baseline, run.target, run.comparison, ropts)
                                                               : renderFirmwareComparisonReportJson(run.baseline, run.target, run.comparison, ropts);
        QString werr;
        const int rc = writeOutput(outPath, bytes, args.flags.contains(QStringLiteral("force")), werr);
        if (rc != kExitOk) {
            printError(werr, args.json);
            return rc;
        }
        envelope.insert(QStringLiteral("report"), QJsonObject{{QStringLiteral("format"), fmt},
                                                              {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                                                              {QStringLiteral("bytes"), static_cast<double>(bytes.size())},
                                                              {QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex())}});
    }
    if (args.json) {
        printJson(envelope);
    } else if (!outPath.isEmpty()) {
        std::cout << "Wrote comparison report (" << QFileInfo(outPath).size() << " bytes) to " << QFileInfo(outPath).absoluteFilePath().toUtf8().constData()
                  << " (comparison " << run.comparisonId.toUtf8().constData() << ")\n";
        std::cout.flush();
    } else {
        const FirmwareComparisonSummary &s = run.comparison.summary;
        std::cout << "Firmware intelligence comparison " << run.comparisonId.toUtf8().constData() << "\n";
        std::cout << "  Baseline: " << run.baseline.snapshot.imageName.toUtf8().constData() << " " << run.baseline.snapshot.sha256.toUtf8().constData() << "\n";
        std::cout << "  Target:   " << run.target.snapshot.imageName.toUtf8().constData() << " " << run.target.snapshot.sha256.toUtf8().constData() << "\n";
        std::cout << "  Files: +" << s.filesAdded << " -" << s.filesRemoved << " ~" << s.filesModified << " metadata-only " << s.filesMetadataOnly
                  << " unchanged " << s.filesUnchanged << " (mode changes " << s.modeChanges << ", executable-bit changes " << s.executableBitChanges << ")\n";
        std::cout << "  Binaries: +" << s.binaryAdded << " -" << s.binaryRemoved << " ~" << s.binaryModified << "\n";
        std::cout << "  Components: +" << s.componentAdded << " -" << s.componentRemoved << " version_changed " << s.componentVersionChanged
                  << " state_changed " << s.componentStateChanged << "\n";
        std::cout << "  Config metadata: +" << s.configAdded << " -" << s.configRemoved << " ~" << s.configModified
                  << "; Certificates: +" << s.certificateAdded << " -" << s.certificateRemoved << " ~" << s.certificateChanged
                  << "; Startup: +" << s.startupAdded << " -" << s.startupRemoved << " ~" << s.startupModified << "\n";
        std::cout << "  Findings: introduced " << s.findingsIntroduced << ", carried over " << s.findingsCarriedOver << ", resolved " << s.findingsResolved << "\n";
        for (int i = 0; i < static_cast<int>(std::min<qsizetype>(run.comparison.findings.size(), 30)); ++i) {
            const FirmwareFindingDiffEntry &f = run.comparison.findings.at(i);
            std::cout << "    " << f.change.toUtf8().constData() << " " << f.severity.toUtf8().constData() << " " << f.findingId.toUtf8().constData()
                      << " [" << f.ruleId.toUtf8().constData() << "] " << f.title.toUtf8().constData() << " — " << f.path.toUtf8().constData() << "\n";
        }
        std::cout << "  Static comparison evidence only; introduced findings are not proof of exploitability or a security regression.\n";
        std::cout.flush();
    }
    return kExitOk;
}

int cmdSbom(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel sbom requires exactly one image path, SHA-256 or cache key."), args.json);
        return kExitUsage;
    }
    QString err;
    const FirmwareIntelligenceServiceOptions opts = serviceOptionsFrom(args, err);
    if (!err.isEmpty()) {
        printError(err, args.json);
        return kExitUsage;
    }
    QString format = args.last(QStringLiteral("format")).trimmed().toLower();
    if (format.isEmpty())
        format = args.last(QStringLiteral("sbom")).trimmed().toLower();
    if (format != QStringLiteral("spdx") && format != QStringLiteral("cyclonedx")) {
        printError(QStringLiteral("intel sbom requires --format spdx|cyclonedx."), args.json);
        return kExitUsage;
    }
    const QString outPath = args.last(QStringLiteral("output")).trimmed();
    if (outPath.isEmpty()) {
        printError(QStringLiteral("intel sbom requires --output FILE."), args.json);
        return kExitUsage;
    }
    FirmwareAnalysisResult result;
    QString rerr;
    bool cancelled = false;
    bool usage = false;
    if (!resolveAnalysis(args, args.positionals.front(), opts, result, rerr, cancelled, usage)) {
        if (cancelled)
            return kExitCancelled;
        printError(rerr, args.json);
        return usage ? kExitUsage : kExitInput;
    }
    QString serr;
    const QByteArray bytes = buildFirmwareSbom(result.snapshot, format, SbomOptions{}, &serr);
    if (bytes.isEmpty()) {
        printError(serr.isEmpty() ? QStringLiteral("SBOM generation failed.") : serr, args.json);
        return kExitExport;
    }
    const int rc = writeOutput(outPath, bytes, args.flags.contains(QStringLiteral("force")), serr);
    if (rc != kExitOk) {
        printError(serr, args.json);
        return rc;
    }
    if (args.json) {
        printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.sbom.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("format"), format},
                              {QStringLiteral("path"), QFileInfo(outPath).absoluteFilePath()},
                              {QStringLiteral("bytes"), static_cast<double>(bytes.size())},
                              {QStringLiteral("validated"), true},
                              {QStringLiteral("componentCount"), result.snapshot.components.size()},
                              {QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex())}});
    } else {
        std::cout << "Wrote " << format.toUtf8().constData() << " SBOM (" << bytes.size() << " bytes, "
                  << result.snapshot.components.size() << " components) to " << QFileInfo(outPath).absoluteFilePath().toUtf8().constData() << "\n";
        std::cout.flush();
    }
    return kExitOk;
}

int cmdPreview(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel preview requires exactly one image path."), args.json);
        return kExitUsage;
    }
    if (!args.has(QStringLiteral("node"))) {
        printError(QStringLiteral("intel preview requires --node N."), args.json);
        return kExitUsage;
    }
    bool okNode = false;
    const int node = args.last(QStringLiteral("node")).toInt(&okNode);
    if (!okNode || node < 0) {
        printError(QStringLiteral("--node must be a non-negative integer."), args.json);
        return kExitUsage;
    }
    int maxBytes = 4096;
    if (args.has(QStringLiteral("max-bytes"))) {
        bool ok = false;
        const int v = args.last(QStringLiteral("max-bytes")).toInt(&ok);
        if (!ok || v < 256 || v > 65536) {
            printError(QStringLiteral("--max-bytes must be between 256 and 65536."), args.json);
            return kExitUsage;
        }
        maxBytes = v;
    }
    const FirmwarePreviewResult r = previewIntelligenceArtifact(args.positionals.front(), args.last(QStringLiteral("sha")), node, maxBytes,
                                                                args.last(QStringLiteral("workspace")), cliCancellationToken());
    if (!r.ok) {
        if (r.error == QStringLiteral("__fs_cancelled__"))
            return kExitCancelled;
        printError(r.error.isEmpty() ? QStringLiteral("Preview failed.") : r.error, args.json);
        return kExitAnalysis;
    }
    if (args.json) {
        printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.preview.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("nodeIndex"), node},
                              {QStringLiteral("isText"), r.isText},
                              {QStringLiteral("truncated"), r.truncated},
                              {QStringLiteral("summary"), r.summary},
                              {QStringLiteral("content"), r.content}});
    } else {
        std::cout << r.summary.toUtf8().constData() << "\n---\n"
                  << r.content.toUtf8().constData();
        if (!r.content.endsWith(QLatin1Char('\n')))
            std::cout << "\n";
        std::cout.flush();
    }
    return kExitOk;
}

int cmdRules(const IntelArgs &args)
{
    QString err;
    SecurityRulePack custom;
    if (!args.last(QStringLiteral("rules")).trimmed().isEmpty()) {
        custom = loadSecurityRulePackFile(args.last(QStringLiteral("rules")), cliCancellationToken(), &err);
        if (!custom.ok) {
            printError(err.isEmpty() ? QStringLiteral("Custom rule pack failed to load.") : err, args.json);
            return kExitInput;
        }
    }
    QJsonArray rules;
    for (const FirmwareRuleInfo &r : builtinIntelligenceSecurityRules())
        rules.append(r.toJson());
    QJsonObject customInfo;
    if (custom.ok) {
        for (const SecurityCustomRule &r : custom.rules) {
            FirmwareRuleInfo info;
            info.ruleId = r.id;
            info.title = r.title;
            info.category = r.category;
            info.defaultSeverity = r.severity;
            info.defaultConfidence = r.confidence;
            info.description = r.explanation;
            info.remediation = r.remediation;
            info.limitations = r.limitations;
            info.source = QStringLiteral("custom_rule_pack");
            info.version = custom.version;
            rules.append(info.toJson());
        }
        customInfo = QJsonObject{{QStringLiteral("id"), custom.id}, {QStringLiteral("version"), custom.version}, {QStringLiteral("sha256"), custom.sha256}, {QStringLiteral("ruleCount"), custom.rules.size()}};
    }
    if (args.json) {
        printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.rules.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("builtinRuleCount"), builtinIntelligenceSecurityRules().size()},
                              {QStringLiteral("customRulePack"), customInfo},
                              {QStringLiteral("rules"), rules}});
    } else {
        for (const QJsonValue &v : rules) {
            const QJsonObject o = v.toObject();
            std::cout << o.value(QStringLiteral("ruleId")).toString().toUtf8().constData() << "  "
                      << o.value(QStringLiteral("defaultSeverity")).toString().toUtf8().constData() << "  "
                      << o.value(QStringLiteral("category")).toString().toUtf8().constData() << "  "
                      << o.value(QStringLiteral("title")).toString().toUtf8().constData() << "\n";
        }
        std::cout.flush();
    }
    return kExitOk;
}

int cmdShowComparison(const IntelArgs &args)
{
    if (args.positionals.size() != 1) {
        printError(QStringLiteral("intel show-comparison requires a comparison id."), args.json);
        return kExitUsage;
    }
    FirmwareComparisonResult result;
    QString err;
    if (!loadIntelligenceComparison(args.last(QStringLiteral("workspace")), args.positionals.front(), &result, &err)) {
        printError(err.isEmpty() ? QStringLiteral("Stored comparison was not found.") : err, args.json);
        return kExitInput;
    }
    if (args.json) {
        printJson(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.intel.show-comparison.v1")},
                              {QStringLiteral("ok"), true},
                              {QStringLiteral("id"), args.positionals.front()},
                              {QStringLiteral("analyticalDigest"), result.analyticalDigest()},
                              {QStringLiteral("summary"), result.summary.toJson()},
                              {QStringLiteral("comparison"), result.toAnalyticalJson()}});
    } else {
        std::cout << "Comparison " << args.positionals.front().toUtf8().constData() << ": "
                  << result.baselineName.toUtf8().constData() << " -> " << result.targetName.toUtf8().constData()
                  << " (files +" << result.summary.filesAdded << "/-" << result.summary.filesRemoved << "/~" << result.summary.filesModified
                  << "; findings introduced " << result.summary.findingsIntroduced << "/resolved " << result.summary.findingsResolved << ")\n";
        std::cout.flush();
    }
    return kExitOk;
}

} // namespace

int runIntelligenceCli(const QStringList &args)
{
    if (args.isEmpty()) {
        QString err;
        printError(QStringLiteral("Missing intel subcommand. Use 'firmwareScope intel --help'."), false);
        return kExitUsage;
    }
    const QString command = args.front().toLower();
    if (command == QStringLiteral("help") || command == QStringLiteral("--help") || command == QStringLiteral("-h")) {
        std::cout << usageText().toUtf8().constData();
        std::cout.flush();
        return kExitOk;
    }
    IntelArgs parsed;
    QString err;
    if (!parseArgs(args.mid(1), parsed, err)) {
        printError(err, false);
        return kExitUsage;
    }
    if (parsed.help) {
        std::cout << usageText().toUtf8().constData();
        std::cout.flush();
        return kExitOk;
    }
    const QStringList commands = {QStringLiteral("analyze"), QStringLiteral("report"), QStringLiteral("findings"),
                                  QStringLiteral("list"), QStringLiteral("show"), QStringLiteral("compare"),
                                  QStringLiteral("comparisons"), QStringLiteral("sbom"), QStringLiteral("preview"),
                                  QStringLiteral("rules"), QStringLiteral("show-comparison")};
    if (!commands.contains(command)) {
        printError(QStringLiteral("Unknown intel subcommand '%1'. Use 'firmwareScope intel --help'.").arg(command.left(40)), parsed.json);
        return kExitUsage;
    }
    if (command == QStringLiteral("analyze"))
        return cmdAnalyze(parsed);
    if (command == QStringLiteral("report"))
        return cmdReport(parsed);
    if (command == QStringLiteral("findings"))
        return cmdFindings(parsed);
    if (command == QStringLiteral("list"))
        return cmdList(parsed, false);
    if (command == QStringLiteral("comparisons"))
        return cmdList(parsed, true);
    if (command == QStringLiteral("show"))
        return cmdShow(parsed);
    if (command == QStringLiteral("compare"))
        return cmdCompare(parsed);
    if (command == QStringLiteral("sbom"))
        return cmdSbom(parsed);
    if (command == QStringLiteral("preview"))
        return cmdPreview(parsed);
    if (command == QStringLiteral("rules"))
        return cmdRules(parsed);
    return cmdShowComparison(parsed);
}

} // namespace fs
