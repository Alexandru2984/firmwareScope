#include "cli/DevelopmentCli.h"

#include "cli/Cli.h"
#include "core/Version.h"
#include "development/DevelopmentBuild.h"
#include "development/DevelopmentCapabilities.h"
#include "development/DevelopmentMatrix.h"
#include "development/DevelopmentInspection.h"
#include "development/DevelopmentIntegration.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTemplates.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentTypes.h"
#include "development/DevelopmentValidation.h"
#include "development/DevelopmentWorkspace.h"
#include "firmware/FirmwareParser.h"
#include "lab/LabCommon.h"
#include "research/CorpusIndex.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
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
constexpr int kCompare = 4;
constexpr int kExport = 5;
constexpr int kUsage = 64;
constexpr int kCancelled = 130;

void outLine(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void errOut(const QString &message, bool json)
{
    if (json) {
        QJsonObject o{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message.left(800)}};
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QString pretty(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}

QJsonObject toolObj()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                       {QStringLiteral("version"), QString::fromLatin1(kAppVersion)},
                       {QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion)}};
}

QJsonObject parseJsonFile(const QString &path, qint64 maxBytes, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, maxBytes, bytes, error))
        return {};
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trDev("JSON file is not valid: %1").arg(pe.errorString().left(200));
        return {};
    }
    if (error)
        error->clear();
    return doc.object();
}

struct ParsedDevCli {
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

const QSet<QString> &devValueOptions()
{
    static const QSet<QString> s = {
        QStringLiteral("workspace"),
        QStringLiteral("template"),
        QStringLiteral("project-id"),
        QStringLiteral("project-name"),
        QStringLiteral("architecture"),
        QStringLiteral("platform"),
        QStringLiteral("description"),
        QStringLiteral("reason"),
        QStringLiteral("id"),
        QStringLiteral("name"),
        QStringLiteral("dir"),
        QStringLiteral("edk2-source"),
        QStringLiteral("backend"),
        QStringLiteral("profile"),
        QStringLiteral("build"),
        QStringLiteral("validation"),
        QStringLiteral("left"),
        QStringLiteral("right"),
        QStringLiteral("artifact"),
        QStringLiteral("corpus"),
        QStringLiteral("limit"),
        QStringLiteral("format"),
        QStringLiteral("output"),
        QStringLiteral("query"),
        QStringLiteral("marker"),
        QStringLiteral("serial-contains"),
        QStringLiteral("completion"),
        QStringLiteral("timeout-ms"),
        QStringLiteral("machine"),
        QStringLiteral("accel"),
        QStringLiteral("cpu"),
        QStringLiteral("memory-mib"),
        QStringLiteral("cpus"),
        QStringLiteral("spec"),
        QStringLiteral("matrix"),
        QStringLiteral("concurrency"),
    };
    return s;
}

const QSet<QString> &devFlagOptions()
{
    static const QSet<QString> s = {QStringLiteral("json"), QStringLiteral("force"), QStringLiteral("replace"),
                                    QStringLiteral("deauthorize"), QStringLiteral("manifest-only"), QStringLiteral("cache")};
    return s;
}

QJsonObject loadMatrixSpec(const QString &path, QString *error)
{
    const QJsonObject o = parseJsonFile(path, 512 * 1024, error);
    if (o.isEmpty() && error && error->isEmpty())
        *error = trDev("Matrix specification file is empty or unreadable.");
    return o;
}

bool parseArgs(const QStringList &args, ParsedDevCli &out, QString &error)
{
    for (int i = 0; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (!a.startsWith(QStringLiteral("--"))) {
            out.positional.append(a);
            continue;
        }
        QString name = a.mid(2);
        QString value;
        bool hasEq = false;
        const qsizetype eq = name.indexOf(QLatin1Char('='));
        if (eq >= 0) {
            value = name.mid(eq + 1);
            name = name.left(eq);
            hasEq = true;
        }
        if (devFlagOptions().contains(name)) {
            if (hasEq) {
                error = trDev("Option --%1 is a flag and does not take a value.").arg(name);
                return false;
            }
            out.flags.insert(name);
            out.json = out.json || name == QStringLiteral("json");
            continue;
        }
        if (!devValueOptions().contains(name)) {
            error = trDev("Unknown development option '--%1'.").arg(name.left(80));
            return false;
        }
        if (!hasEq) {
            if (i + 1 >= args.size()) {
                error = trDev("Option --%1 requires a value.").arg(name);
                return false;
            }
            value = args[++i];
        }
        out.options[name].append(value);
    }
    return true;
}

int fail(const QString &message, const ParsedDevCli &cli, int code)
{
    errOut(message, cli.json);
    return code;
}

QJsonObject buildResultToJson(const DevelopmentBuildResult &r)
{
    QJsonArray artifacts;
    for (const DevelopmentBuildArtifactRecord &a : r.artifacts) {
        artifacts.append(QJsonObject{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("path"), a.path}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}, {QStringLiteral("metadata"), QJsonDocument::fromJson(a.metadataJson.toUtf8()).object()}});
    }
    QJsonArray diags;
    for (const DescriptorDiagnostic &d : r.diagnostics)
        diags.append(descriptorDiagnosticToJson(d));
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-build-result.v1")},
                    {QStringLiteral("ok"), r.ok},
                    {QStringLiteral("state"), r.state},
                    {QStringLiteral("error"), r.error},
                    {QStringLiteral("buildId"), r.buildId},
                    {QStringLiteral("profileId"), r.profileId},
                    {QStringLiteral("workspace"), r.workspaceDir},
                    {QStringLiteral("backend"), r.backend},
                    {QStringLiteral("sourceDigest"), r.sourceDigest},
                    {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
                    {QStringLiteral("outputPath"), r.outputPath},
                    {QStringLiteral("outputSha256"), r.outputSha256},
                    {QStringLiteral("manifestPath"), r.manifestPath},
                    {QStringLiteral("logPath"), r.logPath},
                    {QStringLiteral("artifacts"), artifacts},
                    {QStringLiteral("diagnostics"), diags},
                    {QStringLiteral("manifest"), r.manifest},
                    {QStringLiteral("artifactAnalysis"), r.artifactAnalysis},
                    {QStringLiteral("sourceToArtifact"), r.sourceToArtifact},
                    {QStringLiteral("toolchainValidation"), r.toolchainValidation},
                    {QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings)},
                    {QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations)},
                    {QStringLiteral("tool"), toolObj()}};
    return out;
}

QJsonObject validationResultToJson(const DevelopmentValidationResult &r)
{
    QJsonObject out = r.result;
    if (out.isEmpty()) {
        out = QJsonObject{{QStringLiteral("schema"), QString::fromLatin1(kDevelopmentValidationResultSchema)},
                          {QStringLiteral("ok"), false},
                          {QStringLiteral("state"), r.state},
                          {QStringLiteral("error"), r.error.left(600)}};
    }
    out.insert(QStringLiteral("validationId"), r.validationId);
    out.insert(QStringLiteral("state"), r.state);
    out.insert(QStringLiteral("error"), r.error.left(600));
    out.insert(QStringLiteral("ok"), r.ok);
    out.insert(QStringLiteral("durationMs"), static_cast<double>(r.durationMs));
    out.insert(QStringLiteral("serialLogPath"), r.serialLogPath);
    out.insert(QStringLiteral("experimentResultPath"), r.experimentResultPath);
    out.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    out.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations));
    out.insert(QStringLiteral("tool"), toolObj());
    return out;
}

bool writeTextFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    if (path.trimmed().isEmpty())
        return false;
    QFileInfo fi(path);
    if (!fi.absoluteDir().exists()) {
        if (error)
            *error = trDev("Output directory does not exist: %1").arg(fi.absolutePath().left(200));
        return false;
    }
    if ((fi.exists() || fi.isSymLink()) && fi.isSymLink()) {
        if (error)
            *error = trDev("Output path is a symbolic link and is refused.");
        return false;
    }
    return labWriteFileAtomic(fi.absoluteFilePath(), bytes, overwrite, false, error);
}

QJsonObject buildSummaryJson(const DevelopmentBuildRecord &r)
{
    QJsonObject manifest;
    const QJsonDocument d = QJsonDocument::fromJson(r.manifestJson.toUtf8());
    if (d.isObject())
        manifest = d.object();
    QJsonObject out{{QStringLiteral("id"), r.id}, {QStringLiteral("profileId"), r.profileId}, {QStringLiteral("state"), r.state}, {QStringLiteral("backend"), r.backend}, {QStringLiteral("startedAt"), r.startedAt}, {QStringLiteral("finishedAt"), r.finishedAt}, {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)}, {QStringLiteral("sourceDigest"), r.sourceDigest}, {QStringLiteral("profileHash"), r.profileHash}, {QStringLiteral("error"), r.error.left(400)}, {QStringLiteral("sourceFileCount"), manifest.value(QStringLiteral("sourceFileCount")).toInt(manifest.value(QStringLiteral("sourceFiles")).toArray().size())}, {QStringLiteral("artifacts"), manifest.value(QStringLiteral("artifacts")).toArray()}, {QStringLiteral("diagnostics"), manifest.value(QStringLiteral("diagnostics")).toArray()}, {QStringLiteral("sourceToArtifact"), manifest.value(QStringLiteral("sourceToArtifact")).toObject()}, {QStringLiteral("primaryArtifactSha256"), manifest.value(QStringLiteral("primaryArtifactSha256")).toString()}};
    return out;
}

int runTemplate(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev template requires list or preview."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    if (sub == QStringLiteral("list")) {
        QJsonArray arr;
        for (const DevelopmentTemplateInfo &t : developmentTemplates())
            arr.append(developmentTemplateToJson(t));
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-templates.v1")},
                        {QStringLiteral("ok"), true},
                        {QStringLiteral("count"), arr.size()},
                        {QStringLiteral("templates"), arr},
                        {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const DevelopmentTemplateInfo &t : developmentTemplates())
                outLine(QStringLiteral("%1 | %2 | %3").arg(t.id, t.name, t.description.left(120)));
        }
        return kOk;
    }
    if (sub == QStringLiteral("preview")) {
        const QString templateId = cli.last(QStringLiteral("template"));
        const QString projectId = cli.last(QStringLiteral("project-id"));
        const QString projectName = cli.last(QStringLiteral("project-name"));
        const QString architecture = cli.last(QStringLiteral("architecture"), QStringLiteral("X64"));
        if (templateId.isEmpty() || projectId.isEmpty() || projectName.isEmpty())
            return fail(trDev("dev template preview requires --template, --project-id and --project-name."), cli, kUsage);
        const DevelopmentProjectPreview preview = previewDevelopmentProject(templateId, projectId, projectName, architecture, cliCancellationToken());
        if (!preview.ok)
            return fail(preview.error, cli, kInput);
        QJsonObject out = preview.preview;
        out.insert(QStringLiteral("ok"), true);
        out.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(out));
        else {
            const QJsonArray previewFiles = preview.preview.value(QStringLiteral("files")).toArray();
            outLine(trDev("Template preview: %1 file(s); existing files are never overwritten.").arg(previewFiles.size()));
            for (const QJsonValue &fv : previewFiles)
                outLine(QStringLiteral("  ") + fv.toObject().value(QStringLiteral("path")).toString().left(300));
        }
        return kOk;
    }
    return fail(trDev("Unknown dev template subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runWorkspace(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev workspace requires create|open|inspect|authorize|report|search."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    if (sub == QStringLiteral("create")) {
        DevelopmentProjectCreateOptions opts;
        opts.workspaceDir = cli.last(QStringLiteral("workspace"));
        opts.templateId = cli.last(QStringLiteral("template"));
        opts.projectId = cli.last(QStringLiteral("project-id"));
        opts.projectName = cli.last(QStringLiteral("project-name"));
        opts.architecture = cli.last(QStringLiteral("architecture"), QStringLiteral("X64"));
        opts.description = cli.last(QStringLiteral("description"));
        if (opts.workspaceDir.isEmpty() || opts.templateId.isEmpty() || opts.projectId.isEmpty() || opts.projectName.isEmpty())
            return fail(trDev("dev workspace create requires --workspace, --template, --project-id and --project-name."), cli, kUsage);
        const DevelopmentProjectCreateResult created = createDevelopmentProject(opts, cliCancellationToken());
        if (!created.ok)
            return fail(created.error, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-workspace-create.v1")},
                        {QStringLiteral("ok"), true},
                        {QStringLiteral("workspace"), created.workspaceDir},
                        {QStringLiteral("templateId"), created.templateId},
                        {QStringLiteral("projectId"), created.projectId},
                        {QStringLiteral("buildAuthorized"), created.buildAuthorized},
                        {QStringLiteral("createdFiles"), QJsonArray::fromStringList(created.createdFiles)},
                        {QStringLiteral("limitations"), QJsonArray::fromStringList(created.limitations)},
                        {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Created original development project '%1' at %2 (%3 file(s)); build is not authorized yet.").arg(created.projectId.left(80), created.workspaceDir, QString::number(created.createdFiles.size())));
        return kOk;
    }
    if (sub == QStringLiteral("authorize")) {
        const QString workspace = cli.last(QStringLiteral("workspace"));
        const bool deauthorize = cli.flag(QStringLiteral("deauthorize"));
        const QString reason = cli.last(QStringLiteral("reason"));
        if (workspace.isEmpty() || reason.isEmpty())
            return fail(trDev("dev workspace authorize requires --workspace and an explicit --reason."), cli, kUsage);
        QString err;
        if (!authorizeDevelopmentWorkspaceBuild(workspace, !deauthorize, reason, &err, cliCancellationToken()))
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-workspace-authorize.v1")},
                        {QStringLiteral("ok"), true},
                        {QStringLiteral("workspace"), QDir(workspace).absolutePath()},
                        {QStringLiteral("buildAuthorized"), !deauthorize},
                        {QStringLiteral("reason"), reason.left(300)},
                        {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(deauthorize ? trDev("Development workspace build authorization removed.") : trDev("Development workspace explicitly authorized for controlled builds."));
        return kOk;
    }
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev workspace %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    QString err;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error.isEmpty() ? err : ctx.error, cli, kInput);
    if (sub == QStringLiteral("open") || sub == QStringLiteral("inspect")) {
        QJsonObject inspectionJson = developmentSourceInspectionToJson(ctx.inspection);
        inspectionJson.insert(QStringLiteral("ok"), ctx.inspection.ok);
        inspectionJson.insert(QStringLiteral("tool"), toolObj());
        inspectionJson.insert(QStringLiteral("storePath"), ctx.storePath);
        inspectionJson.insert(QStringLiteral("storeSchemaVersion"), store.schemaVersion());
        inspectionJson.insert(QStringLiteral("databaseCreated"), ctx.databaseCreated);
        inspectionJson.insert(QStringLiteral("sourceRevisionId"), ctx.sourceRevisionId);
        store.close();
        if (cli.json)
            outLine(pretty(inspectionJson));
        else
            outLine(trDev("Workspace %1: project %2; %3 file(s); %4 package(s), %5 module(s), %6 platform(s); trust=%7; buildAuthorized=%8")
                        .arg(ctx.workspaceRoot, ctx.manifest.projectId, QString::number(ctx.inspection.fileCount))
                        .arg(ctx.inspection.packageCount)
                        .arg(ctx.inspection.moduleCount)
                        .arg(ctx.inspection.platformCount)
                        .arg(ctx.manifest.trustClass)
                        .arg(ctx.manifest.buildAuthorized ? QStringLiteral("yes") : QStringLiteral("no")));
        return kOk;
    }
    if (sub == QStringLiteral("report")) {
        const QJsonObject report = buildDevelopmentWorkspaceReport(store, ctx.manifest, ctx.inspection, &err);
        store.close();
        if (!report.value(QStringLiteral("ok")).toBool())
            return fail(err.isEmpty() ? report.value(QStringLiteral("error")).toString() : err, cli, kAnalysis);
        const QString format = cli.last(QStringLiteral("format"), QStringLiteral("json")).toLower();
        if (format != QStringLiteral("json") && format != QStringLiteral("markdown") && format != QStringLiteral("md"))
            return fail(trDev("dev workspace report format must be json or markdown."), cli, kUsage);
        QByteArray bytes;
        QJsonObject out = report;
        if (format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
            bytes = renderDevelopmentWorkspaceReportMarkdown(report).toUtf8();
        } else {
            out.insert(QStringLiteral("tool"), toolObj());
            bytes = QJsonDocument(out).toJson(QJsonDocument::Indented);
        }
        const QString output = cli.last(QStringLiteral("output"));
        if (!output.isEmpty()) {
            if (!writeTextFile(output, bytes, cli.flag(QStringLiteral("force")), &err))
                return fail(err, cli, kExport);
            QJsonObject w{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-workspace-report.v1")},
                          {QStringLiteral("ok"), true},
                          {QStringLiteral("output"), QFileInfo(output).absoluteFilePath()},
                          {QStringLiteral("bytes"), bytes.size()},
                          {QStringLiteral("format"), format},
                          {QStringLiteral("tool"), toolObj()}};
            if (cli.json)
                outLine(pretty(w));
            else
                outLine(trDev("Wrote metadata-only development workspace report (%1 bytes) to %2.").arg(bytes.size()).arg(QFileInfo(output).absoluteFilePath()));
        } else if (format == QStringLiteral("markdown") || format == QStringLiteral("md")) {
            std::cout << bytes.constData();
            if (!bytes.endsWith('\n'))
                std::cout << '\n';
        } else {
            outLine(pretty(out));
        }
        return kOk;
    }
    if (sub == QStringLiteral("search")) {
        const QString query = cli.last(QStringLiteral("query"));
        if (query.trimmed().isEmpty())
            return fail(trDev("dev workspace search requires --query TEXT."), cli, kUsage);
        const DevelopmentSearchResult result = searchDevelopmentSourceFiles(ctx.workspaceRoot, query, 200, cliCancellationToken());
        store.close();
        if (!result.ok)
            return fail(result.error, cli, kAnalysis);
        QJsonArray hits;
        for (const DevelopmentSearchHit &h : result.hits)
            hits.append(QJsonObject{{QStringLiteral("path"), h.path}, {QStringLiteral("line"), h.line}, {QStringLiteral("column"), h.column}, {QStringLiteral("excerpt"), h.excerpt}});
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-workspace-search.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("query"), result.query}, {QStringLiteral("scannedFiles"), result.scannedFiles}, {QStringLiteral("truncated"), result.truncated}, {QStringLiteral("hits"), hits}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const DevelopmentSearchHit &h : result.hits)
                outLine(QStringLiteral("%1:%2:%3: %4").arg(h.path, QString::number(h.line), QString::number(h.column), h.excerpt));
            if (result.hits.isEmpty())
                outLine(trDev("No source matches found within the inspected text bounds."));
        }
        return kOk;
    }
    store.close();
    return fail(trDev("Unknown dev workspace subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runToolchain(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev toolchain requires inspect|register|list|validate."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    if (sub == QStringLiteral("inspect")) {
        const DevelopmentToolchainInspection inspection = inspectDevelopmentToolchains(cli.last(QStringLiteral("dir")),
                                                                                       cli.last(QStringLiteral("edk2-source")), cliCancellationToken());
        if (!inspection.ok)
            return fail(inspection.error, cli, kInput);
        QJsonObject out = inspection.toJson();
        out.insert(QStringLiteral("edk2Readiness"), inspectDevelopmentEdk2Readiness(cli.last(QStringLiteral("edk2-source")), cliCancellationToken()).toJson());
        out.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Local UEFI build ready: %1; EDK II BaseTools build ready: %2; state: %3.")
                        .arg(inspection.localUefiBuildReady ? QStringLiteral("yes") : QStringLiteral("no"))
                        .arg(inspection.edk2BuildReady ? QStringLiteral("yes") : QStringLiteral("no"), inspection.compatibilityState));
        return kOk;
    }
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev toolchain %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("register")) {
        DevelopmentToolchainRegisterOptions opts;
        opts.id = cli.last(QStringLiteral("id"));
        opts.name = cli.last(QStringLiteral("name"));
        opts.explicitDirectory = cli.last(QStringLiteral("dir"));
        opts.edk2SourcePath = cli.last(QStringLiteral("edk2-source"));
        if (opts.id.isEmpty() || opts.name.isEmpty()) {
            store.close();
            return fail(trDev("dev toolchain register requires --id and --name."), cli, kUsage);
        }
        DevelopmentToolchainRecord rec;
        const bool ok = registerDevelopmentToolchain(store, opts, &rec, &err, cliCancellationToken());
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-toolchain.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("toolchain"), QJsonObject{{QStringLiteral("id"), rec.id}, {QStringLiteral("name"), rec.name}, {QStringLiteral("kind"), rec.kind}, {QStringLiteral("sourceRoot"), rec.sourceRoot}, {QStringLiteral("inspection"), lookupDevelopmentToolchainJson(rec)}, {QStringLiteral("validation"), parseJsonFile(QString(), 1, nullptr)}}}, {QStringLiteral("tool"), toolObj()}};
        // Avoid parseJsonFile on empty path; use stored validation JSON directly.
        out.insert(QStringLiteral("toolchain"), QJsonObject{{QStringLiteral("id"), rec.id}, {QStringLiteral("name"), rec.name}, {QStringLiteral("kind"), rec.kind}, {QStringLiteral("sourceRoot"), rec.sourceRoot}, {QStringLiteral("inspection"), lookupDevelopmentToolchainJson(rec)}, {QStringLiteral("validation"), QJsonDocument::fromJson(rec.validationJson.toUtf8()).object()}});
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Registered local toolchain '%1' (%2).").arg(rec.id.left(60), rec.name.left(100)));
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        QJsonArray arr;
        for (const DevelopmentToolchainRecord &t : store.listToolchains(&err)) {
            arr.append(QJsonObject{{QStringLiteral("id"), t.id}, {QStringLiteral("name"), t.name}, {QStringLiteral("kind"), t.kind}, {QStringLiteral("sourceRoot"), t.sourceRoot}, {QStringLiteral("registeredAt"), t.registeredAt}, {QStringLiteral("validatedAt"), t.validatedAt}, {QStringLiteral("tools"), lookupDevelopmentToolchainJson(t).value(QStringLiteral("tools")).toArray().size()}, {QStringLiteral("localUefiBuildReady"), lookupDevelopmentToolchainJson(t).value(QStringLiteral("localUefiBuildReady")).toBool(false)}, {QStringLiteral("edk2BuildReady"), lookupDevelopmentToolchainJson(t).value(QStringLiteral("edk2BuildReady")).toBool(false)}, {QStringLiteral("validation"), QJsonDocument::fromJson(t.validationJson.toUtf8()).object()}});
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-toolchain-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("toolchains"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr) {
                const QJsonObject t = v.toObject();
                outLine(QStringLiteral("%1 | %2 | %3").arg(t.value(QStringLiteral("id")).toString(), t.value(QStringLiteral("name")).toString(), t.value(QStringLiteral("validation")).toObject().value(QStringLiteral("status")).toString()));
            }
        }
        return kOk;
    }
    if (sub == QStringLiteral("validate")) {
        const QString id = cli.last(QStringLiteral("id"));
        if (id.isEmpty()) {
            store.close();
            return fail(trDev("dev toolchain validate requires --id ID."), cli, kUsage);
        }
        QJsonObject validation;
        const bool ok = validateAndRefreshDevelopmentToolchain(store, id, cli.last(QStringLiteral("backend")), &validation, &err, cliCancellationToken());
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-toolchain-validate.v1")},
                        {QStringLiteral("ok"), validation.value(QStringLiteral("status")).toString() == QStringLiteral("valid")},
                        {QStringLiteral("toolchainId"), id.left(80)},
                        {QStringLiteral("validation"), validation},
                        {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Toolchain %1 validation status: %2 (backend ready: %3).").arg(id.left(60), validation.value(QStringLiteral("status")).toString(), validation.value(QStringLiteral("backendReady")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")));
        return out.value(QStringLiteral("ok")).toBool() ? kOk : kAnalysis;
    }
    store.close();
    return fail(trDev("Unknown dev toolchain subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runBuildProfile(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev build-profile requires save|list|show."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev build-profile %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("save")) {
        const QString profilePath = cli.last(QStringLiteral("profile"));
        if (profilePath.isEmpty()) {
            store.close();
            return fail(trDev("dev build-profile save requires --profile FILE."), cli, kUsage);
        }
        const QJsonObject raw = parseJsonFile(profilePath, 256 * 1024, &err);
        if (raw.isEmpty()) {
            store.close();
            return fail(err.isEmpty() ? trDev("Build profile file is empty or unreadable.") : err, cli, kInput);
        }
        const DevelopmentBuildProfile profile = developmentBuildProfileFromJson(raw, &err);
        if (!err.isEmpty()) {
            store.close();
            return fail(err, cli, kInput);
        }
        const bool ok = saveDevelopmentBuildProfile(store, profile, cli.flag(QStringLiteral("replace")), &err);
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-build-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profile"), developmentBuildProfileToJson(profile)}, {QStringLiteral("profileHash"), developmentBuildProfileHash(profile)}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Saved validated structured build profile '%1' (%2); arbitrary command configuration is rejected.").arg(profile.id.left(60), profile.name.left(100)));
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        QJsonArray arr;
        for (const DevelopmentBuildProfileRecord &p : store.listBuildProfiles(QString(), &err)) {
            const QJsonObject obj = QJsonDocument::fromJson(p.profileJson.toUtf8()).object();
            const DevelopmentBuildProfile parsed = developmentBuildProfileFromJson(obj, nullptr);
            arr.append(QJsonObject{{QStringLiteral("id"), p.id}, {QStringLiteral("name"), p.name}, {QStringLiteral("projectId"), p.projectId}, {QStringLiteral("profile"), obj}, {QStringLiteral("profileHash"), developmentBuildProfileHash(parsed)}, {QStringLiteral("updatedAt"), p.updatedAt}});
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-build-profile-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profiles"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr)
                outLine(QStringLiteral("%1 | %2 | %3").arg(v.toObject().value(QStringLiteral("id")).toString(), v.toObject().value(QStringLiteral("name")).toString(), v.toObject().value(QStringLiteral("profileHash")).toString().left(16)));
        }
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        const QString id = cli.last(QStringLiteral("id"), cli.last(QStringLiteral("profile")));
        if (id.isEmpty()) {
            store.close();
            return fail(trDev("dev build-profile show requires --id ID."), cli, kUsage);
        }
        DevelopmentBuildProfileRecord p;
        const bool ok = store.buildProfile(id, p, &err);
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        const QJsonObject obj = QJsonDocument::fromJson(p.profileJson.toUtf8()).object();
        const DevelopmentBuildProfile parsed = developmentBuildProfileFromJson(obj, nullptr);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-build-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("id"), p.id}, {QStringLiteral("name"), p.name}, {QStringLiteral("projectId"), p.projectId}, {QStringLiteral("profile"), obj}, {QStringLiteral("profileHash"), developmentBuildProfileHash(parsed)}, {QStringLiteral("createdAt"), p.createdAt}, {QStringLiteral("updatedAt"), p.updatedAt}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(pretty(obj));
        return kOk;
    }
    store.close();
    return fail(trDev("Unknown dev build-profile subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runBuild(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev build requires run|history|show|compare."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev build %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    if (sub == QStringLiteral("run")) {
        const QString profileId = cli.last(QStringLiteral("profile"));
        if (profileId.isEmpty())
            return fail(trDev("dev build run requires --profile PROFILE_ID."), cli, kUsage);
        const DevelopmentBuildResult result = runDevelopmentBuild(workspace, profileId, cliCancellationToken());
        QJsonObject out = buildResultToJson(result);
        const QString corpusDir = cli.last(QStringLiteral("corpus"));
        if (!corpusDir.isEmpty() && result.ok) {
            CorpusIndex corpus;
            QString corpusErr;
            if (!corpus.open(corpusDir, &corpusErr) || !corpus.open(corpusDir, &corpusErr)) {
                out.insert(QStringLiteral("corpusIndexError"), corpusErr.left(300));
            } else {
                DevelopmentStore store;
                DevelopmentWorkspaceContext ctx;
                QString ierr;
                if (openDevelopmentWorkspace(workspace, store, &ctx, true, false, CancellationToken{})) {
                    if (!indexDevelopmentWorkspaceInCorpus(corpus, ctx, &ierr) || !indexDevelopmentBuildInCorpus(corpus, store, result.buildId, &ierr))
                        out.insert(QStringLiteral("corpusIndexError"), ierr.left(300));
                    else
                        out.insert(QStringLiteral("corpusIndexed"), true);
                    store.close();
                }
                corpus.close();
            }
        }
        const QString output = cli.last(QStringLiteral("output"));
        if (!output.isEmpty()) {
            QString werr;
            if (!writeTextFile(output, QJsonDocument(out).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), &werr))
                return fail(werr, cli, kExport);
        }
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Build %1: state=%2; %3 artifact(s); primary %4 SHA-256 %5; diagnostics %6.")
                        .arg(result.buildId.left(60), result.state, QString::number(result.artifacts.size()),
                             QFileInfo(result.outputPath).fileName().left(80), result.outputSha256.left(16))
                        .arg(result.diagnostics.size()));
        if (result.state == QStringLiteral("cancelled"))
            return kCancelled;
        if (!result.ok) {
            if (!cli.json)
                errOut(result.error.isEmpty() ? trDev("Development build failed.") : result.error, false);
            return kAnalysis;
        }
        return kOk;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("history") || sub == QStringLiteral("list")) {
        int limit = 100;
        bool ok = false;
        const int parsed = cli.last(QStringLiteral("limit"), QStringLiteral("100")).toInt(&ok);
        if (ok)
            limit = std::clamp(parsed, 1, 1000);
        QJsonArray arr;
        for (const DevelopmentBuildRecord &b : store.listBuilds(limit, &err))
            arr.append(buildSummaryJson(b));
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-build-history.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("builds"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr) {
                const QJsonObject b = v.toObject();
                outLine(QStringLiteral("%1 | %2 | %3 | %4 ms | %5").arg(b.value(QStringLiteral("id")).toString(), b.value(QStringLiteral("profileId")).toString(), b.value(QStringLiteral("state")).toString()).arg(static_cast<qint64>(b.value(QStringLiteral("durationMs")).toDouble())).arg(b.value(QStringLiteral("sourceDigest")).toString().left(16)));
            }
        }
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        const QString id = cli.last(QStringLiteral("build"));
        if (id.isEmpty()) {
            store.close();
            return fail(trDev("dev build show requires --build ID."), cli, kUsage);
        }
        DevelopmentBuildRecord rec;
        if (!store.build(id, rec, &err)) {
            store.close();
            return fail(err, cli, kInput);
        }
        QJsonObject manifest = QJsonDocument::fromJson(rec.manifestJson.toUtf8()).object();
        QJsonArray storedArtifacts;
        for (const DevelopmentBuildArtifactRecord &a : store.buildArtifacts(id, &err)) {
            QJsonObject ao{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(a.path).left(500)}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}, {QStringLiteral("metadata"), QJsonDocument::fromJson(a.metadataJson.toUtf8()).object()}};
            storedArtifacts.append(ao);
        }
        store.close();
        if (cli.flag(QStringLiteral("manifest-only")) || !cli.json) {
            QJsonObject out = manifest;
            out.insert(QStringLiteral("tool"), toolObj());
            if (cli.json)
                outLine(pretty(out));
            else
                outLine(trDev("Build %1 (%2): state=%3; sourceDigest=%4; %5 artifact(s); diagnostics=%6.")
                            .arg(rec.id.left(80))
                            .arg(rec.profileId.left(80))
                            .arg(rec.state.left(24))
                            .arg(rec.sourceDigest.left(16))
                            .arg(storedArtifacts.size())
                            .arg(manifest.value(QStringLiteral("diagnostics")).toArray().size()));
        } else {
            QJsonObject out = manifest;
            out.insert(QStringLiteral("record"), QJsonObject{{QStringLiteral("id"), rec.id}, {QStringLiteral("profileId"), rec.profileId}, {QStringLiteral("state"), rec.state}, {QStringLiteral("backend"), rec.backend}, {QStringLiteral("startedAt"), rec.startedAt}, {QStringLiteral("finishedAt"), rec.finishedAt}, {QStringLiteral("durationMs"), static_cast<double>(rec.durationMs)}, {QStringLiteral("sourceDigest"), rec.sourceDigest}, {QStringLiteral("profileHash"), rec.profileHash}, {QStringLiteral("error"), rec.error.left(400)}, {QStringLiteral("createdAt"), rec.createdAt}});
            out.insert(QStringLiteral("storedArtifacts"), storedArtifacts);
            out.insert(QStringLiteral("logExcerpt"), rec.logExcerpt.left(8000));
            out.insert(QStringLiteral("tool"), toolObj());
            outLine(pretty(out));
        }
        return kOk;
    }
    if (sub == QStringLiteral("compare")) {
        const QString left = cli.last(QStringLiteral("left"));
        const QString right = cli.last(QStringLiteral("right"));
        if (left.isEmpty() || right.isEmpty()) {
            store.close();
            return fail(trDev("dev build compare requires --left BUILD_ID and --right BUILD_ID."), cli, kUsage);
        }
        QJsonObject result;
        const bool ok = storeDevelopmentBuildComparison(store, left, right, &result, &err);
        store.close();
        if (!ok)
            return fail(err, cli, kAnalysis);
        result.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(result));
        else
            outLine(trDev("Build comparison %1 vs %2: identicalArtifactHashes=%3; %4").arg(left.left(60), right.left(60), result.value(QStringLiteral("identicalArtifactHashes")).toBool() ? QStringLiteral("yes") : QStringLiteral("no"), result.value(QStringLiteral("conclusion")).toString().left(300)));
        return result.value(QStringLiteral("identicalArtifactHashes")).toBool() ? kOk : kCompare;
    }
    store.close();
    return fail(trDev("Unknown dev build subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runArtifact(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev artifact requires list|inspect."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev artifact %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("list")) {
        const QString buildFilter = cli.last(QStringLiteral("build"));
        QJsonArray arr;
        for (const DevelopmentBuildRecord &b : store.listBuilds(200, &err)) {
            if (!buildFilter.isEmpty() && b.id != buildFilter)
                continue;
            for (const DevelopmentBuildArtifactRecord &a : store.buildArtifacts(b.id, &err)) {
                QString currentSha;
                const bool currentOk = labSha256File(a.path, 32 * 1024 * 1024, currentSha, nullptr);
                arr.append(QJsonObject{{QStringLiteral("buildId"), b.id}, {QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(a.path).left(500)}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}, {QStringLiteral("exists"), QFileInfo::exists(a.path)}, {QStringLiteral("currentHashMatches"), currentOk && currentSha.compare(a.sha256, Qt::CaseInsensitive) == 0}});
            }
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-artifact-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("artifacts"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr) {
                const QJsonObject a = v.toObject();
                outLine(QStringLiteral("%1 | %2 | %3 | %4 | %5").arg(a.value(QStringLiteral("buildId")).toString(), a.value(QStringLiteral("id")).toString(), a.value(QStringLiteral("kind")).toString(), a.value(QStringLiteral("sha256")).toString().left(16), a.value(QStringLiteral("currentHashMatches")).toBool() ? QStringLiteral("verified") : QStringLiteral("missing-or-changed")));
            }
        }
        return kOk;
    }
    if (sub == QStringLiteral("inspect")) {
        const QString buildId = cli.last(QStringLiteral("build"));
        const QString artifactId = cli.last(QStringLiteral("artifact"));
        if (buildId.isEmpty()) {
            store.close();
            return fail(trDev("dev artifact inspect requires --build BUILD_ID and optional --artifact ID."), cli, kUsage);
        }
        DevelopmentBuildRecord rec;
        if (!store.build(buildId, rec, &err)) {
            store.close();
            return fail(err, cli, kInput);
        }
        const QVector<DevelopmentBuildArtifactRecord> arts = store.buildArtifacts(buildId, &err);
        const DevelopmentBuildArtifactRecord *chosen = nullptr;
        for (const DevelopmentBuildArtifactRecord &a : arts) {
            if (artifactId.isEmpty() ? a.kind == QStringLiteral("uefi_application") : a.id == artifactId) {
                chosen = &a;
                break;
            }
        }
        if (!chosen && artifactId.isEmpty() && !arts.isEmpty())
            chosen = &arts.first();
        if (!chosen) {
            store.close();
            return fail(trDev("Requested build artifact was not found in the registered build."), cli, kInput);
        }
        const QString artifactPath = chosen->path;
        const QString artifactSha = chosen->sha256;
        const QString artifactKind = chosen->kind;
        const qint64 artifactSize = chosen->size;
        const QJsonObject artifactMetadata = QJsonDocument::fromJson(chosen->metadataJson.toUtf8()).object();
        const QJsonObject manifest = QJsonDocument::fromJson(rec.manifestJson.toUtf8()).object();
        store.close();
        QString currentSha;
        const bool readOk = labSha256File(artifactPath, 32 * 1024 * 1024, currentSha, nullptr);
        const bool currentOk = readOk && currentSha.compare(artifactSha, Qt::CaseInsensitive) == 0;
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.artifact-inspection.v1")},
                        {QStringLiteral("ok"), currentOk},
                        {QStringLiteral("error"), currentOk ? QString() : trDev("Registered artifact is missing or changed since the recorded build; metadata is shown for provenance only.")},
                        {QStringLiteral("buildId"), buildId},
                        {QStringLiteral("artifactId"), chosen->id},
                        {QStringLiteral("artifactKind"), artifactKind},
                        {QStringLiteral("sha256"), artifactSha},
                        {QStringLiteral("currentSha256"), readOk ? currentSha : QString()},
                        {QStringLiteral("verifiedCurrent"), currentOk},
                        {QStringLiteral("size"), static_cast<double>(artifactSize)},
                        {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(artifactPath).left(500)},
                        {QStringLiteral("summary"), trDev("Artifact %1 (%2) for build %3; SHA-256 %4; current file verified=%5.").arg(chosen->id.left(80), artifactKind.left(48), buildId.left(80), artifactSha.left(24), currentOk ? QStringLiteral("yes") : QStringLiteral("no"))},
                        {QStringLiteral("limitation"), trDev("Artifact inspection reports recorded metadata and static PE/executable analysis only; it does not prove runtime behavior, source statement correspondence or security equivalence. Original artifact bytes are not modified.")},
                        {QStringLiteral("metadata"), artifactMetadata},
                        {QStringLiteral("artifactAnalysis"), manifest.value(QStringLiteral("artifactAnalysis")).toObject()},
                        {QStringLiteral("sourceToArtifact"), manifest.value(QStringLiteral("sourceToArtifact")).toObject()},
                        {QStringLiteral("buildProvenance"), QJsonObject{{QStringLiteral("buildId"), buildId}, {QStringLiteral("profileId"), rec.profileId}, {QStringLiteral("sourceDigest"), rec.sourceDigest}, {QStringLiteral("profileHash"), rec.profileHash}, {QStringLiteral("toolchain"), manifest.value(QStringLiteral("toolchain")).toObject()}}},
                        {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(out.value(QStringLiteral("summary")).toString());
        return currentOk ? kOk : kAnalysis;
    }
    store.close();
    return fail(trDev("Unknown dev artifact subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runValidationProfile(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev validation-profile requires save|create|list|show."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev validation-profile %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("save") || sub == QStringLiteral("create")) {
        DevelopmentValidationProfile profile;
        if (sub == QStringLiteral("save")) {
            const QString path = cli.last(QStringLiteral("profile"));
            if (path.isEmpty()) {
                store.close();
                return fail(trDev("dev validation-profile save requires --profile FILE."), cli, kUsage);
            }
            const QJsonObject raw = parseJsonFile(path, 256 * 1024, &err);
            if (raw.isEmpty()) {
                store.close();
                return fail(err.isEmpty() ? trDev("Validation profile file is empty or unreadable.") : err, cli, kInput);
            }
            profile = developmentValidationProfileFromJson(raw, &err);
            if (!err.isEmpty()) {
                store.close();
                return fail(err, cli, kInput);
            }
        } else {
            profile.id = cli.last(QStringLiteral("id"));
            profile.name = cli.last(QStringLiteral("name"));
            profile.projectId = cli.last(QStringLiteral("project-id"), ctx.manifest.projectId);
            profile.architecture = normalizedDevelopmentArchitecture(cli.last(QStringLiteral("architecture"), QStringLiteral("X64")));
            const QString defaultPlatform = profile.architecture == QStringLiteral("X64")       ? QStringLiteral("x86_64_q35_ovmf")
                                            : profile.architecture == QStringLiteral("IA32")    ? QStringLiteral("ia32_q35_ovmf")
                                            : profile.architecture == QStringLiteral("AARCH64") ? QStringLiteral("aarch64_virt_qemu_efi")
                                            : profile.architecture == QStringLiteral("RISCV64") ? QStringLiteral("riscv64_virt_edk2")
                                                                                                : QString();
            profile.platformId = cli.last(QStringLiteral("platform"), defaultPlatform);
            for (const QString &m : cli.all(QStringLiteral("marker")))
                if (!m.trimmed().isEmpty() && !profile.expectedMarkers.contains(m.trimmed()))
                    profile.expectedMarkers.append(m.trimmed());
            for (const QString &s : cli.all(QStringLiteral("serial-contains")))
                if (!s.trimmed().isEmpty() && !profile.expectedSerialContains.contains(s.trimmed()))
                    profile.expectedSerialContains.append(s.trimmed());
            if (cli.has(QStringLiteral("completion")))
                profile.completionMarker = cli.last(QStringLiteral("completion"));
            if (cli.has(QStringLiteral("timeout-ms"))) {
                bool ok = false;
                const int v = cli.last(QStringLiteral("timeout-ms")).toInt(&ok);
                if (!ok) {
                    store.close();
                    return fail(trDev("Invalid --timeout-ms value."), cli, kUsage);
                }
                profile.timeoutMs = v;
            }
            if (cli.has(QStringLiteral("machine")))
                profile.machine = cli.last(QStringLiteral("machine"));
            if (cli.has(QStringLiteral("accel")))
                profile.acceleration = cli.last(QStringLiteral("accel"));
            if (cli.has(QStringLiteral("cpu")))
                profile.cpuModel = cli.last(QStringLiteral("cpu"));
            if (cli.has(QStringLiteral("memory-mib")))
                profile.memoryMiB = cli.last(QStringLiteral("memory-mib")).toInt();
            if (!validateDevelopmentValidationProfile(profile, &err)) {
                store.close();
                return fail(err, cli, kInput);
            }
        }
        const bool ok = saveDevelopmentValidationProfile(store, profile, cli.flag(QStringLiteral("replace")), &err);
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-validation-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profile"), developmentValidationProfileToJson(profile)}, {QStringLiteral("profileHash"), developmentValidationProfileHash(profile)}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Saved validated development validation profile '%1' (%2).").arg(profile.id.left(60), profile.name.left(100)));
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        QJsonArray arr;
        const QJsonObject prefs = store.preferences(&err);
        for (auto it = prefs.constBegin(); it != prefs.constEnd(); ++it) {
            if (!it.key().startsWith(QStringLiteral("valprof:")))
                continue;
            const QJsonObject p = it.value().toObject();
            arr.append(QJsonObject{{QStringLiteral("id"), it.key().mid(8)}, {QStringLiteral("profile"), p}});
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-validation-profile-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profiles"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr)
                outLine(QStringLiteral("%1 | %2").arg(v.toObject().value(QStringLiteral("id")).toString(), v.toObject().value(QStringLiteral("profile")).toObject().value(QStringLiteral("name")).toString()));
        }
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        const QString id = cli.last(QStringLiteral("id"), cli.last(QStringLiteral("profile")));
        DevelopmentValidationProfile profile;
        const bool ok = loadDevelopmentValidationProfile(store, id, profile, &err);
        store.close();
        if (!ok)
            return fail(err, cli, kInput);
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-validation-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profile"), developmentValidationProfileToJson(profile)}, {QStringLiteral("profileHash"), developmentValidationProfileHash(profile)}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(pretty(developmentValidationProfileToJson(profile)));
        return kOk;
    }
    store.close();
    return fail(trDev("Unknown dev validation-profile subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runValidation(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2)
        return fail(trDev("dev validation requires run|history|show|compare."), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev validation %1 requires --workspace DIR.").arg(sub.left(30)), cli, kUsage);
    if (sub == QStringLiteral("run")) {
        const QString buildId = cli.last(QStringLiteral("build"));
        const QString profileId = cli.last(QStringLiteral("profile"));
        if (buildId.isEmpty() || profileId.isEmpty())
            return fail(trDev("dev validation run requires --build BUILD_ID and --profile VALIDATION_PROFILE_ID."), cli, kUsage);
        DevelopmentValidationResult result = runDevelopmentValidation(workspace, buildId, profileId, cliCancellationToken());
        QJsonObject out = validationResultToJson(result);
        const QString corpusDir = cli.last(QStringLiteral("corpus"));
        if (!corpusDir.isEmpty() && result.ok) {
            CorpusIndex corpus;
            QString cerr;
            if (!corpus.open(corpusDir, &cerr) || !corpus.open(corpusDir, &cerr)) {
                out.insert(QStringLiteral("corpusIndexError"), cerr.left(300));
            } else {
                DevelopmentStore store;
                DevelopmentWorkspaceContext ctx;
                QString ierr;
                if (openDevelopmentWorkspace(workspace, store, &ctx, true, false, CancellationToken{})) {
                    if (!indexDevelopmentWorkspaceInCorpus(corpus, ctx, &ierr) || !indexDevelopmentValidationInCorpus(corpus, store, result.validationId, &ierr))
                        out.insert(QStringLiteral("corpusIndexError"), ierr.left(300));
                    else
                        out.insert(QStringLiteral("corpusIndexed"), true);
                    store.close();
                }
                corpus.close();
            }
        }
        const QString output = cli.last(QStringLiteral("output"));
        if (!output.isEmpty()) {
            QString werr;
            if (!writeTextFile(output, QJsonDocument(out).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), &werr))
                return fail(werr, cli, kExport);
        }
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Validation %1: state=%2; build=%3; observed markers=%4; missing assertions=%5.")
                        .arg(result.validationId.left(60), result.state, buildId.left(60))
                        .arg(result.experimentSummary.value(QStringLiteral("markerCount")).toInt())
                        .arg(result.result.value(QStringLiteral("missingAssertions")).toArray().size()));
        if (result.state == QStringLiteral("cancelled"))
            return kCancelled;
        return result.ok ? kOk : kAnalysis;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("history") || sub == QStringLiteral("list")) {
        QJsonArray arr;
        for (const DevelopmentValidationRecord &v : store.listValidations(QString(), &err)) {
            const QJsonObject r = QJsonDocument::fromJson(v.resultJson.toUtf8()).object();
            arr.append(QJsonObject{{QStringLiteral("id"), v.id}, {QStringLiteral("buildId"), v.buildId}, {QStringLiteral("profileId"), v.profileId}, {QStringLiteral("state"), v.state}, {QStringLiteral("createdAt"), v.createdAt}, {QStringLiteral("missingAssertions"), r.value(QStringLiteral("missingAssertions")).toArray()}, {QStringLiteral("runtime"), r.value(QStringLiteral("runtime")).toObject()}, {QStringLiteral("firmware"), r.value(QStringLiteral("firmware")).toObject()}});
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-validation-history.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("validations"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else {
            for (const QJsonValue &v : arr)
                outLine(QStringLiteral("%1 | %2 | %3 | %4").arg(v.toObject().value(QStringLiteral("id")).toString(), v.toObject().value(QStringLiteral("buildId")).toString(), v.toObject().value(QStringLiteral("profileId")).toString(), v.toObject().value(QStringLiteral("state")).toString()));
        }
        return kOk;
    }
    if (sub == QStringLiteral("show")) {
        const QString id = cli.last(QStringLiteral("validation"));
        if (id.isEmpty()) {
            store.close();
            return fail(trDev("dev validation show requires --validation ID."), cli, kUsage);
        }
        DevelopmentValidationRecord rec;
        if (!store.validation(id, rec, &err)) {
            store.close();
            return fail(err, cli, kInput);
        }
        store.close();
        QJsonObject result = QJsonDocument::fromJson(rec.resultJson.toUtf8()).object();
        result.insert(QStringLiteral("validationId"), rec.id);
        result.insert(QStringLiteral("buildId"), rec.buildId);
        result.insert(QStringLiteral("state"), rec.state);
        result.insert(QStringLiteral("recordedAt"), rec.createdAt);
        result.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(result));
        else
            outLine(trDev("Validation %1 (%2): build=%3; state=%4; assertions=%5; missing=%6.")
                        .arg(rec.id, rec.profileId, rec.buildId, rec.state, QString::number(result.value(QStringLiteral("assertions")).toArray().size()),
                             QString::number(result.value(QStringLiteral("missingAssertions")).toArray().size())));
        return kOk;
    }
    if (sub == QStringLiteral("compare")) {
        const QString left = cli.last(QStringLiteral("left"));
        const QString right = cli.last(QStringLiteral("right"));
        if (left.isEmpty() || right.isEmpty()) {
            store.close();
            return fail(trDev("dev validation compare requires --left VALIDATION_ID and --right VALIDATION_ID."), cli, kUsage);
        }
        QJsonObject result;
        const bool ok = storeDevelopmentValidationComparison(store, left, right, &result, &err);
        store.close();
        if (!ok)
            return fail(err, cli, kAnalysis);
        result.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(result));
        else
            outLine(trDev("Validation comparison %1 vs %2: stateChanged=%3; markers added=%4 removed=%5; %6")
                        .arg(left.left(60), right.left(60), result.value(QStringLiteral("stateChanged")).toBool() ? QStringLiteral("yes") : QStringLiteral("no"))
                        .arg(result.value(QStringLiteral("markersAdded")).toArray().size())
                        .arg(result.value(QStringLiteral("markersRemoved")).toArray().size())
                        .arg(result.value(QStringLiteral("conclusion")).toString().left(260)));
        return result.value(QStringLiteral("stateChanged")).toBool() ? kCompare : kOk;
    }
    store.close();
    return fail(trDev("Unknown dev validation subcommand '%1'.").arg(sub.left(40)), cli, kUsage);
}

int runCorpus(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2 || cli.positional.at(1) != QStringLiteral("index"))
        return fail(trDev("dev corpus requires index --workspace DIR --corpus CORPUS_DIR."), cli, kUsage);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    const QString corpusDir = cli.last(QStringLiteral("corpus"));
    if (workspace.isEmpty() || corpusDir.isEmpty())
        return fail(trDev("dev corpus index requires --workspace DIR and --corpus CORPUS_DIR."), cli, kUsage);
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error, cli, kInput);
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(corpusDir, &err)) {
        store.close();
        return fail(err, cli, kInput);
    }
    int builds = 0, validations = 0, comparisons = 0, buildMatrices = 0, validationMatrices = 0;
    bool ok = indexDevelopmentWorkspaceInCorpus(corpus, ctx, &err);
    if (ok) {
        for (const DevelopmentBuildRecord &b : store.listBuilds(200, &err)) {
            if (!indexDevelopmentBuildInCorpus(corpus, store, b.id, &err)) {
                ok = false;
                break;
            }
            ++builds;
        }
    }
    if (ok) {
        for (const DevelopmentValidationRecord &v : store.listValidations(QString(), &err)) {
            if (!indexDevelopmentValidationInCorpus(corpus, store, v.id, &err)) {
                ok = false;
                break;
            }
            ++validations;
        }
    }
    if (ok) {
        for (const DevelopmentComparisonRecord &c : store.listComparisons(QString(), &err)) {
            if (!indexDevelopmentComparisonInCorpus(corpus, store, c.id, &err)) {
                ok = false;
                break;
            }
            ++comparisons;
        }
    }
    if (ok) {
        for (const DevelopmentBuildMatrixRecord &m : store.listBuildMatrices(100, &err)) {
            if (!indexDevelopmentBuildMatrixInCorpus(corpus, store, m.id, &err)) {
                ok = false;
                break;
            }
            ++buildMatrices;
        }
    }
    if (ok) {
        for (const DevelopmentValidationMatrixRecord &m : store.listValidationMatrices(100, &err)) {
            if (!indexDevelopmentValidationMatrixInCorpus(corpus, store, m.id, &err)) {
                ok = false;
                break;
            }
            ++validationMatrices;
        }
    }
    store.close();
    corpus.close();
    if (!ok)
        return fail(err, cli, kAnalysis);
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-corpus-index.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("corpus"), QDir(corpusDir).absolutePath()}, {QStringLiteral("indexed"), QJsonObject{{QStringLiteral("projects"), 1}, {QStringLiteral("sourceRevisions"), 1}, {QStringLiteral("builds"), builds}, {QStringLiteral("validations"), validations}, {QStringLiteral("comparisons"), comparisons}, {QStringLiteral("buildMatrices"), buildMatrices}, {QStringLiteral("validationMatrices"), validationMatrices}}}, {QStringLiteral("note"), trDev("Metadata-only development records were added to existing lab_records kinds; no source trees or executable payloads were copied into the corpus.")}, {QStringLiteral("tool"), toolObj()}};
    if (cli.json)
        outLine(pretty(out));
    else
        outLine(trDev("Indexed development metadata into corpus: %1 build(s), %2 validation(s), %3 comparison(s), %4 build matrix(es), %5 validation matrix(es).").arg(builds).arg(validations).arg(comparisons).arg(buildMatrices).arg(validationMatrices));
    return kOk;
}

} // namespace

int runArch(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2 || (cli.positional.at(1) != QStringLiteral("list")))
        return fail(trDev("dev arch requires list [--workspace DIR] --json."), cli, kUsage);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (!workspace.isEmpty() && !QFileInfo::exists(developmentStorePath(workspace)))
        return fail(trDev("Development workspace store does not exist yet: %1").arg(workspace.left(240)), cli, kInput);
    const DevelopmentArchitectureCatalog catalog = inspectDevelopmentArchitectures(workspace, cliCancellationToken());
    QJsonObject out = catalog.toJson();
    out.insert(QStringLiteral("tool"), toolObj());
    if (cli.json)
        outLine(pretty(out));
    else {
        for (const auto &a : catalog.architectures)
            outLine(QStringLiteral("%1 | state=%2 | compiler=%3 | buildBackend=%4 | platform=%5 | verifiedBuilds=%6 | verifiedValidations=%7")
                        .arg(a.architecture, a.state, a.compilerAvailable ? QStringLiteral("available") : QStringLiteral("unavailable"),
                             a.buildBackendAvailable ? QStringLiteral("available") : QStringLiteral("unavailable"),
                             a.virtualPlatformAvailable ? QStringLiteral("available") : QStringLiteral("unavailable"))
                        .arg(a.recordedCompletedBuilds)
                        .arg(a.recordedPassedValidations));
    }
    return kOk;
}

int runPlatform(const ParsedDevCli &cli)
{
    if (cli.positional.size() < 2 || (cli.positional.at(1) != QStringLiteral("list")))
        return fail(trDev("dev platform requires list [--workspace DIR] --json."), cli, kUsage);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    const DevelopmentArchitectureCatalog catalog = inspectDevelopmentArchitectures(workspace, cliCancellationToken());
    QJsonArray plats;
    for (const auto &p : catalog.platforms)
        plats.append(p.toJson());
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-platform-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("platforms"), plats}, {QStringLiteral("tool"), toolObj()}};
    if (cli.json)
        outLine(pretty(out));
    else {
        for (const auto &p : catalog.platforms)
            outLine(QStringLiteral("%1 | %2 | state=%3 | emulator=%4 | firmware=%5 | missing=%6")
                        .arg(p.id, p.architecture, p.validationState, p.emulatorAvailable ? p.emulatorId : QStringLiteral("unavailable"),
                             p.trustedFirmwareAvailable ? QStringLiteral("trusted") : QStringLiteral("unavailable"), p.missingPrerequisites.join(QStringLiteral(", ")).left(200)));
    }
    return kOk;
}

int runMatrixGroup(const ParsedDevCli &cli, bool validationGroup)
{
    const QString groupName = validationGroup ? QStringLiteral("validation-matrix") : QStringLiteral("matrix");
    if (cli.positional.size() < 2)
        return fail(trDev("dev %1 requires plan|run|show|list|compare.").arg(groupName), cli, kUsage);
    const QString sub = cli.positional.at(1);
    const QString workspace = cli.last(QStringLiteral("workspace"));
    if (workspace.isEmpty())
        return fail(trDev("dev %1 %2 requires --workspace DIR.").arg(groupName, sub.left(30)), cli, kUsage);
    if (sub == QStringLiteral("plan")) {
        const QString specPath = cli.last(QStringLiteral("spec"));
        if (specPath.isEmpty())
            return fail(trDev("dev %1 plan requires --spec FILE.").arg(groupName), cli, kUsage);
        QString err;
        const QJsonObject spec = loadMatrixSpec(specPath, &err);
        if (spec.isEmpty())
            return fail(err, cli, kInput);
        QVector<QJsonObject> items;
        for (const QJsonValue &v : spec.value(QStringLiteral("items")).toArray()) {
            if (items.size() >= 64)
                break;
            if (v.isObject())
                items.append(v.toObject());
        }
        const QString name = spec.value(QStringLiteral("name")).toString();
        int concurrency = spec.value(QStringLiteral("maxConcurrency")).toInt(cli.last(QStringLiteral("concurrency"), QStringLiteral("1")).toInt());
        if (concurrency < 1 || concurrency > 4)
            return fail(trDev("Matrix max concurrent items must be between 1 and 4."), cli, kUsage);
        if (!validationGroup) {
            const DevelopmentBuildMatrix matrix = planDevelopmentBuildMatrix(workspace, name, items, spec.value(QStringLiteral("sourceRevision")).toString(),
                                                                             concurrency, cli.flag(QStringLiteral("cache")) || spec.value(QStringLiteral("allowCache")).toBool(false),
                                                                             cliCancellationToken(), &err);
            if (!err.isEmpty() && matrix.id.isEmpty())
                return fail(err, cli, kInput);
            QJsonObject out = developmentBuildMatrixToJson(matrix);
            out.insert(QStringLiteral("tool"), toolObj());
            if (cli.json)
                outLine(pretty(out));
            else
                outLine(trDev("Planned build matrix %1: state=%2, items=%3, ready=%4, unavailable=%5, unsupported=%6.")
                            .arg(matrix.id, matrix.state)
                            .arg(matrix.items.size())
                            .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("ready")).toInt())
                            .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                            .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
            return kOk;
        }
        const DevelopmentValidationMatrix matrix = planDevelopmentValidationMatrix(workspace, name, items, spec.value(QStringLiteral("buildMatrixId")).toString(),
                                                                                   concurrency, cliCancellationToken(), &err);
        if (!err.isEmpty() && matrix.id.isEmpty())
            return fail(err, cli, kInput);
        QJsonObject out = developmentValidationMatrixToJson(matrix);
        out.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(pretty(out));
        else
            outLine(trDev("Planned validation matrix %1: state=%2, items=%3, ready=%4, unavailable=%5, unsupported=%6.")
                        .arg(matrix.id, matrix.state)
                        .arg(matrix.items.size())
                        .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("ready")).toInt())
                        .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
                        .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt()));
        return kOk;
    }
    if (sub == QStringLiteral("run")) {
        const QString matrixId = cli.last(QStringLiteral("matrix"));
        if (matrixId.isEmpty())
            return fail(trDev("dev %1 run requires --matrix ID.").arg(groupName), cli, kUsage);
        bool okInt = false;
        int concurrency = cli.last(QStringLiteral("concurrency"), QStringLiteral("1")).toInt(&okInt);
        if (!okInt || concurrency < 1 || concurrency > 4)
            return fail(trDev("--concurrency must be an integer between 1 and 4."), cli, kUsage);
        QString err;
        if (!validationGroup) {
            const DevelopmentBuildMatrix matrix = runDevelopmentBuildMatrix(workspace, matrixId, cli.flag(QStringLiteral("cache")), concurrency, cliCancellationToken(), {}, &err);
            if (matrix.id.isEmpty())
                return fail(err, cli, kInput);
            QJsonObject out = developmentBuildMatrixToJson(matrix);
            out.insert(QStringLiteral("tool"), toolObj());
            outLine(pretty(out));
            return matrix.state == QStringLiteral("cancelled")                                                                                              ? kCancelled
                   : (matrix.state == QStringLiteral("failed") || matrix.state == QStringLiteral("timed_out") || matrix.state == QStringLiteral("partial")) ? kAnalysis
                                                                                                                                                            : kOk;
        }
        const DevelopmentValidationMatrix matrix = runDevelopmentValidationMatrix(workspace, matrixId, concurrency, cliCancellationToken(), {}, &err);
        if (matrix.id.isEmpty())
            return fail(err, cli, kInput);
        QJsonObject out = developmentValidationMatrixToJson(matrix);
        out.insert(QStringLiteral("tool"), toolObj());
        outLine(pretty(out));
        return matrix.state == QStringLiteral("cancelled")                                                                                              ? kCancelled
               : (matrix.state == QStringLiteral("failed") || matrix.state == QStringLiteral("timed_out") || matrix.state == QStringLiteral("partial")) ? kAnalysis
                                                                                                                                                        : kOk;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspace, store, &ctx, true, false, cliCancellationToken()))
        return fail(ctx.error.isEmpty() ? trDev("Cannot open development workspace.") : ctx.error, cli, kInput);
    QString err;
    if (sub == QStringLiteral("list")) {
        QJsonArray arr;
        if (!validationGroup) {
            for (const DevelopmentBuildMatrixRecord &r : store.listBuildMatrices(100, &err))
                arr.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("name"), r.name}, {QStringLiteral("state"), r.state}, {QStringLiteral("updatedAt"), r.updatedAt}});
        } else {
            for (const DevelopmentValidationMatrixRecord &r : store.listValidationMatrices(100, &err))
                arr.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("name"), r.name}, {QStringLiteral("state"), r.state}, {QStringLiteral("buildMatrixId"), r.buildMatrixId}, {QStringLiteral("updatedAt"), r.updatedAt}});
        }
        store.close();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dev-matrix-list.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("matrices"), arr}, {QStringLiteral("tool"), toolObj()}};
        if (cli.json)
            outLine(pretty(out));
        else
            for (const QJsonValue &v : arr)
                outLine(QStringLiteral("%1 | %2 | %3").arg(v.toObject().value(QStringLiteral("id")).toString(), v.toObject().value(QStringLiteral("state")).toString(), v.toObject().value(QStringLiteral("name")).toString()));
        return kOk;
    }
    const QString matrixId = cli.last(QStringLiteral("matrix"));
    if (matrixId.isEmpty()) {
        store.close();
        return fail(trDev("dev %1 %2 requires --matrix ID.").arg(groupName, sub.left(30)), cli, kUsage);
    }
    if (!validationGroup) {
        DevelopmentBuildMatrix matrix;
        if (!loadDevelopmentBuildMatrix(store, matrixId, matrix, &err)) {
            store.close();
            return fail(err, cli, kInput);
        }
        if (sub == QStringLiteral("show")) {
            store.close();
            QJsonObject out = developmentBuildMatrixToJson(matrix);
            out.insert(QStringLiteral("markdown"), renderDevelopmentBuildMatrixMarkdown(matrix));
            out.insert(QStringLiteral("tool"), toolObj());
            outLine(cli.json ? pretty(out) : renderDevelopmentBuildMatrixMarkdown(matrix));
            return kOk;
        }
        if (sub == QStringLiteral("compare")) {
            const QJsonObject cmp = compareDevelopmentBuildMatrix(store, matrix, &err);
            store.close();
            if (!err.isEmpty())
                return fail(err, cli, kAnalysis);
            QJsonObject out = cmp;
            out.insert(QStringLiteral("tool"), toolObj());
            outLine(cli.json ? pretty(out) : renderDevelopmentMatrixComparisonMarkdown(cmp));
            return kOk;
        }
        store.close();
        return fail(trDev("Unknown dev %1 subcommand '%2'.").arg(groupName, sub.left(30)), cli, kUsage);
    }
    DevelopmentValidationMatrix matrix;
    if (!loadDevelopmentValidationMatrix(store, matrixId, matrix, &err)) {
        store.close();
        return fail(err, cli, kInput);
    }
    if (sub == QStringLiteral("show")) {
        store.close();
        QJsonObject out = developmentValidationMatrixToJson(matrix);
        out.insert(QStringLiteral("markdown"), renderDevelopmentValidationMatrixMarkdown(matrix));
        out.insert(QStringLiteral("tool"), toolObj());
        outLine(cli.json ? pretty(out) : renderDevelopmentValidationMatrixMarkdown(matrix));
        return kOk;
    }
    if (sub == QStringLiteral("compare")) {
        const QJsonObject cmp = compareDevelopmentValidationMatrix(store, matrix, &err);
        store.close();
        if (!err.isEmpty())
            return fail(err, cli, kAnalysis);
        QJsonObject out = cmp;
        out.insert(QStringLiteral("tool"), toolObj());
        outLine(cli.json ? pretty(out) : renderDevelopmentMatrixComparisonMarkdown(cmp));
        return kOk;
    }
    store.close();
    return fail(trDev("Unknown dev %1 subcommand '%2'.").arg(groupName, sub.left(30)), cli, kUsage);
}

int runDevelopmentCli(const QStringList &args)
{
    ParsedDevCli cli;
    for (const QString &a : args) {
        if (a == QLatin1String("--json"))
            cli.json = true;
    }
    QString parseError;
    if (!parseArgs(args, cli, parseError))
        return fail(parseError, cli, kUsage);
    if (cli.positional.isEmpty())
        return fail(trDev("Usage: firmwareScope dev <arch|platform|template|workspace|toolchain|build-profile|build|artifact|validation-profile|validation|matrix|validation-matrix|corpus> ... [--json]. Run 'firmwareScope --help' for command summary."), cli, kUsage);
    const QString group = cli.positional.first();
    if (group == QStringLiteral("template"))
        return runTemplate(cli);
    if (group == QStringLiteral("workspace"))
        return runWorkspace(cli);
    if (group == QStringLiteral("toolchain"))
        return runToolchain(cli);
    if (group == QStringLiteral("build-profile"))
        return runBuildProfile(cli);
    if (group == QStringLiteral("build"))
        return runBuild(cli);
    if (group == QStringLiteral("artifact"))
        return runArtifact(cli);
    if (group == QStringLiteral("validation-profile"))
        return runValidationProfile(cli);
    if (group == QStringLiteral("validation"))
        return runValidation(cli);
    if (group == QStringLiteral("corpus"))
        return runCorpus(cli);
    if (group == QStringLiteral("arch"))
        return runArch(cli);
    if (group == QStringLiteral("platform"))
        return runPlatform(cli);
    if (group == QStringLiteral("matrix"))
        return runMatrixGroup(cli, false);
    if (group == QStringLiteral("validation-matrix"))
        return runMatrixGroup(cli, true);
    return fail(trDev("Unknown dev command group '%1'.").arg(group.left(40)), cli, kUsage);
}

} // namespace fs
