#include "intelligence/GhidraIntelligence.h"

#include "binary/Binary.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "intelligence/IntelligenceStore.h"
#include "intelligence/UefiIntelligence.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUuid>

#include <algorithm>
#include <chrono>
#include <thread>
#include <unistd.h>

namespace fs {
namespace {

QString trGhidraIntel(const char *text)
{
    return QCoreApplication::translate("FirmwareGhidraIntelligence", text);
}

QString readProcStartTicks(qint64 pid)
{
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    const QByteArray data = f.readAll();
    const qsizetype close = data.lastIndexOf(')');
    if (close < 0 || close + 2 >= data.size())
        return {};
    const QList<QByteArray> fields = data.mid(close + 2).split(' ');
    if (fields.size() <= 19)
        return {};
    return QString::fromLatin1(fields.at(19));
}

QString readBootId()
{
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromLatin1(f.readAll().trimmed());
}

class GhidraScratch {
public:
    ~GhidraScratch() { cleanup(); }

    bool create(const QString &workspace, QString *error)
    {
        base_ = QDir(workspace).filePath(QStringLiteral(".artifacts/scratch"));
        if (!QDir().mkpath(base_)) {
            if (error)
                *error = trGhidraIntel("Cannot create project-local scratch directory for Ghidra payload extraction.");
            return false;
        }
        const QFileInfo bfi(base_);
        if (bfi.isSymLink() || !bfi.isDir()) {
            if (error)
                *error = trGhidraIntel("Scratch base is a symbolic link or not a directory.");
            return false;
        }
        const QString name = QStringLiteral("intel-ghidra-%1-%2")
                                 .arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMddHHmmss")),
                                      QString::fromLatin1(QUuid::createUuid().toByteArray().toHex().left(12)));
        path_ = QDir(base_).filePath(name);
        if (!QDir().mkpath(path_)) {
            if (error)
                *error = trGhidraIntel("Cannot create project-local Ghidra scratch directory.");
            return false;
        }
        created_ = true;
        QFile marker(QDir(path_).filePath(QStringLiteral(".firmwarescope-intelligence-scratch-owner.json")));
        if (marker.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            const QJsonObject mo{{QStringLiteral("owner"), QStringLiteral("firmwarescope-intelligence-1")},
                                 {QStringLiteral("pid"), static_cast<double>(::getpid())},
                                 {QStringLiteral("startTicks"), readProcStartTicks(::getpid())},
                                 {QStringLiteral("bootId"), readBootId()},
                                 {QStringLiteral("createdAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
            marker.write(QJsonDocument(mo).toJson(QJsonDocument::Compact));
        }
        return true;
    }

    [[nodiscard]] const QString &path() const { return path_; }

    void cleanup()
    {
        if (created_ && !cleaned_) {
            cleaned_ = true;
            QDir(path_).removeRecursively();
        }
    }

private:
    QString base_;
    QString path_;
    bool created_ = false;
    bool cleaned_ = false;
};

bool verifyFileSha256(const QString &path, uint64_t expectedSize, const QString &expectedSha256,
                      const CancellationToken &token, QString *actualSha, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists()) {
        if (error)
            *error = trGhidraIntel("Source firmware path no longer exists.");
        return false;
    }
    if (fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trGhidraIntel("Source firmware path is a symbolic link or not a regular file.");
        return false;
    }
    if (expectedSize > 0 && static_cast<uint64_t>(fi.size()) != expectedSize) {
        if (error)
            *error = trGhidraIntel("Source firmware size (%1 bytes) no longer matches the stored snapshot (%2 bytes); refusing to analyze changed content.").arg(fi.size()).arg(expectedSize);
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = trGhidraIntel("Cannot open source firmware image for verification: %1").arg(f.errorString().left(160));
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!f.atEnd()) {
        token.throwIfCancelled();
        const QByteArray chunk = f.read(256 * 1024);
        if (chunk.isEmpty() && f.error() != QFileDevice::NoError) {
            if (error)
                *error = trGhidraIntel("Failed while reading source firmware image for verification.");
            return false;
        }
        hash.addData(chunk);
    }
    const QString sha = QString::fromLatin1(hash.result().toHex());
    if (actualSha) {
        *actualSha = sha;
    }
    if (expectedSha256.trimmed().isEmpty()) {
        if (error)
            *error = trGhidraIntel("Stored snapshot has no SHA-256 identity; refusing external tool analysis.");
        return false;
    }
    if (sha.compare(expectedSha256.trimmed(), Qt::CaseInsensitive) != 0) {
        if (error)
            *error = trGhidraIntel("Source firmware SHA-256 no longer matches the verified analysis snapshot; refusing Ghidra analysis of changed content.");
        return false;
    }
    return true;
}

QString normalizeArch(const QString &raw)
{
    QString s = raw.trimmed().toLower();
    s.remove(QLatin1Char('-'));
    s.remove(QLatin1Char('_'));
    s.remove(QLatin1Char(' '));
    if (s == QStringLiteral("x64") || s == QStringLiteral("x8664") || s == QStringLiteral("amd64"))
        return QStringLiteral("x64");
    if (s == QStringLiteral("x86") || s == QStringLiteral("i386") || s == QStringLiteral("i686"))
        return QStringLiteral("x86");
    if (s == QStringLiteral("aarch64") || s == QStringLiteral("arm64"))
        return QStringLiteral("aarch64");
    if (s == QStringLiteral("arm") || s == QStringLiteral("thumb") || s == QStringLiteral("armthumb2") || s == QStringLiteral("thumb2"))
        return QStringLiteral("arm");
    if (s == QStringLiteral("riscv64"))
        return QStringLiteral("riscv64");
    if (s == QStringLiteral("riscv32"))
        return QStringLiteral("riscv32");
    return s;
}

bool architectureMatches(const UefiModuleRecord *module, const ExecutableInfo &info)
{
    if (!module || module->architectures.isEmpty())
        return true; // no declared architecture metadata: nothing to contradict
    const QString detectedLabel = normalizeArch(info.arch);
    const QString detectedKey = normalizeArch(info.archKey);
    for (const QString &a : module->architectures) {
        const QString mod = normalizeArch(a);
        if (mod.isEmpty())
            continue;
        if (mod == detectedLabel || mod == detectedKey)
            return true;
        if ((mod == QStringLiteral("arm") || mod == QStringLiteral("aarch64")) &&
            (detectedLabel == QStringLiteral("arm") || detectedLabel == QStringLiteral("aarch64")))
            return true;
    }
    return false;
}

QString stateForEnvironment(const GhidraIntelligenceEnvironment &env)
{
    if (env.valid)
        return QStringLiteral("available");
    return env.state.isEmpty() ? QStringLiteral("unavailable") : env.state;
}

QJsonArray limitedStringArray(const QStringList &list, int maxItems = 64)
{
    QJsonArray a;
    for (int i = 0; i < list.size() && i < maxItems; ++i)
        a.append(list.at(i).left(1024));
    return a;
}

QJsonObject buildResultSummary(const GhidraAnalysisResult &analysis, const ExecutableInfo &info,
                               bool architectureMatch, const GhidraIntelligenceOptions &options)
{
    QJsonObject out;
    out.insert(QStringLiteral("programName"), analysis.programName.left(512));
    out.insert(QStringLiteral("programSha256"), analysis.programSha256.left(64));
    out.insert(QStringLiteral("programMd5"), analysis.programMd5.left(32));
    out.insert(QStringLiteral("languageId"), analysis.languageId.left(256));
    out.insert(QStringLiteral("compilerSpec"), analysis.compilerSpec.left(128));
    out.insert(QStringLiteral("executableFormat"), analysis.executableFormat.left(128));
    out.insert(QStringLiteral("generator"), analysis.generator.left(128));
    out.insert(QStringLiteral("sourceHashVerified"), analysis.sourceHashVerified);
    out.insert(QStringLiteral("architectureMatch"), architectureMatch);
    out.insert(QStringLiteral("detectedArchitecture"), info.arch.left(120));
    out.insert(QStringLiteral("detectedArchitectureKey"), info.archKey.left(80));
    out.insert(QStringLiteral("executableFormatKey"), info.formatKey.left(80));
    out.insert(QStringLiteral("imageBase"), QStringLiteral("0x%1").arg(analysis.imageBase, 0, 16));
    out.insert(QStringLiteral("entryPoint"), analysis.programEntryPoint ? QStringLiteral("0x%1").arg(*analysis.programEntryPoint, 0, 16) : QString());
    out.insert(QStringLiteral("truncated"), analysis.truncated);
    out.insert(QStringLiteral("dataTypeCount"), static_cast<int>(analysis.dataTypes.size()));

    QJsonArray sections;
    for (size_t i = 0; i < analysis.sections.size() && static_cast<int>(i) < std::max(1, options.maxSections); ++i) {
        const GhidraSection &s = analysis.sections[i];
        sections.append(QJsonObject{{QStringLiteral("name"), s.name.left(128)},
                                    {QStringLiteral("start"), QStringLiteral("0x%1").arg(s.start, 0, 16)},
                                    {QStringLiteral("end"), QStringLiteral("0x%1").arg(s.end, 0, 16)},
                                    {QStringLiteral("initialized"), s.initialized},
                                    {QStringLiteral("readable"), s.readable},
                                    {QStringLiteral("writable"), s.writable},
                                    {QStringLiteral("executable"), s.executable}});
    }
    out.insert(QStringLiteral("sections"), sections);

    QJsonArray symbols;
    const int symCap = std::max(1, options.maxSymbols);
    int symCount = 0;
    for (const GhidraSymbol &s : analysis.symbols) {
        if (symCount >= symCap)
            break;
        symbols.append(QJsonObject{{QStringLiteral("name"), s.name.left(300)},
                                   {QStringLiteral("type"), s.type.left(80)},
                                   {QStringLiteral("namespace"), s.namespaceName.left(160)},
                                   {QStringLiteral("address"), QStringLiteral("0x%1").arg(s.address, 0, 16)},
                                   {QStringLiteral("origin"), QStringLiteral("imported_or_static_symbol_table_metadata")}});
        ++symCount;
    }
    out.insert(QStringLiteral("symbols"), symbols);

    QJsonArray functions;
    const int fnCap = std::max(1, options.maxFunctions);
    const int pseudoCap = std::max(256, options.maxPseudocodeChars);
    int fnCount = 0;
    for (const GhidraFunction &f : analysis.functions) {
        if (fnCount >= fnCap)
            break;
        bool symbolNamed = false;
        for (const GhidraSymbol &s : analysis.symbols) {
            if (s.address == f.entry && s.name == f.name) {
                symbolNamed = true;
                break;
            }
        }
        const QString nameOrigin = symbolNamed ? QStringLiteral("symbol_table_or_import_name")
                                               : (f.name.startsWith(QStringLiteral("FUN_")) ? QStringLiteral("tool_inferred_function_name")
                                                                                            : QStringLiteral("tool_assigned_or_inferred_name"));
        QJsonObject fo;
        fo.insert(QStringLiteral("name"), f.name.left(300));
        fo.insert(QStringLiteral("nameOrigin"), nameOrigin);
        fo.insert(QStringLiteral("signature"), f.signature.left(600));
        fo.insert(QStringLiteral("callingConvention"), f.callingConvention.left(80));
        fo.insert(QStringLiteral("entry"), QStringLiteral("0x%1").arg(f.entry, 0, 16));
        fo.insert(QStringLiteral("fileOffset"), f.fileOffset ? QStringLiteral("0x%1").arg(*f.fileOffset, 0, 16) : QString());
        fo.insert(QStringLiteral("offsetMapping"), f.offsetMapping.left(40));
        fo.insert(QStringLiteral("external"), f.external);
        fo.insert(QStringLiteral("thunk"), f.thunk);
        fo.insert(QStringLiteral("bodySize"), static_cast<double>(f.bodySize));
        fo.insert(QStringLiteral("instructionCount"), static_cast<int>(f.instructions.size()));
        fo.insert(QStringLiteral("basicBlockCount"), static_cast<int>(f.basicBlocks.size()));
        fo.insert(QStringLiteral("callerCount"), static_cast<int>(f.callers.size()));
        fo.insert(QStringLiteral("calleeCount"), static_cast<int>(f.callees.size()));
        fo.insert(QStringLiteral("xrefCount"), static_cast<int>(f.xrefs.size()));
        fo.insert(QStringLiteral("constants"), limitedStringArray(f.constants, 32));
        fo.insert(QStringLiteral("labels"), limitedStringArray(f.labels, 32));
        fo.insert(QStringLiteral("decompilationAvailable"), f.decompilationAvailable);
        if (f.decompilationAvailable && !f.decompiled.isEmpty()) {
            fo.insert(QStringLiteral("pseudocodeOrigin"), QStringLiteral("ghidra_decompiler_output_not_source_code"));
            fo.insert(QStringLiteral("pseudocodeTruncated"), f.decompiled.size() > pseudoCap);
            fo.insert(QStringLiteral("pseudocode"), f.decompiled.left(pseudoCap));
        }
        functions.append(std::move(fo));
        ++fnCount;
    }
    out.insert(QStringLiteral("functions"), functions);
    out.insert(QStringLiteral("functionsTotal"), static_cast<int>(analysis.functions.size()));
    out.insert(QStringLiteral("symbolsTotal"), static_cast<int>(analysis.symbols.size()));
    out.insert(QStringLiteral("sectionsTotal"), static_cast<int>(analysis.sections.size()));
    out.insert(QStringLiteral("interpretationClasses"),
               QJsonObject{{QStringLiteral("originalStructureMetadata"), QStringLiteral("Static PE/TE/ELF parser metadata and UEFI containment; immutable snapshot evidence.")},
                           {QStringLiteral("importedSymbols"), QStringLiteral("Symbol table/import/export names reported by Ghidra; tool-observed metadata, not proof of runtime binding.")},
                           {QStringLiteral("inferredFunctions"), QStringLiteral("Function boundaries/names inferred or assigned by Ghidra analysis; tool interpretations, not confirmed source identities.")},
                           {QStringLiteral("decompilerPseudocode"), QStringLiteral("Ghidra decompiler output; an interpretation, never original source code or confirmed behavior.")}});
    out.insert(QStringLiteral("warnings"), limitedStringArray(analysis.warnings, 64));
    out.insert(QStringLiteral("errors"), limitedStringArray(analysis.errors, 32));
    out.insert(QStringLiteral("limitations"),
               QJsonArray{QStringLiteral("Ghidra function names, inferred functions and decompiler pseudocode are external tool interpretations, not confirmed facts or original source code."),
                          QStringLiteral("Static analysis does not establish runtime behavior, reachability, exploitability, trust or compromise."),
                          QStringLiteral("Source payload identity is verified against the selected executable bytes; cached/tool results retain provenance and are invalidated when payload hash, Ghidra version or analysis parameters change.")});
    return out;
}

bool ensureStoreWorkspace(const QString &workspace, QString *error)
{
    const QFileInfo wfi(workspace);
    if (wfi.exists() && (wfi.isSymLink() || !wfi.isDir())) {
        if (error)
            *error = trGhidraIntel("Intelligence workspace is a symbolic link or not a directory.");
        return false;
    }
    if (!QDir().mkpath(workspace)) {
        if (error)
            *error = trGhidraIntel("Cannot create intelligence workspace directory: %1").arg(workspace);
        return false;
    }
    const QString meta = QDir(workspace).filePath(QStringLiteral(".firmwareScope"));
    const QFileInfo mfi(meta);
    if (mfi.exists() && (mfi.isSymLink() || !mfi.isDir())) {
        if (error)
            *error = trGhidraIntel("Intelligence workspace metadata directory is unsafe.");
        return false;
    }
    if (!QDir().mkpath(meta)) {
        if (error)
            *error = trGhidraIntel("Cannot create intelligence workspace metadata directory.");
        return false;
    }
    return true;
}

} // namespace

QJsonObject GhidraIntelligenceEnvironment::toJson() const
{
    return QJsonObject{{QStringLiteral("ok"), ok},
                       {QStringLiteral("valid"), valid},
                       {QStringLiteral("compatible"), compatible},
                       {QStringLiteral("state"), state},
                       {QStringLiteral("ghidraVersion"), ghidraVersion},
                       {QStringLiteral("javaVersion"), javaVersion},
                       {QStringLiteral("requiredJavaMajor"), requiredJavaMajor},
                       {QStringLiteral("compatibilityNote"), compatibilityNote},
                       {QStringLiteral("error"), error},
                       {QStringLiteral("installationPathRedacted"), !installDir.isEmpty()}};
}

GhidraIntelligenceEnvironment checkGhidraIntelligenceEnvironment(const QString &explicitDir)
{
    GhidraIntelligenceEnvironment out;
    const GhidraInstallationInfo info = discoverGhidra(explicitDir);
    out.valid = info.valid;
    out.compatible = info.compatible;
    out.ok = info.valid;
    out.ghidraVersion = info.ghidraVersion;
    out.javaVersion = info.javaVersion;
    out.requiredJavaMajor = info.requiredJavaMajor;
    out.installDir = info.installDir;
    out.compatibilityNote = info.compatibilityNote;
    out.error = info.error;
    if (info.valid) {
        out.state = QStringLiteral("available");
        return out;
    }
    const bool looksMissing = info.error.contains(QStringLiteral("No Ghidra installation was found"), Qt::CaseInsensitive) ||
                              info.error.contains(QStringLiteral("No Ghidra installation"), Qt::CaseInsensitive) ||
                              info.error.contains(QStringLiteral("Directory does not exist"), Qt::CaseInsensitive);
    const bool javaMissing = info.error.contains(QStringLiteral("Java was not found"), Qt::CaseInsensitive);
    if (looksMissing || (javaMissing && explicitDir.trimmed().isEmpty()))
        out.state = QStringLiteral("unavailable");
    else
        out.state = QStringLiteral("incompatible");
    return out;
}

QJsonArray ghidraIntelligenceCandidates(const FirmwareAnalysisSnapshot &snapshot)
{
    QJsonArray out;
    const UefiIntelligence uefi = snapshot.uefi.isEmpty() ? UefiIntelligence{} : UefiIntelligence::fromJson(snapshot.uefi);
    if (!uefi.isUefi)
        return out;
    for (const UefiModuleRecord &m : uefi.modules) {
        if (out.size() >= 256)
            break;
        const bool executable = !m.executableFormats.isEmpty() || m.sectionTypes.contains(QStringLiteral("pe32")) ||
                                m.sectionTypes.contains(QStringLiteral("te"));
        if (!executable)
            continue;
        bool te = false;
        for (const QString &f : m.executableFormats)
            if (f == QStringLiteral("te"))
                te = true;
        if (m.sectionTypes.contains(QStringLiteral("te")))
            te = true;
        out.append(QJsonObject{{QStringLiteral("moduleId"), m.id.left(300)},
                               {QStringLiteral("modulePath"), m.artifactPath.left(512)},
                               {QStringLiteral("guid"), m.guid.left(80)},
                               {QStringLiteral("name"), m.name.left(200)},
                               {QStringLiteral("role"), m.role.left(40)},
                               {QStringLiteral("formats"), limitedStringArray(m.executableFormats, 16)},
                               {QStringLiteral("architectures"), limitedStringArray(m.architectures, 8)},
                               {QStringLiteral("supportedByGhidraAdapter"), !te && !m.executableFormats.isEmpty()},
                               {QStringLiteral("unsupportedReason"), te ? trGhidraIntel("UEFI TE images are not imported by the headless Ghidra adapter; use the static Capstone workspace.") : QString()}});
    }
    return out;
}

GhidraIntelligenceResult runGhidraIntelligenceModule(const FirmwareAnalysisSnapshot &snapshot, const QString &imagePath,
                                                     const QString &moduleSelector, const GhidraIntelligenceOptions &options,
                                                     const CancellationToken &token, const ProgressFn &progress)
{
    GhidraIntelligenceResult out;
    const QString workspace = options.workspaceDir.trimmed().isEmpty()
                                  ? QDir::current().absoluteFilePath(QStringLiteral(".artifacts/firmwarescope-intelligence"))
                                  : QDir(options.workspaceDir).absolutePath();
    const QString selector = moduleSelector.trimmed();
    auto stamp = [&]() { return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs); };
    out.run.createdAt = stamp();
    out.run.analysisKey = snapshot.analyticalDigest().left(128);
    out.run.snapshotDigest = snapshot.analyticalDigest();
    out.run.imageSha256 = snapshot.sha256;
    out.run.moduleId = selector.left(300);
    out.run.modulePath = selector.left(512);
    out.run.ghidraVersion = QString();
    out.run.javaVersion = QString();
    out.run.architecture = snapshot.primaryArchitecture;
    out.run.state = QStringLiteral("failed");
    out.run.provenance = trGhidraIntel("Ghidra headless integration over verified immutable snapshot evidence.");
    out.run.limitations << trGhidraIntel("Ghidra function names, inferred functions and decompiler output are external tool interpretations, not confirmed source facts.");
    out.run.limitations << trGhidraIntel("Optional integration only; missing/incompatible installations are reported without fabricating analysis results.");
    out.environment = checkGhidraIntelligenceEnvironment(options.installDir);
    out.provenance = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.ghidra.provenance.v1")},
                                 {QStringLiteral("imageSha256"), snapshot.sha256},
                                 {QStringLiteral("snapshotDigest"), out.run.snapshotDigest},
                                 {QStringLiteral("moduleSelector"), selector.left(512)},
                                 {QStringLiteral("tool"), QJsonObject{{QStringLiteral("adapter"), QStringLiteral("ghidra-headless")},
                                                                      {QStringLiteral("environmentState"), stateForEnvironment(out.environment)},
                                                                      {QStringLiteral("ghidraVersion"), out.environment.ghidraVersion},
                                                                      {QStringLiteral("javaVersion"), out.environment.javaVersion},
                                                                      {QStringLiteral("requiredJavaMajor"), out.environment.requiredJavaMajor},
                                                                      {QStringLiteral("cacheEnabled"), options.useCache}}},
                                 {QStringLiteral("interpretationNotice"), trGhidraIntel("All Ghidra output is attributed tool interpretation; only original parsed executable/UEFI metadata comes from the immutable snapshot.")}};
    auto persist = [&]() {
        if (!options.persist || out.run.id.trimmed().isEmpty())
            return;
        QString err;
        if (!ensureStoreWorkspace(workspace, &err)) {
            if (out.run.warnings.size() < 64)
                out.run.warnings.append(trGhidraIntel("Ghidra run provenance could not be persisted: %1").arg(err.left(200)));
            return;
        }
        const QString storePath = QDir(workspace).filePath(QStringLiteral(".firmwareScope/intelligence.sqlite"));
        IntelligenceStore store;
        if (!store.open(storePath, &err) || !store.putGhidraRun(out.run, &err)) {
            if (out.run.warnings.size() < 64)
                out.run.warnings.append(trGhidraIntel("Ghidra run provenance could not be persisted: %1").arg(err.left(200)));
        }
    };
    auto finalizeState = [&](const QString &state, const QString &message, bool ok) {
        out.run.state = state;
        out.run.error = message.left(1200);
        if (out.run.id.trimmed().isEmpty()) {
            const QString idMaterial = snapshot.sha256 + QLatin1Char('|') + selector + QLatin1Char('|') + state + QLatin1Char('|') +
                                       (options.installDir.trimmed().isEmpty() ? QString() : QStringLiteral("explicit-install"));
            out.run.id = QStringLiteral("ghidra-run-") + QByteArray(QCryptographicHash::hash(idMaterial.toUtf8(), QCryptographicHash::Sha256).toHex()).left(24);
        }
        out.error = message.left(1200);
        out.ok = ok;
        out.provenance.insert(QStringLiteral("state"), state);
        out.provenance.insert(QStringLiteral("error"), message.left(1200));
        out.provenance.insert(QStringLiteral("resultSummary"), QJsonObject{{QStringLiteral("cacheHit"), out.run.cacheHit},
                                                                           {QStringLiteral("architectureMatch"), out.run.architectureMatch},
                                                                           {QStringLiteral("sourceHashVerified"), out.run.sourceHashVerified}});
        persist();
        if (progress)
            progress(100, 100);
        return out;
    };

    try {
        token.throwIfCancelled();
        if (selector.isEmpty())
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("A UEFI executable module selector (module id, GUID or artifact path) is required."), false);
        if (snapshot.sha256.trimmed().isEmpty())
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("Stored snapshot has no verified SHA-256 identity."), false);

        // Pre-populate module metadata from the immutable snapshot where available.
        const UefiIntelligence snapUefi = snapshot.uefi.isEmpty() ? UefiIntelligence{} : UefiIntelligence::fromJson(snapshot.uefi);
        for (const UefiModuleRecord &m : snapUefi.modules) {
            if (selector == m.id || selector == m.artifactPath || (!m.guid.isEmpty() && selector.compare(m.guid, Qt::CaseInsensitive) == 0) ||
                (!m.guid.isEmpty() && selector == QStringLiteral("uefi-module:") + m.guid)) {
                out.run.moduleId = m.id.left(300);
                out.run.modulePath = m.artifactPath.left(512);
                out.run.moduleGuid = m.guid.left(80);
                out.run.architecture = m.architectures.isEmpty() ? QString() : m.architectures.first().left(80);
                out.run.format = m.executableFormats.isEmpty() ? QString() : m.executableFormats.first().left(40);
                out.run.provenance = m.provenance.left(400);
                break;
            }
        }
        const QString envState = stateForEnvironment(out.environment);
        if (!out.environment.valid) {
            if (envState == QStringLiteral("unavailable")) {
                out.unavailable = true;
                return finalizeState(QStringLiteral("unavailable"),
                                     out.environment.error.isEmpty() ? trGhidraIntel("No compatible Ghidra installation is available; optional headless analysis was skipped gracefully.") : out.environment.error,
                                     false);
            }
            out.incompatible = true;
            return finalizeState(QStringLiteral("incompatible"),
                                 out.environment.error.isEmpty() ? trGhidraIntel("Ghidra installation is incompatible with the packaged adapter; optional analysis was skipped gracefully.") : out.environment.error,
                                 false);
        }
        if (progress)
            progress(5, 100);
        if (imagePath.trimmed().isEmpty())
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("The source firmware image path is required to re-verify immutable snapshot evidence."), false);
        QString verifyErr;
        if (!verifyFileSha256(imagePath, snapshot.imageSize, snapshot.sha256, token, nullptr, &verifyErr))
            return finalizeState(QStringLiteral("failed"), verifyErr, false);
        if (progress)
            progress(15, 100);

        QString scratchErr;
        GhidraScratch scratch;
        if (!scratch.create(workspace, &scratchErr))
            return finalizeState(QStringLiteral("failed"), scratchErr, false);

        std::shared_ptr<FileByteSource> source;
        try {
            source = FileByteSource::open(QFileInfo(imagePath).absoluteFilePath(), scratch.path(), token,
                                          std::clamp<uint64_t>(options.maxInputBytes, 1024, 1024ULL * 1024 * 1024));
        } catch (const Cancelled &) {
            out.cancelled = true;
            return finalizeState(QStringLiteral("cancelled"), QStringLiteral("__fs_cancelled__"), false);
        } catch (const BinaryError &e) {
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("Cannot open verified firmware source: %1").arg(QString::fromUtf8(e.what()).left(200)), false);
        }
        const QString openedSha = sha256Hex(*source, token);
        if (openedSha.compare(snapshot.sha256, Qt::CaseInsensitive) != 0)
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("Opened immutable source snapshot digest differs from the stored snapshot; refusing analysis."), false);
        if (progress)
            progress(25, 100);

        ParseOptions popts;
        popts.maxDepth = std::clamp(snapshot.scanConfig.maxDepth, 1, 32);
        popts.maxNodes = static_cast<uint64_t>(std::clamp(snapshot.scanConfig.maxNodes, 1, kMaxIntelligenceNodes));
        popts.maxDecompressedPerStream = std::clamp<uint64_t>(snapshot.scanConfig.maxSingleDecompressedBytes, 1024, 256ULL * 1024 * 1024);
        popts.maxTotalDecompressed = std::clamp<uint64_t>(snapshot.scanConfig.maxTotalDecompressedBytes, 1024, 512ULL * 1024 * 1024);
        popts.maxDecompressionRatio = std::clamp<uint64_t>(snapshot.scanConfig.maxDecompressionRatio, 1, 4096);
        std::unique_ptr<FirmwareImage> firmware = parseFirmware(source, popts, token);
        if (!firmware || !firmware->root)
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("Firmware image could not be parsed for UEFI module extraction."), false);
        const UefiIntelligence liveUefi = analyzeUefiIntelligence(*firmware, snapshot.binaries, {}, UefiIntelligenceOptions{}, token);
        if (!liveUefi.isUefi)
            return finalizeState(QStringLiteral("unsupported"), trGhidraIntel("This snapshot is not a parsed UEFI firmware image; Ghidra module extraction is only implemented for validated UEFI firmware volumes."), false);
        if (progress)
            progress(40, 100);

        const UefiPayloadSelection sel = readUefiModulePayload(*firmware, selector,
                                                               std::clamp<uint64_t>(options.maxPayloadBytes, 1024, 64ULL * 1024 * 1024), token);
        if (!sel.ok) {
            if (token.cancelled()) {
                out.cancelled = true;
                return finalizeState(QStringLiteral("cancelled"), QStringLiteral("__fs_cancelled__"), false);
            }
            return finalizeState(QStringLiteral("failed"), sel.error.left(400), false);
        }
        out.run.moduleId = sel.moduleId.left(300);
        out.run.modulePath = sel.modulePath.left(512);
        out.run.moduleGuid = sel.guid.left(80);
        out.run.payloadSha256 = sel.sha256.left(64);
        out.run.architecture = sel.architecture.left(120);
        out.run.format = sel.format.left(80);
        out.run.provenance = trGhidraIntel("UEFI module payload from %1; %2").arg(sel.derived ? trGhidraIntel("derived/decoded bytes") : trGhidraIntel("original image bytes"), sel.provenance.left(300));

        const UefiModuleRecord *module = nullptr;
        for (const UefiModuleRecord &m : liveUefi.modules) {
            if (m.id == sel.moduleId) {
                module = &m;
                break;
            }
        }
        if (!module) {
            for (const UefiModuleRecord &m : liveUefi.modules) {
                if (m.artifactPath == sel.modulePath) {
                    module = &m;
                    break;
                }
            }
        }
        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(sel.payload.constData()),
                                                            static_cast<size_t>(sel.payload.size())),
                                                      token);
        if (!info.valid)
            return finalizeState(QStringLiteral("failed"), trGhidraIntel("Selected UEFI module payload is not a validated PE/TE/ELF executable: %1").arg(info.parseStatus.left(80)), false);
        out.run.architecture = info.arch.left(120);
        out.run.format = info.format.left(80);
        out.run.architectureMatch = architectureMatches(module, info);
        if (!out.run.architectureMatch) {
            const QString mismatch = trGhidraIntel("Detected executable architecture '%1' does not match UEFI parsed metadata architecture(s) [%2]; proceeding only as attributed tool interpretation with architecture mismatch warning.")
                                         .arg(info.arch, module ? module->architectures.join(QStringLiteral(", ")) : QString());
            if (out.run.warnings.size() < 64)
                out.run.warnings.append(mismatch);
        }
        if (info.formatKey == QStringLiteral("te")) {
            out.unsupported = true;
            if (out.run.warnings.size() < 64)
                out.run.warnings.append(trGhidraIntel("UEFI TE images are not supported by the headless Ghidra import adapter; use the static Capstone disassembly workspace."));
            return finalizeState(QStringLiteral("unsupported"), trGhidraIntel("Selected UEFI module is a TE image; the isolated Ghidra adapter supports PE32, PE32+ and ELF only, so analysis was skipped gracefully."), false);
        }
        if (info.formatKey != QStringLiteral("pe32") && info.formatKey != QStringLiteral("pe32plus") &&
            info.formatKey != QStringLiteral("elf32") && info.formatKey != QStringLiteral("elf64")) {
            out.unsupported = true;
            return finalizeState(QStringLiteral("unsupported"), trGhidraIntel("Executable format '%1' is not supported by the isolated Ghidra headless adapter.").arg(info.format), false);
        }
        if (progress)
            progress(45, 100);

        GhidraAnalyzeRequest req;
        req.installDir = options.installDir;
        req.executableName = QFileInfo(sel.modulePath).fileName().isEmpty() ? QStringLiteral("uefi-module.efi") : QFileInfo(sel.modulePath).fileName();
        req.payload = sel.payload;
        req.executable = info;
        req.imageSha256 = snapshot.sha256;
        req.imageLabel = snapshot.imageName.left(200);
        req.moduleGuid = sel.guid;
        req.provenance = sel.provenance.left(400);
        req.nodeSourceKind = sel.derived ? QStringLiteral("derived") : QStringLiteral("original");
        req.nodePhysicalOffset = sel.physicalOffset;
        req.nodeLogicalOffset = sel.logicalOffset;
        req.nodeSize = static_cast<uint64_t>(sel.payload.size());
        req.baseDataDir = QDir(workspace).absoluteFilePath(QStringLiteral(".artifacts/ghidra-projects"));
        req.timeoutMs = std::clamp(options.timeoutMs, 1000, 3600000);
        req.analysisTimeoutSec = std::clamp(options.analysisTimeoutSec, 5, 3600);
        req.useCache = options.useCache;
        req.analysisParameters = options.analysisParameters.trimmed().isEmpty() ? QStringLiteral("default") : options.analysisParameters.trimmed().left(120);
        const GhidraAnalysisResult analysis = runGhidraHeadless(req, token, [&](uint64_t done, uint64_t total) {
            if (progress && total > 0)
                progress(static_cast<uint64_t>(std::clamp(45 + static_cast<int>((std::min<uint64_t>(done, total) * 50) / total), 0, 95)), 100);
        });
        if (analysis.cancelled || token.cancelled()) {
            out.cancelled = true;
            return finalizeState(QStringLiteral("cancelled"), analysis.error.isEmpty() ? QStringLiteral("__fs_cancelled__") : analysis.error, false);
        }
        const bool timedOut = analysis.error.contains(QStringLiteral("timeout"), Qt::CaseInsensitive) ||
                              analysis.error.contains(QStringLiteral("timed out"), Qt::CaseInsensitive);
        if (!analysis.ok) {
            out.timedOut = timedOut;
            // Preserve non-empty structured metadata (version/generator) even on failure.
            out.run.ghidraVersion = analysis.ghidraVersion.left(80);
            out.run.languageId = analysis.languageId.left(256);
            out.run.compilerSpec = analysis.compilerSpec.left(128);
            return finalizeState(timedOut ? QStringLiteral("timed_out") : QStringLiteral("failed"),
                                 analysis.error.isEmpty() ? trGhidraIntel("Ghidra headless analysis failed.") : analysis.error, false);
        }
        out.run.ghidraVersion = analysis.ghidraVersion.left(80);
        out.run.javaVersion = out.environment.javaVersion.left(80);
        out.run.languageId = analysis.languageId.left(256);
        out.run.compilerSpec = analysis.compilerSpec.left(128);
        out.run.projectName = analysis.projectName.left(160);
        out.run.projectDir = analysis.projectDir.left(1024);
        out.run.durationMs = analysis.durationMs;
        out.run.sourceHashVerified = analysis.sourceHashVerified;
        out.run.truncated = analysis.truncated;
        out.run.cacheHit = analysis.cacheHit;
        out.run.warnings = analysis.warnings.mid(0, 128);
        out.run.errors = analysis.errors.mid(0, 64);
        out.run.limitations = QStringList{trGhidraIntel("Ghidra output is derived tool interpretation; function names, inferred boundaries and pseudocode are not confirmed facts."),
                                          trGhidraIntel("Static analysis only; runtime behavior, trust and exploitability are not verified.")};
        out.run.resultJson = buildResultSummary(analysis, info, out.run.architectureMatch, options);
        if (!analysis.sourceHashVerified) {
            if (out.run.warnings.size() < 128)
                out.run.warnings.append(trGhidraIntel("Ghidra export did not cryptographically confirm the payload SHA-256; identity relies on adapter context only."));
        }
        const QString idMaterial = snapshot.sha256 + QLatin1Char('|') + sel.moduleId + QLatin1Char('|') + sel.sha256 + QLatin1Char('|') +
                                   out.run.ghidraVersion + QLatin1Char('|') + req.analysisParameters + QLatin1Char('|') +
                                   (options.useCache ? QStringLiteral("cache") : QStringLiteral("fresh"));
        out.run.id = QStringLiteral("ghidra-run-") + QByteArray(QCryptographicHash::hash(idMaterial.toUtf8(), QCryptographicHash::Sha256).toHex()).left(24);
        out.run.analysisKey = snapshot.analyticalDigest().left(128);

        out.provenance.insert(QStringLiteral("source"),
                              QJsonObject{{QStringLiteral("imageSha256"), snapshot.sha256},
                                          {QStringLiteral("snapshotDigest"), out.run.snapshotDigest},
                                          {QStringLiteral("moduleId"), out.run.moduleId},
                                          {QStringLiteral("modulePath"), out.run.modulePath},
                                          {QStringLiteral("moduleGuid"), out.run.moduleGuid},
                                          {QStringLiteral("payloadSha256"), sel.sha256},
                                          {QStringLiteral("payloadSize"), static_cast<double>(sel.payload.size())},
                                          {QStringLiteral("payloadDerived"), sel.derived},
                                          {QStringLiteral("payloadProvenance"), sel.provenance.left(400)},
                                          {QStringLiteral("sourceHashVerifiedInStore"), true}});
        out.provenance.insert(QStringLiteral("tool"),
                              QJsonObject{{QStringLiteral("adapter"), QStringLiteral("ghidra-headless")},
                                          {QStringLiteral("ghidraVersion"), out.run.ghidraVersion},
                                          {QStringLiteral("javaVersion"), out.run.javaVersion},
                                          {QStringLiteral("languageId"), out.run.languageId},
                                          {QStringLiteral("compilerSpec"), out.run.compilerSpec},
                                          {QStringLiteral("analysisParameters"), req.analysisParameters},
                                          {QStringLiteral("cacheHit"), analysis.cacheHit},
                                          {QStringLiteral("cacheKey"), analysis.cacheKey.left(80)},
                                          {QStringLiteral("exportProgramSha256"), analysis.programSha256.left(64)},
                                          {QStringLiteral("exportProgramSha256Verified"), analysis.sourceHashVerified},
                                          {QStringLiteral("architectureMatch"), out.run.architectureMatch}});
        out.provenance.insert(QStringLiteral("interpretation"),
                              QJsonObject{{QStringLiteral("originalSnapshotMetadata"), trGhidraIntel("Immutable static UEFI/executable parser evidence; confirmed structural metadata only.")},
                                          {QStringLiteral("importedSymbols"), trGhidraIntel("Ghidra symbol table/import/export names; tool-reported metadata.")},
                                          {QStringLiteral("inferredFunctions"), trGhidraIntel("Ghidra function discovery, naming and references; tool interpretations, not confirmed facts.")},
                                          {QStringLiteral("decompilerPseudocode"), trGhidraIntel("Ghidra decompiler output; interpretation, never original source code.")}});
        out.provenance.insert(QStringLiteral("limitations"),
                              QJsonArray{trGhidraIntel("Tool output can be incomplete or wrong; verify findings independently."),
                                         trGhidraIntel("No runtime behavior, reachability, trust or compromise is established by disassembly/decompilation."),
                                         trGhidraIntel("Host project/cache paths and execution timing are volatile metadata excluded from analytical report digests.")});
        return finalizeState(analysis.cacheHit ? QStringLiteral("cached") : QStringLiteral("completed"), QString(), true);
    } catch (const Cancelled &) {
        out.cancelled = true;
        return finalizeState(QStringLiteral("cancelled"), QStringLiteral("__fs_cancelled__"), false);
    } catch (const std::exception &e) {
        return finalizeState(QStringLiteral("failed"), trGhidraIntel("Ghidra intelligence orchestration failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(240)), false);
    }
}

} // namespace fs
