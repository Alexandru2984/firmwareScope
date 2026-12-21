#include "development/DevelopmentTypes.h"

#include "core/Version.h"
#include "lab/LabCommon.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>

#include <algorithm>

namespace fs {
namespace {

QString clipDev(const QString &text, int maxLen)
{
    return labClip(text, maxLen);
}

bool safeRelativePath(const QString &path, bool allowDot = false)
{
    if (path.isEmpty() || path.size() > 300 || path.contains(QLatin1Char('\\')) || path.contains(QLatin1Char('\0')))
        return false;
    if (path.startsWith(QLatin1Char('/')))
        return false;
    const QStringList parts = path.split(QLatin1Char('/'), Qt::KeepEmptyParts);
    for (const QString &part : parts) {
        if (part == QStringLiteral("..") || part.isEmpty() && part != path)
            return false;
        if (part == QStringLiteral(".") && (!allowDot || path != QStringLiteral(".")))
            return false;
    }
    return true;
}

bool isIdentifier(const QString &value, int maxLen = 96)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z][A-Za-z0-9_.-]{0,95}$"));
    return !value.isEmpty() && value.size() <= maxLen && re.match(value).hasMatch();
}

bool isSafeDefinedString(const QString &value, int maxLen)
{
    if (value.isEmpty() || value.size() > maxLen)
        return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if (u < 0x20 || u == 0x7f)
            return false;
    }
    return true;
}

} // namespace

QJsonObject documentLocationToJson(const DocumentLocation &loc)
{
    return QJsonObject{{QStringLiteral("path"), loc.path.left(300)},
                       {QStringLiteral("line"), loc.line},
                       {QStringLiteral("text"), loc.text.left(240)}};
}

QJsonObject descriptorDiagnosticToJson(const DescriptorDiagnostic &d)
{
    return QJsonObject{{QStringLiteral("severity"), d.severity.left(16)},
                       {QStringLiteral("code"), d.code.left(80)},
                       {QStringLiteral("message"), d.message.left(1000)},
                       {QStringLiteral("location"), documentLocationToJson(d.location)},
                       {QStringLiteral("buildId"), d.buildId.left(80)},
                       {QStringLiteral("category"), d.category.left(40)}};
}

QStringList diagnosticSummaryLines(const QVector<DescriptorDiagnostic> &diagnostics, int maxItems)
{
    QStringList out;
    const int limit = std::clamp(maxItems, 1, 500);
    for (const DescriptorDiagnostic &d : diagnostics.mid(0, limit)) {
        QString line = QStringLiteral("[%1] %2").arg(d.severity, d.message.left(300));
        if (!d.location.path.isEmpty())
            line += QStringLiteral(" (%1:%2)").arg(d.location.path.left(160)).arg(d.location.line);
        out.append(line);
    }
    if (diagnostics.size() > limit)
        out.append(trDev("... %1 further diagnostic(s) omitted").arg(diagnostics.size() - limit));
    return out;
}

bool isKnownDevelopmentTrustClass(const QString &trustClass)
{
    return trustClass == QLatin1String(kTrustOwnerAuthored) || trustClass == QLatin1String(kTrustRepositoryTemplate) ||
           trustClass == QLatin1String(kTrustRegisteredToolchain) || trustClass == QLatin1String(kTrustRegisteredEdk2) ||
           trustClass == QLatin1String(kTrustReadOnlyImported) || trustClass == QLatin1String(kTrustUnknownUntrusted);
}

QString developmentTrustClassDescription(const QString &trustClass)
{
    if (trustClass == QLatin1String(kTrustOwnerAuthored))
        return trDev("Owner-authored original development source; controlled builds require explicit workspace authorization.");
    if (trustClass == QLatin1String(kTrustRepositoryTemplate))
        return trDev("Repository-owned original template; copied projects must be explicitly authorized before any build.");
    if (trustClass == QLatin1String(kTrustRegisteredToolchain))
        return trDev("Explicitly registered local toolchain; executable identities and versions are recorded and revalidated.");
    if (trustClass == QLatin1String(kTrustRegisteredEdk2))
        return trDev("Explicitly registered trusted local EDK II source reference; inspected as metadata and never modified during inspection.");
    if (trustClass == QLatin1String(kTrustReadOnlyImported))
        return trDev("Read-only imported source or descriptor; metadata inspection only, never automatically built or executed.");
    return trDev("Unknown or untrusted content; data inspection only, never automatically built or executed.");
}

QJsonObject developmentProjectManifestToJson(const DevelopmentProjectManifest &m)
{
    return QJsonObject{
        {QStringLiteral("schema"), m.schema},
        {QStringLiteral("formatVersion"), m.formatVersion},
        {QStringLiteral("workspaceId"), m.workspaceId},
        {QStringLiteral("projectId"), m.projectId},
        {QStringLiteral("projectName"), m.projectName},
        {QStringLiteral("templateId"), m.templateId},
        {QStringLiteral("sourceRoot"), m.sourceRoot},
        {QStringLiteral("architecture"), m.architecture},
        {QStringLiteral("packageName"), m.packageName},
        {QStringLiteral("moduleName"), m.moduleName},
        {QStringLiteral("moduleInf"), m.moduleInf},
        {QStringLiteral("platformDsc"), m.platformDsc},
        {QStringLiteral("flashDefinition"), m.flashDefinition},
        {QStringLiteral("moduleType"), m.moduleType},
        {QStringLiteral("entryPoint"), m.entryPoint},
        {QStringLiteral("description"), m.description},
        {QStringLiteral("trustClass"), m.trustClass},
        {QStringLiteral("buildAuthorized"), m.buildAuthorized},
        {QStringLiteral("revisionLabel"), m.revisionLabel},
        {QStringLiteral("createdAt"), m.createdAt},
        {QStringLiteral("createdByVersion"), m.createdByVersion},
        {QStringLiteral("declaredSourceFiles"), QJsonArray::fromStringList(m.declaredSourceFiles)},
        {QStringLiteral("declaredIncludeDirectories"), QJsonArray::fromStringList(m.declaredIncludeDirectories)},
        {QStringLiteral("declaredPackages"), QJsonArray::fromStringList(m.declaredPackages)},
        {QStringLiteral("declaredLibraryClasses"), QJsonArray::fromStringList(m.declaredLibraryClasses)},
        {QStringLiteral("diagnosticMarkers"), QJsonArray::fromStringList(m.diagnosticMarkers)},
        {QStringLiteral("expectedSerialMarkers"), QJsonArray::fromStringList(m.expectedSerialMarkers)},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(m.limitations)},
        {QStringLiteral("metadata"), m.metadata},
    };
}

DevelopmentProjectManifest developmentProjectManifestFromJson(const QJsonObject &o, QString *error)
{
    DevelopmentProjectManifest m;
    m.schema = o.value(QStringLiteral("schema")).toString().left(120);
    m.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(0);
    m.workspaceId = o.value(QStringLiteral("workspaceId")).toString().trimmed().left(96);
    m.projectId = o.value(QStringLiteral("projectId")).toString().trimmed().left(96);
    m.projectName = o.value(QStringLiteral("projectName")).toString().trimmed().left(200);
    m.templateId = o.value(QStringLiteral("templateId")).toString().trimmed().left(96);
    m.sourceRoot = o.value(QStringLiteral("sourceRoot")).toString().trimmed().isEmpty()
                       ? QStringLiteral(".")
                       : o.value(QStringLiteral("sourceRoot")).toString().trimmed().left(200);
    m.architecture = o.value(QStringLiteral("architecture")).toString().trimmed().toUpper().left(32);
    m.packageName = o.value(QStringLiteral("packageName")).toString().trimmed().left(96);
    m.moduleName = o.value(QStringLiteral("moduleName")).toString().trimmed().left(96);
    m.moduleInf = o.value(QStringLiteral("moduleInf")).toString().trimmed().left(300);
    m.platformDsc = o.value(QStringLiteral("platformDsc")).toString().trimmed().left(300);
    m.flashDefinition = o.value(QStringLiteral("flashDefinition")).toString().trimmed().left(300);
    m.moduleType = o.value(QStringLiteral("moduleType")).toString().trimmed().left(80);
    m.entryPoint = o.value(QStringLiteral("entryPoint")).toString().trimmed().left(120);
    m.description = o.value(QStringLiteral("description")).toString().trimmed().left(2000);
    m.trustClass = o.value(QStringLiteral("trustClass")).toString().trimmed().left(80);
    m.buildAuthorized = o.value(QStringLiteral("buildAuthorized")).toBool(false);
    m.revisionLabel = o.value(QStringLiteral("revisionLabel")).toString().trimmed().left(120);
    m.createdAt = o.value(QStringLiteral("createdAt")).toString().trimmed().left(64);
    m.createdByVersion = o.value(QStringLiteral("createdByVersion")).toString().trimmed().left(64);
    auto strings = [&](const char *key, int maxItems, int maxLen) {
        QStringList out;
        for (const QJsonValue &v : o.value(QString::fromLatin1(key)).toArray()) {
            if (out.size() >= maxItems)
                break;
            const QString s = v.toString().trimmed().left(maxLen);
            if (!s.isEmpty() && !out.contains(s))
                out.append(s);
        }
        return out;
    };
    m.declaredSourceFiles = strings("declaredSourceFiles", 512, 300);
    m.declaredIncludeDirectories = strings("declaredIncludeDirectories", 64, 200);
    m.declaredPackages = strings("declaredPackages", 128, 200);
    m.declaredLibraryClasses = strings("declaredLibraryClasses", 128, 120);
    m.diagnosticMarkers = strings("diagnosticMarkers", 64, 160);
    m.expectedSerialMarkers = strings("expectedSerialMarkers", 64, 160);
    m.limitations = strings("limitations", 64, 500);
    m.metadata = o.value(QStringLiteral("metadata")).toObject();
    if (error) {
        QString err;
        if (!validateDevelopmentProjectManifest(m, &err))
            *error = err;
        else
            error->clear();
    }
    return m;
}

bool validateDevelopmentProjectManifest(const DevelopmentProjectManifest &m, QString *error)
{
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (m.schema != QLatin1String(kDevelopmentManifestSchema))
        return fail(trDev("Unsupported development project manifest schema '%1'.").arg(m.schema.left(80)));
    if (m.formatVersion != 1)
        return fail(trDev("Unsupported development project manifest format version %1 (supported: 1).").arg(m.formatVersion));
    if (!isIdentifier(m.workspaceId) || !isIdentifier(m.projectId))
        return fail(trDev("Workspace and project identifiers must be safe tokens."));
    if (!isSafeDefinedString(m.projectName, 200))
        return fail(trDev("Project name is missing or too long."));
    if (!isIdentifier(m.templateId))
        return fail(trDev("Template identifier is missing or invalid."));
    if (!safeRelativePath(m.sourceRoot, true))
        return fail(trDev("Source root must stay within the workspace and must not contain traversal."));
    if (m.architecture != QStringLiteral("X64") && m.architecture != QStringLiteral("AARCH64") &&
        m.architecture != QStringLiteral("RISCV64") && m.architecture != QStringLiteral("IA32") && m.architecture != QStringLiteral("ARM"))
        return fail(trDev("Unsupported target architecture '%1'.").arg(m.architecture.left(32)));
    if (!isKnownDevelopmentTrustClass(m.trustClass))
        return fail(trDev("Unknown development trust class '%1'.").arg(m.trustClass.left(80)));
    if (m.moduleName.isEmpty() || !isIdentifier(m.moduleName))
        return fail(trDev("Module name is missing or invalid."));
    if (m.moduleInf.isEmpty() || !safeRelativePath(m.moduleInf) || !m.moduleInf.endsWith(QStringLiteral(".inf"), Qt::CaseInsensitive))
        return fail(trDev("Module INF path is missing, unsafe or does not end with .inf."));
    if (!m.platformDsc.isEmpty() && (!safeRelativePath(m.platformDsc) || !m.platformDsc.endsWith(QStringLiteral(".dsc"), Qt::CaseInsensitive)))
        return fail(trDev("Platform DSC path is unsafe or does not end with .dsc."));
    if (!m.flashDefinition.isEmpty() && (!safeRelativePath(m.flashDefinition) || !m.flashDefinition.endsWith(QStringLiteral(".fdf"), Qt::CaseInsensitive)))
        return fail(trDev("Flash definition path is unsafe or does not end with .fdf."));
    if (m.moduleType.isEmpty() || !isIdentifier(m.moduleType))
        return fail(trDev("Module type is missing or invalid."));
    if (!isIdentifier(m.entryPoint, 80))
        return fail(trDev("Declared entry point is missing or invalid."));
    if (!m.revisionLabel.isEmpty() && !isSafeDefinedString(m.revisionLabel, 120))
        return fail(trDev("Revision label contains invalid characters."));
    for (const QString &p : m.declaredSourceFiles) {
        if (!safeRelativePath(p) || p.split(QLatin1Char('/')).contains(QStringLiteral(".*")))
            return fail(trDev("Declared source path is unsafe: %1").arg(p.left(200)));
    }
    for (const QString &d : m.declaredIncludeDirectories) {
        if (!safeRelativePath(d))
            return fail(trDev("Declared include directory is unsafe: %1").arg(d.left(200)));
    }
    if (QJsonDocument(m.metadata).toJson(QJsonDocument::Compact).size() > 256 * 1024)
        return fail(trDev("Project manifest metadata exceeds the 256 KiB bound."));
    if (error)
        error->clear();
    return true;
}

bool loadDevelopmentProjectManifestFile(const QString &path, DevelopmentProjectManifest &manifest, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 1024 * 1024, bytes, error))
        return false;
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trDev("Project manifest is not valid JSON: %1").arg(pe.errorString().left(200));
        return false;
    }
    QString err;
    manifest = developmentProjectManifestFromJson(doc.object(), &err);
    if (!err.isEmpty()) {
        if (error)
            *error = err;
        return false;
    }
    if (error)
        error->clear();
    return true;
}

bool saveDevelopmentProjectManifestFile(const QString &path, const DevelopmentProjectManifest &manifest,
                                        bool overwrite, QString *error)
{
    QString err;
    if (!validateDevelopmentProjectManifest(manifest, &err)) {
        if (error)
            *error = err;
        return false;
    }
    const QByteArray bytes = QJsonDocument(developmentProjectManifestToJson(manifest)).toJson(QJsonDocument::Indented);
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

} // namespace fs
