#pragma once

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kDevelopmentManifestSchema = "firmwarescope.dev.project-manifest.v1";
inline constexpr const char *kDevelopmentSourceInspectionSchema = "firmwarescope.dev.source-inspection.v1";
inline constexpr const char *kDevelopmentBuildProfileSchema = "firmwarescope.dev.build-profile.v1";
inline constexpr const char *kDevelopmentBuildManifestSchema = "firmwarescope.dev.build-manifest.v1";
inline constexpr const char *kDevelopmentValidationProfileSchema = "firmwarescope.dev.validation-profile.v1";
inline constexpr const char *kDevelopmentValidationResultSchema = "firmwarescope.dev.validation-result.v1";

inline QString trDev(const char *text)
{
    return QCoreApplication::translate("Development", text);
}

struct DocumentLocation {
    QString path; // workspace-relative when applicable
    int line = 0;
    QString text; // bounded source line
};

QJsonObject documentLocationToJson(const DocumentLocation &loc);

struct DescriptorDiagnostic {
    QString severity; // error | warning | info
    QString code;
    QString message;
    DocumentLocation location;
    QString buildId; // empty outside build context
    QString category; // parser | unsupported_construct | duplicate | missing_reference | preflight | compiler | linker | workspace | validation
};

QJsonObject descriptorDiagnosticToJson(const DescriptorDiagnostic &diag);
QStringList diagnosticSummaryLines(const QVector<DescriptorDiagnostic> &diagnostics, int maxItems = 20);

/// Original, bounded project-manifest trust classes. Only explicitly authorized owner-authored
/// workspaces may enter controlled build execution; inspection never executes source or scripts.
inline constexpr const char *kTrustOwnerAuthored = "owner_authored_original";
inline constexpr const char *kTrustRepositoryTemplate = "repository_template_original";
inline constexpr const char *kTrustRegisteredToolchain = "registered_trusted_local_toolchain";
inline constexpr const char *kTrustRegisteredEdk2 = "registered_trusted_local_edk2";
inline constexpr const char *kTrustReadOnlyImported = "readonly_imported_source";
inline constexpr const char *kTrustUnknownUntrusted = "unknown_untrusted";

[[nodiscard]] bool isKnownDevelopmentTrustClass(const QString &trustClass);
[[nodiscard]] QString developmentTrustClassDescription(const QString &trustClass);

struct DevelopmentProjectManifest {
    QString schema = QString::fromLatin1(kDevelopmentManifestSchema);
    int formatVersion = 1;
    QString workspaceId;
    QString projectId;
    QString projectName;
    QString templateId;
    QString sourceRoot = QStringLiteral(".");
    QString architecture = QStringLiteral("X64");
    QString packageName;
    QString moduleName;
    QString moduleInf;
    QString platformDsc;
    QString flashDefinition;
    QString moduleType = QStringLiteral("UEFI_APPLICATION");
    QString entryPoint = QStringLiteral("efi_main");
    QString description;
    QString trustClass = kTrustOwnerAuthored;
    bool buildAuthorized = false;
    QString revisionLabel = QStringLiteral("v1");
    QString createdAt;
    QString createdByVersion;
    QStringList declaredSourceFiles;
    QStringList declaredIncludeDirectories;
    QStringList declaredPackages;
    QStringList declaredLibraryClasses;
    QStringList diagnosticMarkers; // documented source-level markers emitted by the template
    QStringList expectedSerialMarkers;
    QStringList limitations;
    QJsonObject metadata;
};

[[nodiscard]] QJsonObject developmentProjectManifestToJson(const DevelopmentProjectManifest &manifest);
[[nodiscard]] DevelopmentProjectManifest developmentProjectManifestFromJson(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] bool loadDevelopmentProjectManifestFile(const QString &path, DevelopmentProjectManifest &manifest, QString *error = nullptr);
[[nodiscard]] bool saveDevelopmentProjectManifestFile(const QString &path, const DevelopmentProjectManifest &manifest,
                                                      bool overwrite, QString *error = nullptr);
[[nodiscard]] bool validateDevelopmentProjectManifest(const DevelopmentProjectManifest &manifest, QString *error = nullptr);

} // namespace fs
