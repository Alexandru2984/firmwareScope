#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentTypes.h"

#include <QJsonObject>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct Edk2DescriptorToken {
    QString section;
    QString architecture; // empty for common; "COMMON" normalized to empty
    QString name;
    QString value;
    QString raw;
    int line = 0;
    bool conditionalOrUnsupported = false;
};

struct Edk2SourceDeclaration {
    QString path;
    QString architecture;
    QString suffixFlags;
    QString raw;
    int line = 0;
};

struct Edk2ComponentDeclaration {
    QString path;
    QString architecture;
    QString raw;
    int line = 0;
    bool conditionalOrUnsupported = false;
};

struct Edk2PcdDeclaration {
    QString pcdType; // FixedAtBuild | FeatureFlag | PatchableInModule | DynamicDefault | DynamicExDefault | ...
    QString tokenSpace;
    QString name;
    QString value;
    QString architecture;
    QString raw;
    int line = 0;
};

struct Edk2DescriptorBase {
    bool ok = false;
    QString kind; // inf | dec | dsc | fdf
    QString path;
    QString sha256;
    qint64 size = 0;
    QStringList sectionsSeen;
    QStringList unsupportedSections;
    QStringList conditionalDirectives;
    QVector<DescriptorDiagnostic> diagnostics;
    QStringList limitations;
    bool truncated = false;
};

struct Edk2InfModel : Edk2DescriptorBase {
    QString baseName;
    QString moduleType;
    QString entryPoint;
    QString versionString;
    QString libraryClassProperty;
    QString moduleUniFileGuid;
    QStringList architectures; // declared/qualified architecture tokens observed (unique)
    QVector<Edk2DescriptorToken> defines;
    QVector<Edk2SourceDeclaration> sources;
    QVector<Edk2DescriptorToken> packages;
    QVector<Edk2DescriptorToken> libraries;
    QVector<Edk2DescriptorToken> protocols;
    QVector<Edk2DescriptorToken> guids;
    QVector<Edk2DescriptorToken> ppis;
    QVector<Edk2PcdDeclaration> pcds;
    QStringList depexDeclarations;
    QVector<Edk2DescriptorToken> buildOptions;
};

struct Edk2DecModel : Edk2DescriptorBase {
    QString packageName;
    QString packageGuid;
    QString packageVersion;
    QString packageUniFile;
    QStringList architectures;
    QVector<Edk2DescriptorToken> includes;
    QVector<Edk2DescriptorToken> libraryClasses;
    QVector<Edk2DescriptorToken> guids;
    QVector<Edk2DescriptorToken> protocols;
    QVector<Edk2DescriptorToken> ppis;
    QVector<Edk2PcdDeclaration> pcds;
};

struct Edk2DscModel : Edk2DescriptorBase {
    QString platformName;
    QString platformGuid;
    QString platformVersion;
    QString outputDirectory;
    QString flashDefinition;
    QString skuIdIdentifier;
    QStringList supportedArchitectures;
    QStringList buildTargets;
    QVector<Edk2DescriptorToken> defines;
    QVector<Edk2DescriptorToken> libraryClasses;
    QVector<Edk2ComponentDeclaration> components;
    QVector<Edk2PcdDeclaration> pcds;
    QVector<Edk2DescriptorToken> buildOptions;
    QVector<Edk2DescriptorToken> conditionalOrUnsupportedDeclarations;
};

struct Edk2FdfModel : Edk2DescriptorBase {
    QVector<Edk2DescriptorToken> defines;
    QJsonObject firmwareDevices; // [FD.name] declarations
    QJsonObject firmwareVolumes; // [FV.name] declarations
    QJsonObject capsules;
    QVector<Edk2ComponentDeclaration> components;
    QVector<Edk2DescriptorToken> regions; // layout/region declarations (parsed keys/raw lines)
    QVector<Edk2DescriptorToken> rules;
    QStringList declaredFiles; // INF FILE paths/lines
};

[[nodiscard]] bool isEdk2DescriptorExtension(const QString &path);

[[nodiscard]] Edk2InfModel parseEdk2InfText(const QString &text, const QString &displayPath = {},
                                            const CancellationToken &token = {});
[[nodiscard]] Edk2DecModel parseEdk2DecText(const QString &text, const QString &displayPath = {},
                                            const CancellationToken &token = {});
[[nodiscard]] Edk2DscModel parseEdk2DscText(const QString &text, const QString &displayPath = {},
                                            const CancellationToken &token = {});
[[nodiscard]] Edk2FdfModel parseEdk2FdfText(const QString &text, const QString &displayPath = {},
                                            const CancellationToken &token = {});

[[nodiscard]] Edk2InfModel parseEdk2InfFile(const QString &path, const CancellationToken &token = {});
[[nodiscard]] Edk2DecModel parseEdk2DecFile(const QString &path, const CancellationToken &token = {});
[[nodiscard]] Edk2DscModel parseEdk2DscFile(const QString &path, const CancellationToken &token = {});
[[nodiscard]] Edk2FdfModel parseEdk2FdfFile(const QString &path, const CancellationToken &token = {});

[[nodiscard]] QJsonObject edk2InfToJson(const Edk2InfModel &m);
[[nodiscard]] QJsonObject edk2DecToJson(const Edk2DecModel &m);
[[nodiscard]] QJsonObject edk2DscToJson(const Edk2DscModel &m);
[[nodiscard]] QJsonObject edk2FdfToJson(const Edk2FdfModel &m);

/// Bounded metadata-only inspection of a descriptor as untrusted data. Never executes anything,
/// never resolves macros/includes/conditionals or claims full EDK II semantic evaluation.
[[nodiscard]] QJsonObject inspectEdk2DescriptorFile(const QString &path, const CancellationToken &token = {});

} // namespace fs
