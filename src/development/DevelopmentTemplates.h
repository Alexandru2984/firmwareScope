#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentTypes.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct DevelopmentTemplateInfo {
    QString id;
    QString name;
    QString description;
    QString moduleName;
    QStringList supportedArchitectures;
    QStringList expectedSerialMarkers;
    QStringList diagnosticMarkers;
    bool benignReadOnly = true;
    QString trustBoundary;
};

struct DevelopmentGeneratedFile {
    QString path; // workspace-relative POSIX path
    QByteArray bytes;
    QString sha256;
    bool text = true;
};

struct DevelopmentProjectPreview {
    bool ok = false;
    QString error;
    QString templateId;
    QString projectId;
    QString projectName;
    QString architecture;
    QStringList files;
    QJsonObject preview; // bounded file list/sizes/hashes/text excerpts
    QVector<DevelopmentGeneratedFile> generated;
};

struct DevelopmentProjectCreateOptions {
    QString workspaceDir;
    QString templateId;
    QString projectId;
    QString projectName;
    QString architecture = QStringLiteral("X64");
    QString description;
};

struct DevelopmentProjectCreateResult {
    bool ok = false;
    QString error;
    QString workspaceDir;
    QString templateId;
    QString projectId;
    bool buildAuthorized = false;
    QString manifestJson;
    QStringList createdFiles;
    QStringList limitations;
};

[[nodiscard]] QVector<DevelopmentTemplateInfo> developmentTemplates();
[[nodiscard]] bool developmentTemplateById(const QString &id, DevelopmentTemplateInfo *out = nullptr);
[[nodiscard]] QJsonObject developmentTemplateToJson(const DevelopmentTemplateInfo &info);

/// Pure bounded preview of files an original template would generate. No destination files are written.
[[nodiscard]] DevelopmentProjectPreview previewDevelopmentProject(const QString &templateId, const QString &projectId,
                                                                  const QString &projectName, const QString &architecture = QStringLiteral("X64"),
                                                                  const CancellationToken &token = {});

/// Creates an original project atomically only into a non-existing destination directory. Never
/// overwrites existing paths, never executes build scripts and leaves buildAuthorized=false.
[[nodiscard]] DevelopmentProjectCreateResult createDevelopmentProject(const DevelopmentProjectCreateOptions &options,
                                                                      const CancellationToken &token = {});

} // namespace fs
