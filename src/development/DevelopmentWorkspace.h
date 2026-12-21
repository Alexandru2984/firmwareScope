#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentInspection.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTypes.h"

#include <QString>

namespace fs {

struct DevelopmentWorkspaceContext {
    bool ok = false;
    QString error;
    QString workspaceRoot;
    QString storePath;
    bool databaseCreated = false;
    DevelopmentProjectManifest manifest;
    DevelopmentSourceInspection inspection;
    DevelopmentWorkspaceRecord record;
    QString sourceRevisionId;
};

/// Opens/initializes the persistent development store for an explicit workspace directory containing
/// a validated project manifest. Never executes source/scripts. Creates .firmwareScope/development.sqlite
/// when requested, syncs the workspace record and records a source-revision snapshot when changed.
[[nodiscard]] bool openDevelopmentWorkspace(const QString &workspaceDir, DevelopmentStore &store,
                                            DevelopmentWorkspaceContext *out = nullptr, bool createStore = true,
                                            bool readOnly = false, const CancellationToken &token = {});

/// Explicit trust action: changes manifest buildAuthorized after validating trust class/reason,
/// saves the manifest atomically and syncs the persistent workspace record. Not called implicitly.
[[nodiscard]] bool authorizeDevelopmentWorkspaceBuild(const QString &workspaceDir, bool authorize,
                                                      const QString &reason, QString *error = nullptr,
                                                      const CancellationToken &token = {});

/// Captures current source files/digest manifest into the workspace revision table. Bounded.
[[nodiscard]] bool captureDevelopmentSourceRevision(const QString &workspaceDir, DevelopmentStore &store,
                                                    const DevelopmentProjectManifest &manifest,
                                                    const DevelopmentSourceInspection &inspection,
                                                    QString *revisionIdOut = nullptr, QString *error = nullptr);

} // namespace fs
