#pragma once

#include <QJsonObject>
#include <QString>

namespace fs {

/// Create an explicitly synthetic, clearly labelled demonstration workspace under a brand-new
/// directory: a small valid synthetic UEFI firmware volume, metadata-only exchange observation,
/// research corpus with a template-seeded investigation case, and a project referencing the
/// synthetic image. Never upgrades or modifies existing paths and never includes firmware bytes
/// from external sources.
[[nodiscard]] QJsonObject createSyntheticDemoWorkspace(const QString &workspaceDir,
                                                       QString *error = nullptr);

} // namespace fs
