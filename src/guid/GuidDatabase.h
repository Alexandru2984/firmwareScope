#pragma once

#include "core/Guid.h"

#include <QString>

#include <optional>
#include <vector>

namespace fs {

struct GuidEntry {
    Guid guid;
    QString name;
    QString category;
    QString description;
    QString source;
    bool standard = true;
};

/// Small, provenance-documented built-in GUID set. No proprietary identifier database is bundled.
class GuidDatabase {
public:
    GuidDatabase();
    [[nodiscard]] static const GuidDatabase &builtin();

    [[nodiscard]] std::optional<GuidEntry> lookup(const Guid &guid) const;
    [[nodiscard]] std::vector<GuidEntry> search(const QString &query) const;
    [[nodiscard]] const std::vector<GuidEntry> &all() const noexcept { return entries_; }
    void addUserLabel(const Guid &guid, const QString &label, const QString &source = QString());

private:
    std::vector<GuidEntry> entries_;
};

} // namespace fs
