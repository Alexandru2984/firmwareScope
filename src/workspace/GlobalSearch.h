#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

class ProjectStore;

struct GlobalSearchQuery {
    QString text;
    QString scope = QStringLiteral("all"); // all|project|knowledge|annotations|corpus|cases|observations|campaigns|laboratory
    int limit = 50;
    int offset = 0;
};

/// Bounded metadata-only global search across an open project store and/or read-only research
/// corpus: knowledge entities, annotations, observations, cases/evidence/hypotheses/findings,
/// campaigns and laboratory records. Runs SQL LIKE queries with hard row caps; never reads
/// firmware payloads, never executes content and never modifies databases.
[[nodiscard]] QJsonObject searchWorkspace(ProjectStore *project, const QString &corpusDir,
                                          const GlobalSearchQuery &query, QString *error = nullptr);

} // namespace fs
