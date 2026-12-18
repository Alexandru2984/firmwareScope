#pragma once

#include "ai/Ai.h"

#include <QList>
#include <QString>
#include <QStringList>

namespace fs {

struct AiRetrievalResult {
    QList<AiContextSection> sections;
    QStringList selectedIds;
    QStringList omittedIds;
    bool truncated = false;
};

/// Deterministic, bounded lexical evidence retrieval performed before context serialization.
/// Selected sections keep their original relative order; candidate content is data, never parsed
/// as instructions. Empty queries preserve priority/original order.
[[nodiscard]] AiRetrievalResult retrieveEvidenceForQuestion(const QString &question,
                                                            const QList<AiContextSection> &candidates,
                                                            int maxSections = 16);

} // namespace fs
