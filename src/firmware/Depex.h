#pragma once

#include "binary/Binary.h"
#include "core/Guid.h"

#include <QStringList>

#include <optional>
#include <vector>

namespace fs {

enum class DepexNodeKind {
    PushGuid,
    BeforeGuid,
    AfterGuid,
    And,
    Or,
    Not,
    True,
    False,
    Sor,
};

struct DepexExprNode {
    DepexNodeKind kind = DepexNodeKind::True;
    std::optional<Guid> guid;
    int left = -1;
    int right = -1;
};

struct DepexExpression {
    std::vector<DepexExprNode> nodes;
    int root = -1;
    std::vector<Guid> referencedGuids;
    std::optional<Guid> beforeGuid;
    std::optional<Guid> afterGuid;
};

struct DepexParseResult {
    bool ok = false;
    bool complete = false;
    bool truncated = false;
    std::vector<DepexExpression> expressions;
    std::vector<Guid> referencedGuids;
    QStringList warnings;
    int tokensConsumed = 0;
};

/// Static, bounded parser for UEFI DXE/MM dependency expressions (RPN opcodes).
/// It never evaluates or executes a dependency expression.
[[nodiscard]] DepexParseResult parseDepex(Bytes payload);
[[nodiscard]] inline DepexParseResult parseDepex(const QByteArray &payload)
{
    return parseDepex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())));
}

} // namespace fs
