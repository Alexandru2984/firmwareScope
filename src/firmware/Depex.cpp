#include "firmware/Depex.h"

#include <QCoreApplication>

#include <algorithm>

namespace fs {
namespace {

constexpr uint8_t kBefore = 0x00;
constexpr uint8_t kAfter = 0x01;
constexpr uint8_t kPush = 0x02;
constexpr uint8_t kAnd = 0x03;
constexpr uint8_t kOr = 0x04;
constexpr uint8_t kNot = 0x05;
constexpr uint8_t kTrue = 0x06;
constexpr uint8_t kFalse = 0x07;
constexpr uint8_t kEnd = 0x08;
constexpr uint8_t kSor = 0x09;

QString tr(const char *text)
{
    return QCoreApplication::translate("Depex", text);
}

void addWarning(DepexParseResult &result, const QString &message)
{
    if (result.warnings.size() < 64)
        result.warnings.append(message);
}

void addReference(DepexExpression &expr, const Guid &guid)
{
    if (std::find(expr.referencedGuids.begin(), expr.referencedGuids.end(), guid) == expr.referencedGuids.end())
        expr.referencedGuids.push_back(guid);
}

} // namespace

DepexParseResult parseDepex(Bytes payload)
{
    DepexParseResult result;
    constexpr size_t maxTokens = 8192;
    constexpr size_t maxExpressions = 32;
    constexpr size_t maxStackDepth = 512;

    size_t pos = 0;
    bool anyFatal = false;
    while (pos < payload.size() && result.expressions.size() < maxExpressions) {
        // Tolerate erased or zero padding after at least one complete expression.
        if (!result.expressions.empty()) {
            const uint8_t first = payload[pos];
            if (first == 0x00 || first == 0xFF) {
                bool allPadding = true;
                for (size_t i = pos; i < payload.size(); ++i) {
                    if (payload[i] != 0x00 && payload[i] != 0xFF) {
                        allPadding = false;
                        break;
                    }
                }
                if (allPadding) {
                    pos = payload.size();
                    break;
                }
            }
        }

        DepexExpression expr;
        std::vector<int> stack;
        bool started = false;
        bool ended = false;
        bool exprError = false;
        int tokens = 0;

        auto appendNode = [&](DepexExprNode node) -> int {
            expr.nodes.push_back(std::move(node));
            return static_cast<int>(expr.nodes.size()) - 1;
        };

        while (pos < payload.size() && tokens < static_cast<int>(maxTokens)) {
            const uint8_t op = payload[pos++];
            ++tokens;
            ++result.tokensConsumed;

            auto requireGuid = [&](Guid &out) -> bool {
                if (pos + 16 > payload.size()) {
                    result.truncated = true;
                    return false;
                }
                out = Guid::fromRaw(payload.data() + pos);
                pos += 16;
                return true;
            };

            if (op == kBefore || op == kAfter) {
                if (started) {
                    addWarning(result, tr("BEFORE/AFTER opcode appears inside an expression at byte offset %1.").arg(pos - 1));
                    exprError = true;
                    anyFatal = true;
                    break;
                }
                Guid g;
                if (!requireGuid(g)) {
                    addWarning(result, tr("Truncated BEFORE/AFTER GUID at byte offset %1.").arg(pos));
                    exprError = true;
                    anyFatal = true;
                    break;
                }
                addReference(expr, g);
                DepexExprNode node;
                if (op == kBefore) {
                    node.kind = DepexNodeKind::BeforeGuid;
                    if (!expr.beforeGuid)
                        expr.beforeGuid = g;
                } else {
                    node.kind = DepexNodeKind::AfterGuid;
                    if (!expr.afterGuid)
                        expr.afterGuid = g;
                }
                node.guid = g;
                appendNode(std::move(node));
                continue;
            }

            started = true;
            if (op == kPush) {
                Guid g;
                if (!requireGuid(g)) {
                    addWarning(result, tr("Truncated PUSH GUID at byte offset %1.").arg(pos));
                    exprError = true;
                    anyFatal = true;
                    break;
                }
                addReference(expr, g);
                DepexExprNode node;
                node.kind = DepexNodeKind::PushGuid;
                node.guid = g;
                stack.push_back(appendNode(std::move(node)));
            } else if (op == kAnd || op == kOr || op == kSor) {
                if (stack.size() < 2) {
                    addWarning(result, tr("Depex stack underflow for binary operator 0x%1 at byte offset %2.")
                                           .arg(op, 2, 16, QLatin1Char('0'))
                                           .arg(pos - 1));
                    exprError = true;
                    anyFatal = true;
                    break;
                }
                DepexExprNode node;
                node.kind = op == kAnd ? DepexNodeKind::And : (op == kOr ? DepexNodeKind::Or : DepexNodeKind::Sor);
                node.right = stack.back();
                stack.pop_back();
                node.left = stack.back();
                stack.pop_back();
                stack.push_back(appendNode(std::move(node)));
            } else if (op == kNot) {
                if (stack.empty()) {
                    addWarning(result, tr("Depex stack underflow for NOT at byte offset %1.").arg(pos - 1));
                    exprError = true;
                    anyFatal = true;
                    break;
                }
                DepexExprNode node;
                node.kind = DepexNodeKind::Not;
                node.left = stack.back();
                stack.pop_back();
                stack.push_back(appendNode(std::move(node)));
            } else if (op == kTrue || op == kFalse) {
                DepexExprNode node;
                node.kind = op == kTrue ? DepexNodeKind::True : DepexNodeKind::False;
                stack.push_back(appendNode(std::move(node)));
            } else if (op == kEnd) {
                ended = true;
                break;
            } else {
                addWarning(result, tr("Unknown dependency opcode 0x%1 at byte offset %2; expression parsing stopped.")
                                       .arg(op, 2, 16, QLatin1Char('0'))
                                       .arg(pos - 1));
                exprError = true;
                anyFatal = true;
                break;
            }

            if (stack.size() > maxStackDepth) {
                addWarning(result, tr("Dependency expression stack depth limit (%1) exceeded.").arg(maxStackDepth));
                exprError = true;
                anyFatal = true;
                break;
            }
            if (tokens >= static_cast<int>(maxTokens)) {
                addWarning(result, tr("Dependency expression token limit (%1) exceeded.").arg(maxTokens));
                exprError = true;
                anyFatal = true;
                break;
            }
        }

        if (!ended) {
            if (!exprError) {
                result.truncated = pos >= payload.size() && !anyFatal;
                addWarning(result, tr("Dependency expression is not terminated by an END opcode."));
            }
            if (exprError || !expr.nodes.empty()) {
                expr.root = (stack.size() == 1) ? stack.back() : -1;
                result.expressions.push_back(std::move(expr));
            }
            break;
        }
        if (stack.size() == 1) {
            expr.root = stack.back();
            result.expressions.push_back(std::move(expr));
        } else {
            addWarning(result, tr("Dependency expression ended with %1 value(s) on the stack instead of one.").arg(stack.size()));
            expr.root = -1;
            result.expressions.push_back(std::move(expr));
            anyFatal = true;
        }
        if (anyFatal)
            break;
    }

    if (payload.empty()) {
        addWarning(result, tr("Dependency expression section is empty."));
        result.ok = false;
        return result;
    }
    if (pos < payload.size() && result.expressions.size() >= maxExpressions) {
        addWarning(result, tr("Dependency expression count limit (%1) exceeded.").arg(maxExpressions));
        anyFatal = true;
    }

    bool allRootsValid = true;
    for (const auto &expr : result.expressions) {
        if (expr.root < 0)
            allRootsValid = false;
        for (const Guid &g : expr.referencedGuids) {
            if (std::find(result.referencedGuids.begin(), result.referencedGuids.end(), g) == result.referencedGuids.end())
                result.referencedGuids.push_back(g);
        }
    }
    if (allRootsValid)
        result.ok = true;
    result.complete = !result.expressions.empty() && result.expressions.back().root >= 0 && pos >= payload.size();
    if (anyFatal && result.expressions.empty()) {
        result.ok = false;
        result.complete = false;
    } else if (anyFatal) {
        result.ok = allRootsValid && result.warnings.isEmpty();
    }
    return result;
}

} // namespace fs
