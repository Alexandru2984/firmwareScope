#include "ai/Retrieval.h"

#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QStringList queryTokens(const QString &question)
{
    static const QRegularExpression tokenRe(QStringLiteral("[A-Za-z0-9_.:+-]{2,64}"));
    static const QSet<QString> stopWords = {
        QStringLiteral("the"),
        QStringLiteral("and"),
        QStringLiteral("for"),
        QStringLiteral("with"),
        QStringLiteral("this"),
        QStringLiteral("that"),
        QStringLiteral("from"),
        QStringLiteral("what"),
        QStringLiteral("does"),
        QStringLiteral("explain"),
        QStringLiteral("please"),
        QStringLiteral("about"),
        QStringLiteral("into"),
        QStringLiteral("are"),
        QStringLiteral("was"),
        QStringLiteral("were"),
        QStringLiteral("how"),
        QStringLiteral("why"),
        QStringLiteral("which"),
        QStringLiteral("can"),
        QStringLiteral("you"),
        QStringLiteral("selected"),
        QStringLiteral("evidence"),
        QStringLiteral("firmware"),
        QStringLiteral("despre"),
        QStringLiteral("acest"),
        QStringLiteral("această"),
        QStringLiteral("acesta"),
        QStringLiteral("explică"),
        QStringLiteral("explica"),
        QStringLiteral("care"),
        QStringLiteral("este"),
        QStringLiteral("sunt"),
        QStringLiteral("pentru"),
        QStringLiteral("din"),
        QStringLiteral("cu"),
    };
    QStringList tokens;
    QSet<QString> seen;
    auto it = tokenRe.globalMatch(question.toLower());
    while (it.hasNext() && tokens.size() < 24) {
        const QString token = it.next().captured(0);
        if (token.size() < 2 || stopWords.contains(token) || seen.contains(token))
            continue;
        seen.insert(token);
        tokens.append(token);
    }
    return tokens;
}

int countOccurrences(const QString &haystackLower, const QString &needle, int cap)
{
    if (needle.isEmpty() || haystackLower.isEmpty())
        return 0;
    int count = 0;
    qsizetype from = 0;
    while (count < cap) {
        const qsizetype pos = haystackLower.indexOf(needle, from);
        if (pos < 0)
            break;
        ++count;
        from = pos + needle.size();
        if (from >= haystackLower.size())
            break;
    }
    return count;
}

double scoreSection(const QString &questionLower, const QStringList &tokens, const AiContextSection &section, int originalOrder)
{
    const QString title = section.title.toLower();
    const QString id = section.id.toLower();
    const QString content = section.content.toLower();
    double score = 0.0;
    for (const QString &token : tokens) {
        const int titleHits = countOccurrences(title, token, 4);
        const int idHits = countOccurrences(id, token, 3);
        const int contentHits = countOccurrences(content, token, 8);
        score += titleHits * 4.0 + idHits * 3.0 + contentHits * 1.0;
    }
    if (!questionLower.isEmpty() && content.contains(questionLower))
        score += 8.0;
    // Smaller priority numbers are more important; keep this only as a light tie-breaker when a
    // query exists so unrelated selected facts remain available but do not drown matched evidence.
    score += std::max(0, 100 - std::clamp(section.priority, 0, 100)) * 0.02;
    // Deterministic tiny order tie-breaker, negligible relative to lexical scores.
    score += 1.0 / (1000.0 + static_cast<double>(originalOrder));
    return score;
}

} // namespace

AiRetrievalResult retrieveEvidenceForQuestion(const QString &question, const QList<AiContextSection> &candidates,
                                              int maxSections)
{
    AiRetrievalResult result;
    const int boundedMax = std::clamp(maxSections, 1, 256);
    struct Candidate {
        int index = 0;
        double score = 0.0;
    };
    QList<Candidate> available;
    available.reserve(candidates.size());
    for (int i = 0; i < candidates.size(); ++i) {
        if (candidates[i].content.trimmed().isEmpty())
            continue;
        available.append({i, 0.0});
    }
    if (available.size() <= boundedMax && question.trimmed().isEmpty()) {
        for (const Candidate &c : available) {
            result.sections.append(candidates[c.index]);
            result.selectedIds.append(candidates[c.index].id);
        }
        return result;
    }
    const QString q = question.trimmed().toLower();
    const QStringList tokens = queryTokens(question);
    if (q.isEmpty()) {
        for (int i = 0; i < available.size(); ++i)
            available[i].score = static_cast<double>(std::clamp(candidates[available[i].index].priority, 0, 100));
        // Stable sort by numeric priority only.
        std::stable_sort(available.begin(), available.end(), [](const Candidate &a, const Candidate &b) { return a.score < b.score; });
    } else {
        for (int i = 0; i < available.size(); ++i)
            available[i].score = scoreSection(q, tokens, candidates[available[i].index], available[i].index);
        std::stable_sort(available.begin(), available.end(), [](const Candidate &a, const Candidate &b) {
            if (std::abs(a.score - b.score) > 1e-9)
                return a.score > b.score;
            return a.index < b.index;
        });
    }
    QSet<int> selected;
    for (int i = 0; i < available.size() && i < boundedMax; ++i)
        selected.insert(available[i].index);
    for (int i = 0; i < candidates.size(); ++i) {
        if (selected.contains(i)) {
            result.sections.append(candidates[i]);
            result.selectedIds.append(candidates[i].id);
        } else if (!candidates[i].content.trimmed().isEmpty()) {
            result.omittedIds.append(candidates[i].id);
        }
    }
    result.truncated = !result.omittedIds.isEmpty();
    return result;
}

} // namespace fs
