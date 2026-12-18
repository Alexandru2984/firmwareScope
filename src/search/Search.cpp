#include "search/Search.h"

#include <QCoreApplication>

#include <algorithm>
#include <cstring>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Search", text);
}

int hexNibble(QChar c)
{
    const char ch = c.toLatin1();
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

} // namespace

BytePattern parseBytePattern(const QString &text)
{
    BytePattern p;
    QString digits;
    digits.reserve(text.size());
    for (const QChar c : text) {
        if (c.isSpace() || c == QLatin1Char(',') || c == QLatin1Char('-') || c == QLatin1Char('_'))
            continue;
        if (c == QLatin1Char('?') || hexNibble(c) >= 0) {
            digits.append(c.toUpper());
        } else {
            p.error = tr("Invalid character '%1' in hexadecimal pattern. Use hex digits and '?' wildcards.").arg(c);
            return p;
        }
    }
    if (digits.isEmpty()) {
        p.error = tr("Enter a hexadecimal byte pattern, for example: 4D 5A ?? ?? 50 45.");
        return p;
    }
    if (digits.size() % 2 != 0) {
        p.error = tr("Hexadecimal pattern must contain a whole number of bytes (two digits per byte).");
        return p;
    }
    if (digits.size() > 512) {
        p.error = tr("Hexadecimal pattern is too long (maximum 256 bytes).");
        return p;
    }
    p.bytes.resize(digits.size() / 2);
    p.mask.resize(digits.size() / 2);
    bool anyFixed = false;
    for (qsizetype i = 0; i < digits.size(); i += 2) {
        uint8_t value = 0;
        uint8_t mask = 0;
        const QChar hi = digits[i];
        const QChar lo = digits[i + 1];
        if (hi == QLatin1Char('?')) {
            // nibble wildcard
        } else {
            value |= static_cast<uint8_t>(hexNibble(hi) << 4);
            mask |= 0xF0;
            anyFixed = true;
        }
        if (lo == QLatin1Char('?')) {
            // nibble wildcard
        } else {
            value |= static_cast<uint8_t>(hexNibble(lo));
            mask |= 0x0F;
            anyFixed = true;
        }
        p.bytes[static_cast<qsizetype>(i / 2)] = static_cast<char>(value);
        p.mask[static_cast<qsizetype>(i / 2)] = static_cast<char>(mask);
    }
    if (!anyFixed) {
        p.error = tr("Pattern contains only wildcards and would match every position.");
        return p;
    }
    p.valid = true;
    return p;
}

SearchResult searchBytes(const ByteSource &source, const BytePattern &pattern, uint64_t start, uint64_t maxHits,
                         const CancellationToken &token, const ProgressFn &progress)
{
    SearchResult result;
    if (!pattern.valid || pattern.bytes.isEmpty()) {
        result.error = pattern.error.isEmpty() ? tr("The byte pattern is invalid.") : pattern.error;
        return result;
    }
    const uint64_t plen = static_cast<uint64_t>(pattern.bytes.size());
    const uint64_t total = source.size();
    if (start >= total || total - start < plen) {
        result.ok = true;
        result.scannedBytes = 0;
        return result;
    }
    const uint8_t *pat = reinterpret_cast<const uint8_t *>(pattern.bytes.constData());
    const uint8_t *mask = reinterpret_cast<const uint8_t *>(pattern.mask.constData());
    maxHits = std::clamp<uint64_t>(maxHits, 1, 100000);
    constexpr uint64_t chunk = 4ULL * 1024 * 1024;
    uint64_t pos = start;
    uint64_t nextReport = 0;
    while (pos + plen <= total) {
        token.throwIfCancelled();
        if (pos >= nextReport) {
            if (progress)
                progress(pos - start, total - start);
            nextReport = pos + chunk;
        }
        const uint64_t take = std::min(chunk, total - pos);
        const uint64_t readLen = std::min(total - pos, take + plen - 1);
        const Bytes view = source.read(pos, readLen);
        const uint64_t starts = std::min(take, total - pos - plen + 1);
        for (uint64_t i = 0; i < starts; ++i) {
            if ((i & 0xFFFFu) == 0)
                token.throwIfCancelled();
            bool match = true;
            for (uint64_t k = 0; k < plen; ++k) {
                if ((view[static_cast<size_t>(i + k)] & mask[k]) != (pat[k] & mask[k])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                if (result.hits.size() >= maxHits) {
                    result.truncated = true;
                    result.ok = true;
                    result.scannedBytes = pos + i - start;
                    if (progress)
                        progress(total - start, total - start);
                    source.releaseRange(pos, take);
                    return result;
                }
                result.hits.push_back(pos + i);
            }
        }
        source.releaseRange(pos, take);
        pos += take;
    }
    result.ok = true;
    result.scannedBytes = total - start;
    if (progress)
        progress(total - start, total - start);
    return result;
}

} // namespace fs
