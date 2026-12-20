#pragma once

#include <QByteArray>
#include <QString>

namespace fs {

/// Result of canonicalizing an exchange document / JSON value using the documented
/// FirmwareScope Exchange Contract v1 canonical JSON profile.
struct ExchangeCanonicalResult {
    bool ok = false;
    QByteArray bytes;
    QString error;
};

/// Canonicalize one RFC 8259 UTF-8 JSON value into the Exchange v1 canonical form:
/// UTF-8 without BOM, object keys sorted by Unicode scalar value (UTF-8 byte order),
/// array order preserved, no whitespace, minimal string escaping, duplicate object keys
/// last-wins, exact integer tokens (signed/unsigned 64-bit and beyond as finite binary64),
/// negative zero as float -0.0, and finite binary64 tokens using shortest round-trip
/// decimal digits with fixed notation for decimal exponents -5..15 and scientific notation
/// outside that range. Rejects malformed JSON, invalid UTF-8, BOM, lone UTF-16 surrogates,
/// non-finite/overflow/underflow-out-of-range numbers, and contract bounds.
[[nodiscard]] ExchangeCanonicalResult canonicalizeExchangeJson(const QByteArray &jsonBytes);

} // namespace fs
