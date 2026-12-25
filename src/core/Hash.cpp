#include "core/Hash.h"

#include <QCryptographicHash>

#include <algorithm>

namespace fs {

namespace {

QString hexHash(const QCryptographicHash::Algorithm algorithm, const uint8_t *data, size_t size)
{
    QCryptographicHash hash(algorithm);
    if (data && size > 0)
        hash.addData(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size));
    return QString::fromLatin1(hash.result().toHex());
}

} // namespace

QString sha256HexRange(const ByteSource &source, uint64_t offset, uint64_t length, const CancellationToken &token,
                       const ProgressFn &progress, bool releaseConsumedPages)
{
    if (!source.inRange(offset, length))
        throw BinaryError("hash range outside source bounds", offset);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    constexpr uint64_t chunk = 1024 * 1024;
    uint64_t done = 0;
    while (done < length) {
        token.throwIfCancelled();
        const uint64_t take = std::min(chunk, length - done);
        const Bytes bytes = source.read(offset + done, take);
        // Hash the mapped/backing span directly; never allocate a second full-image copy.
        if (!bytes.empty())
            hash.addData(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
        if (releaseConsumedPages)
            source.releaseRange(offset + done, take);
        done += take;
        if (progress)
            progress(done, length);
    }
    if (progress)
        progress(length, length);
    return QString::fromLatin1(hash.result().toHex());
}

QString sha256Hex(const ByteSource &source, const CancellationToken &token, const ProgressFn &progress)
{
    return sha256HexRange(source, 0, source.size(), token, progress, true);
}

QString sha256Hex(Bytes bytes)
{
    return hexHash(QCryptographicHash::Sha256, bytes.data(), bytes.size());
}

QByteArray sha256Raw(Bytes bytes)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!bytes.empty())
        hash.addData(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
    return hash.result();
}

QString sha1Hex(Bytes bytes)
{
    return hexHash(QCryptographicHash::Sha1, bytes.data(), bytes.size());
}

QString md5Hex(Bytes bytes)
{
    return hexHash(QCryptographicHash::Md5, bytes.data(), bytes.size());
}

bool isSha256Hex(const QString &text)
{
    return text.size() == 64 && std::all_of(text.begin(), text.end(), [](QChar c) {
               return (c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('a') && c <= QLatin1Char('f'));
           });
}

} // namespace fs
