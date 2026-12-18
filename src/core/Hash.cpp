#include "core/Hash.h"

#include <QCryptographicHash>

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

QString sha256Hex(const ByteSource &source, const CancellationToken &token, const ProgressFn &progress)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    constexpr uint64_t chunk = 1024 * 1024;
    const uint64_t total = source.size();
    uint64_t offset = 0;
    while (offset < total) {
        token.throwIfCancelled();
        const uint64_t take = std::min(chunk, total - offset);
        const Bytes bytes = source.read(offset, take);
        // Hash the mapped/backing span directly; never allocate a second full-image copy.
        if (!bytes.empty())
            hash.addData(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
        offset += take;
        if (progress)
            progress(offset, total);
    }
    if (progress)
        progress(total, total);
    return QString::fromLatin1(hash.result().toHex());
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

} // namespace fs
