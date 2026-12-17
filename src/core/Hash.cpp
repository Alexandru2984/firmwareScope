#include "core/Hash.h"

#include <QCryptographicHash>

namespace fs {

QString sha256Hex(const ByteSource &source, const CancellationToken &token, const ProgressFn &progress)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    constexpr uint64_t chunk = 1024 * 1024;
    const uint64_t total = source.size();
    uint64_t offset = 0;
    while (offset < total) {
        token.throwIfCancelled();
        const uint64_t take = std::min(chunk, total - offset);
        hash.addData(toQByteArray(source.read(offset, take)));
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
    return QString::fromLatin1(QCryptographicHash::hash(toQByteArray(bytes), QCryptographicHash::Sha256).toHex());
}

QByteArray sha256Raw(Bytes bytes)
{
    return QCryptographicHash::hash(toQByteArray(bytes), QCryptographicHash::Sha256);
}

QString sha1Hex(Bytes bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(toQByteArray(bytes), QCryptographicHash::Sha1).toHex());
}

QString md5Hex(Bytes bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(toQByteArray(bytes), QCryptographicHash::Md5).toHex());
}

} // namespace fs
