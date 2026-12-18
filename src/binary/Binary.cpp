#include "binary/Binary.h"

#include <QFile>
#include <QFileInfo>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {

bool checkedAdd(uint64_t a, uint64_t b, uint64_t &out) noexcept
{
    if (a > std::numeric_limits<uint64_t>::max() - b)
        return false;
    out = a + b;
    return true;
}

bool checkedMul(uint64_t a, uint64_t b, uint64_t &out) noexcept
{
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a)
        return false;
    out = a * b;
    return true;
}

uint64_t alignUp(uint64_t value, uint64_t alignment)
{
    if (alignment <= 1)
        return value;
    const uint64_t rem = value % alignment;
    if (rem == 0)
        return value;
    uint64_t out = 0;
    if (!checkedAdd(value, alignment - rem, out))
        throw BinaryError("alignment overflow", value);
    return out;
}

std::optional<uint8_t> ByteSource::byteAt(uint64_t offset) const noexcept
{
    if (offset >= size())
        return std::nullopt;
    try {
        return read(offset, 1)[0];
    } catch (...) {
        return std::nullopt;
    }
}

bool ByteSource::inRange(uint64_t offset, uint64_t length) const noexcept
{
    uint64_t end = 0;
    return checkedAdd(offset, length, end) && end <= size();
}

Bytes ByteSource::all() const
{
    return read(0, size());
}

FileByteSource::FileByteSource(QString path, uint64_t size, const uint8_t *data)
    : path_(std::move(path)), size_(size), data_(data)
{
}

FileByteSource::~FileByteSource()
{
    if (data_ && size_ > 0)
        ::munmap(const_cast<uint8_t *>(data_), static_cast<size_t>(size_));
}

std::shared_ptr<FileByteSource> FileByteSource::open(const QString &path)
{
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        throw BinaryError("cannot open file: " + std::string(std::strerror(errno)), 0);

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        const int saved = errno;
        ::close(fd);
        throw BinaryError("cannot stat file: " + std::string(std::strerror(saved)), 0);
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        throw BinaryError("input is not a regular file", 0);
    }
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    if (size == 0) {
        ::close(fd);
        return std::shared_ptr<FileByteSource>(new FileByteSource(path, 0, nullptr));
    }
    if (size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
        ::close(fd);
        throw BinaryError("file is too large to map", 0);
    }
    void *map = ::mmap(nullptr, static_cast<size_t>(size), PROT_READ, MAP_PRIVATE, fd, 0);
    const int saved = errno;
    ::close(fd);
    if (map == MAP_FAILED)
        throw BinaryError("cannot map file read-only: " + std::string(std::strerror(saved)), 0);
    ::madvise(map, static_cast<size_t>(size), MADV_RANDOM);
    return std::shared_ptr<FileByteSource>(
        new FileByteSource(path, size, static_cast<const uint8_t *>(map)));
}

Bytes FileByteSource::read(uint64_t offset, uint64_t length) const
{
    uint64_t end = 0;
    if (!checkedAdd(offset, length, end) || end > size_)
        throw BinaryError("read outside mapped file bounds", offset);
    if (length == 0)
        return Bytes{};
    return Bytes(data_ + offset, static_cast<size_t>(length));
}

void FileByteSource::releaseRange(uint64_t offset, uint64_t length) const noexcept
{
    if (!data_ || size_ == 0 || length == 0 || offset >= size_)
        return;
    const long pageSizeRaw = ::sysconf(_SC_PAGESIZE);
    if (pageSizeRaw <= 1)
        return;
    const uint64_t page = static_cast<uint64_t>(pageSizeRaw);
    const uint64_t rangeEnd = offset + std::min<uint64_t>(length, size_ - offset);
    // Include a guard band for kernel filemap fault-around pages (and any pages a recent read
    // pulled in around the requested range) so sequential loops cannot accumulate resident pages
    // behind their cursor. Evicting a page that another caller still references is safe for this
    // read-only source: the next access refaults the unchanged file data.
    constexpr uint64_t kGuardBand = 64 * 1024;
    const uint64_t guardedStart = offset > kGuardBand ? offset - kGuardBand : 0;
    const uint64_t guardedEnd = rangeEnd > std::numeric_limits<uint64_t>::max() - kGuardBand
                                    ? size_
                                    : std::min<uint64_t>(size_, rangeEnd + kGuardBand);
    const uint64_t startAligned = (guardedStart / page) * page;
    uint64_t endAligned = 0;
    if (guardedEnd > std::numeric_limits<uint64_t>::max() - (page - 1))
        endAligned = std::numeric_limits<uint64_t>::max() & ~(page - 1);
    else
        endAligned = ((guardedEnd + page - 1) / page) * page;
    const uint64_t mapEnd = (size_ / page) * page;
    if (endAligned > mapEnd)
        endAligned = mapEnd;
    if (startAligned >= endAligned)
        return;
    ::madvise(const_cast<uint8_t *>(data_) + startAligned, static_cast<size_t>(endAligned - startAligned), MADV_DONTNEED);
}

VectorByteSource::VectorByteSource(std::vector<uint8_t> data, std::string name)
    : data_(std::move(data)), name_(std::move(name))
{
}

VectorByteSource::VectorByteSource(const QByteArray &data, std::string name)
    : name_(std::move(name))
{
    data_.reserve(static_cast<size_t>(data.size()));
    const auto *p = reinterpret_cast<const uint8_t *>(data.constData());
    data_.assign(p, p + data.size());
}

Bytes VectorByteSource::read(uint64_t offset, uint64_t length) const
{
    uint64_t end = 0;
    if (!checkedAdd(offset, length, end) || end > data_.size())
        throw BinaryError("read outside memory buffer bounds", offset);
    return Bytes(data_.data() + offset, static_cast<size_t>(length));
}

SliceByteSource::SliceByteSource(std::shared_ptr<const ByteSource> parent, uint64_t offset,
                                 uint64_t length, std::string name)
    : parent_(std::move(parent)), base_(offset), length_(length), name_(std::move(name))
{
    if (!parent_ || !parent_->inRange(offset, length))
        throw BinaryError("slice outside parent byte source", offset);
}

Bytes SliceByteSource::read(uint64_t offset, uint64_t length) const
{
    uint64_t end = 0;
    if (!checkedAdd(offset, length, end) || end > length_)
        throw BinaryError("read outside slice bounds", offset);
    return parent_->read(base_ + offset, length);
}

void SliceByteSource::releaseRange(uint64_t offset, uint64_t length) const noexcept
{
    if (!parent_ || offset >= length_)
        return;
    const uint64_t safeLength = std::min<uint64_t>(length, length_ - offset);
    parent_->releaseRange(base_ + offset, safeLength);
}

void ByteReader::require(uint64_t offset, uint64_t length) const
{
    uint64_t end = 0;
    if (!checkedAdd(offset, length, end) || end > data_.size())
        throw BinaryError("byte reader access outside bounds", offset);
}

bool ByteReader::inRange(uint64_t offset, uint64_t length) const noexcept
{
    uint64_t end = 0;
    return checkedAdd(offset, length, end) && end <= data_.size();
}

uint8_t ByteReader::u8(uint64_t offset) const
{
    require(offset, 1);
    return data_[offset];
}

uint16_t ByteReader::u16(uint64_t offset, Endian e) const
{
    require(offset, 2);
    return loadU16(data_.data() + offset, e);
}

uint32_t ByteReader::u32(uint64_t offset, Endian e) const
{
    require(offset, 4);
    return loadU32(data_.data() + offset, e);
}

uint64_t ByteReader::u64(uint64_t offset, Endian e) const
{
    require(offset, 8);
    return loadU64(data_.data() + offset, e);
}

Bytes ByteReader::slice(uint64_t offset, uint64_t length) const
{
    require(offset, length);
    return data_.subspan(static_cast<size_t>(offset), static_cast<size_t>(length));
}

std::string_view ByteReader::ascii(uint64_t offset, uint64_t length) const
{
    require(offset, length);
    return {reinterpret_cast<const char *>(data_.data() + offset), static_cast<size_t>(length)};
}

ByteReader ByteReader::sub(uint64_t offset, uint64_t length) const
{
    return ByteReader(slice(offset, length));
}

QByteArray toQByteArray(Bytes bytes)
{
    return QByteArray(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
}

QByteArray hexToBytes(const QString &hex, bool *ok)
{
    QString cleaned;
    cleaned.reserve(hex.size());
    for (const QChar c : hex) {
        if (c.isSpace())
            continue;
        cleaned.append(c);
    }
    if (cleaned.size() % 2 != 0) {
        if (ok)
            *ok = false;
        return {};
    }
    QByteArray out;
    out.reserve(cleaned.size() / 2);
    auto nibble = [](QChar c) -> int {
        const char ch = c.toLatin1();
        if (ch >= '0' && ch <= '9')
            return ch - '0';
        if (ch >= 'a' && ch <= 'f')
            return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F')
            return ch - 'A' + 10;
        return -1;
    };
    for (qsizetype i = 0; i < cleaned.size(); i += 2) {
        const int hi = nibble(cleaned[i]);
        const int lo = nibble(cleaned[i + 1]);
        if (hi < 0 || lo < 0) {
            if (ok)
                *ok = false;
            return {};
        }
        out.append(static_cast<char>((hi << 4) | lo));
    }
    if (ok)
        *ok = true;
    return out;
}

QString bytesToHex(Bytes bytes, bool upper, bool spaced)
{
    static const char *lowerDigits = "0123456789abcdef";
    static const char *upperDigits = "0123456789ABCDEF";
    const char *digits = upper ? upperDigits : lowerDigits;
    QString out;
    out.reserve(static_cast<qsizetype>(bytes.size() * (spaced ? 3 : 2)));
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (spaced && i > 0)
            out.append(QLatin1Char(' '));
        out.append(QLatin1Char(digits[bytes[i] >> 4]));
        out.append(QLatin1Char(digits[bytes[i] & 0x0F]));
    }
    return out;
}

QString formatOffset(uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 0, 16);
}

} // namespace fs
