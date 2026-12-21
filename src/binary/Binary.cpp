#include "binary/Binary.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {

namespace {

std::atomic<int> gPageReleaseStrategy{static_cast<int>(PageReleaseStrategy::Adaptive)};

} // namespace

void setPageReleaseStrategy(PageReleaseStrategy strategy) noexcept
{
    gPageReleaseStrategy.store(static_cast<int>(strategy), std::memory_order_relaxed);
}

PageReleaseStrategy pageReleaseStrategy() noexcept
{
    return static_cast<PageReleaseStrategy>(gPageReleaseStrategy.load(std::memory_order_relaxed));
}

namespace {

int64_t statMtimeNs(const struct stat &st)
{
    return static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + static_cast<int64_t>(st.st_mtim.tv_nsec);
}

int64_t statCtimeNs(const struct stat &st)
{
    return static_cast<int64_t>(st.st_ctim.tv_sec) * 1000000000LL + static_cast<int64_t>(st.st_ctim.tv_nsec);
}

bool sameSourceIdentity(const struct stat &a, const struct stat &b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
           statMtimeNs(a) == statMtimeNs(b) && statCtimeNs(a) == statCtimeNs(b);
}

} // namespace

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
    return open(path, QString(), CancellationToken{}, 0);
}

std::shared_ptr<FileByteSource> FileByteSource::open(const QString &path, const QString &snapshotDirectory,
                                                     const CancellationToken &token, uint64_t maxBytes)
{
    token.throwIfCancelled();
    const QByteArray encoded = QFile::encodeName(path);
    // O_NOFOLLOW rejects symlinks atomically; O_NONBLOCK avoids blocking on FIFOs before fstat.
    const int srcFd = ::open(encoded.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (srcFd < 0) {
        const int saved = errno;
        if (saved == ELOOP)
            throw BinaryError("input is a symbolic link; open the regular file directly", 0);
        throw BinaryError("cannot open file: " + std::string(std::strerror(saved)), 0);
    }
    struct stat initial {};
    if (::fstat(srcFd, &initial) != 0) {
        const int saved = errno;
        ::close(srcFd);
        throw BinaryError("cannot stat file: " + std::string(std::strerror(saved)), 0);
    }
    if (!S_ISREG(initial.st_mode)) {
        ::close(srcFd);
        throw BinaryError("input is not a regular file", 0);
    }
    if (initial.st_size < 0) {
        ::close(srcFd);
        throw BinaryError("input file has a negative size", 0);
    }
    const uint64_t size = static_cast<uint64_t>(initial.st_size);
    if (size > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
        size > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
        ::close(srcFd);
        throw BinaryError("file is too large to map", 0);
    }
    if (maxBytes > 0 && size > maxBytes) {
        ::close(srcFd);
        throw BinaryError("input file exceeds the configured maximum size", 0);
    }
    if (size == 0) {
        ::close(srcFd);
        auto source = std::shared_ptr<FileByteSource>(new FileByteSource(path, 0, nullptr));
        source->originalSize_ = 0;
        source->deviceId_ = static_cast<uint64_t>(initial.st_dev);
        source->inodeId_ = static_cast<uint64_t>(initial.st_ino);
        source->mtimeNs_ = statMtimeNs(initial);
        source->ctimeNs_ = statCtimeNs(initial);
        return source;
    }

    // Copy into an unlinked private snapshot file. A mapped snapshot is immutable with respect
    // to source mutation/truncation/rename/replacement and stays clean page-cache backed so
    // releaseRange can still evict pages. Retry if the source metadata changes mid-copy.
    QString snapDir = snapshotDirectory.trimmed();
    if (!snapDir.isEmpty()) {
        const QFileInfo dirInfo(snapDir);
        if (!dirInfo.exists() || !dirInfo.isDir() || dirInfo.isSymLink()) {
            ::close(srcFd);
            throw BinaryError("snapshot directory is missing, not a directory or is a symbolic link", 0);
        }
    } else {
        snapDir = QDir::tempPath();
    }
    int snapshotFd = -1;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (token.cancelled()) {
            ::close(srcFd);
            if (snapshotFd >= 0)
                ::close(snapshotFd);
            throw Cancelled();
        }
        struct stat before {};
        if (::fstat(srcFd, &before) != 0) {
            const int saved = errno;
            ::close(srcFd);
            if (snapshotFd >= 0)
                ::close(snapshotFd);
            throw BinaryError("cannot stat file: " + std::string(std::strerror(saved)), 0);
        }
        if (!S_ISREG(before.st_mode) || static_cast<uint64_t>(before.st_size) != size) {
            if (snapshotFd >= 0)
                ::close(snapshotFd);
            ::close(srcFd);
            throw BinaryError("input file changed or was truncated while creating immutable evidence snapshot", 0);
        }
        QString tmpl = QDir(snapDir).absoluteFilePath(QStringLiteral("firmwarescope-snapshot-XXXXXX"));
        QByteArray tmplEncoded = QFile::encodeName(tmpl);
        snapshotFd = ::mkstemp(tmplEncoded.data());
        if (snapshotFd < 0) {
            const int saved = errno;
            ::close(srcFd);
            throw BinaryError("cannot create immutable snapshot file: " + std::string(std::strerror(saved)), 0);
        }
        ::unlink(tmplEncoded.constData());
        ::fcntl(snapshotFd, F_SETFD, FD_CLOEXEC);
        ::fchmod(snapshotFd, 0600);
        bool copyOk = true;
        bool sourceShort = false;
        uint64_t copied = 0;
        std::vector<uint8_t> buffer(256 * 1024);
        while (copied < size) {
            if ((copied & ((1ULL << 20) - 1)) == 0 && token.cancelled()) {
                ::close(snapshotFd);
                ::close(srcFd);
                throw Cancelled();
            }
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(buffer.size(), size - copied));
            const ssize_t got = ::pread(srcFd, buffer.data(), chunk, static_cast<off_t>(copied));
            if (got < 0) {
                if (errno == EINTR)
                    continue;
                copyOk = false;
                break;
            }
            if (got == 0) {
                sourceShort = true;
                break;
            }
            size_t written = 0;
            while (written < static_cast<size_t>(got)) {
                const ssize_t w = ::write(snapshotFd, buffer.data() + written, static_cast<size_t>(got) - written);
                if (w < 0) {
                    if (errno == EINTR)
                        continue;
                    copyOk = false;
                    break;
                }
                written += static_cast<size_t>(w);
            }
            if (!copyOk)
                break;
            copied += static_cast<uint64_t>(got);
        }
        if (token.cancelled()) {
            ::close(snapshotFd);
            ::close(srcFd);
            throw Cancelled();
        }
        struct stat after {};
        const bool sourceStatOk = ::fstat(srcFd, &after) == 0;
        if (!copyOk || sourceShort || copied != size || !sourceStatOk || !sameSourceIdentity(before, after)) {
            ::close(snapshotFd);
            snapshotFd = -1;
            if (!copyOk && errno != EINTR) {
                ::close(srcFd);
                throw BinaryError("cannot copy file into immutable evidence snapshot", 0);
            }
            continue;
        }
        initial = after;
        break;
    }
    ::close(srcFd);
    if (snapshotFd < 0)
        throw BinaryError("input file changed or was truncated while creating immutable evidence snapshot", 0);

    void *map = ::mmap(nullptr, static_cast<size_t>(size), PROT_READ, MAP_PRIVATE, snapshotFd, 0);
    const int saved = errno;
    ::close(snapshotFd);
    if (map == MAP_FAILED)
        throw BinaryError("cannot map immutable snapshot read-only: " + std::string(std::strerror(saved)), 0);
    ::madvise(map, static_cast<size_t>(size), MADV_RANDOM);
    auto source = std::shared_ptr<FileByteSource>(
        new FileByteSource(path, size, static_cast<const uint8_t *>(map)));
    source->originalSize_ = size;
    source->deviceId_ = static_cast<uint64_t>(initial.st_dev);
    source->inodeId_ = static_cast<uint64_t>(initial.st_ino);
    source->mtimeNs_ = statMtimeNs(initial);
    source->ctimeNs_ = statCtimeNs(initial);
    return source;
}

bool FileByteSource::originalIdentityUnchanged(QString *reason) const
{
    auto fail = [&](const QString &message) {
        if (reason)
            *reason = message;
        return false;
    };
    const QByteArray encoded = QFile::encodeName(path_);
    struct stat st {};
    if (::lstat(encoded.constData(), &st) != 0)
        return fail(QStringLiteral("source path is no longer accessible (renamed, moved or deleted?)"));
    if (S_ISLNK(st.st_mode))
        return fail(QStringLiteral("source path was replaced by a symbolic link"));
    if (!S_ISREG(st.st_mode))
        return fail(QStringLiteral("source path no longer resolves to a regular file"));
    if (static_cast<uint64_t>(st.st_dev) != deviceId_ || static_cast<uint64_t>(st.st_ino) != inodeId_)
        return fail(QStringLiteral("source path now refers to a different file identity (replaced or moved)"));
    if (static_cast<uint64_t>(st.st_size) != originalSize_)
        return fail(QStringLiteral("source file size changed after the immutable snapshot was captured"));
    if (statMtimeNs(st) != mtimeNs_ || statCtimeNs(st) != ctimeNs_)
        return fail(QStringLiteral("source file metadata changed after the immutable snapshot was captured"));
    if (reason)
        reason->clear();
    return true;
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

uint64_t FileByteSource::residentBytes() const noexcept
{
    if (!data_ || size_ == 0)
        return 0;
    QFile smaps(QStringLiteral("/proc/self/smaps"));
    if (!smaps.open(QIODevice::ReadOnly))
        return 0;
    const uintptr_t mapStart = reinterpret_cast<uintptr_t>(data_);
    const uintptr_t mapEnd = mapStart + static_cast<uintptr_t>(size_);
    const uintptr_t guardStart = mapStart;
    const uintptr_t guardEnd = mapEnd;
    uint64_t totalRss = 0;
    bool inOverlappingRegion = false;
    int linesRead = 0;
    while (linesRead < 200000) {
        const QByteArray line = smaps.readLine();
        if (line.isEmpty())
            break;
        ++linesRead;
        if (line.contains('-') && line.contains(' ') && !line.startsWith(' ')) {
            const QByteArray range = line.left(line.indexOf(' '));
            const int dash = range.indexOf('-');
            bool okStart = false, okEnd = false;
            const uintptr_t start = static_cast<uintptr_t>(range.left(dash).toULongLong(&okStart, 16));
            const uintptr_t end = static_cast<uintptr_t>(range.mid(dash + 1).toULongLong(&okEnd, 16));
            inOverlappingRegion = okStart && okEnd && start < guardEnd && end > guardStart;
            continue;
        }
        if (inOverlappingRegion && line.startsWith("Rss:")) {
            const QByteArray value = line.mid(4).trimmed().split(' ').value(0);
            bool ok = false;
            const uint64_t kib = value.toULongLong(&ok);
            if (ok)
                totalRss += kib * 1024ULL;
        }
    }
    return std::min<uint64_t>(size_, totalRss);
}

void FileByteSource::releaseRange(uint64_t offset, uint64_t length) const noexcept
{
    if (!data_ || size_ == 0 || length == 0 || offset >= size_)
        return;
    const PageReleaseStrategy strategy = pageReleaseStrategy();
    if (strategy == PageReleaseStrategy::Off)
        return;
    const long pageSizeRaw = ::sysconf(_SC_PAGESIZE);
    if (pageSizeRaw <= 1)
        return;
    const uint64_t page = static_cast<uint64_t>(pageSizeRaw);
    const uint64_t rangeEnd = offset + std::min<uint64_t>(length, size_ - offset);
    // Include a guard band for kernel filemap fault-around pages (and any pages a recent read
    // pulled in around the requested range) so sequential loops cannot accumulate resident pages
    // behind their cursor. Evicting a page that another caller still references is safe for this
    // read-only snapshot: the next access refaults the unchanged snapshot data.
    const uint64_t kGuardBand = strategy == PageReleaseStrategy::Adaptive     ? 64 * 1024
                                : strategy == PageReleaseStrategy::Aggressive ? 256 * 1024
                                                                              : 0;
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
