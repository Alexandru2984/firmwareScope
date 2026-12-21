#pragma once

#include "core/Cancellation.h"
#include <QByteArray>
#include <QString>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs {

using Bytes = std::span<const uint8_t>;

class BinaryError : public std::runtime_error {
public:
    BinaryError(const std::string &message, uint64_t offset = 0)
        : std::runtime_error(message), offset_(offset) {}
    [[nodiscard]] uint64_t offset() const noexcept { return offset_; }

private:
    uint64_t offset_ = 0;
};

enum class Endian { Little,
                    Big };

constexpr uint64_t kInvalidOffset = std::numeric_limits<uint64_t>::max();

[[nodiscard]] bool checkedAdd(uint64_t a, uint64_t b, uint64_t &out) noexcept;
[[nodiscard]] bool checkedMul(uint64_t a, uint64_t b, uint64_t &out) noexcept;
[[nodiscard]] uint64_t alignUp(uint64_t value, uint64_t alignment);
[[nodiscard]] inline bool checkedRange(uint64_t offset, uint64_t length, uint64_t limit) noexcept
{
    uint64_t end = 0;
    return checkedAdd(offset, length, end) && end <= limit;
}

enum class PageReleaseStrategy {
    Adaptive, // default: evict consumed ranges with a small fault-around guard band
    Off, // retain mapped pages for repeated access; higher residency
    Aggressive, // evict consumed ranges without a guard band; lowest residency, more refaults
};

/// Process-wide hint used by ByteSource::releaseRange implementations. It never changes bytes.
void setPageReleaseStrategy(PageReleaseStrategy strategy) noexcept;
[[nodiscard]] PageReleaseStrategy pageReleaseStrategy() noexcept;

/// Read-only, random-access byte source. All reads are range checked.
class ByteSource {
public:
    virtual ~ByteSource() = default;
    [[nodiscard]] virtual uint64_t size() const noexcept = 0;
    [[nodiscard]] virtual std::string name() const = 0;
    /// Returns a view into storage for [offset, offset + length). Throws BinaryError.
    [[nodiscard]] virtual Bytes read(uint64_t offset, uint64_t length) const = 0;
    /// Optional hint that mapped pages intersecting [offset, offset + length) are no longer
    /// needed. Implementations must not alter bytes; subsequent reads refault the same data.
    /// Default no-op.
    virtual void releaseRange(uint64_t offset, uint64_t length) const noexcept
    {
        Q_UNUSED(offset);
        Q_UNUSED(length);
    }
    /// Approximate currently resident mapped bytes for residency measurements. In-memory
    /// sources report their full size; mapped files report mincore-resident pages.
    [[nodiscard]] virtual uint64_t residentBytes() const noexcept { return size(); }
    /// Convenience: checked single-byte read, or nullopt.
    [[nodiscard]] std::optional<uint8_t> byteAt(uint64_t offset) const noexcept;
    [[nodiscard]] bool inRange(uint64_t offset, uint64_t length) const noexcept;
    [[nodiscard]] Bytes all() const;
};

/// Read-only immutable memory-mapped file snapshot. At open time the regular file is copied
/// into an unlinked application-private snapshot and mapped read-only, so later in-place
/// modification, truncation, rename, replacement or deletion of the source path cannot change
/// analyzed bytes or raise SIGBUS. Path identity metadata is retained to report provenance drift.
class FileByteSource final : public ByteSource {
public:
    static std::shared_ptr<FileByteSource> open(const QString &path);
    /// Extended ingestion overload: optional destination directory for the private unlinked snapshot
    /// (empty = system temp directory), cancellation during snapshot copy and an optional maximum input
    /// size (0 = no additional limit beyond addressable/mappable size). The source path is never modified.
    static std::shared_ptr<FileByteSource> open(const QString &path, const QString &snapshotDirectory,
                                                const CancellationToken &token, uint64_t maxBytes = 0);
    ~FileByteSource() override;
    FileByteSource(const FileByteSource &) = delete;
    FileByteSource &operator=(const FileByteSource &) = delete;

    [[nodiscard]] uint64_t size() const noexcept override { return size_; }
    [[nodiscard]] std::string name() const override { return path_.toStdString(); }
    [[nodiscard]] Bytes read(uint64_t offset, uint64_t length) const override;
    void releaseRange(uint64_t offset, uint64_t length) const noexcept override;
    [[nodiscard]] uint64_t residentBytes() const noexcept override;
    [[nodiscard]] const QString &path() const noexcept { return path_; }
    [[nodiscard]] bool isImmutableSnapshot() const noexcept { return true; }
    /// True when the source path still resolves to the same regular file identity/size/timestamps
    /// observed when the immutable snapshot was captured. This detects replacement, truncation,
    /// deletion and in-place rewrites without affecting the snapshot bytes.
    [[nodiscard]] bool originalIdentityUnchanged(QString *reason = nullptr) const;
    [[nodiscard]] uint64_t originalSize() const noexcept { return originalSize_; }
    [[nodiscard]] uint64_t originalDevice() const noexcept { return deviceId_; }
    [[nodiscard]] uint64_t originalInode() const noexcept { return inodeId_; }

private:
    FileByteSource(QString path, uint64_t size, const uint8_t *data);
    QString path_;
    uint64_t size_ = 0;
    const uint8_t *data_ = nullptr;
    uint64_t originalSize_ = 0;
    uint64_t deviceId_ = 0;
    uint64_t inodeId_ = 0;
    int64_t mtimeNs_ = 0;
    int64_t ctimeNs_ = 0;
};

/// Owned in-memory byte stream, used for derived/decoded data and test fixtures.
class VectorByteSource final : public ByteSource {
public:
    explicit VectorByteSource(std::vector<uint8_t> data, std::string name = "memory");
    explicit VectorByteSource(const QByteArray &data, std::string name = "memory");
    [[nodiscard]] uint64_t size() const noexcept override { return data_.size(); }
    [[nodiscard]] std::string name() const override { return name_; }
    [[nodiscard]] Bytes read(uint64_t offset, uint64_t length) const override;

private:
    std::vector<uint8_t> data_;
    std::string name_;
};

/// Bounded view into another byte source. Lifetime of the parent is shared.
class SliceByteSource final : public ByteSource {
public:
    SliceByteSource(std::shared_ptr<const ByteSource> parent, uint64_t offset, uint64_t length,
                    std::string name = "slice");
    [[nodiscard]] uint64_t size() const noexcept override { return length_; }
    [[nodiscard]] std::string name() const override { return name_; }
    [[nodiscard]] Bytes read(uint64_t offset, uint64_t length) const override;
    void releaseRange(uint64_t offset, uint64_t length) const noexcept override;

private:
    std::shared_ptr<const ByteSource> parent_;
    uint64_t base_ = 0;
    uint64_t length_ = 0;
    std::string name_;
};

/// Checked random access over a contiguous in-memory byte span.
class ByteReader {
public:
    explicit ByteReader(Bytes data)
        : data_(data) {}
    [[nodiscard]] uint64_t size() const noexcept { return data_.size(); }
    [[nodiscard]] Bytes bytes() const noexcept { return data_; }
    [[nodiscard]] uint8_t u8(uint64_t offset) const;
    [[nodiscard]] uint16_t u16(uint64_t offset, Endian e = Endian::Little) const;
    [[nodiscard]] uint32_t u32(uint64_t offset, Endian e = Endian::Little) const;
    [[nodiscard]] uint64_t u64(uint64_t offset, Endian e = Endian::Little) const;
    [[nodiscard]] Bytes slice(uint64_t offset, uint64_t length) const;
    [[nodiscard]] std::string_view ascii(uint64_t offset, uint64_t length) const;
    [[nodiscard]] bool inRange(uint64_t offset, uint64_t length) const noexcept;
    [[nodiscard]] ByteReader sub(uint64_t offset, uint64_t length) const;

private:
    void require(uint64_t offset, uint64_t length) const;
    Bytes data_;
};

[[nodiscard]] inline uint16_t loadU16(const uint8_t *p, Endian e)
{
    if (e == Endian::Little)
        return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8));
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}
[[nodiscard]] inline uint32_t loadU32(const uint8_t *p, Endian e)
{
    if (e == Endian::Little)
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
[[nodiscard]] inline uint64_t loadU64(const uint8_t *p, Endian e)
{
    uint64_t v = 0;
    if (e == Endian::Little) {
        for (int i = 7; i >= 0; --i)
            v = (v << 8) | p[i];
    } else {
        for (int i = 0; i < 8; ++i)
            v = (v << 8) | p[i];
    }
    return v;
}

[[nodiscard]] QByteArray toQByteArray(Bytes bytes);
[[nodiscard]] QByteArray hexToBytes(const QString &hex, bool *ok = nullptr);
[[nodiscard]] QString bytesToHex(Bytes bytes, bool upper = false, bool spaced = false);
[[nodiscard]] QString formatOffset(uint64_t value);

} // namespace fs
