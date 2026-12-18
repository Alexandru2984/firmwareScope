#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fs {

/// A 128-bit GUID/UUID. Bytes are stored in the on-disk (mixed-endian EFI) order.
class Guid {
public:
    Guid() = default;
    explicit Guid(std::array<uint8_t, 16> onDiskBytes)
        : bytes_(onDiskBytes) {}

    static Guid fromBytes(std::array<uint8_t, 16> bytes) { return Guid(bytes); }
    static Guid fromRaw(const uint8_t *data);
    static std::optional<Guid> parse(std::string_view canonical);

    [[nodiscard]] const std::array<uint8_t, 16> &bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::string toString() const;
    [[nodiscard]] bool isNil() const noexcept;
    [[nodiscard]] bool isErased() const noexcept;

    friend bool operator==(const Guid &, const Guid &) = default;
    friend auto operator<=>(const Guid &, const Guid &) = default;

private:
    std::array<uint8_t, 16> bytes_{};
};

} // namespace fs

template <>
struct std::hash<fs::Guid> {
    size_t operator()(const fs::Guid &g) const noexcept
    {
        uint64_t h = 1469598103934665603ULL;
        for (uint8_t b : g.bytes()) {
            h ^= b;
            h *= 1099511628211ULL;
        }
        return static_cast<size_t>(h);
    }
};
