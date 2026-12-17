#include "core/Guid.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace fs {

Guid Guid::fromRaw(const uint8_t *data)
{
    std::array<uint8_t, 16> b{};
    if (data)
        std::memcpy(b.data(), data, 16);
    return Guid(b);
}

std::optional<Guid> Guid::parse(std::string_view text)
{
    // Accept canonical 8-4-4-4-12 form and optional surrounding braces.
    if (text.size() == 38 && text.front() == '{' && text.back() == '}')
        text = text.substr(1, 36);
    if (text.size() != 36)
        return std::nullopt;
    std::array<uint8_t, 16> canonical{};
    size_t out = 0;
    int nibble = -1;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return std::nullopt;
            continue;
        }
        int v = -1;
        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            v = c - 'A' + 10;
        else
            return std::nullopt;
        if (nibble < 0) {
            nibble = v;
        } else {
            if (out >= 16)
                return std::nullopt;
            canonical[out++] = static_cast<uint8_t>((nibble << 4) | v);
            nibble = -1;
        }
    }
    if (out != 16 || nibble >= 0)
        return std::nullopt;

    // Convert canonical big-endian text fields to EFI on-disk mixed endian.
    std::array<uint8_t, 16> disk{};
    disk[0] = canonical[3];
    disk[1] = canonical[2];
    disk[2] = canonical[1];
    disk[3] = canonical[0];
    disk[4] = canonical[5];
    disk[5] = canonical[4];
    disk[6] = canonical[7];
    disk[7] = canonical[6];
    for (size_t i = 8; i < 16; ++i)
        disk[i] = canonical[i];
    return Guid(disk);
}

std::string Guid::toString() const
{
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  bytes_[3], bytes_[2], bytes_[1], bytes_[0],
                  bytes_[5], bytes_[4], bytes_[7], bytes_[6],
                  bytes_[8], bytes_[9], bytes_[10], bytes_[11],
                  bytes_[12], bytes_[13], bytes_[14], bytes_[15]);
    return std::string(buf);
}

bool Guid::isNil() const noexcept
{
    return std::all_of(bytes_.begin(), bytes_.end(), [](uint8_t b) { return b == 0; });
}

bool Guid::isErased() const noexcept
{
    return std::all_of(bytes_.begin(), bytes_.end(), [](uint8_t b) { return b == 0xFF; });
}

} // namespace fs
