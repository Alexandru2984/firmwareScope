#include <cstdint>

struct fw_header {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint64_t payload_size;
};

static const char sample_marker[] = "FIRMWARESCOPE_GHIDRA_BENIGN_SAMPLE";

extern "C" int helper_add(int a, int b)
{
    return a + b;
}

extern "C" int driver_init(const fw_header *h)
{
    if (!h || h->magic != 0x46575343u)
        return -1;
    return helper_add(static_cast<int>(h->version), 7);
}

extern "C" int main()
{
    fw_header h = {0x46575343u, 3, sizeof(sample_marker)};
    return driver_init(&h) == 10 ? 0 : 1;
}
