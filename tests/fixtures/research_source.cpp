// Benign synthetic research fixture compiled with different settings for FirmwareScope tests.
// It performs only integer/string computation and is never executed by FirmwareScope.
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(RESEARCH_RENAME_SYMBOL)
extern "C" int checksum_v2(const unsigned char *data, int length);
extern "C" int classify_record(int value);
extern "C" int format_label(char *out, int capacity, int value);
#define compute_checksum checksum_v2
#else
extern "C" int compute_checksum(const unsigned char *data, int length);
extern "C" int classify_record(int value);
extern "C" int format_label(char *out, int capacity, int value);
#endif

#if defined(_WIN32)
#define FS_RESEARCH_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define FS_RESEARCH_EXPORT __attribute__((visibility("default")))
#else
#define FS_RESEARCH_EXPORT
#endif

#if defined(RESEARCH_SHARED_LIB)
#define RESEARCH_MAIN 0
#else
#define RESEARCH_MAIN 1
#endif

static int mix_step(int acc, int value)
{
#if defined(RESEARCH_MODIFY_IMPLEMENTATION)
    return (acc * 35 + value) ^ 0x5a5b;
#else
    return (acc * 33 + value) ^ 0x5a5a;
#endif
}

#if defined(RESEARCH_RENAME_SYMBOL)
extern "C" FS_RESEARCH_EXPORT int checksum_v2(const unsigned char *data, int length)
#else
extern "C" FS_RESEARCH_EXPORT int compute_checksum(const unsigned char *data, int length)
#endif
{
    if (!data || length <= 0)
        return 0;
    int acc = 0;
    for (int i = 0; i < length; ++i) {
        if (i > 4096)
            break;
        acc = mix_step(acc, data[i] + (i & 7));
    }
    return acc;
}

extern "C" FS_RESEARCH_EXPORT int classify_record(int value)
{
    if (value < 0)
        return -1;
    switch (value % 5) {
    case 0:
        return 10;
    case 1:
        return 20;
    case 2:
        return 30;
    case 3:
        return 40;
    default:
        return 50;
    }
}

extern "C" FS_RESEARCH_EXPORT int format_label(char *out, int capacity, int value)
{
    if (!out || capacity <= 0)
        return 0;
    const int written = std::snprintf(out, static_cast<size_t>(capacity), "record:%d:label", value);
    return written < 0 ? 0 : written;
}

static const char *fixture_version_string()
{
    return "ResearchFixture 1.4.2 synthetic";
}

static const char *fixture_copyright_notice()
{
    return "Copyright (c) 2026 Synthetic Research Fixture Authors";
}

#if defined(RESEARCH_SHARED_LIB)
extern "C" FS_RESEARCH_EXPORT const char *provider_version(void)
{
    return "ProviderLib 2.4.1";
}

extern "C" FS_RESEARCH_EXPORT const char *provider_copyright(void)
{
    return "Copyright (c) 2024 Synthetic Provider Project";
}

extern "C" FS_RESEARCH_EXPORT const char *provider_license(void)
{
    return "MIT License";
}

extern "C" FS_RESEARCH_EXPORT const char *provider_source_path(void)
{
    return "provider/src/core.c";
}

extern "C" FS_RESEARCH_EXPORT int provider_init(int mode)
{
    return mode + 17;
}

extern "C" FS_RESEARCH_EXPORT int provider_close(int handle)
{
    return handle - 17;
}

extern "C" FS_RESEARCH_EXPORT int provider_encode(int value)
{
    return (value * 7) + 3;
}
#endif

#if defined(RESEARCH_ADD_FUNCTION)
extern "C" FS_RESEARCH_EXPORT int added_helper(int value)
{
    return (value * 13) ^ 0x1357;
}
#endif

#if RESEARCH_MAIN
int main(int argc, char **argv)
{
    const char *text = argc > 1 ? argv[1] : fixture_version_string();
    const unsigned char *bytes = reinterpret_cast<const unsigned char *>(text);
    char label[64] = {};
    format_label(label, sizeof(label), classify_record(compute_checksum(bytes, static_cast<int>(std::strlen(text)))));
    std::puts(label);
    std::puts(fixture_copyright_notice());
    return 0;
}
#endif
