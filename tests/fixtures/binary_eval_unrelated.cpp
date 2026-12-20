// Unrelated benign synthetic fixture used as a negative binary-similarity control.
// Never executed by FirmwareScope tests or tools.
#include <cstdint>

extern "C" int unrelated_transform(int value)
{
    int x = value ^ 0x1020304;
    for (int i = 0; i < 7; ++i)
        x = (x << 1) + (x >> 3) + i;
    return x;
}

int main(int argc, char **)
{
    volatile int result = unrelated_transform(argc + 11);
    return result == 0 ? 0 : 1;
}
