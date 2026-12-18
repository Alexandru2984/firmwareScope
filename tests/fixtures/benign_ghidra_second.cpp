extern "C" int second_helper(int value)
{
    return value + 7;
}

extern "C" int second_init(int input)
{
    volatile int marker = 0x53454332; // "SEC2"
    return second_helper(input + marker);
}

int main()
{
    return second_init(1);
}
