// Benign fixture executable linked against the synthetic research shared library.
// Used only to verify static NEEDED/soname dependency resolution; never executed.
extern "C" int provider_init(int mode);

int main()
{
    return provider_init(1) == 18 ? 0 : 1;
}
