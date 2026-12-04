// SPDX-License-Identifier: MIT
#ifdef _WIN32
#define EXPORTED __declspec(dllexport)
#else
#define EXPORTED __attribute__((visibility("default")))
#endif
EXPORTED __attribute__((noinline)) unsigned add_three(unsigned x) { return x + 3u; }
EXPORTED __attribute__((noinline)) unsigned total(unsigned n) {
    unsigned sum = 0;
    while (n) sum += add_three(n--);
    return sum;
}
EXPORTED const char message[] = "Veyra portable fixture";
int entry(void) { return (int)total(3); }
