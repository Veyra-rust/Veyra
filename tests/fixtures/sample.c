// SPDX-License-Identifier: MIT
extern int puts(const char *);
__attribute__((noinline)) int add_three(int x) { return x + 3; }
__attribute__((noinline)) int select_value(int x) {
    if (x < 7) return add_three(x);
    return x - 2;
}
__attribute__((noinline)) unsigned accumulate(unsigned n) {
    unsigned sum = 0;
    for (unsigned i=0; i<n; ++i) sum += add_three(i);
    return sum;
}
int main(int argc, char **argv) {
    (void)argv;
    puts("Veyra fixture");
    return select_value(argc) + (int)accumulate(2);
}
