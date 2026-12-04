// SPDX-License-Identifier: MIT
struct Pair {
    int first;
    const char *label;
};
enum Mode { quiet = 2, verbose = 7 };

__attribute__((noinline))
unsigned score(const struct Pair *pair, enum Mode mode, ...) {
    return (unsigned)pair->first + (unsigned)mode;
}
