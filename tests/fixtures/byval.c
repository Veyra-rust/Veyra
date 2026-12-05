// SPDX-License-Identifier: MIT
#include "byval.h"
uint64_t change_value(Words w) { w.last += 5; return w.last; }
uint64_t change_pointer(Words *w) { w->last += 5; return w->last; }
uint64_t change_stacked(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                        uint64_t f, uint64_t g, uint64_t h, Words w) {
    w.last += 5;
    return w.last;
}
Words transform(Words w) { w.last += 5; return w; }
double triplet_sum(Triplet p) { return p.first + p.second + p.last; }
