// SPDX-License-Identifier: MIT
#include "indirect_result.h"
uint64_t weigh(uint64_t a, uint64_t b) {
    Words w = pack(a, b);
    return w.first + 2*w.second + 4*w.diff;
}
__attribute__((noinline)) Words forward_words(uint64_t a, uint64_t b) { return pack(a, b); }
uint64_t overwrite(uint64_t a, uint64_t b) {
    volatile Words w = pack(a,b);
    w.second = 17;
    return w.first + 2*w.second + 4*w.diff;
}
uint64_t weigh_forward(uint64_t a, uint64_t b) {
    Words w = forward_words(a,b);
    return w.first + 2*w.second + 4*w.diff;
}
uint64_t partial_overwrite(uint64_t a, uint64_t b) {
    volatile Words w = pack(a,b);
    ((volatile unsigned char *)&w.second)[1] = 1;
    return w.second;
}
