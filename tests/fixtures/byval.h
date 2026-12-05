// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef struct { uint64_t first, second; volatile uint64_t last; } Words;
typedef struct { double first, second, last; } Triplet;
uint64_t change_value(Words w);
uint64_t change_pointer(Words *w);
uint64_t change_stacked(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                        uint64_t f, uint64_t g, uint64_t h, Words w);
Words transform(Words w);
double triplet_sum(Triplet p);
