// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef struct { uint64_t first, second, diff; } Words;
typedef struct { double first, second, diff; } Triplet;
Words pack(uint64_t a, uint64_t b);
Triplet fp_pack(double a, double b);
