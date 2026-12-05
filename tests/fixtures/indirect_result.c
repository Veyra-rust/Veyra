// SPDX-License-Identifier: MIT
#include "indirect_result.h"
Words pack(uint64_t a, uint64_t b) { return (Words){a, b, a - b}; }
Triplet fp_pack(double a, double b) { return (Triplet){a, b, a - b}; }

// Keep the exact store order and spill live across the reuse of x8.
#if defined(__aarch64__)
__attribute__((naked)) Words staged(uint64_t a, uint64_t b) {
    __asm__("sub sp, sp, #16\n"
            "str x8, [sp]\n"
            "sub x8, x0, x1\n"
            "ldr x10, [sp]\n"
            "str x8, [x10, #16]\n"
            "str x0, [x10]\n"
            "cbz x1, 1f\n"
            "str x1, [x10, #8]\n"
            "1: add sp, sp, #16\n"
            "ret");
}
// Both halves of stp have the same PC and different defining IR nodes.
__attribute__((naked)) Words paired_pack(uint64_t a, uint64_t b) {
    __asm__("sub x9, x0, x1\n"
            "str x9, [x8, #16]\n"
            "stp x0, x1, [x8]\n"
            "ret");
}
#endif

typedef struct { uint64_t words[3]; } Nested;
Nested nested_pack(uint64_t a, uint64_t b) { return (Nested){{a, b, a-b}}; }
