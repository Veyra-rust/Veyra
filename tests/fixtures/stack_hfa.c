// SPDX-License-Identifier: MIT
#include "stack_hfa.h"

double delta(double a, double b, double c, double d, double e, double f, double last, Point p) {
    return (p.y - p.x) + last;
}
double delta_six(double a, double b, double c, double d, double e, double last, Point p) {
    return (p.y - p.x) + last;
}
double delta_offset(double a, double b, double c, double d, double e, double f, double g,
                    double h, double last, Point p) {
    return (p.y - p.x) + last;
}

#if defined(__aarch64__)
// The compiler chooses the incoming address. Copy all 16 bytes together, then
// consume the two 64-bit pieces separately.
double delta_wide(double a, double b, double c, double d, double e, double f, double last, Point p) {
    Point copy;
    double result;
    __asm__ volatile("ldr q0, [%1]\n"
                     "str q0, [%2]\n"
                     "ldp d0, d1, [%2]\n"
                     "fsub %d0, d1, d0"
                     : "=w"(result) : "r"(&p), "r"(&copy) : "v0", "v1", "memory");
    return result + last;
}
#endif

unsigned long word_delta(unsigned long a, unsigned long b, unsigned long c, unsigned long d,
                         unsigned long e, unsigned long f, unsigned long g, Words p) {
    return p.y - p.x;
}

float packed_offset(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f,
                    unsigned g, unsigned h, unsigned char small, float i, float j, float k,
                    float l, float m, float n, float last, FloatPair p) {
    return p.y - p.x + last;
}
