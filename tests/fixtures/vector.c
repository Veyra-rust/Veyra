// SPDX-License-Identifier: MIT
typedef unsigned int u32x4 __attribute__((vector_size(16)));
__attribute__((noinline)) u32x4 lanes(u32x4 x, u32x4 y) { return x + y; }
__attribute__((noinline)) double weighted(double x, double y) { return (x + y) * y; }
__attribute__((noinline)) float sum_float(float x, float y) { return x + y; }
