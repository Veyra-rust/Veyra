// SPDX-License-Identifier: MIT
double add_pair(double a, double b) { return a + b; }
float sub_pair(float a, float b) { return a - b; }
double fp_identity(double a) { return a; }
float single_identity(float a) { return a; }
double adjust(unsigned mode, double a, double b) {
    if (mode) {
#if defined(__aarch64__)
        __asm__ volatile("" : "+w"(a));
#endif
        return a - b;
    }
    return a + b;
}
double interleaved(double a, unsigned m, float b, unsigned n, double c,
                   float d, double e, float f, double g) { return g; }
double ninth_fp(double a, double b, double c, double d, double e, double f,
                double g, double h, double stack_arg) { return stack_arg; }
unsigned store_sum(double a, double b, double *out) { *out = a + b; return 11; }
