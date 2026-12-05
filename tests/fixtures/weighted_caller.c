// SPDX-License-Identifier: MIT
double weighted(int base, ...);
int optional(int take, ...);
double no_reads(double base, ...);

double relay(int base, short left, float scale, signed char right) {
    return weighted(base, left, scale, right);
}

double relay_extra(int base, short left, float scale, signed char right, int extra) {
    volatile double local = scale;
    double result = weighted(base, left, scale, right, extra);
    return result + local;
}

int relay_optional(int take, int value) { return optional(take, value); }
double relay_none(double base) { return no_reads(base) + base; }

int relay_skip(void) { return optional(0) + 2; }

int after_fixed(int, int, int, int, int, int, int, int, int, ...);
int relay_fixed(int tag, int extra) {
    return after_fixed(0, 0, 0, 0, 0, 0, 0, 0, tag, extra);
}

double relay_loaded(int base, short left, float scale, const int *right) {
    return weighted(base, left, scale, *right);
}
