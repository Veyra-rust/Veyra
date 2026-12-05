// SPDX-License-Identifier: MIT
#include <stdarg.h>

double weighted(int base, ...) {
    va_list ap;
    va_start(ap, base);
    int left = va_arg(ap, int);
    double scale = va_arg(ap, double);
    int right = va_arg(ap, int);
    va_end(ap);
    return (base + left - right) * scale;
}

int optional(int take, ...) {
    if (!take) return 17;
    va_list ap;
    va_start(ap, take);
    int value = va_arg(ap, int);
    va_end(ap);
    return value + 1;
}

double no_reads(double base, ...) { return base; }

int after_fixed(int a, int b, int c, int d, int e, int f, int g, int h, int tag, ...) {
    va_list ap;
    va_start(ap, tag);
    int extra = va_arg(ap, int);
    va_end(ap);
    return extra - tag;
}

long read_width(int wide, ...) {
    va_list ap;
    va_start(ap, wide);
    long value;
    if (wide) value = va_arg(ap, long);
    else value = va_arg(ap, int);
    va_end(ap);
    return value;
}
