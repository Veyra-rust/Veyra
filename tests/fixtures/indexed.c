// SPDX-License-Identifier: MIT
__attribute__((noinline))
int read_signed(const short *values, int index) { return values[index]; }
__attribute__((noinline))
unsigned read_unsigned(const unsigned *values, unsigned index) { return values[index]; }
