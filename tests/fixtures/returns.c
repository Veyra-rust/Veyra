// SPDX-License-Identifier: MIT
typedef unsigned int U32;
void write_a(U32 *p, U32 w) { *p = w; }
U32 *write_b(U32 *p, U32 w) { *p = w; return p; }
U32 *identity(U32 *p) { return p; }
U32 arithmetic(U32 x) { return x + 7; }
