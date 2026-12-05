// SPDX-License-Identifier: MIT
typedef unsigned int U32;
extern U32 arithmetic(U32);
extern U32 *identity(U32 *);
U32 consume(U32 x) { return arithmetic(x) + 3; }
U32 overwrite(U32 x) { arithmetic(x); return 11; }
void ignore(U32 x) { arithmetic(x); }
U32 forward(U32 x) { return arithmetic(x); }
U32 dereference(U32 *p) { return *identity(p); }
