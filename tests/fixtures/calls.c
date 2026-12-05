// SPDX-License-Identifier: MIT
typedef unsigned int U32;
#define LEAF __attribute__((noinline))
LEAF U32 twice(U32 value) { return value + value; }
LEAF U32 score(U32 x) { return twice(x + 3) + 7; }
LEAF U32 forwarded(U32 x) { return twice(x) + 1; }
LEAF U32 difference(U32 left, U32 right) { return left - right; }
LEAF U32 reversed(U32 first, U32 second) { return difference(second, first) + 1; }
LEAF void put(U32 *out, U32 value) { *out = value; }
LEAF U32 write_constant(U32 *out) { put(out, 17); return *out; }
extern U32 external_value(U32 value);
LEAF U32 external_user(U32 x) { return external_value(x) + 1; }
LEAF U32 chosen(U32 flag, U32 left, volatile U32 *right) {
    U32 value = flag ? left + 3 : *right + 1;
    return twice(value) + 2;
}
LEAF U32 *next_word(U32 *p) { return p + 1; }
LEAF U32 read_next(U32 *p) { return *next_word(p); }
LEAF U32 third(U32 unused_first, U32 unused_second, U32 value) { return value + 1; }
LEAF U32 sparse(U32 x) { return third(11, 22, x) + 9; }
LEAF U32 forward_again(U32 x) { return forwarded(x) + 2; }
LEAF U32 maybe_replace(U32 x, U32 flag, volatile U32 *replacement) {
    if (flag) x = *replacement;
    return twice(x) + 1;
}
