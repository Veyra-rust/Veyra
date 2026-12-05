// SPDX-License-Identifier: MIT
typedef double (*Op)(double, double);
typedef struct {
    unsigned long version;
    Op primary;
    Op secondary;
} Ops;

double use(const Ops *ops, double x, double y) {
    return x - ops->secondary(y, x);
}

double replace(Ops *ops, Op replacement, double x, double y) {
    Op saved = ops->secondary;
    ops->secondary = replacement;
    return saved(y, x);
}

typedef union { Op first; Op second; } Overlay;
double ambiguous(const Overlay *u, double x, double y) {
    return x - u->second(y, x);
}

double volatile_use(const volatile Ops *ops, double x, double y) {
    return x - ops->secondary(y, x);
}

// Inspect only. Reading half a pointer cannot establish a callback type.
double partial(const Ops *ops, double x, double y) {
    unsigned int half;
    __builtin_memcpy(&half, &ops->secondary, sizeof(half));
    return x - ((Op)(__UINTPTR_TYPE__)half)(y, x);
}

double member_sub(double a, double b) { return a - b; }
double member_add(double a, double b) { return a + b; }

__attribute__((noinline)) void set_slot(Op *slot, Op replacement) {
    *slot = replacement;
}

double escaped(Ops *ops, Op replacement, double x, double y) {
    Op saved = ops->secondary;
    set_slot(&saved, replacement);
    return x - saved(y, x);
}
