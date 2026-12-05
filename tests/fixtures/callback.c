// SPDX-License-Identifier: MIT
typedef double (*Op)(double, double);

double apply_op(Op op, double x, double y) { return op(y, x) - x; }

double apply_second(Op unused, Op selected, double x, double y) {
    return selected(x, y) - y;
}

double subtract_pair(double left, double right) { return left - right; }

double add_pair_callback(double left, double right) { return left + right; }

double from_slot(Op unused, Op const *slot, double x, double y) {
    return (*slot)(y, x) - x;
}

double apply_raw(double (*callback)(double, double), double x, double y) {
    return callback(y, x) - x;
}

double choose_callback(Op first, Op second, int which, double x, double y) {
    Op chosen = which ? first : second;
    return chosen(y, x) - x;
}

typedef double (*VariadicOp)(double, ...);

double apply_variadic(VariadicOp op, double x, double y) {
    return op(y, x) - x;
}

typedef double Coordinate;
typedef Coordinate (*OtherOp)(Coordinate, Coordinate);

double choose(int flag, Op a, Op b, double x, double y) {
    Op selected = flag ? a : b;
    return x - selected(y, x);
}

double choose_alias(int flag, OtherOp a, Op b, double x, double y) {
    return x - (flag ? a : b)(y, x);
}

typedef void (*Write)(int *);
void put_three(int *p) { *p = 3; }
void put_seven(int *p) { *p = 7; }

int choose_writer(int flag, Write a, Write b, int *p) {
    (flag ? a : b)(p);
    return *p;
}

typedef double (*OtherShape)(int, int);
double choose_conflict(int flag, Op a, OtherShape b, double x, double y) {
    return x - (flag ? a : (Op)b)(y, x);
}
double choose_incomplete(int flag, Op a, Op const *slot, double x, double y) {
    return x - (flag ? a : *slot)(y, x);
}

// Keep the join in a register even when Clang would if-convert it to CSEL.
double choose_join(int flag, Op a, Op b, double x, double y) {
#if defined(__aarch64__)
    Op selected;
    __asm__ volatile("cbz %w1, 1f\n\t"
                     "mov %0, %2\n\tb 2f\n"
                     "1: mov %0, %3\n2:"
                     : "=&r"(selected) : "r"(flag), "r"(a), "r"(b));
#else
    Op selected = flag ? a : b;
#endif
    return x - selected(y, x);
}

typedef void (*WriteFloat)(float *);
int choose_pointee_conflict(int flag, Write a, WriteFloat b, int *p) {
    (flag ? a : (Write)b)(p);
    return *p;
}

typedef void (*WriteDouble)(double *);
void clear_double(double *p) { __builtin_memset(p, 0, sizeof(*p)); }
double choose_local(int flag, WriteDouble a, WriteDouble b, double x) {
    (flag ? a : b)(&x);
    return x;
}
