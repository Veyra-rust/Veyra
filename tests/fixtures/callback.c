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
