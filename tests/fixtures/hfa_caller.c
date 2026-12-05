// SPDX-License-Identifier: MIT
#include "hfa.h"

double spread(Point p) {
    Point q = swap_xy(p);
    return q.x - q.y;
}

double call_overflow(Point p, double v, unsigned marker) {
    return overflow(v,v,v,v,v,v,v,p,v,marker);
}
