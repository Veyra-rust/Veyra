// SPDX-License-Identifier: MIT
#include "hfa.h"

Point swap_xy(Point p) { return (Point){p.y, p.x}; }
typedef struct { float a[2]; struct { float b; } last; } Nested;
Nested rotate(Nested p) { return (Nested){{p.last.b, p.a[0]}, {p.a[1]}}; }
typedef struct { float a; } Single;
typedef struct { double a, b, c, d; } Four;
Single pass_one(Single p) { return p; }
Four pass_four(Four p) { return p; }
typedef struct { double a; int b; } Mixed;
typedef struct { float a, b, c, d, e; } Five;
double mixed_arg(Mixed m, double tail) { return m.a + tail; }
Five five_arg(Five p) { return p; }
double overflow(double a, double b, double c, double d, double e, double f,
                double g, Point p, double tail, unsigned marker) { return p.x + tail + marker; }
typedef struct { union { float a, b; } choice; float z; } Overlaid;
Overlaid pass_overlay(Overlaid a) { return a; }
Point shifted(double first, Point pair, unsigned selector, double last) {
    return selector ? pair : (Point){first,last};
}
