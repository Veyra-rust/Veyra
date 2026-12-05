// SPDX-License-Identifier: MIT
typedef struct { double x, y; } Point;

double delta(double a, double b, double c, double d, double e, double f, double last, Point p);
double delta_six(double a, double b, double c, double d, double e, double last, Point p);
double delta_offset(double a, double b, double c, double d, double e, double f, double g,
                    double h, double last, Point p);
typedef struct { unsigned long x, y; } Words;
unsigned long word_delta(unsigned long a, unsigned long b, unsigned long c, unsigned long d,
                         unsigned long e, unsigned long f, unsigned long g, Words p);

typedef struct { float x, y; } FloatPair;
float packed_offset(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f,
                    unsigned g, unsigned h, unsigned char small, float i, float j, float k,
                    float l, float m, float n, float last, FloatPair p);
