// SPDX-License-Identifier: MIT
extern double adjust(unsigned, double, double);
extern float sub_pair(float, float);
double mixed(unsigned mode, double a, double b) { return adjust(mode, b, a) + a; }
float single_caller(float a, float b) { return sub_pair(b, a) * a; }
extern float single_identity(float);
float use_identity(float a, float b) { return single_identity(a) - b; }
extern double add_pair(double, double);
double forward_pair(double a, double b) { return add_pair(a, b); }
