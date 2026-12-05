// SPDX-License-Identifier: MIT
#include "stack_hfa.h"

double invoke_delta(double x, double y, double last) {
    return delta(last,last,last,last,last,last,last,(Point){x,y});
}
double invoke_offset(double x, double y, double last) {
    return delta_offset(last,last,last,last,last,last,last,last,last,(Point){x,y});
}
double invoke_twice(double x, double y, double last) {
    double first = delta(last,last,last,last,last,last,last,(Point){x,y});
    double second = delta(last,last,last,last,last,last,last,(Point){y,x});
    return first - second;
}

#if defined(__aarch64__)
// A load of an unknown byte changes exactly one byte of the outgoing stack object.
__attribute__((naked)) double patch_delta(double x, double y, double last, const unsigned char *byte) {
    __asm__("sub sp, sp, #32\n"
            "stp x29, x30, [sp,#16]\n"
            "add x29, sp, #16\n"
            "str d0, [sp]\n"
            "str d1, [sp,#8]\n"
            "ldrb w9, [x0]\n"
            "strb w9, [sp,#15]\n"
            "fmov d0, d2\n"
            "fmov d1, d2\n"
            "fmov d3, d2\n"
            "fmov d4, d2\n"
            "fmov d5, d2\n"
            "fmov d6, d2\n"
            "bl _delta\n"
            "ldp x29, x30, [sp,#16]\n"
            "add sp, sp, #32\n"
            "ret");
}
#else
double patch_delta(double x, double y, double last, const unsigned char *byte) {
    ((unsigned char *)&y)[7] = *byte;
    return invoke_delta(x,y,last);
}
#endif

unsigned long invoke_words(unsigned long x, unsigned long y) {
    return word_delta(x,x,x,x,x,x,x,(Words){x,y});
}

double invoke_six(double x, double y, double last) {
    return delta_six(last,last,last,last,last,last,(Point){x,y});
}

float invoke_packed(float x, float y, float last) {
    return packed_offset(0,0,0,0,0,0,0,0,1,last,last,last,last,last,last,last,(FloatPair){x,y});
}
