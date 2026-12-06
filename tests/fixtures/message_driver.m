#import "message.h"
#include <stdio.h>

int adjust(Calculator *, int, int);
int adjust_sel(Calculator *, SEL, int, int);
extern volatile int received_left, received_right;

int main(void) {
    const char *classes[] = {"Calculator", "Summer"};
    SEL sel = sel_registerName("combine:with:");
    for (unsigned i = 0; i < 2; ++i) {
        id object = class_createInstance(objc_getClass(classes[i]), 0);
        if (!object) return 1;
        int result = adjust(object, 9, 2);
        printf("%d %d %d\n", result, received_left, received_right);
        result = adjust_sel(object, sel, 9, 2);
        printf("%d %d %d\n", result, received_left, received_right);
        result = adjust_sel(object, sel_registerName("reverse:with:"), 9, 2);
        printf("%d %d %d\n", result, received_left, received_right);
        object_dispose(object);
    }
    return 0;
}
