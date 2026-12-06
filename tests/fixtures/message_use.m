#import "message.h"
#import <objc/message.h>

int adjust(Calculator *receiver, int x, int y) {
    return [receiver combine:y with:x] + 5;
}

int adjust_sel(Calculator *receiver, SEL sel, int x, int y) {
    return ((int (*)(id, SEL, int, int))objc_msgSend)(receiver, sel, y, x) + 5;
}
