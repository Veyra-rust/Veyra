#import <objc/runtime.h>

__attribute__((objc_root_class))
@interface Calculator {
    Class isa;
}
- (int)combine:(int)left with:(int)right;
- (int)reverse:(int)left with:(int)right;
@end

@interface Summer : Calculator
@end
