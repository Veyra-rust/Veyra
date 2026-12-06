#import "message.h"

volatile int received_left, received_right;

@implementation Calculator
- (int)combine:(int)left with:(int)right {
    received_left = left;
    received_right = right;
    return left - right;
}
- (int)reverse:(int)left with:(int)right {
    received_left = left;
    received_right = right;
    return right - left;
}
@end

@implementation Summer
- (int)combine:(int)left with:(int)right {
    received_left = left;
    received_right = right;
    return left + right;
}
@end
