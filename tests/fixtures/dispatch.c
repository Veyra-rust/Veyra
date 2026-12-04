// SPDX-License-Identifier: MIT
// Distinct callees keep the optimized switch observable in a stripped executable.
volatile unsigned salt;
#define LEAF(N) __attribute__((noinline)) unsigned leaf##N(unsigned x) { return (x + N) ^ salt; }
LEAF(0)
LEAF(1)
LEAF(2)
LEAF(3)
LEAF(4)
LEAF(5)
LEAF(6)

__attribute__((noinline)) unsigned dispatch(unsigned selector, unsigned x) {
    switch (selector) {
    case 0: return leaf0(x);
    case 1: return leaf1(x);
    case 2: return leaf2(x);
    case 3: return leaf3(x);
    case 4: return leaf4(x);
    case 5: return leaf5(x);
    default: return leaf6(x);
    }
}
