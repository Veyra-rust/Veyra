// SPDX-License-Identifier: MIT
static int identity(int n) { return n; }
int (*__ptrauth(0, 1, 0x1234) const callback)(int) = identity;
