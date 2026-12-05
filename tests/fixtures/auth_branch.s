// SPDX-License-Identifier: MIT
.text
.p2align 2
.globl _dispatch
_dispatch:
    pacibsp
    mov x9, x0
    movk x16, #0xabcd, lsl #48
    autda x3, x16
    autibsp
    ldr x1, [x3]
    braa x1, x16

.globl _key_b
_key_b:
    brab x2, sp
.globl _zero_a
_zero_a:
    braaz x3
.globl _zero_b
_zero_b:
    brabz x4

.globl _lanes
_lanes:
    movk x0, #0, lsl #48
    movk x0, #0x1234, lsl #32
    movk x0, #0x4321, lsl #16
    movk x0, #0xabcd
    ret
.globl _short_lanes
_short_lanes:
    movk w0, #0x1234, lsl #16
    ret
