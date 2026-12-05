// SPDX-License-Identifier: MIT
.text
.p2align 2
.globl _offset
_offset:
    add x0, x0, #1
    ret

.globl _check_low
_check_low:
    stp x29, x30, [sp, #-16]!
    bl _offset
    cbz w0, Llow
    mov x0, #7
    ldp x29, x30, [sp], #16
    ret
Llow:
    ldp x29, x30, [sp], #16
    ret

.globl _call_regs
_call_regs:
    stp x19, x30, [sp, #-16]!
    mov x19, x0
    mov x9, #3
    bl _offset
    add x0, x0, x19
    add x0, x0, x9
    ldp x19, x30, [sp], #16
    ret
