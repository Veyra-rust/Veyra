// SPDX-License-Identifier: MIT
.text
.p2align 2
.globl _increment
_increment:
    add x0, x0, #1
    ret

.globl _frame_paths
_frame_paths:
    pacibsp
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _increment
    cbz x0, Lzero
    str x0, [x0]
    ldp x29, x30, [sp], #16
    autibsp
    tbz x30, #1, Ldispatch
    brk #1
Ldispatch:
    braa x2, x3
Lzero:
    ldp x29, x30, [sp], #16
    retab

.globl _shared
_shared:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    cbz x0, Lsecond
    str w0, [x1]
    b Ljoin
Lsecond:
    str w0, [x2]
Ljoin:
    bl _increment
    ldp x29, x30, [sp], #16
    ret

.globl _partial
_partial:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    str w0, [sp, #12]
    bl _increment
    ldp x29, x30, [sp], #16
    ret

.globl _missing_restore
_missing_restore:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _increment
    cbz x0, Lbad
    ldp x29, x30, [sp], #16
    ret
Lbad:
    add sp, sp, #16
    ret

.globl _escape
_escape:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str w0, [sp, #16]
    add x0, sp, #16
    bl _update
    ldp x29, x30, [sp], #32
    ret
.globl _update
_update:
    str wzr, [x0]
    ret

.globl _released
_released:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    add sp, sp, #16
    bl _increment
    sub sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

.globl _outgoing_record
_outgoing_record:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _reads_stack
    ldp x29, x30, [sp], #16
    ret
.globl _reads_stack
_reads_stack:
    ldr x1, [sp, #8]
    add x0, x0, x1
    ret
