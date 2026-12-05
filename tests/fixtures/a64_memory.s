// SPDX-License-Identifier: MIT
.text
.macro fn name
.globl \name
.type \name,%function
\name:
.endm
.macro endfn name
.size \name, .-\name
.endm

fn indexed
    ldr w3, [x0, w1, sxtw #2]
    ldrb w4, [x0, w2, uxtw]
    add w0, w3, w4
    ret
endfn indexed

fn writeback
    strh w1, [x0, #-2]!
    ldrsh x2, [x0], #4
    strb w2, [x0], #-1
    ldursb x0, [x0, #1]
    ret
endfn writeback

fn pair_base
    ldp x0, x1, [x0]
    add x0, x0, x1
    ret
endfn pair_base

fn signed_pair
    ldpsw x2, x3, [x0, #8]!
    stnp x2, x3, [x0, #16]
    ldnp x4, x5, [x0, #16]
    add x0, x4, x5
    ret
endfn signed_pair

fn vector_copy
    ldp q0, q1, [x0], #32
    stp q0, q1, [x1, #-32]!
    ldr b2, [x0, x2]
    str q2, [x1, #32]
    ret
endfn vector_copy

fn discarded
    ldr xzr, [x0], #8
    ldp xzr, x1, [x0]
    add x0, x0, x1
    ret
endfn discarded

fn literal
    ldrsw x0, .Lvalue
    ret
endfn literal
.p2align 2
.Lvalue:
    .word -5

fn overlap
    // ldr x0, [x0], #8 has constrained-unpredictable writeback.
    .inst 0xf8408400
    ret
endfn overlap
