// SPDX-License-Identifier: MIT
.text
.globl transformed
.type transformed,%function
transformed:
    add x0, x0, w1, sxtb #2
    sub w2, w2, w1, uxth #1
    eor x0, x0, x3, ror #13
    add w2, w2, w3, asr #7
    add x0, x0, x2, lsr #4
    ret
.size transformed,.-transformed
