// SPDX-License-Identifier: MIT
.text
.macro dispatch name, mode
.globl \name
.type \name,%function
\name:
    cmp w0, #3
    b.hs .Ldefault\@
    adr x9, .Ltable\@
.ifc \mode,half
    adr x10, .Lanchor\@
    ldrh w11, [x9, w0, uxtw #1]
    add x10, x10, x11, lsl #2
.endif
.ifc \mode,signed
    adr x10, .Lanchor\@
    ldrsw x11, [x9, w0, uxtw #2]
    add x10, x10, x11
.endif
.ifc \mode,absolute
    ldr x10, [x9, w0, uxtw #3]
.endif
    br x10
.ifc \mode,half
.Lanchor\@:
.endif
.Lfirst\@:
    mov w0, #71
    ret
.Lsecond\@:
    mov w0, #83
    ret
.Ldefault\@:
    mov w0, #42
    ret
.ifc \mode,signed
.Lanchor\@:
.endif
.size \name, .-\name
.pushsection .rodata,"a",%progbits
.p2align 3
.Ltable\@:
.ifc \mode,half
    .hword 0, (.Lsecond\@-.Lanchor\@)/4, 0
.endif
.ifc \mode,signed
    .word .Lfirst\@-.Lanchor\@, .Lsecond\@-.Lanchor\@, .Lfirst\@-.Lanchor\@
.endif
.ifc \mode,absolute
    .xword .Lfirst\@, .Lsecond\@, .Lfirst\@
.endif
.popsection
.endm
dispatch half_table,half
dispatch signed_table,signed
dispatch absolute_table,absolute

.globl unbounded
.type unbounded,%function
unbounded:
    cmp w0, #1
    b.hi 1f
    adr x9, .Lunsafe
    // The comparison constrains W0. The memory index also uses the high half of X0.
    ldr x10, [x9, x0, lsl #3]
    br x10
1:  mov w0, #1
    ret
2:  mov w0, #2
    ret
.size unbounded, .-unbounded
.pushsection .rodata,"a",%progbits
.p2align 3
.Lunsafe: .xword 1b, 2b
.popsection
