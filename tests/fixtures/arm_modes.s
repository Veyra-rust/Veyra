.syntax unified
.text
.arm
.global guarded
.type guarded,%function
guarded:
    cmp r0, #5
    sublo r0, r0, #1
    addshs r0, r0, #4
    strne r0, [r1]
    ldreq r0, [r2]
    bx lr
.size guarded,.-guarded

.global maybe_call
.type maybe_call,%function
maybe_call:
    cmp r0, #0
    blne guarded
    bxeq lr
    add r0, r0, #1
    bx lr
.size maybe_call,.-maybe_call

.thumb
.thumb_func
.global choose_thumb
.type choose_thumb,%function
choose_thumb:
    cmp r0, #5
    ite lo
    sublo r0, r0, #1
    addhs r0, r0, #4
    bx lr
.size choose_thumb,.-choose_thumb

.p2align 2
.global literal_pool
literal_pool:
    .word 0x12345678
.arm
.global call_thumb
.type call_thumb,%function
call_thumb:
    push {r4, lr}
    blx choose_thumb
    pop {r4, pc}
.size call_thumb,.-call_thumb

/* BX PC switches from Thumb to the word-aligned ARM continuation. */
.p2align 2
.thumb
.thumb_func
.global veneer
.type veneer,%function
veneer:
    bx pc
    nop
.arm
    add r0, r0, #3
    bx lr
.size veneer,.-veneer

/* Every flag condition is observable through one bit of the result. */
.arm
.global flag_mask
.type flag_mask,%function
flag_mask:
    cmp r0, r1
    mov r0, #0
    orreq r0,r0,#1
    orrne r0,r0,#2
    orrhs r0,r0,#4
    orrlo r0,r0,#8
    orrmi r0,r0,#16
    orrpl r0,r0,#32
    orrvs r0,r0,#64
    orrvc r0,r0,#128
    orrhi r0,r0,#256
    orrls r0,r0,#512
    orrge r0,r0,#1024
    orrlt r0,r0,#2048
    orrgt r0,r0,#4096
    orrle r0,r0,#8192
    bx lr
.size flag_mask,.-flag_mask

.thumb
.thumb_func
.global wide_slots
.type wide_slots,%function
wide_slots:
    cmp r0, #0
    itete eq
    addeq.w r0, r0, #4
    subne.w r0, r0, #3
    addeq.w r0, r0, #6
    subne.w r0, r0, #7
    bx lr
.size wide_slots,.-wide_slots
