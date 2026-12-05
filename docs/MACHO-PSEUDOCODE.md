# Reading ARM64 Mach-O frames and early returns

The following excerpts compare revision `a1abd75` and the current renderer on the same binaries. Run `vra decompile FILE --function NAME` for the simplified view. Use `--unoptimized` to inspect the frame traffic and `vra ir FILE --function NAME --unoptimized --json` for the individual SSA operations. Both views use the same instruction addresses.

## score

With the matching dSYM, the earlier build rendered the ARM64 `-O2` fixture as follows.

```c
U32 score(U32 x) { /* DWARF subprogram entry */
    *(u64*)((sp_in + 0xfffffffffffffff0)) = x29_in;
    *(u64*)(((sp_in + 0xfffffffffffffff0) + 8)) = x30_in;
    u64 sp_i530_2 = (sp_in + 0xfffffffffffffff0);
    U32 result_i53c_0 = twice(/* U32 value */ (x + 3));
    u64 x29_i544_1 = *(u64*)(sp_i530_2);
    u64 x30_i544_2 = *(u64*)((sp_i530_2 + 8));
    return (result_i53c_0 + 7);
}
```

The default view now reads as two statements.

```c
U32 score(U32 x) { /* DWARF subprogram entry */
    U32 result_i53c_0 = twice(/* U32 value */ (x + 3));
    return (result_i53c_0 + 7);
}
```

The call line maps to both `add w0, w0, #3` at `0x538` and `bl _twice` at `0x53c`. Without a dSYM, register widths and the inferred-argument annotation remain visible. At `-O0`, Clang also writes the incoming argument to a private slot and immediately reloads it. The call line describes that write/read and links to both instructions. An ARM64e single-block return carries its `retab` authentication requirement on the return line. [Compiler fixture and build commands](CALLS.md#reproduce-on-macos)

## CoreVideo

In the local ARM64e image with SHA-256 `faadf2e702c178729af8dcb808ec1df63048ad3ecf39ee5651b0281e54c7bb61`, the earlier output placed the zero return below the indirect dispatch. These are excerpts from `_CVPixelBufferGetWidth`.

```c
    u64 result_i1b178d088_0 = __ZL17_getCVImageBufferP10__CVBuffer(x0_in); /* inferred arguments */
    if ((result_i1b178d088_0 == 0)) goto L_1b178d0cc;
    goto L_1b178d090;
    /* ... non-null path, trap and dispatch ... */
L_1b178d0cc:
    u64 x29_i1b178d0cc_1 = *(u64*)(sp_i1b178d080_2);
    u64 x30_i1b178d0cc_2 = *(u64*)((sp_i1b178d080_2 + 8));
    require_authentication("retab");
    return 0; /* inferred return register */
```

The simplified view keeps the signed link register because both paths authenticate it. The null path ends before the first non-null memory access.

```c
    u64 x30_i1b178d07c_0 = ptrauth_sign_ib(x30_in, sp_in);
    u64 result_i1b178d088_0 = __ZL17_getCVImageBufferP10__CVBuffer(x0_in); /* inferred arguments */
    if ((result_i1b178d088_0 == 0)) {
        require_authentication("retab", ptrauth_auth_ib(x30_i1b178d07c_0, sp_in));
        return 0; /* inferred return register */
    }
    u64 x0_i1b178d090_0 = *(u64*)((result_i1b178d088_0 + 120));
    /* ... load and authenticate the table pointer, then load the dispatch target ... */
    u64 x30_i1b178d0b4_0 = ptrauth_auth_ib(x30_i1b178d07c_0, sp_in);
    if (!(tbz((x30_i1b178d0b4_0 ^ shl(x30_i1b178d0b4_0, 1)), 62))) {
        stop("brk");
    }
    branch_indirect(ptrauth_auth_ia(x1_i1b178d0ac_0, ((x16_i1b178d0a8_0 & 0xffffffffffff) | 0x8814000000000000)));
```

The non-null path reaches the `brk` when the tested bit is set. Otherwise execution reaches the `braa` at `0x1b178d0c8`. Its IA key and modifier are known. Its concrete destination still depends on runtime memory.

## Evidence and conservative cases

- Veyra looks for an adjacent 64-bit frame/link pair saved in the entry block. It tracks entry-SP-relative byte ranges, the lifetime of the allocated record, the incoming values and the registers restored on each CFG path. A trap may terminate with an active frame. Each returning or outward-transferring path must establish the matching restores and the original SP.
- An overlapping access, escaped stack address, opaque effect, unverified call boundary or missing restore can keep the frame explicit. A positive observation of caller-stack access in the callee also keeps the frame visible. Local storage and outgoing stack arguments preserve their reads and writes. Single-use incoming-argument copies can fold into a call when the slot is private, there is an immediate equal-width reload and the callees use register arguments.
- A forward terminal arm with a single incoming edge can appear inside its conditional. A shared epilogue retains its label. Irreducible regions retain explicit entries. The condition is inverted when the terminating arm is the fallthrough edge.
- In JSON, each line lists its contributing instructions and IR IDs. `omitted_frame` lists individual bookkeeping nodes with their instruction address and reason. This distinction matters for an `ldp` whose frame-pointer lane is omitted while its link-register lane contributes to authentication. `folded_argument_copies` records the slot offset, width, store, load and consuming call. Reverse indexes use one-based line numbers.

The regression suite compares the ordered calls, stores, authentication checks, traps and transfers on each fixture path against the decoded CFG. Compiled C fixtures exercise both ARM64 variants at `-O0` and `-O2`. CoreVideo is an optional local regression. [Path and trace checks](../tests/frame_matrix.py) · [Assembly fixtures](../tests/fixtures/frame_paths.s)
