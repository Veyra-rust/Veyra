# Following an ARM64 Mach-O call

The call-recovery examples below show the output at `a1abd75`. The subsequent frame and early-return changes simplify the surrounding pseudocode. [Current score and CoreVideo output](MACHO-PSEUDOCODE.md)

Veyra can follow a value from its defining instruction into a direct `bl`, then follow the callee's result through the caller. The examples below compare revision `8ae6100` with the call recovery implementation on the same input files. The excerpts omit frame setup and restoration. Instruction addresses depend on the build.

## A computed argument and its result

The fixture defines `U32` as an unsigned 32-bit integer. Its noinline function `score` returns `twice(x + 3) + 7`. Apple Clang 21.0.0 at `-O2` emitted `add w0, w0, #3` at `0x538`, `bl _twice` at `0x53c` and `add w0, w0, #7` at `0x540`.

The earlier build produced this output with the matching dSYM.

```c
unknown _score(u32 x0_in) { /* AAPCS64 integer registers (inferred) */
    state after_i53c_0 = call_unknown_signature("_twice");
    return (u64)((u32)after_i53c_0.x0 + 7); /* inferred return register */
}
```

The same dSYM now supplies both declarations.

```c
U32 score(U32 x) { /* DWARF subprogram entry */
    U32 result_i53c_0 = twice(/* U32 value */ (x + 3));
    return (result_i53c_0 + 7);
}
```

Omitting the companion shows what Veyra can establish from the instructions.

```c
unknown _score(u32 x0_in) { /* AAPCS64 integer registers (inferred) */
    u64 result_i53c_0 = _twice(((u32)x0_in + 3)); /* inferred arguments */
    return (u64)((u32)result_i53c_0 + 7); /* inferred return register */
}
```

The machine code establishes a 32-bit read of the first argument and a 32-bit addition to the returned register. The dSYM supplies the typedef, parameter names and declared return type. In `decompile --json`, the line that calls `twice` maps to both `0x538` and `0x53c`. Both addresses also point back to that line through `assembly_to_lines`.

## CoreVideo

The local ARM64e image has SHA-256 `faadf2e702c178729af8dcb808ec1df63048ad3ecf39ee5651b0281e54c7bb61`. At `0x1b178d088`, `_CVPixelBufferGetWidth` calls the local `_getCVImageBuffer` helper at `0x1b1786c9c`. The image contains two local symbols with the helper's mangled name. Veyra uses the destination encoded in the `bl` to inspect the correct body.

The earlier build lost the argument at the call boundary.

```c
unknown _CVPixelBufferGetWidth() { /* AAPCS64 integer registers (inferred) */
    state after_i1b178d088_0 = call_unknown_signature("__ZL17_getCVImageBufferP10__CVBuffer");
    if ((after_i1b178d088_0.x0 == 0)) goto L_1b178d0cc;
    /* ... */
L_1b178d0cc:
    require_authentication("retab");
    return after_i1b178d088_0.x0; /* inferred return register */
}
```

Call recovery makes the forwarded input and the two uses of the result visible.

```c
unknown _CVPixelBufferGetWidth(u64 x0_in) { /* AAPCS64 integer registers (inferred) */
    u64 result_i1b178d088_0 = __ZL17_getCVImageBufferP10__CVBuffer(x0_in); /* inferred arguments */
    if ((result_i1b178d088_0 == 0)) goto L_1b178d0cc;
    goto L_1b178d090;
L_1b178d090:
    u64 x0_i1b178d090_0 = *(u64*)((result_i1b178d088_0 + 120));
    /* ... */
L_1b178d0c4:
    branch_indirect(ptrauth_auth_ia(x1_i1b178d0ac_0, ((x16_i1b178d0a8_0 & 0xffffffffffff) | 0x8814000000000000)));
L_1b178d0cc:
    require_authentication("retab");
    return 0; /* inferred return register */
}
```

The helper consumes the incoming `x0`. Its 64-bit result feeds the zero test and serves as an address on the nonzero path. On the zero path, the test proves the value returned by `retab`. On the dispatch path, the `braa` at `0x1b178d0c8` still carries its target, IA key and modifier. The concrete target depends on runtime memory. This run had no matching dSYM. The original parameter name, pointee type, complete arity and source return types remain uncertain.

## Reproduce on macOS

```sh
mkdir -p build/calls
clang -arch arm64 -g -O2 -c tests/fixtures/calls.c -o build/calls/calls.o
clang -arch arm64 -dynamiclib -Wl,-undefined,dynamic_lookup build/calls/calls.o -o build/calls/calls.dylib
dsymutil build/calls/calls.dylib
dbg=build/calls/calls.dylib.dSYM/Contents/Resources/DWARF/calls.dylib
vra signature build/calls/calls.dylib --function score --debug-file "$dbg"
vra ir build/calls/calls.dylib --function score --debug-file "$dbg" --json
vra decompile build/calls/calls.dylib --function score --debug-file "$dbg" --json
vra decompile build/calls/calls.dylib --function score
python3 tests/call_matrix.py --vra target/release/vra --cc /usr/bin/clang
python3 tests/macho_matrix.py --vra target/release/vra --cc /usr/bin/clang --corevideo /Volumes/owc/REA/CoreVideo
```

Keep the object file until `dsymutil` finishes. The call matrix builds both ARM64 variants at `-O0` and `-O2`, with and without a companion. It evaluates optimized and unoptimized SSA against the C source, including unsigned overflow, swapped positions, a branch merge, forwarding, a write through a pointer and a returned pointer. Unknown external calls retain an explicit state boundary. A separate object-file fixture checks relocation targets, caller-saved and callee-saved registers, and a partial-width zero test. CoreVideo is an optional local input. [C fixture](../tests/fixtures/calls.c) · [Value checks](../tests/call_matrix.py) · [Mach-O regressions](../tests/macho_matrix.py)
