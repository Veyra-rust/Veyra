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

## Scalar floating-point calls on ARM64 Mach-O

A matching DWARF declaration assigns ordinary float and double parameters to the low lanes of `v0` through `v7`. Integer and pointer parameters use their own register sequence. For `double adjust(unsigned mode, double a, double b)`, the source positions correspond to `w0`, `d0`, and `d1`. The return occupies `d0`. A float return occupies `s0`. Across a call, the low 64 bits of `v8` through `v15` survive and their upper halves become unknown. [Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#simd-and-floating-point-registers)

At `38a82e0`, the optimized `add_pair` fixture displayed an unknown declaration and returned `abi_return_candidates(x0_in, arm_scalar_fp_write(...))`. With the same binary and dSYM, its default pseudocode now reads:

```c
double add_pair(double a, double b) { /* DWARF subprogram entry, result in d0 */
    double fp_value_i2e0_0 = a + b;
    return fp_value_i2e0_0;
}
```

In the optimized mixed caller, three `mov vN.16b, vM.16b` instructions save `a` in `v8` and swap the arguments in `v0` and `v1`. These are the call and addition from its default output:

```c
double result_i324_0 = adjust(/* unsigned int mode */ mode, /* double a */ b, /* double b */ a);
double fp_value_i328_0 = a + result_i324_0;
```

With `mode = 1`, `a = 5.25` and `b = 1.75`, the callee receives `1.75` and `5.25`, returns `-3.5`, and the caller returns `1.75`. The compiler matrix executes the lifted caller and callee together and compares result bits with a native build of the same source. It checks float and double, poisoned upper SIMD bits, scalar identity and forwarded results at both optimization levels and on both architectures. [Fixtures and value checks](../tests/fp_call_matrix.py)

Without a dSYM, numeric operations and known call operands supply evidence for the incoming lanes. An inferred mixed call labels its operands by ABI register and marks source order unknown. A lone `ret` gives no evidence for choosing float or double. A known caller that uses the returned scalar lane can supply its observed width. The declared type stays unknown.

In all three JSON outputs, `return_evidence.register` identifies the scalar view, `backing_register` identifies `v0`, and each exit retains both the 128-bit SSA value and the scalar expression. The full IR retains the FPCR and FPSR inputs, FP event, status update and architectural vector write. The default view presents the numeric expression at its instruction and tracks folded copies in its assembly mappings. Recorded scalar mappings cover fixed-arity, register-passed integers, pointers, floats and doubles.

## Homogeneous floating-point aggregates on ARM64 Mach-O

For a register-passed `Point` containing two doubles, `p.x` arrives in the low 64 bits of `v0` and `p.y` in the low 64 bits of `v1`. A returned `Point` uses the same two lanes. With the matching dSYM, the optimized fixture renders these operations (temporary names shortened).

```c
Point swap_xy(Point p) {
    return (Point){ .x = p.y, .y = p.x };
}

double spread(Point p) {
    Point q = swap_xy((Point){ .x = p.x, .y = p.y });
    return q.x - q.y;
}
```

Veyra checks the DWARF member offsets, aggregate size, and base types before assigning one SIMD register per element. It supports one to four float or double elements, including nested structures and fixed-size arrays. Overlapping homogeneous union members share a lane and retain its byte offset when field names are ambiguous. If the complete argument will not fit in the remaining SIMD registers, the whole argument goes on the stack. Later integer arguments can still use free general-purpose registers. Mixed aggregate fields in general-purpose registers and variadic interfaces still have incomplete coverage. [Arm procedure call standard, sections 6.8–6.9](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing)

`signature`, `ir`, and `decompile --json` expose the same `declaration`. Its `formals` list preserves source argument order and records the mapping for each parameter. Its `parameters` list contains register operands and `stack_parameters` contains stack operands, indexed by `position` within the call and by `source_position` within the declaration. A partial mapping retains the declared return type. An IR call exposes each returned register version in `call.result_members`. Each exit in `return_evidence.exits` records the full register, projected value, and defining instruction addresses for each member.

Without a matching declaration, the caller's subtraction establishes a 64-bit use of both post-call registers. The callee reports `d0 = d1_in` and `d1 = d0_in`. The register-use observations carry the call and use addresses. Source field names and grouping remain unknown.

The fixture links separate caller and callee objects for ARM64 and ARM64e at `-O0` and `-O2`. The test executes the emitted SSA and compares it with native execution for both input orders. [Source fixture](../tests/fixtures/hfa.c) · [Caller](../tests/fixtures/hfa_caller.c) · [Numeric and provenance checks](../tests/hfa_matrix.py)

## Caller-provided result storage on ARM64 Mach-O

For an ordinary C aggregate returned in memory, the caller places the destination address in `x8` before the call. The first two integer arguments still arrive in `x0` and `x1`. The callee can copy or spill the address and reuse `x8` for arithmetic. A 24-byte structure containing three integers uses this convention. A 24-byte structure containing three doubles qualifies for return in `d0`, `d1` and `d2`. [Arm procedure call standard, result return](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#result-return)

For the optimized `pack` fixture, a matching dSYM gives the following pseudocode.

```c
Words pack(uint64_t a, uint64_t b) { /* DWARF subprogram entry */
    Words *result_storage = (Words *)x8_in; /* caller-provided result */
    result_storage->first = a;
    result_storage->second = b;
    result_storage->diff = (a - b);
    return *result_storage;
}
```

With only the linked binary, the last store reads `*(u64 *)((u8 *)result_storage + 16) = (x0_in - x1_in);`. The caller's load at byte offset 16 links to the same store in both modes. To inspect that link, run the following against the compiled fixture. Omit the debug-file option to see the byte observations alone.

```sh
vra ir words.dylib --function weigh --debug-file "$dwarf" --json |
    jq '.storage_accesses[] | select(.kind == "load" and .offset == 16)'
```

Each load records its instruction, IR ID, byte range and call site. Its `reaching.definitions` identify the function, store instruction, producing SSA expression and contributing instructions. `via_calls` lists calls from the reader toward the original writer, including verified direct tail transfers. A paired store contributes two IR IDs at one PC. Inspecting `pack` itself exposes `result_storage.writes`, the reaching definitions at each exit and observed `caller_reads`. The call's `result_location.operand` indexes the address in its IR operand list. Operand zero is reserved for the incoming memory state.

The caller fixture evaluates `w.first + 2*w.second + 4*w.diff`. Recovered execution and native execution both give 49 for `(11, 3)` and 35 for `(9, 5)`. When the caller replaces `second` with 17, its store becomes the reaching definition of that member. When it replaces just byte 9, `byte_pieces` attributes that byte to the caller and the surrounding bytes to the callee. A conditional write records its defining block and the predecessor edge on which the bytes can remain unwritten. [Separate translation units and execution checks](../tests/indirect_result_matrix.py)

The analysis follows exact private stack spills, constant displacements and address merges that agree. Unknown aliasing, opaque effects or analysis limits can leave a range unresolved. Field names require an unambiguous compatible layout. Byte observations alone establish neither a source aggregate type nor a complete object size. Nontrivial C++ return conventions and arbitrary calls through function pointers remain outside this recovery.

## Named stack arguments on ARM64 Mach-O

For the fixture `delta(a, b, c, d, e, f, last, Point p)`, the seven doubles occupy `d0` through `d6`. Passing a two-double `Point` requires two consecutive SIMD registers, so the caller places both doubles in memory. The stack pointer at the call is the stack pointer at callee entry. Veyra uses that address even when the callee moves its stack pointer before the first load. Apple's ABI packs named stack arguments using their size and alignment. [Arm procedure call standard, parameter passing](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing) · [Apple ARM64 calling conventions](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms)

| Preceding double arguments | Location of `p.x` | Location of `p.y` |
| --- | --- | --- |
| Six | `d6` | `d7` |
| Seven | `entry_sp + 0` | `entry_sp + 8` |
| Nine | `entry_sp + 8` | `entry_sp + 16` |

With the matching dSYM, the call ends in `(Point){ .x = x, .y = y }`. The subtraction in the callee reads `p.y - p.x`. In the optimized fixture the caller uses a single `stp` and the callee uses a single `ldp`. Each instruction has two distinct IR definitions. In the unoptimized build, Veyra also follows the private copies between the incoming loads and the subtraction. A separate float fixture places a one-byte argument at offset 0 and a pair of floats at offsets 4 and 8.

To inspect just the left operand, run the following against the fixture's caller. Removing the debug-file option gives the same instruction path using byte ranges alone.

```sh
vra ir delta.dylib --function invoke_delta --debug-file "$dwarf" --json |
  jq '.stack_calls[] | .instruction as $call | .members[] | select(.offset == 8) |
      {call: $call, byte_offset: .offset, bits, stores: .reaching.definitions,
       loads: [.reads[] | {instruction, ir, uses}]}'
```

`stack_calls` reports each outgoing call separately. `stack_callers` provides the reverse link for verified direct callers. The call's `stack_argument` operand samples its incoming memory SSA at its own SP plus the member's offset. Each incoming read records its physical width, IR ID and instruction address. A scalar floating-point use records its operand index, byte offset, width and the copies or spills along the way. Indices zero and one are the left and right arithmetic operands. With no declaration, source names and grouping remain unknown.

For a partial overwrite, `byte_pieces` identifies the writers of the affected and surviving bytes. A writer can have a known address and an uncertain value, such as a byte loaded from an external pointer. Veyra uses `value_uncertain` to distinguish those facts. Unknown aliases, unresolved calls and unsupported layouts can prevent a unique attribution. The current named mappings cover ordinary fixed-arity scalars, homogeneous float/double aggregates, and small naturally laid-out scalar structures passed directly after GPR exhaustion. [Fixtures and numerical checks](../tests/stack_hfa_matrix.py)

## Indirect by-value arguments on ARM64 Mach-O

For a fixed-arity C function taking `Words w`, where `Words` contains three 64-bit integers, the caller supplies the address of its argument copy in the next integer argument register. After eight integer registers have been consumed, the address occupies one aligned eight-byte stack slot. The formal still has type `Words`. A homogeneous argument of three doubles fits in three SIMD registers when enough registers are available. A function that also returns `Words` receives a separate destination in `x8`. [Arm procedure call standard, parameter passing](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing)

The optimized fixture has identical machine code for `change_value(Words w)` and `change_pointer(Words *w)`. Both load eight bytes at the incoming address plus 16, add five, store the new value and reload it. Each caller adds the result to the original object's final `last` field. Starting with `last = 11` gives these results.

| Caller | Address supplied | Callee writes | Original last | Caller returns |
| --- | --- | --- | ---: | ---: |
| `use_value` | Address of 24 copied bytes | Copy at byte 16 | 11 | 27 |
| `use_pointer` | Incoming pointer | Original at byte 16 | 16 | 32 |
| `pointer_to_copy` | Address of 24 copied bytes, passed to the pointer formal | Copy at byte 16 | 11 | 27 |

With a matching dSYM the two store expressions read `w.last = …` and `w->last = …`. Without the companion, both callees report `observed_address`. The caller's `copied_bytes` or `forwarded_address` observation describes that invocation. The declared source type stays unknown. [Caller](../tests/fixtures/byval_caller.c) · [Callee](../tests/fixtures/byval.c)

To reproduce the copy and inspect the associated addresses on macOS, run these commands from the repository root.

```sh
out=$(mktemp -d)
clang -arch arm64 -O2 -g -c tests/fixtures/byval.c -o "$out/callee.o"
clang -arch arm64 -O2 -g -c tests/fixtures/byval_caller.c -o "$out/caller.o"
clang -arch arm64 -dynamiclib "$out/caller.o" "$out/callee.o" -o "$out/words.dylib"
dsymutil "$out/words.dylib"
dwarf="$out/words.dylib.dSYM/Contents/Resources/DWARF/words.dylib"
vra decompile "$out/words.dylib" --debug-file "$dwarf" --function change_value
vra ir "$out/words.dylib" --function use_value --json |
  jq '.object_calls[] | {instruction, arguments: [.arguments[] |
      {carrier, kind, object, observation, copies, accesses}]}'
```

`address_sites` identifies instructions that compute or move the carrier, including a proven store to an outgoing pointer slot. `copies` uses offsets relative to the supplied address. Each span links a source address and load to a destination store. Each bound callee access gives its instruction address, width and signed byte offset. Its `caller_address` expresses the same bytes relative to a caller SSA value or entry SP. `object_callers` provides the reverse link from a callee to verified direct calls. In calls with an indirect return, `result_object` records the independent destination.

Copy recovery inspects at most 256 bytes per argument, from the memory state at that call. It attributes ranges only when a unique reaching store preserves bits from an identifiable load. A one-byte overwrite removes that byte from the recovered copy. A store through a possibly aliasing address can leave the entire copy unresolved. For an untyped input, the inspected extent is bounded by the furthest observed nonnegative access. The current implementation tracks copies into caller-frame storage. Heap destinations, library copy routines and complex pointer arithmetic can leave source bytes unattributed. [Compiler and execution matrix](../tests/byval_matrix.py)

## Scalar variadic calls on ARM64 Mach-O

A matching dSYM gives `double weighted(int base, ...)` even if Veyra can recover only the fixed argument. The named `base` arrives in `w0` and the result leaves in `d0`. Apple assigns unnamed scalar arguments to eight-byte stack slots after the named arguments. The caller applies C default argument promotions. The callee can advance a pointer through those slots using post-indexed loads, or spill and reload the pointer. [Apple ARM64 calling conventions](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms#Update-code-that-passes-arguments-to-variadic-functions)

The fixture computes `(base + left - right) * scale`. Its caller starts with a short, a float and a signed char. The callee reads the following values.

| Offset at the call | Callee load | Use |
| ---: | --- | --- |
| 0 | 32 bits | Add the promoted left operand to the base |
| 8 | 64 bits | Multiply by the scale after conversion from float to double |
| 16 | 32 bits | Subtract the promoted right operand |

For `relay(10, -3, 1.5f, 2)`, the integer expression yields 5 and the double result is 7.5. For `relay(4, 6, 0.5f, -2)`, the intermediate value is 12 and the result is 6.0. The second caller, `relay_extra`, also prepares a value at byte offset 24. Its neighboring volatile local is read again by the caller. [Callee](../tests/fixtures/weighted.c) · [Callers](../tests/fixtures/weighted_caller.c)

Run the following commands from the repository root on macOS to trace the scale.

```sh
out=$(mktemp -d)
clang -arch arm64 -O2 -g -c tests/fixtures/weighted.c -o "$out/callee.o"
clang -arch arm64 -O2 -g -c tests/fixtures/weighted_caller.c -o "$out/caller.o"
clang -arch arm64 -dynamiclib "$out/caller.o" "$out/callee.o" -o "$out/weighted.dylib"
dsymutil "$out/weighted.dylib"
dwarf="$out/weighted.dylib.dSYM/Contents/Resources/DWARF/weighted.dylib"
vra decompile "$out/weighted.dylib" --debug-file "$dwarf" --function weighted
vra ir "$out/weighted.dylib" --debug-file "$dwarf" --function relay --json |
  jq '.stack_calls[] | .instruction as $call | .members[] | select(.offset == 8) |
      {call: $call, slot_bytes: .unnamed_slot_bytes, read_bits: .bits,
       value_flow, stores: .reaching.definitions, reads}'
```

`value_flow` identifies the source register and conversion instructions. A matched caller declaration can also identify the source parameter and its promoted type. An unoptimized build may sign-extend a byte or halfword to 32 bits inside the caller. Optimized code may already receive that extended value at function entry and sign-extend the word again for a 64-bit store. `reads[].bits` is the actual load width. Each read names its block, recognized guarding edges and uses, including the instruction and operand of the multiplication. A guarded read describes a possible execution path. [Execution and instruction checks](../tests/variadic_matrix.py)

Each transfer reports the memory state at its own call instruction. Its `source_arity` is null for a variadic or inferred interface. Trailing slots with unconfirmed supply appear in a pseudocode comment. `supply` distinguishes a recovered store, a partial or path-dependent definition, overlap with caller-read storage, and unconfirmed supply. Extra contiguous writes with no observed callee read appear in `unconsumed_candidates`. Such a write can also initialize an unread local, so it cannot prove source arity. Without a declaration, the physical stores, loads and conversions remain available and source types and the ellipsis remain unknown.

The named variadic mapping covers aligned 32- and 64-bit scalar reads on verified direct calls. Register and stack alignment for the fixed prefix must be known. For extra candidate writes, Veyra checks up to 32 consecutive eight-byte slots and stops at a gap, an ambiguous writer, caller-read storage or the caller's frame boundary. Other variadic ABIs, aggregate classification for unnamed arguments, dynamic cursors and opaque callees can leave arguments unresolved.

## Typed callbacks on ARM64 Mach-O

Given a matching dSYM for `typedef double (*Op)(double, double)`, Veyra can follow a call through the parameter in `double apply_op(Op op, double x, double y)`. The optimized ARM64e fixture produces these two lines. The first uses `y` in `d0` and `x` in `d1`. The second reads the new `d0` supplied by the callback and subtracts the saved `x`.

```c
double result_i2fc_0 = ptrauth_auth_ia(op, 0)(y, x);
double fp_value_i300_0 = result_i2fc_0 - x;
```

On ARM64 the same call reads `op(y, x)`. On ARM64e the `blraaz` instruction authenticates the runtime pointer using instruction key A and a zero modifier. The call graph keeps its destination null. In the fixture, using subtraction as the callback gives 5 for `x = 2, y = 9`. Supplying addition at the same site gives 9. [Arm instruction description](https://www.scs.stanford.edu/~zyedidia/arm64/blra.html)

In `signature --json`, `declaration.callback_parameters` records the parameter position, entry register, pointer and subroutine DWARF offsets, and lowered signature. In `ir --json`, a typed indirect call has `target: null`. Its `indirect_target.operand` indexes the runtime target expression separately from the memory and argument operands. The same record identifies the call instruction and any instructions tracing the pointer back to the formal. The ordinary call result and ABI clobbers still appear in SSA. In `decompile --json`, the call line maps back to the transfer, argument shuffles and verified spill or reload instructions.

Recovery covers fixed-arity, register-passed scalar interfaces when the target can be traced to a declared function-pointer parameter. Missing declarations, unproven table loads and unsupported interfaces keep their runtime target and unknown signature. Tests compare the recovered IR against native code at both optimization levels using two callback implementations and two argument orders. [Compiler and execution tests](../tests/callback_matrix.py)

### Conditional callback selection

For `choose(flag, a, b, x, y)`, the optimized ARM64e fixture produces the following call and subtraction. The nonzero path supplies `a`. The zero path supplies `b`. Both receive `y` in `d0` and `x` in `d1`, and the subtraction consumes the new `d0`.

```c
double result_i438_0 = ptrauth_auth_ia(((flag == 0) ? b : a), 0)(y, x);
double fp_value_i43c_0 = x - result_i438_0;
```

The addresses depend on the linked binary. ARM64 uses a plain indirect call. With subtraction for `a`, addition for `b`, `x = 9` and `y = 2`, the two paths return 16 and −2 respectively. The tests exercise both the optimized conditional select and the unoptimized private spill written by different CFG predecessors. A separate fixture forces a register phi. [Execution and declaration checks](../tests/callback_matrix.py)

In `ir --json`, `call.indirect_target.selection` identifies the selection instruction, SSA condition and both pointer origins, including each parameter’s DWARF pointer and subroutine offsets. For a branch diamond, `edges` records the join and the true and false predecessors. A join without a verified controlling branch retains its labeled incoming values. The call target address remains null. The renderer uses the authentication key and modifier of the call itself. [A64 conditional select semantics](https://www.scs.stanford.edu/~zyedidia/arm64/csel.html)

The type check follows typedefs and compares scalar parameters and returns, including pointee types. If one alternative lacks evidence or the declarations conflict, `unresolved_callback` records the recovered selection and reason alongside the unknown call effect. Cycles, trace limits or overlapping writes can prevent recovery. A selected void callback still produces an outgoing memory version, which subsequent loads use.

### Callbacks loaded from struct members

For a register-passed `const Ops *ops` with two `Op` fields at byte offsets 8 and 16, a matching dSYM identifies the full eight-byte read at offset 16 as `secondary`. On ARM64 the optimized wrapper reads `ops->secondary(y, x)` and subtracts its returned `d0` from `x`. ARM64e retains the authentication operation around the runtime target. The call address remains unknown.

The overwrite fixture makes the ordering observable. Its optimized ARM64e body is equivalent to the following pseudocode.

```c
Op saved = ops->secondary;
ops->secondary = replacement;
return ptrauth_auth_ia(saved, 0)(y, x);
```

In `ir --json`, `call.indirect_target.member` identifies the object parameter, member name, byte offset, access width and DWARF offsets for the member, pointer and subroutine type. Its `load`, `loaded_ssa` and `memory_ssa` identify the original instruction, the value it produced and the memory state it read. The enclosing `indirect_target.instruction` and `mnemonic` identify the transfer. The pseudocode can inline a sole nonvolatile load across pure register operations within the same block. Stores, calls, other memory accesses and volatile reads keep a named snapshot at the load site.

Recovery currently covers uniquely identified, full-width members of declared objects passed by pointer in a register, with the same scalar call interfaces supported for callback parameters. A verified private spill can retain the loaded pointer across an exact store to a declared field of a caller-supplied object. Unknown writes and calls interrupt that spill proof. A single-block leaf that preserves SP, LR and the nonvolatile registers can forward a compatible result through a terminal member jump, marked `tail_transfer`. Ambiguous unions, partial pointer reads and missing declarations retain machine-level evidence. [Compiler and numerical regressions](../tests/member_callback_matrix.py)

## Following a call into another dylib

The two fixtures compile into separate libraries. In an Apple Clang ARM64e build at `-O2`, `vra disasm libUse.dylib --function _use_diff` shows the local branch and the imported identity on the same line.

```text
0x0000000000000420  bl        0x458  ; _imported_diff  ; @loader_path/libOps.dylib
0x0000000000000424  add       w0, w0, #5
```

`otool -Iv libUse.dylib` identifies slot `0x458` in `__auth_stubs` as symbol index 15, `_imported_diff`. The adjacent slot at `0x468` uses index 16, `_imported_sum`. The ordinal in the undefined symbol record identifies the dependency. The runtime address of the implementation remains unknown.

With the matching caller dSYM, `vra decompile libUse.dylib --function _use_diff --debug-file libUse.dylib.dSYM/Contents/Resources/DWARF/libUse.dylib` recovers these statements.

```c
int result_i420_0 = imported_diff(y, x);
return (result_i420_0 + 5);
```

Without a matching declaration, the call reads `call_unknown_signature("_imported_diff")`. Missing prototypes, incompatible declarations and unusable indirect-symbol entries have distinct JSON states. The resolver handles direct calls to complete stub slots backed by the selected slice's indirect symbol table. Runtime-loaded function pointers and standalone object relocations use other analysis paths. The fixture also checks the usual ARM64 `__stubs` section, a damaged slot and its readable neighbor, and the arguments and results of native calls. [Regression matrix](../tests/import_stub_matrix.py)

## Following an Objective-C instance message

`adjust(Calculator *receiver, int x, int y)` sends `combine:with:` to its receiver and adds five. In the optimized ARM64e selector-stub fixture, the matching dSYM produces these statements.

```objc
int result_i1000008b0_0 = [receiver combine:y with:x];
return (result_i1000008b0_0 + 5);
```

The receiver enters in `x0`. The wrapper moves `x` to `x3` and forwards `y` in `x2`. The selector stub loads `x1` from the image’s selector-reference table and transfers control to the imported dispatcher. In the generic variant the selector-reference load is in the wrapper. Clang can call the generic dispatcher through a local import stub or through an import pointer loaded into a register.

```sh
vra callgraph ./adjust --json
vra ir ./adjust --function _adjust --json
vra decompile ./adjust --function _adjust --debug-file ./adjust.dSYM/Contents/Resources/DWARF/adjust --json
```

The call graph’s `objc_dispatch` records how control reaches the dispatcher. An indirect call via the GOT keeps a null graph destination and records the import-pointer address separately. The runtime-selected method’s address stays unknown for both forms. Each `ir` call node carries a `message`. The same record appears in `decompile` under `messages`. It includes the receiver, selector expression, explicit arguments in source order, signature evidence, and contributing instruction addresses. Arguments in this record are the SSA values at the call before simplification. Use `assembly_to_lines` to locate the rendered expression from a contributing instruction.

A declared receiver class and a matching DWARF instance-method declaration can establish the integer signature. Veyra also reads relative and pointer-based method lists in linked images. Matching observed runtime encodings supply an inferred signature when the caller lacks a declaration. Encodings do not identify the runtime implementation or establish a variadic tail. Conflicting declarations or encodings leave the selector visible and the prototype uncertain. A runtime `SEL` passed by the caller can appear as `objc_msgSend_unknown_signature(receiver, sel)`.

The fixture uses the same call site with two receiver classes. Both receive `(2, 9)`. The subtracting implementation gives a wrapper result of `−2` and the adding implementation gives `16`. The matrix probes whether the host can launch third-party ARM64e binaries. On hosts with that capability it runs each architecture directly. Other hosts use the native ARM64 fixture as the numerical reference for ARM64e IR. It checks the selector and argument instruction mappings, and exercises missing and conflicting method evidence. This recovery covers ordinary integer instance methods. Super dispatch, aggregate and floating-point method interfaces, and shared-cache method tables remain open. [Fixture and regression matrix](../tests/message_matrix.py) · [Apple Objective-C runtime method-list layout](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-runtime-new.h)
