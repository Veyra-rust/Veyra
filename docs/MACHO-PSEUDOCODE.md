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

## Byte offsets and named fields

The field fixture defines an eight-byte `Pixel` with a one-byte tag, three bytes of padding and a four-byte `width` at offset 4. Its getter takes `PixelView`, a typedef for a pointer to const `Pixel`. The setter takes a writable `Pixel *`.

At `97c607f`, the matching dSYM produced the following two access lines in the ARM64 `-O2` getter and setter.

```c
u64 x0_i2e8_0 = (u64)*(u32*)((p + 4));
*(u32*)((p + 4)) = w;
```

In C, adding 4 to this pointer advances by 32 bytes. The instructions use a four-byte displacement. The same binary and dSYM now produce these lines.

```c
u64 x0_i2e8_0 = (u64)p->width;
p->width = w;
```

Executing both versions of the printed code on the same buffer gave these results. The setter was passed `0x91abcd4e`. Offsets are relative to `p`.

| Renderer | Getter result | Bytes changed by the setter |
| --- | --- | --- |
| `97c607f` | `0xefbeadde` | 32–35 |
| Current | `0x78563412` | 4–7 |

The separate `p[1].width` getter reads byte 12. Its element index follows from the recorded eight-byte stride and four-byte member offset. This spelling describes the effective address. Array length is unknown. For a negative displacement the output can read `*(const u32*)((const u8 *)(p) - 4)`. Partial volatile accesses retain their access width and `volatile` qualification. Padding and overlapping union members use a byte address. Without usable type records, the renderer reports the observed width and displacement.

Field recovery follows DWARF typedefs and qualifiers and matches an entire integer or pointer member. Stack reloads can recover the parameter identity through a reaching memory SSA definition. An unknown intervening store, overlapping write or call breaks that proof. Dynamic member locations, bit-field layouts and unsupported member types can require byte addressing. Each displayed access still links back to its machine instruction in `decompile --json`.

### CoreVideo offsets

The local `_CVPixelBufferGetWidth` image has no supplied dSYM. Before the change, its non-null path included these lines.

```c
u64 x0_i1b178d090_0 = *(u64*)((result_i1b178d088_0 + 120));
u64 x16_i1b178d0a8_0 = (x16_i1b178d0a0_0 + 272);
```

The current output makes both byte displacements explicit.

```c
u64 x0_i1b178d090_0 = *(u64*)((u8 *)(result_i1b178d088_0) + 0x78);
/* intervening pointer load and authentication */
u64 x16_i1b178d0a8_0 = (uintptr_t)((u8 *)(x16_i1b178d0a0_0) + 0x110);
u64 x1_i1b178d0ac_0 = *(u64*)(x16_i1b178d0a8_0);
```

The `0x78` read maps to `ldr` at `0x1b178d090`. The `0x110` address maps to both `mov` at `0x1b178d0a4` and `add` at `0x1b178d0a8`. The subsequent target load and authenticated indirect branch retain their own instruction mappings. Both pointee layouts remain unknown.

### Reproduce on macOS

```sh
cargo build --release --locked
python3 tests/field_matrix.py --vra target/release/vra --cc /usr/bin/clang
python3 tests/macho_matrix.py --vra target/release/vra --cc /usr/bin/clang --corevideo /Volumes/owc/REA/CoreVideo
```

The field matrix compiles ARM64 and ARM64e dylibs at `-O0` and `-O2` and retains the objects for `dsymutil`. It compiles and executes the rendered expressions on the host with and without the dSYM in both decompiler views. The harness supplies machine-width types and stack storage, and checks complete buffers after writes. [C fixture](../tests/fixtures/fields.c) · [Executable renderer tests](../tests/field_matrix.py)

## Return evidence

The optimized arm64 and arm64e fixtures each contain two setters with the same eight bytes. One is declared `void`, the other returns its pointer parameter. Both store `w1` through `x0` and execute `ret`. Without the dSYM both now end with the same observation.

```c
return_control(); /* x0 = x0_in; source return type unknown */
```

A matching dSYM gives the first setter `return;` and the second `return p;`. All three JSON commands retain the 64-bit `x0_in` machine expression in both cases. An unoptimized build can contain extra spills and reloads. If an intervening write could alias a saved value, the register expression keeps its load.

```sh
vra signature returns.dylib --function write_b --json | jq .return_evidence
vra decompile returns.dylib --function write_b --debug-file returns.dylib.dSYM/Contents/Resources/DWARF/returns.dylib
vra ir returns.dylib --function arithmetic
```

Each exit records the return instruction, its IR node, the full-width SSA `register_value`, and a resolved `value`. `definition_instructions` identifies the instructions used to derive the expression. An untouched register has no local defining instruction. `observed_bits` gives the machine expression width, or the operand width of a zero extension. A declared return type and its DWARF provenance are separate fields. A bounded trace retains the outstanding SSA reference and sets `trace_complete` to false if it reaches its limit.

In the CoreVideo regression, the null arm contains the following pseudocode.

```c
require_authentication("retab", ptrauth_auth_ib(x30_i1b178d07c_0, sp_in));
return 0; /* branch establishes x0 = 0; source return type unknown */
```

The exit record identifies the helper call, the SSA expression it produces, and the full-width zero test. The other arm ends in an authenticated indirect transfer and has no local return record. A zero test of `w0` constrains only its low 32 bits. Its `condition` records that width and leaves the full `x0` expression available.

`caller_uses` records positive observations in indexed direct callers. Each entry gives the caller entry, call address, consuming instruction, width and use kind. An arithmetic operand, a recovered argument of a subsequent call, and forwarding through a caller's DWARF-declared result have distinct use kinds. An undeclared caller that simply returns control or overwrites the register contributes no observation. An empty list leaves the source return type open. Indirect callers, unresolved call arguments and code outside the analysis budget can supply no evidence here.

The macOS compiler matrix compares both setter bodies byte for byte, checks caller widths against disassembly, and reopens the same SQLite project with and without its matching dSYM at both optimization levels.
