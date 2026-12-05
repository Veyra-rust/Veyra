# Inspecting Mach-O with vra

## Select a slice

`vra slices FILE --json` reads the universal directory without opening a payload. Each row includes the zero-based index, CPU type, raw CPU subtype (including capability bits), file offset, byte size and `align`, the on-disk power-of-two alignment exponent. An exponent of 12 means 4,096 bytes. A thin image has index zero and its own CPU fields. It has no FAT alignment field. Veyra reads FAT and FAT64, including byte-swapped directories, independently of the Mach-O header byte order. [Apple FAT structures](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/fat.h)

The first slice is the default. Use `--arch arm64`, `--arch arm64e`, or `--arch x86-64` to select by name. The CLI also accepts `x86_64`. If two slices share a name, use `--slice INDEX`. Supplying both selectors checks that they agree. Use `info`, `headers`, `commands`, `symbols`, and `map` on architectures without an instruction decoder. `info` identifies an `MH_BUNDLE` as `Bundle`.

```sh
vra slices ./universal --json
vra symbols ./universal --arch arm64e
vra map ./universal --slice 1 --at 0x10000
vra map ./universal --slice 1 --file-offset 0x21d8
vra disasm ./universal --slice 1 --function _beta
vra decompile ./universal --slice 1 --function _beta
```

SQLite projects identify a Mach-O view by the SHA-256 of the entire input, the slice index and the instruction mode. A default selection, an architecture name and an index that designate the same view share names, comments and cached results. On first use, SQLite imports existing annotations and settings from the matching older default or architecture key. The loader and analysis cache revisions changed. A shell command that supplies a slice selector switches the active view and restores its saved seek address.

### Before and after on a mixed universal object

These excerpts use two self-authored C functions compiled with Apple Clang. The ARM64 function `_alpha` returns 7. The x86-64 function `_beta` returns 13. Both start at synthetic virtual address `0x10000`. Object sizes depend on the compiler.

At commit `7b467f9`, `vra slices mixed --json` returned the following rows. An index selection failed with `usage: unknown option --slice`.

```json
[{"arch":"arm64","offset":4096,"size":512},{"arch":"x86-64","offset":8192,"size":616}]
```

The same input now produces these rows.

```json
[{"align":12,"arch":"arm64","cpu_subtype":0,"cpu_type":16777228,"index":0,"offset":4096,"size":512},{"align":12,"arch":"x86-64","cpu_subtype":3,"cpu_type":16777223,"index":1,"offset":8192,"size":616}]
```

| Query at VA `0x10000` | Slice 0 | Slice 1 |
| --- | --- | --- |
| Symbol | `_alpha` | `_beta` |
| Whole-file offset from `map --at` | `0x1188` | `0x21d8` |
| Decompiled return | `return 7;` | `return 13;` |

## Interpret export evidence

`commands` keeps the numeric `command` string and adds the symbolic `name`. The command's own `file_offset` is relative to the entire input. Link-edit commands report original slice-relative `dataoff` and `datasize` fields and a translated `payload_file_offset`. A payload with size zero contains no bytes. `LC_ID_DYLIB` reports the install name, timestamp and versions. `LC_BUILD_VERSION` reports the platform number, deployment target, SDK and tool versions. [Apple load-command structures](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)

| `info --json` field `header.macho_exports.status` | How to read the result |
| --- | --- |
| `absent` | No trie declaration. `exports` uses externally defined entries from the symbol table where available. |
| `empty` | The effective command declares a zero-byte payload. `exports --json` returns `[]`. |
| `present` | The effective command declares a readable nonzero trie. `exports` lists decoded entries. |
| `malformed` | The command or trie could not be decoded. `info` retains its diagnostic. `exports` exits with an error. |

A dedicated `LC_DYLD_EXPORTS_TRIE` takes precedence over the export range in `LC_DYLD_INFO` or `LC_DYLD_INFO_ONLY`. Mach-O symbol and export rows include their name source. Function starts, export names and readable nlist records contribute independently. When an unreadable nlist table prevents ordinary parsing, Veyra can isolate the bad command in a private copy of a slice up to 256 MiB. Mappings and `commands` still reflect the original bytes. A damaged FAT directory can prevent enumeration. Damage confined to one payload permits inspection of its readable siblings.

### Before and after on CoreVideo

The local regression input is a thin ARM64e dylib with SHA-256 `faadf2e702c178729af8dcb808ec1df63048ad3ecf39ee5651b0281e54c7bb61`. At `7b467f9`, `vra exports CoreVideo` exited with `Invalid exports trie terminal size`. The symbol listing still included `_CVPixelBufferGetWidth`. Decompilation rendered its final authenticated branch as `unresolved_branch();`.

With this change, three commands explain the result directly.

```text
$ vra commands CoreVideo --filter LC_DYLD_EXPORTS_TRIE
command=2147483699  dataoff=0  datasize=0  file_offset=0x1260  name=LC_DYLD_EXPORTS_TRIE  payload_file_offset=0  size=16
$ vra exports CoreVideo --json
[]
$ vra symbols CoreVideo --filter _CVPixelBufferGetWidth --json | jq -c '.[] | select(.name=="_CVPixelBufferGetWidth") | {name,address,source}'
{"name":"_CVPixelBufferGetWidth","address":7272452220,"source":"LC_SYMTAB"}
```

The symbol gives the function address `0x1b178d07c`. At `0x1b178d0c8`, `braa x1, x16` authenticates a runtime pointer with instruction key A. Its CFG edge retains `target: null` and a typed `target_expression` of `ptrauth_auth_ia(x1, x16)`. The IR carries the corresponding SSA values. The optimized pseudocode shows where the modifier's upper 16 bits came from.

```c
branch_indirect(ptrauth_auth_ia(x1_i1b178d0ac_0, ((x16_i1b178d0a8_0 & 0xffffffffffff) | 0x8814000000000000)));
```

The JSON line lists both the `movk` and `braa` addresses in `instructions`. Its `ir` array and the reverse `assembly_to_lines` and `ir_to_lines` indexes support navigation. Authentication intrinsics represent operations on runtime state. CPU-specific authentication-fault behavior and runtime destinations remain unresolved. [Arm instruction set reference](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab#page=709)

## Reproduce the checks

```sh
cargo build --locked
python3 tests/macho_matrix.py --vra target/debug/vra
python3 tests/macho_matrix.py --vra target/debug/vra --corevideo /Volumes/owc/REA/CoreVideo
```

The first test command generates all its inputs from C, assembly and structural byte fixtures. It requires Clang and a Mach-O linker (LLVM LLD's Darwin driver or Apple's `ld`). The Unix CI compiler matrix runs it on Linux and macOS. On macOS it also compares layout with `lipo -detailed_info`, command fields with `otool -l`, and addresses with `nm -arch`. The second test command adds the specific local CoreVideo regression image. [Mach-O fixture suite](../tests/macho_matrix.py)
