# Command reference

Use `vra COMMAND FILE [OPTIONS]` for a one-shot query. `vra open [FILE]` enters the shell. `vra help` and `vra --version` work without an image.

| Command | Result |
| --- | --- |
| info, headers | Selected architecture, endianness, image kind, entry, slice and warnings. Format-specific header fields are available through headers |
| slices, sections, segments | Slice inventory and layout. ELF program headers include the recorded physical address |
| map | Section containing `--at ADDRESS` or `--file-offset OFFSET`. Unbacked virtual bytes have a null file offset |
| symbols, imports, exports, libraries | Static and dynamic symbol metadata. Import ordinals and forwarded exports retain their format-specific form |
| commands, fixups, pac | Mach-O command records, decoded chained binds and rebases, and authenticated records |
| metadata, debug | Language runtime records, debug sections and PE CodeView/PDB identification |
| strings | Printable ASCII runs in section data. The minimum length defaults to four. Values longer than 4096 bytes report their full length and a prefix |
| relocations | Section relocations and available ELF dynamic relocations |
| functions | Recorded and inferred starts, evidence, analyzed instruction counts and diagnostics |
| disasm | Reachable instructions of the selected function. Either address bound or `--linear` selects sequential decoding. `--source` adds DWARF locations |
| cfg, callgraph, xrefs | Blocks, typed edges, immediate dominators, natural loops, call sites and references to a symbol or address |
| ir | Typed SSA and frame recovery. `--unoptimized` preserves the initial SSA form |
| signature | Recorded declarations and inferred parameter evidence. ARM64 Mach-O also reports the declaration and per-operand ABI mapping when DWARF identifies the entry |
| decompile | C-like pseudocode. JSON includes provenance for every rendered line and reverse indexes |
| annotations | Saved names and comments for this image and load configuration |

### Input and navigation

Use `--function`, `--symbol` or `--at` to select a recorded name, user name or integer address. Decimal and hexadecimal integers with a `0x` prefix are accepted. The shell uses its current seek address when a command omits its target. One-shot analysis defaults to the entry point, then the first discovered start.

A FAT image defaults to the first slice in file order. Select a slice explicitly with `--arch NAME` or `--slice INDEX`. A raw image needs both `--raw` and `--arch`. The default raw load address is zero. For relocatable object files, Veyra assigns disjoint, aligned analysis addresses. The sections report both these synthetic addresses and the original section addresses. File offsets refer to the entire input, including its universal header.

```sh
vra slices ./universal
vra info ./universal --slice 1 --json
vra disasm ./universal --arch x86-64 --function main
vra disasm ./firmware.bin --raw --arch arm32 --base 0x8000 --linear --limit 12
vra map ./program --file-offset 0x480
vra xrefs ./program --symbol main --json
vra disasm ./program --function main --source
vra disasm ./program --function main --debug-file ./program.dSYM/Contents/Resources/DWARF/program
```

Mach-O commands report slice selection, load-command fields and export provenance. The worked examples include a universal object and an ARM64e dylib. [Mach-O inspection and regression examples](MACHO.md)

The companion must carry a matching Mach-O UUID or ELF build ID. Source lookup uses linked virtual addresses. A missing line-table entry appears as null.

### Follow an ARM64 Mach-O call

Objective-C message sites expose `objc_dispatch` in the call graph, `message` on the IR node, and `messages` in pseudocode JSON. For a runtime selector, inspect `selector_expression`. For a known selector, use `prototype_status`, `declaration_dies` and `encodings` to see how Veyra recovered the argument and result types. [Worked instance-message example](CALLS.md#following-an-objective-c-instance-message)

For direct calls through Mach-O import stubs, `disasm --json` and `callgraph --json` expose `import_stub`. The instruction target and graph destination are local stub addresses. The record supplies the section, indirect-table index, symbol-table index, imported name and library install name where available. In `ir --json`, the node’s `import_call` links the branch instruction and stub to the prototype status and caller-side DWARF declaration offsets. `decompile --json` includes the same records in `import_calls`. Use the branch address in `assembly_to_lines` to find the rendered call. [Worked dylib example](CALLS.md#following-a-call-into-another-dylib)

With a matching dSYM, ARM64 and ARM64e Mach-O loads and stores can use named fields such as `p->width`. The member offset, width and storage type must match the access unambiguously. Byte-address casts preserve machine displacements for padding, partial fields and unknown layouts. An exact stride can also produce `p[1].width`. [Examples with executed address checks](MACHO-PSEUDOCODE.md#byte-offsets-and-named-fields)

Default ARM64 and ARM64e Mach-O pseudocode folds verified frame records and renders eligible terminal arms as early returns. Use `decompile --unoptimized` for detailed output. In JSON, `omitted_frame` explains omitted bookkeeping by instruction and SSA node. `folded_argument_copies` describes input values passed through private stack slots. Both fields are optional. [Before-and-after examples](MACHO-PSEUDOCODE.md)

Use the same `--function` and `--debug-file` arguments with `signature`, `ir` and `decompile`. For a direct ARM64 or ARM64e call, a unique DWARF declaration at the target entry supplies integer, pointer, float and double parameter names, widths and return type. Without one, Veyra looks for callee reads of incoming argument registers, including forwarding to a known callee. Inferred signatures can omit unobserved trailing parameters. A gap before an observed parameter has an explicit unknown operand at that position.

Scalar floating-point results use `s0` or `d0`. The backing SSA register is the 128-bit `v0`. A null declaration can coexist with an observed scalar width and an inferred result candidate. [Floating-point examples and limits](CALLS.md#scalar-floating-point-calls-on-arm64-mach-o)

In IR JSON, a recovered direct call has a `call` record with `target`, `parameters`, `return_type`, `provenance` and `complete`. The first operand of the `call` expression is the incoming memory state. Source arguments follow in declaration order, with one operand for each register-passed aggregate member. For a result passed through memory, the final operand captures its destination. For an inferred mixed call, `source_order_unknown` marks an operand list grouped by register bank. Each parameter has an `abi_register` such as `w0` or `d1` and a backing `register` such as `x0` or `v1`. `outputs` contains the new memory and tracked caller-saved SSA values. `result_ssa` identifies a single architectural result register. Multi-lane calls use `result_members` for the individual SSA definitions. For a narrow recorded result, only the declared low bits represent the source return value. A null `return_type` means the source type is unknown.

Integer and pointer arguments use up to eight general-purpose registers. Scalars and homogeneous aggregates of one to four floats or doubles use an independent bank of eight SIMD registers. For named stack arguments, the caller’s `stack_calls` and callee’s `stack_callers` connect outgoing stores to incoming loads and observed arithmetic uses. [Stack argument JSON and worked example](CALLS.md#named-stack-arguments-on-arm64-mach-o) Extended precision and variadic calls have incomplete ABI coverage. [Aggregate fields and caller observations](CALLS.md#homogeneous-floating-point-aggregates-on-arm64-mach-o) An indirect call through a proven DWARF function-pointer parameter or a selection of compatible parameters can carry typed arguments, a scalar result and an authenticated target expression. Other indirect calls, import stubs and direct targets without evidence retain their conservative state effect. [Callback JSON and example](CALLS.md#typed-callbacks-on-arm64-mach-o) Calls through declared struct fields can also identify the original load and its memory version. [Member call JSON](CALLS.md#callbacks-loaded-from-struct-members) Callee inspection is bounded to four levels, 128 functions and 16,384 instructions per query. The SQLite IR cache distinguishes matching companion contents from analysis using only the binary. [Worked call examples](CALLS.md)

For an ARM64 Mach-O result returned through `x8`, inspect `result_storage` in `signature --json`, or `storage_accesses` in the caller's `ir --json` and `decompile --json`. These connect the incoming address, member byte ranges, calls, defining stores and consuming loads. [Worked indirect-return example](CALLS.md#caller-provided-result-storage-on-arm64-mach-o)

For an ARM64 Mach-O object argument, use `signature --json` on the callee to inspect its declaration, pointer carrier and observed accesses. In the caller, `ir --json` and `decompile --json` expose `object_calls`. Each binding identifies the argument address, recovered source loads and copy stores, and the callee's access offsets translated into the caller's address space. [By-value and explicit-pointer example](CALLS.md#indirect-by-value-arguments-on-arm64-mach-o)

For a direct scalar variadic call, the callee's `signature --json` shows the fixed declaration, `variadic` marker and incoming stack reads. In the caller's `ir --json` or `decompile --json`, inspect `stack_calls[].members` for each matched store and read, and `unconsumed_candidates` for additional outgoing writes. `complete` on a variadic prototype describes its fixed ABI mapping. The number of unnamed source arguments remains specific to the invocation. [Weighted call and JSON example](CALLS.md#scalar-variadic-calls-on-arm64-mach-o)

### Disassemble an address range

`vra FILE --start-address START --stop-address STOP` decodes consecutive instructions in the half-open virtual address range `[START, STOP)`. The file and flags may appear in either order. The explicit form is `vra disasm FILE --start-address START --stop-address STOP`. Both accept `--json`, decimal or hexadecimal addresses, and `--start-address=VALUE` and `--stop-address=VALUE`.

This x86-64 fixture has a one-byte NOP at `0x1000`, a three-byte addition at `0x1001` and a return at `0x1004`. The first query prints the NOP and addition. The second starts at the raw entry point and reports where a one-instruction page ended.

```sh
mkdir -p build
printf '\220\203\300\003\303' > build/range.bin
vra --start-address 0x1000 --stop-address 0x1004 build/range.bin --raw --arch x86-64 --base 0x1000
vra disasm build/range.bin --raw --arch x86-64 --base 0x1000 --stop-address 0x1004 --limit 1 --json
```

With only a start address, decoding continues within the starting executable section. With only a stop address, `--at`, `--function` or `--symbol` can supply the start. Otherwise Veyra uses the normal entry or shell seek address. An explicit stop must exceed the resolved start. Raw images use addresses relative to `--base`, and FAT images use addresses in the selected slice.

Linear decoding continues past branches and returns. It ends at the first incomplete or undecodable instruction, the end of the starting file-backed executable section, the requested stop, or the instruction limit. Each returned instruction fits entirely inside the range. A valid query can return a partial or empty result.

JSON includes `start_address`, `stop_address` (null if omitted), `next_address` (the first byte left unconsumed) and `stop_reason`. The reasons are `stop_address`, `undecodable`, `section_end` and `instruction_limit`. To page through a range, repeat the query with `--start-address` set to `next_address` when the reason is `instruction_limit`. A row filter affects the displayed instructions and preserves the scan cursor.

### Output and analysis limits

`--format text` is the default. `--json` and `--format json` emit one JSON value per one-shot command. Addresses are unsigned integers in JSON. Consumers that analyze addresses above 2^53 should use a parser with exact integer support. Diagnostics and unresolved edges remain available in structured output. `--filter TEXT` matches serialized list records or disassembly rows, and `--limit N` caps the returned rows.

`--max-instructions N` sets the per-function traversal budget, with a default of 8192 and a maximum of 100000. `--workers N` sets the pool size for whole-image indexing. The default is the host parallelism capped at eight. Direct calls to mapped code can add inferred functions. Indirect call or branch sites can carry a null destination. `--cache-stats` writes hit and miss counts to stderr.

| Exit code | Meaning |
| --- | --- |
| 0 | Successful query or a downstream reader closed its pipe |
| 1 | Input, analysis, storage or script failure |
| 2 | Invalid top-level invocation or options |
| 130 | Interrupted analysis |

### Shell session

```text
vra> open build/sample
vra> seek add_three
vra> disasm
vra> rename increment_three
vra> comment "Integer addition fixture"
vra> decompile
vra> xrefs increment_three
vra> history
vra> save
vra> quit
```

Completion covers commands, symbols and user names. Command highlighting honors `NO_COLOR`. Quote paths and comments containing spaces. `rename ADDRESS NAME` and `comment ADDRESS TEXT` also operate on an explicit address. Annotations are committed immediately. `save` persists the seek position. Interactive history is appended on shell exit.

A one-shot command uses a persistent project when given `--project FILE`. The shell defaults to `$XDG_STATE_HOME/veyra/analysis.sqlite`, falling back to `~/.local/state/veyra/analysis.sqlite`. History is stored alongside the default project. For a script, pipe commands to `open` or redirect a command file into stdin. Scripts stop on the first error.

```sh
vra open build/sample --project build/sample.vra.sqlite <<'COMMANDS'
seek add_three
comment "checked against sample.c"
disasm --json
save
quit
COMMANDS
vra decompile build/sample --function add_three --project build/sample.vra.sqlite --cache-stats
```

Use `set workers 4`, `set budget 16000` or `set format json` in the shell to persist an image-specific default. The shell restores saved settings on open. Options on individual analysis commands override the session defaults.

### Working with changing inputs and large listings

Pass `--snapshot` to copy the input into a private read-only mapping before analysis. After capture, another process can rewrite or truncate the source file while the session continues to use the captured bytes. The copy costs memory proportional to file size. A short read or an observed size or modification-time change during capture produces an error. A consistent point-in-time capture of a file under concurrent writes requires the writer or filesystem to supply one.

The CLI and shell stream built-in `symbols`, `sections` and `strings` rows as they are found. Filtering precedes the output limit. JSON consumers should check the exit status before accepting the full array when a command is interrupted.

### Source declarations

`vra types FILE --json` reads linked DWARF type records. Each record includes its debug-info offset, underlying type reference when available, size and immediate children. Member offsets, bit fields, enum values and array bounds are retained when encoded as constants. A null dynamic attribute denotes a value the reader could not evaluate.

`vra signature FILE --function NAME --json` returns the ABI-inferred register and stack evidence and the DWARF declarations whose recorded address ranges cover the selected address. Declarations include named parameters, type references, return type and the variadic marker. `vra decompile FILE --function NAME --source --json` includes the same declarations alongside the pseudocode. All three commands accept `--debug-file` for a matching linked companion. Source queries support ordinary, zlib and Zstandard-compressed DWARF sections. Expansion is limited to 128 MiB per section and 512 MiB per query.

For ARM64 and ARM64e Mach-O, `signature --json`, `ir --json` and `decompile --json` share a `return_evidence` object. Use `exits` for per-instruction SSA values and branch facts, `caller_uses` for observed widths and addresses, and `declared_type` with `declaration_provenance` for the source result. A null declaration means the source type is unknown. [Examples and coverage](MACHO-PSEUDOCODE.md#return-evidence)

`inferred.stack_parameter_candidates` reports byte offsets relative to the stack pointer at function entry, observed read widths and the instruction addresses that read each range. A candidate must lie in the calling convention's stack argument area. An overlapping modeled write excludes the range. Optimization, aliasing, calling-convention uncertainty and partial instruction coverage can change which candidates appear. A read width describes the access. The original source type and argument number can remain unknown.

For linked ELF split DWARF, supply the individual `.dwo` or the `.dwp` package explicitly.

```sh
vra types ./program --debug-file ./main.dwo --json
vra signature ./program --function score --debug-file ./program.dwp --json
vra disasm ./program --function score --debug-file ./program.dwp --json
```

Veyra matches compilation-unit IDs against the executable. A partial package contributes declarations only for the matching units it contains. An unrelated file fails the query. Each type or signature row carries a hexadecimal `dwo_id`. Interpret its offsets, including nested type references, within that unit. Source lines come from the linked skeleton. References to separate type units retain their type signature when available.

## Load a native metadata command

Veyra 0.2.0 includes the native metadata interface. Use `--plugin PATH` to load a trusted native extension. Repeat it for additional libraries. The extension command appears in help and in shell command completion when the image is open. Supply paths on the command line or with the shell's `open` command. Plugin paths apply to that invocation and are never read from the binary or saved project.

Build the example on Linux and query any local object file. On macOS use `-dynamiclib` and a `.dylib` filename. Windows accepts a DLL exporting the same C entry point.

```sh
clang -shared -fPIC -Iinclude tests/fixtures/metadata_plugin.c -o ./metadata.so
vra --plugin ./metadata.so help
vra --plugin ./metadata.so image-summary ./sample --json
```

[Plugin interface](ARCHITECTURE.md#native-metadata-extensions)

In 32-bit ARM images, instruction rows include `arm_mode` and conditional instructions include `predicate`. A range that reaches an ELF literal pool or conflicting mapping stops with `mapped_data` or `conflicting_mode`; `next_address` identifies the first unconsumed byte. Direct ARM/Thumb call references can carry a `target_mode`. Recursive function lookup can use direct-call evidence for a stripped entry. For a linear range in a raw image, choose the starting instruction set with `--arch arm32` or `--arch thumb`.

## Analyze a Windows PDB companion

Supply a matching native PDB using `--debug-file`. For linked PE images Veyra verifies the CodeView GUID and linker age before using the file. These commands use a recorded procedure name even when the executable has no COFF symbols or exports.

```sh
vra types program.exe --debug-file program.pdb --json
vra signature program.exe --function score --debug-file program.pdb --json
vra disasm program.exe --function score --debug-file program.pdb --json
vra decompile program.exe --function score --debug-file program.pdb --json
```

A line entry contains the source file, line and available column. If several source locations share an address, the result includes `ambiguous` and a list of candidates. A recorded signature includes parameter types, the variadic marker and available local symbol records. A parameter name can be null when the symbol evidence does not distinguish identically typed parameters. The reader uses the companion path supplied on the command line.

## Inspect a truncated ELF executable

On main after v0.2.0, `vra info FILE --json` reports `header.segment_recovery` when it uses the ELF program headers to recover an executable or shared library with an unreadable section table. Warnings identify segment bytes missing from the file. The header's `debug` field and the signature's `recorded` field are null when debug evidence is unavailable.

```sh
vra headers ./partial.elf --json
vra segments ./partial.elf --json
vra disasm ./partial.elf --json
```

`headers` and `segments` report the values recorded in the surviving headers. `map` and disassembly use only the available file bytes for file offsets and instruction reads. Queries that need missing section or symbol tables return an error.
