# Command reference

Use `rea COMMAND FILE [OPTIONS]` for a one-shot query. `rea open [FILE]` enters the shell. `rea help` and `rea --version` work without an image.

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
| disasm | Reachable instructions of the selected function. `--linear` follows adjacent bytes. `--source` adds DWARF locations |
| cfg, callgraph, xrefs | Blocks, typed edges, immediate dominators, natural loops, call sites and references to a symbol or address |
| ir | Typed SSA and frame recovery. `--unoptimized` preserves the initial SSA form |
| decompile | C-like pseudocode. JSON includes provenance for every rendered line and reverse indexes |
| annotations | Saved names and comments for this image and load configuration |

### Input and navigation

Use `--function`, `--symbol` or `--at` to select a recorded name, user name or integer address. Decimal and hexadecimal integers with a `0x` prefix are accepted. The shell uses its current seek address when a command omits its target. One-shot analysis defaults to the entry point, then the first discovered start.

A FAT image defaults to the first slice in file order. Select a slice explicitly with `--arch`. A raw image needs both `--raw` and `--arch`. The default raw load address is zero. For relocatable object files, Veyra assigns disjoint, aligned analysis addresses. The sections report both these synthetic addresses and the original section addresses. File offsets refer to the entire input, including its universal header.

```sh
rea slices ./universal
rea disasm ./universal --arch x86-64 --function main
rea disasm ./firmware.bin --raw --arch arm32 --base 0x8000 --linear --limit 12
rea map ./program --file-offset 0x480
rea xrefs ./program --symbol main --json
rea disasm ./program --function main --source
rea disasm ./program --function main --debug-file ./program.dSYM/Contents/Resources/DWARF/program
```

The companion must carry a matching Mach-O UUID or ELF build ID. Source lookup uses linked virtual addresses. A missing line-table entry appears as null.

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
rea> open build/sample
rea> seek add_three
rea> disasm
rea> rename increment_three
rea> comment "Integer addition fixture"
rea> decompile
rea> xrefs increment_three
rea> history
rea> save
rea> quit
```

Completion covers commands, symbols and user names. Command highlighting honors `NO_COLOR`. Quote paths and comments containing spaces. `rename ADDRESS NAME` and `comment ADDRESS TEXT` also operate on an explicit address. Annotations are committed immediately. `save` persists the seek position. Interactive history is appended on shell exit.

A one-shot command uses a persistent project when given `--project FILE`. The shell defaults to `$XDG_STATE_HOME/veyra/analysis.sqlite`, falling back to `~/.local/state/veyra/analysis.sqlite`. History is stored alongside the default project. For a script, pipe commands to `open` or redirect a command file into stdin. Scripts stop on the first error.

```sh
rea open build/sample --project build/sample.rea.sqlite <<'COMMANDS'
seek add_three
comment "checked against sample.c"
disasm --json
save
quit
COMMANDS
rea decompile build/sample --function add_three --project build/sample.rea.sqlite --cache-stats
```

Use `set workers 4`, `set budget 16000` or `set format json` in the shell to persist an image-specific default. The shell restores saved settings on open. Options on individual analysis commands override the session defaults.
