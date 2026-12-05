# Veyra project progress

**5 December 2026** · Public repository · CLI command `vra` · Package version `0.1.0`

Veyra can take a compiled function from a file on disk to assembly, a control-flow graph, typed intermediate representation (IR) and C-like pseudocode. Each pseudocode line links back to its IR nodes and machine instructions. This makes it usable today for inspecting binaries and understanding functions whose instructions are covered by the lifter. The main limits are instruction coverage and reconstructing source-level structure when a compiler omits or transforms it. [Example terminal session](README.md#first-session) · [CLI reference](docs/CLI.md)

## What works in the public repository

| Area | Available today |
| --- | --- |
| Binary inspection | Opens ELF, PE/COFF, thin and universal Mach-O, and explicit raw images. Reports headers, sections, address mappings, symbols, imports, exports, libraries, relocations and strings. Mach-O inspection includes load commands, selected chained fixups, ARM64e pointer authentication fields and selected Objective-C and Swift records. |
| Disassembly and navigation | Decodes x86, x86-64, ARM32, Thumb, ARM64 and ARM64e with Capstone 5. Supports recursive and linear traversal. Scripts can pass `--start-address` and `--stop-address`, request JSON, and resume from `next_address`. The stop address is exclusive. |
| Function and graph analysis | Uses entries, symbols, unwind records and direct calls as evidence. Builds basic blocks, control-flow and call graphs, cross-references, dominators, post-dominators and natural loops. Recovers selected guarded x86 jump tables and labels direct tail-call candidates. Unknown destinations remain visible. |
| IR and decompilation | Builds typed register and memory SSA with phi nodes. Propagates constants and copies, folds expressions and removes dead definitions. Lifts common scalar instructions, x86 partial-register operations and comparison flags, and selected x86/AArch64 floating-point and packed arithmetic. Renders common conditionals, simple loops, stack slots and supported switches. Unsupported operations retain their assembly as `opaque`. |
| Types and source information | Reads linked DWARF, including zlib and Zstandard sections. Can show source lines, aggregate members and offsets, enums, arrays, qualifiers, and recorded function parameters and variadic declarations. The `signature` command distinguishes recorded declarations from ABI and register-use inference. |
| Terminal and projects | Offers text and JSON, a scriptable shell, completion, command highlighting, persistent history, address and symbol navigation, names and comments. Versioned SQLite projects preserve annotations and reuse analysis by content hash. |
| Performance and extensions | Uses memory mapping, optional immutable snapshots, on-demand decoding, worker limits, cancellation and bounded persistent caches. Symbol, section and string listings stream rows. Rust callers can register loaders, decoders, lifters, analysis passes, calling conventions, metadata readers, renderers and storage backends. An external consumer is built by CI. After the v0.1.0 tag, main also gained an explicit `--plugin` option for native C ABI metadata commands. |

## Verification and distribution

- **Correctness.** At feature commit `267ab87`, 31 Rust tests passed locally (4 unit and 27 integration/regression). Coverage includes malformed inputs, range boundaries, database migration, concurrent project opens and deterministic indexing with one and four workers. [Feature commit](https://github.com/speedyfriend433/Veyra/commit/267ab87) · [Regression tests](tests/pipeline.rs)
- **Compiler fixtures.** The scalar matrix compiles 16 objects across eight target triples at two optimization levels and checks six inputs per object against the source expression. Additional fixtures check stripped switch destinations and tail transfers, damaged jump tables, floating-point and packed arithmetic, DWARF declarations and source lines, Thumb, universal slices, PE exports and Apple metadata. [Compiler matrix](tests/matrix.py) · [Vector checks](tests/vector_matrix.py)
- **Performance.** On the Apple M4, a repeated scalar stream decoded at 2.72 million instructions/s. On a 512-function fixture, median indexing took 25.54 ms with a new project and 7.79 ms on reopening it. On an 8,192-function fixture, streaming the first 50 symbols reduced peak RSS from 17.36 to 11.22 MiB. The benchmark report includes inputs, sample counts, measurement conditions and reproduction commands. [Benchmark report](docs/PERFORMANCE.md)
- **Hosted builds and installation.** The workflow builds Linux x86-64, macOS ARM64 and Windows x64 archives. A second job on each platform verifies the checksum, unpacks the archive and runs the executable on a compiled fixture. Windows initially failed to package a license file with a pre-1980 timestamp. A fix is on main. [Packaging fix](https://github.com/speedyfriend433/Veyra/commit/be1e405) · [Build and installation workflow](.github/workflows/check.yml)
- **Hosted status.** All three native build jobs and all three fresh-runner install jobs passed at the tagged commit `267ab87`. The Unix runners also passed the compiler matrix. [Verified Linux, macOS and Windows jobs](https://github.com/speedyfriend433/Veyra/actions/runs/47450782121)
- **Publication.** Public tag `v0.1.0` identifies the verified feature commit. A tag run repeats the platform checks before it publishes the archives and checksums. [Tagged source](https://github.com/speedyfriend433/Veyra/tree/v0.1.0) · [GitHub Releases](https://github.com/speedyfriend433/Veyra/releases)

## What remains and how to verify it

| Area | Remaining work | Next verification |
| --- | --- | --- |
| Distribution | Finish the tagged release workflow and verify the published archives and checksums. The three clean installs passed in the main-branch run. | Download each published archive, verify its checksum and run the documented sample. |
| Instruction semantics | Broaden addressing modes, ARM predication, floating-point/SIMD families and system instruction semantics. | Compare each newly supported form against a known-source or instruction fixture, including width and flag edge cases. |
| Optimized and stripped code | Recover additional jump table encodings, shared tails, discontiguous functions, mixed ARM/Thumb transitions, exception edges and irreducible control flow. | Compare recovered edges and boundaries with matching unstripped builds, then damage or remove evidence to verify unresolved cases remain explicit. |
| Types and metadata | Improve variable, parameter and pointer recovery without debug data. Add PDB types/lines, split DWARF and deeper Objective-C, Swift and dyld shared-cache support. | Compare declarations, field offsets, function addresses and source locations with self-authored fixtures and matching debug companions. |
| Scale and damaged inputs | Some queries still collect all output rows. Opening a warm project still hashes the file. Missing structural tables can prevent loading. Broader real-world performance data is needed. | Extend the corpus with larger and truncated files. Measure wall time, peak RSS, cold/warm cost and worker scaling before and after changes. |
| Runtime extensions | The C ABI for runtime metadata commands is on main after v0.1.0. CLI and shell loading, ABI rejection and output bounds passed locally. Other component classes use the compiled Rust interfaces. | Verify the independent C library against the packaged header and executable on fresh Linux, macOS and Windows hosts. |

[Architecture and component interfaces](docs/ARCHITECTURE.md) · [Dependency attribution](THIRD_PARTY.md)
