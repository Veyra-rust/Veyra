# Development progress

## Delivered milestones

| Milestone | Implemented and exercised |
| --- | --- |
| Environment and loader | Started in an empty workspace. Located a native Rust toolchain, then built with registry dependencies and a checked-in lockfile. Opened a self-authored Mach-O executable through the first CLI |
| Decoding and recovery | Integrated Capstone 5 through a small C ABI. Added recursive and linear decoding, relocation-aware references, discovery, CFGs, dominators, post-dominators and natural loops |
| IR and decompiler | Added width-aware integer, memory and flag operations, SSA and phi nodes, optimization, frame and argument recovery, structured pseudocode and bidirectional source mappings |
| Projects and interface | Implemented versioned SQLite projects, warm layout and analysis loading, incremental writes, a configurable worker pool, cancellation, annotations, interactive navigation and scripts |
| Agent CLI | Renamed the executable to `vra` and added one-shot virtual address ranges. Linear scans bound the byte slice before decoding and expose a JSON continuation address and stop reason |
| Metadata and extensions | Added linked DWARF lines and companion identity checks, language records, Mach-O chained fixups, ARM64e authentication records, PE exports/unwind starts and a component registry |
| Validation and profiling | Built and installed the executable, ran the Rust tests and cross-target compiler matrix, measured isolated stages and cold/warm CLI operation, and configured CI |

## Validation

Local validation used an Apple M4 on arm64 macOS, Apple Clang 21 and Capstone 5.0.9. The normal build uses Cargo with public, checksummed packages. The declared Rust minimum was separately tested with Rust 1.88.0.

- Formatting, Clippy with warnings promoted to errors, debug tests and optimized compilation passed.
- Four Rust unit tests and twenty-three integration/regression tests cover decoder modes, graph properties, SSA joins, arithmetic width, opaque effects, stack slots, conditional and switch rendering, provenance, malformed input, content identity, SQLite migration, concurrent opens, cancellation-related limits, navigation and extension dispatch. Range tests cover shorthand and explicit commands, partial instructions, section and instruction limits, invalid arguments and shell seek defaults.
- The compiler matrix built sixteen objects at O0 and O2 across eight target triples. An independent evaluator compared the emitted leaf IR with six C input/output pairs per object, including unsigned overflow.
- The matrix compared address-range output with known single-block functions across the compiled targets and verified selection of a single instruction in an ARM64 universal slice.
- The matrix also inspected the installed Capstone archive’s compiled cs_version function.
- Additional fixtures exercised Thumb decoding, FAT slice selection, linked ELF source lines, PE exports and analysis without a COFF symbol table.
- On Darwin, linked fixtures validated Objective-C class names, a Swift nominal type descriptor and ARM64e chained-pointer diversity. A matching dSYM supplied original C line and column information.
- Single-worker and four-worker indexing produced identical function and call graph results on the deterministic regression fixture. A piped shell session persisted annotations and reopened them under the same content identity.
- CI is configured for Linux and macOS. Hosted CI execution requires a repository push. Local execution covered macOS.

The compiler matrix exposed an ARM32 function epilogue that returned through a multi-register pop. The decoder and lifter now handle that instruction form. Additional regressions cover PC-relative control classification, preserving unknown loop-counter effects and avoiding false branch destinations from arithmetic immediates. Cold-project profiling led to batched SQLite cache writes. [Performance measurements](docs/PERFORMANCE.md)

## Coverage boundaries and upcoming work

| Area | Current boundary | Next milestone |
| --- | --- | --- |
| Lifting | Scalar integer and common stack/load/store forms have executable IR semantics. SIMD, floating point, system instructions, complex addressing modes and portions of ARM predication produce opaque operations. Authenticated returns retain an explicit guard | Expand semantics with per-instruction differential tests |
| Control flow | Direct branches, simple loops, diamonds and comparison switches are supported. General jump tables, exception edges, mixed-mode ARM interworking and irreducible region structuring remain partial | Add bounded indirect-target recovery with evidence and additional structuring tests |
| Function discovery | Recorded starts and direct calls provide seeds. Tail transfers, shared tails, local text labels and discontiguous functions can cause partial boundaries | Track non-contiguous ranges, call-site evidence and ABI-specific tail calls |
| Types and signatures | Integer widths, address use, stack slots and ABI register candidates are inferred. Source aggregate types, variadic prototypes, precise call signatures and general alias recovery remain open | Integrate DWARF type information and interprocedural constraints |
| Runtime and debug data | Linked uncompressed DWARF lines, companion matching, selected Objective-C records and Swift nominal descriptors are supported. CodeView identity is available. Full PDB types/lines, compressed or split DWARF, metadata graphs and dyld shared caches need separate readers | Expand debug and runtime records while maintaining address provenance |
| Damaged inputs | Checked ranges and parser errors cover malformed input. Readable prefixes can survive section truncation. Missing structural tables can prevent loading. A mapped input must stay stable during a session | Add longer-running corpus testing and explicit snapshot ingestion |
| Performance | The mapped image, function analysis and cached records are bounded by documented policies. Some metadata commands materialize all requested rows. Warm opens pay for content hashing. Source and IR rendering collect output in memory | Profile larger corpora and add streaming row and debug-section queries |
| Platform and extensibility | POSIX CLI and compiled Rust extensions are the delivery targets. Runtime plugin ABI stability, native Windows host packaging and hosted CI verification remain open | Version the public API against external consumers and run the configured CI jobs |

The current release is a functional binary-comprehension tool. Its accuracy claims apply to the implemented semantics and the recorded tests.
