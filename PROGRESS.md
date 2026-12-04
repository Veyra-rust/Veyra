# Veyra project status

**5 December 2026 · v0.1.0 · roadmap implementation in progress**

Veyra is installable from source. Its `vra` command can open a native binary, find a function, show its assembly and control flow, and trace a line of C-like pseudocode back to the instructions that produced it. This works end to end for the supported scalar instructions. The first hosted release baseline passed on Ubuntu 24.04 and macOS 15. Work now focuses on control-flow recovery, lifting, debug information and distribution. [Verified CI baseline](https://github.com/speedyfriend433/Veyra/actions/runs/47447144127) · [Releases](https://github.com/speedyfriend433/Veyra/releases)

## What works today

| Area | Implemented capability |
| --- | --- |
| Loading and inspection | Opens ELF, PE/COFF, thin and universal Mach-O, and raw images. Reports sections, address mappings, symbols, imports, exports, relocations and strings. Mach-O inspection includes load commands, selected chained fixups and ARM64e authentication records. |
| Disassembly and navigation | Decodes x86, x86-64, ARM32, Thumb, ARM64 and ARM64e through Capstone 5. Supports recursive traversal, linear scans and bounded virtual address ranges. Agents can use JSON `next_address` and `stop_reason` to page through a range. |
| Program analysis | Uses entry points, symbols, unwind records and direct calls to discover functions. Builds basic blocks, control-flow and call graphs, cross-references, dominators, post-dominators and natural loops. Reports evidence for candidate functions and leaves unresolved branch targets visible. |
| IR and pseudocode | Lifts supported scalar operations into typed SSA with phi nodes, propagates constants and copies, folds expressions and removes dead definitions. Recovers common stack slots, simple loops, two-arm conditionals and switches formed from comparison chains. Pseudocode lines, IR nodes and instructions have traceable mappings. |
| Shell and projects | Provides one-shot commands, text and JSON output, scripting on stdin, completion, history, seek, rename and comment. Versioned SQLite projects reopen cached analysis by content hash and preserve user annotations. |
| Performance and extensions | Uses read-only memory mapping, on-demand decoding, configurable function-level workers, cancellation and bounded persistent caches. Rust callers can register loaders, decoders, lifters, passes, calling conventions, metadata readers, renderers and storage backends. |

The repository includes installation instructions, CLI examples, architecture documentation, tests, benchmark drivers and third-party license notices. [Installation](README.md#install) · [CLI](docs/CLI.md) · [Architecture](docs/ARCHITECTURE.md) · [Attribution](THIRD_PARTY.md)

## Verification at this revision

| Check | Result |
| --- | --- |
| Local build on Apple M4 macOS | Formatting, Clippy with warnings treated as errors, all 31 Rust tests (4 unit and 27 integration/regression), and the optimized build passed. The ARM64 sample decompiled `add_three` to a 32-bit addition with an inferred return register. |
| Compiler fixtures | The local matrix passed with both linkers required. It built 16 objects across 8 target triples at `-O0` and `-O2`. Its 96 value comparisons checked six inputs to the same unsigned `add_three` function in each object. Additional checks covered Thumb, universal slice selection, linked ELF source lines, PE exports, Apple runtime metadata and authenticated fixups. [Matrix](tests/matrix.py) |
| Projects and deterministic output | Regression tests exercised migration, concurrent project opens, annotation persistence, malformed inputs and range boundaries. One-worker and four-worker indexing produced identical results on the worker-count regression fixture. [Regression suite](tests/pipeline.rs) |
| Hosted CI | Both runners passed formatting, Clippy, the Rust tests, release compilation, the compiler matrix and benchmark compilation on `5bb42b9`, including the stripped switch, snapshot and streaming tests. [Hosted jobs](https://github.com/speedyfriend433/Veyra/actions/runs/47448513444) |
| Recorded performance | On the Apple M4, the synthetic scalar stream measured 2.72 million decoded instructions/s. On the 512-function CLI fixture, median project indexing took 25.54 ms cold and 7.79 ms warm. The benchmark suite also records worker scaling, peak RSS and symbol-listing comparisons. These figures describe those fixtures and that host. [Measurements and reproduction](docs/PERFORMANCE.md) |

Earlier validation also exercised the Rust 1.88 minimum, matched a dSYM to source locations and inspected the installed Capstone archive. The compiler fixtures led to a fix for ARM32 multi-register returns. Cold-project profiling led to batched SQLite writes.

## What remains incomplete

- **Instruction semantics.** The decoder recognizes more instructions than the lifter can translate. The lifter handles x86 partial-register writes, sign extension, comparison flags, selected SSE/AArch64 scalar FP arithmetic and packed integer arithmetic. The compiler matrix checks source-derived results for two FP functions and one four-lane integer function on both architectures. Additional SIMD and floating-point families, system instructions, complex addressing and portions of ARM predication can appear in pseudocode as `opaque` with their assembly preserved.
- **Function boundaries and control flow.** Stripped code with tail calls, shared tails or discontiguous functions can yield partial boundaries. Guarded x86 absolute and x86-64 position-independent jump tables in linked read-only data produce candidate edges. Direct jumps to independently known function entries are marked as tail-call candidates. Other indirect jumps, exception edges, mixed ARM/Thumb transitions and irreducible control flow need further recovery.
- **Types and debug information.** Stack slots and argument registers carry width and pointer-use evidence. Linked DWARF now supplies aggregate layouts, enum values, pointer/qualifier chains, array attributes and variadic function declarations through `types` and `signature`. Source lines also work with compressed DWARF. Recovering full source types without debug information remains open. Full PDB types and lines, split DWARF, deeper Objective-C/Swift metadata and dyld shared caches remain open.
- **Robustness and scale.** The CLI can capture an immutable input copy with `--snapshot`. Built-in symbol, section and string listings stream in the CLI and shell. Some truncated sections retain a readable prefix. Missing structural tables can prevent loading, and a mapped file must remain stable during analysis. Benchmarks now include an 8,192-function binary, Capstone, and a truncated header. A broader corpus is still needed. Some queries collect all result rows in memory, and warm project opens still hash the input.
- **Distribution and extensions.** Source installation uses native Capstone and SQLite dependencies. The packaging workflow builds native archives for Linux x86-64, macOS ARM64 and Windows x64. A separate job installs each archive on a fresh runner. The Windows build passed its Rust tests and external-component check. Its initial ZIP packaging failed on a license file timestamp, prompting a packaging fix. A published release and a stable runtime plugin ABI are pending. The current extension interface is compiled Rust.

## Roadmap

The stripped x86-64 compiler fixture checks the destination of each of six switch cases and the default, using symbol addresses from a matching unstripped build. It exercises absolute and relative tables and corrupts a table entry to check that ambiguity stays visible.

| Order | Work | How to verify it |
| --- | --- | --- |
| 1 | Resolve the hosted Clippy failure and establish a release baseline. | Both Ubuntu and macOS complete the configured tests, release build, compiler matrix and benchmark compilation on the same commit. |
| 2 | Broaden analysis on optimized and stripped code. Start with jump tables and tail calls. | Compile fixtures with known switch destinations and tail transfers, strip their symbols, and compare recovered edges with the expected set. Ambiguous cases must retain an unknown edge. |
| 3 | Expand lifting and type recovery. Prioritize common scalar addressing and flag behavior, then selected floating-point/SIMD forms and DWARF types. | Compare new instruction semantics against known outputs and inferred signatures against fixtures with source declarations. |
| 4 | Measure larger and damaged inputs before changing cache and output behavior. | Record latency, peak RSS, cold/warm costs and worker scaling on a documented corpus. Add malformed-input regressions and remeasure queries that materialize large result sets. |
| 5 | Package a first release and exercise the extension API outside the repository. | Install release artifacts on clean supported hosts, run the documented sample session and build an external component against the published interface. |
