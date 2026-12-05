# Veyra

Veyra is a Rust library and a terminal application named `vra` for static binary comprehension. Open a native executable, find a function, inspect its control flow and render source-mapped C-like pseudocode. The loader, graph analysis, SSA construction, optimization and renderer run in the process. Veyra uses Opstone for ARM64, ARM64e, x86, x86-64, ARM32 and Thumb in its default build. [Opstone implementation and verified coverage](https://github.com/Veyra-rust/Opstone)

## Install

For a source installation on Unix, use Rust 1.88 or newer, Cargo, a C compiler and SQLite 3 development headers. Cargo fetches the Opstone revision pinned in the manifest.

```sh
cargo install --locked --path .
```

On Windows, use the MSVC Rust toolchain and Visual Studio C++ Build Tools. The Windows build bundles SQLite. The same Cargo command installs the default six-mode executable.

An opt-in `legacy-capstone` feature selects the older Capstone 5 bridge for x86, x86-64, ARM32 and Thumb. To use that feature on Unix, install Capstone 5 with pkg-config. On Windows, point `VEYRA_CAPSTONE_ROOT` at the static Capstone installation. Use `cargo install --locked --path . --features legacy-capstone` to build that configuration.

## First session

```sh
mkdir -p build
cc -O1 -g tests/fixtures/sample.c -o build/sample
vra info build/sample
vra functions build/sample --filter add_three
vra disasm build/sample --function add_three
vra decompile build/sample --function add_three
vra cfg build/sample --function accumulate --json
vra open build/sample --project build/sample.vra.sqlite
```

On an Apple ARM64 build, `add_three` decodes as `add w0, w0, #3` followed by `ret`. The decompiler preserves the 32-bit addition and the architectural zero extension into X0. To trace a rendered line back to its instructions and SSA definitions, use `decompile --json`.

For an agent or script that already has virtual addresses, pass the file and range directly. This example uses the addresses of `add_three` in the local ARM64 sample build. Use the addresses reported for your own image.

```sh
vra --start-address 0x100000460 --stop-address 0x100000468 build/sample --json
```

The start is inclusive and the stop is exclusive. JSON includes the instruction rows, the first unconsumed address and the reason decoding stopped. [Range syntax and a reproducible raw fixture](docs/CLI.md#disassemble-an-address-range)

## Capabilities

| Area | Implemented |
| --- | --- |
| Images | ELF, PE, COFF, thin and universal Mach-O, explicit raw images, checked file and address ranges |
| Architectures | ARM64, ARM64e, ARM32, Thumb, x86 and x86-64 decoding |
| Metadata | Headers, mappings, symbols, imports, exports, libraries, relocations, DWARF lines, ELF split DWARF and matching native PDB types and source lines, Mach-O commands, chained fixups, pointer authentication fields, selected Swift and Objective-C records |
| Analysis | Recursive and linear decoding, function seeds and direct-call discovery, basic blocks, call and branch references, CFGs, immediate dominators, post-dominators and natural loops |
| IR and pseudocode | Width-aware scalar operations, register and memory SSA, joins, constant and copy propagation, dead-code elimination, inferred stack slots and ABI parameters, structured conditionals, simple loops and guarded x86/AArch64 switches |
| Projects | Transactional SQLite storage, SHA-256 identity, versioned caches, annotations and saved navigation |
| Interface | One-shot queries, JSON, interactive completion, command highlighting, history, filtering, scripts on stdin and parallel function indexing |

The decompiler covers common scalar operations and selected x86 and AArch64 floating-point and packed arithmetic. An unsupported operation appears as `opaque` with its assembly text and fresh machine state. Complex control flow can retain labels and transfers. For exact coverage, test results and open work, see the progress document. [Development progress](PROGRESS.md)

## Developer commands

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tests/matrix.py --vra target/release/vra --require-linked
cargo bench --locked --bench stages
python3 benches/commands.py --vra target/release/vra
```

The Linux matrix also exercises multi-unit packages with `llvm-dwp`. The compiler matrix requires Clang with ARM, AArch64 and x86 targets. Full linked checks use `ld.lld` and `lld-link` on PATH. Darwin runs extra native metadata checks. The tests generate their own inputs in temporary directories.

[CLI reference and sessions](docs/CLI.md) · [Architecture and extensions](docs/ARCHITECTURE.md) · [Benchmark results](docs/PERFORMANCE.md) · [MIT license](LICENSE) · [Third-party attribution](THIRD_PARTY.md)
