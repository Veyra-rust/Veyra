# Veyra

Veyra is a Rust library and a terminal application named `rea` for static binary comprehension. Open a native executable, find a function, inspect its control flow and render source-mapped C-like pseudocode. The loader, graph analysis, SSA construction, optimization and renderer run in the process. A small C adapter translates Capstone 5 instruction details.

## Install

Use a Unix host with Rust 1.88 or newer, Cargo, a C compiler, pkg-config, Capstone 5 development headers and SQLite 3 development headers. The Capstone build needs its x86, ARM and ARM64 backends. Check the library selected by pkg-config before building.

```sh
pkg-config --modversion capstone sqlite3
cargo install --locked --path .
rea --version
```

Cargo installs the executable into its configured binary directory, normally `~/.cargo/bin`. For a local build, run `cargo build --release --locked` and use `./target/release/rea`. On macOS, Homebrew supplies the native packages. On Linux, distributions with Capstone 4 or 6 can build the pinned 5.0.9 release using the commands in CI. [Pinned dependency build](.github/workflows/check.yml)

## First session

```sh
mkdir -p build
cc -O1 -g tests/fixtures/sample.c -o build/sample
rea info build/sample
rea functions build/sample --filter add_three
rea disasm build/sample --function add_three
rea decompile build/sample --function add_three
rea cfg build/sample --function accumulate --json
rea open build/sample --project build/sample.rea.sqlite
```

On an Apple ARM64 build, `add_three` decodes as `add w0, w0, #3` followed by `ret`. The decompiler preserves the 32-bit addition and the architectural zero extension into X0. To trace a rendered line back to its instructions and SSA definitions, use `decompile --json`.

## Capabilities

| Area | Implemented |
| --- | --- |
| Images | ELF, PE, COFF, thin and universal Mach-O, explicit raw images, checked file and address ranges |
| Architectures | ARM64, ARM64e, ARM32, Thumb, x86 and x86-64 decoding |
| Metadata | Headers, mappings, symbols, imports, exports, libraries, relocations, DWARF lines, Mach-O commands, chained fixups, pointer authentication fields, selected Swift and Objective-C records |
| Analysis | Recursive and linear decoding, function seeds and direct-call discovery, basic blocks, call and branch references, CFGs, immediate dominators, post-dominators and natural loops |
| IR and pseudocode | Width-aware scalar operations, register and memory SSA, joins, constant and copy propagation, dead-code elimination, inferred stack slots and ABI parameters, structured conditionals, simple loops and comparison switches |
| Projects | Transactional SQLite storage, SHA-256 identity, versioned caches, annotations and saved navigation |
| Interface | One-shot queries, JSON, interactive completion, command highlighting, history, filtering, scripts on stdin and parallel function indexing |

The decompiler covers a scalar instruction subset. An unsupported operation appears as `opaque` with its assembly text and fresh machine state. Complex control flow can retain labels and transfers. For exact coverage, test results and open work, see the progress document. [Development progress](PROGRESS.md)

## Developer commands

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tests/matrix.py --rea target/release/rea --require-linked
cargo bench --locked --bench stages
python3 benches/commands.py --rea target/release/rea
```

The compiler matrix requires Clang with ARM, AArch64 and x86 targets. Full linked checks use `ld.lld` and `lld-link` on PATH. Darwin runs extra native metadata checks. The tests generate their own inputs in temporary directories.

[CLI reference and sessions](docs/CLI.md) · [Architecture and extensions](docs/ARCHITECTURE.md) · [Benchmark results](docs/PERFORMANCE.md) · [MIT license](LICENSE) · [Third-party attribution](THIRD_PARTY.md)
