# Veyra

Veyra is a Rust library and a terminal application named `vra` for static binary comprehension. Open a native executable, find a function, inspect its control flow and render source-mapped C-like pseudocode. The loader, graph analysis, SSA construction, optimization and renderer run in the process. Veyra decodes ARM64 and ARM64e with Opstone, a Rust library. The default build also supports x86, x86-64, ARM32 and Thumb through Capstone 5. [Opstone source](https://github.com/speedyfriend433/Opstone)

## Install

For a source installation on Unix, use Rust 1.88 or newer, Cargo, a C compiler, pkg-config, Capstone 5 development headers and SQLite 3 development headers. The default build needs the x86 and ARM backends in Capstone. Cargo fetches Opstone at the revision pinned in the manifest. Check the library selected by pkg-config before building.

```sh
pkg-config --modversion capstone sqlite3
cargo install --locked --path .
vra --version
```

Cargo installs the executable into its configured binary directory, normally `~/.cargo/bin`. For a local build, run `cargo build --release --locked` and use `./target/release/vra`. On macOS, Homebrew supplies the native packages. On Linux, distributions with Capstone 4 or 6 can build the pinned 5.0.9 release using the commands in CI. [Pinned dependency build](.github/workflows/check.yml)

For an ARM64 and ARM64e analysis build, use `cargo install --locked --no-default-features --path .`. This build uses Opstone as its sole decoder and requires only SQLite as a native dependency. The host CPU can be any architecture supported by Rust. Format inspection works across architectures in both builds.

Release archives contain the native executable, documentation, license notices and a separate SHA-256 checksum. Extract the archive for your operating system and architecture, place `vra` or `vra.exe` on PATH, and run `vra --version`. [GitHub releases](https://github.com/speedyfriend433/Veyra/releases)

For a Windows x64 source build, use the MSVC Rust toolchain and Visual Studio C++ Build Tools. Set `VEYRA_CAPSTONE_ROOT` to a Capstone 5 static installation containing `include/capstone/capstone.h` and `lib/capstone.lib`, then run `cargo install --locked --path .`. For the Opstone-only build, use the same `--no-default-features` install command as on Unix. The Windows build bundles SQLite. CI builds Capstone from its pinned, checksum-verified source on all three hosts.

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
