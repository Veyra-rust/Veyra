# Performance measurements

Measured on an Apple M4 running arm64 macOS 27.3 with Apple Clang 21, Capstone 5.0.9 and an optimized Rust build with thin LTO. The fixtures and benchmark drivers are included in the repository. [Raw samples and environment](../benches/results/apple-m4.json)

## In-process stages

The stage harness maps a 460,000-byte raw image containing 10,000 synthetic x86-64 leaf functions. Each leaf contains fifteen integer additions and a return. Each stage warms up once and reports the median of eleven timed samples. Decoding includes conversion into owned, normalized Rust instructions. The pseudocode measurement includes decoding, graph recovery, lifting, optimization and rendering.

| Operation | Work per sample | Median per operation |
| --- | ---: | ---: |
| Raw image mapping and opening | 1 | 12.29 µs |
| Normalized instruction decoding | 160,000 | 368.2 ns |
| Single-worker function CFG analysis | 1,000 | 18.02 µs |
| End-to-end leaf decompilation | 100 | 57.48 µs |

The decoder processed 2.72 million instructions/s on this repeated scalar stream. Branch-heavy code, memory operands and unsupported instructions have different costs.

## Full command execution

The command fixture contains 512 generated C functions plus a native entry point and occupies 33,240 bytes. Each command ran in a fresh process with output directed to the null device. Latency is the median of 9 trials. Peak RSS is the largest child-process resident-set peak across those trials. It includes runtime and library memory.

| Operation | Median wall time | Peak RSS |
| --- | ---: | ---: |
| `info` | 5.64 ms | 5.06 MiB |
| `sections` | 5.64 ms | 5.06 MiB |
| `symbols` | 6.39 ms | 5.52 MiB |
| `functions_1_workers` | 10.86 ms | 7.12 MiB |
| `functions_2_workers` | 9.29 ms | 7.09 MiB |
| `functions_4_workers` | 9.06 ms | 7.27 MiB |
| `decompile_leaf` | 5.55 ms | 6.16 MiB |
| `project_cold` | 25.54 ms | 9.77 MiB |
| `project_warm` | 7.79 ms | 6.16 MiB |
| `nm_symbols` | 11.51 ms | 3.59 MiB |
| `rabin2_symbols` | 34.06 ms | 14.62 MiB |
| `rz-bin_symbols` | 29.61 ms | 12.83 MiB |

The worker rows time complete function indexing and text formatting. A cold project starts with a new database and includes hashing, schema initialization, analysis and persistence. A warm project reopens that database in a fresh process. The operating system manages filesystem page caching throughout the run.

Symbol rows compare full-process symbol listing on the same native binary with the installed nm, rabin2 and rz-bin tools. Each tool uses its own formatting and symbol-selection rules. These measurements characterize this host, fixture and operation.

## Reproduce

```sh
cargo build --release --locked
cargo bench --bench stages --locked
python3 benches/commands.py --vra target/release/vra --samples 9 --functions 512
```

The command harness uses Python 3, Clang and POSIX wait4. It includes external symbol tools when available.

## Larger inputs and bounded listings

A second M4 run used a generated binary with 8,192 functions (417,256 bytes) and the installed Capstone 5.0.9 Mach-O library (7,099,920 bytes). Each measurement ran three fresh processes. The traversal budget was 128 instructions per function. The first run measured the implementation that collected all symbol rows. The second streamed matching rows to the writer. Both runs used identical input hashes. The data includes peak process RSS, cold and warm SQLite indexing, one/two/four-worker indexing, string listings and rejection of a 12-byte truncated header. [Input hashes, environment and individual timings](../benches/results/large-inputs-m4.json)

| First 50 symbols as JSON | Median before | Median after | Peak RSS before | Peak RSS after |
| --- | ---: | ---: | ---: | ---: |
| Generated binary | 14.57 ms | 9.87 ms | 17.36 MiB | 11.22 MiB |
| Capstone library | 8.41 ms | 7.29 ms | 10.36 MiB | 7.20 MiB |

```sh
python3 benches/commands.py --functions 8192 --samples 3 --max-instructions 128
python3 benches/commands.py --binary /path/to/libcapstone.5.dylib --function cs_version --samples 3 --max-instructions 128
```

## Reopening a content-identified project

These Apple M4 measurements compare full-process `vra info FILE --project DB` on commit `7112f67` with the CPU-dispatched SHA-256 implementation. Each input used one database populated with the earlier binary. Both executables reported a layout cache hit and used the SHA-256 ID independently calculated by Python. The two builds alternated order over nine trials each. File data was warm in the OS page cache. [Input and executable hashes, raw timings and peak RSS](../benches/results/project-reopen-m4.json)

| Input | Size | Previous median | New median | Previous / new peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Generated raw image | 64 MiB | 132.91 ms | 34.75 ms | 70.73 / 70.72 MiB |
| LLVM libclang | 36.98 MiB | 100.91 ms | 43.58 ms | 85.28 / 85.30 MiB |
| SQLite library | 1.22 MiB | 10.03 ms | 7.93 ms | 9.61 / 9.64 MiB |

```sh
python3 benches/project_open.py --before /path/to/earlier/vra --after target/release/vra \
    --binary /path/to/libclang.dylib --binary /path/to/libsqlite3.dylib
```

A project open still verifies every input byte. The hasher uses CPU SHA instructions when supported and checks for cancellation between 4 MiB chunks. Timing includes process startup, hash computation, SQLite work, layout decoding and formatting. [SHA-2 implementation and backends](https://docs.rs/sha2/0.11.3/sha2/)

## Whole-library indexing

The command benchmark also ran against SQLite 3.54.1 and Zstandard 1.6.0 on the M4. Each fresh process used an instruction limit of 128 per function. The table shows median elapsed times over three samples. The warm project had already been indexed in a separate process. This run used commit `e7cdc2a`, before the change to content hashing. [Input identities, timing samples and peak memory](../benches/results/library-index-m4.json)

| Input | One worker | Four workers | Cold project | Warm project |
| --- | ---: | ---: | ---: | ---: |
| SQLite | 241.7 ms | 104.8 ms | 411.9 ms | 26.7 ms |
| Zstandard | 87.0 ms | 54.1 ms | 135.9 ms | 13.5 ms |

```sh
python3 benches/commands.py --samples 3 --max-instructions 128 --binary /path/to/libsqlite3.dylib --function sqlite3_libversion_number
python3 benches/commands.py --samples 3 --max-instructions 128 --binary /path/to/libzstd.dylib --function ZSTD_versionNumber
```
