# Architecture

The `veyra` crate owns the image model and analysis algorithms. `vra` parses a command, opens an engine and dispatches a query. The interactive shell uses the same query, address resolution and rendering functions.

| Module | Responsibility |
| --- | --- |
| image, headers, discovery | Map the file, select a slice, normalize addresses, seed functions from recorded metadata |
| metadata, runtime | Inspect format-specific records, resolve selected language descriptors, look up DWARF lines |
| decode | Use one decoder registry for the CLI and library. The default factories adapt Opstone for all six modes and normalize operands, access flags and control transfers. |
| analysis, graph | Follow the reachable instructions, form blocks, classify edges, compute graph properties |
| ir, frame, types | Lift scalar semantics, rename values, track machine effects, infer entry-relative stack offsets and parameter evidence |
| render | Reconstruct supported control structures and retain line provenance |
| engine, components | Register components, schedule function batches, index references and manage cache reuse |
| project | Store versioned image state, annotations and bounded derived records in SQLite |
| cli, shell | Dispatch queries, format rows, manage terminal editing, completion and persistent history |

## Opstone integration

`decode::builtin` adapts Opstone’s typed operands and rendered assembly. ARM64e enables Opstone’s Apple-specific encodings. Both modes pass the image’s instruction byte order to the decoder. The adapter maps PC-relative literal loads to absolute addresses and separates a post-index memory access from its base update. Opstone can flag architecturally suspect encodings. Veyra treats these as decode failures during traversal. [Adapter](../src/decode/opstone.rs) · [Opstone tests](../tests/opstone.rs)

The x86 adapter retains instruction lengths, register widths, flag writes, branch targets and segmented memory operands. The AArch32 adapter carries Thumb IT state across sequential instructions and exposes predicates and register lists to the lifter. The image decoder handles mode switches between ARM and Thumb. The `legacy-capstone` Cargo feature selects the Capstone 5 bridge for x86, x86-64, ARM32 and Thumb at build time. [Mode adapters](../src/decode/native_modes.rs) · [ARM and Thumb fixtures](../tests/arm_matrix.py)

Decoder changes invalidate graph records and their dependent IR, index and cross-reference caches. Each build configuration has its own graph revision. Loader metadata, names and comments keep their existing keys. [Engine](../src/engine.rs) · [Project upgrade test](../tests/pipeline.rs)

## Image lifetime and addresses

The mapping is read-only. The input file must remain unmodified for its lifetime. The `object` crate reads format structures from borrowed slices. Owned layout records hold stable section, symbol and relocation metadata. A sorted executable-section index resolves instruction bytes with a binary search. Short sections expose their available file-backed prefix where the container remains parseable. Unavailable metadata can produce diagnostics or a load error.

Each section retains its original address, analysis address, file offset and two lengths. This keeps zero-filled memory distinct from mapped bytes. Relocatable ELF, Mach-O and COFF sections are placed into disjoint analysis ranges according to alignment. Symbols are translated through their defining sections. The file-offset origin for a universal image is the start of the entire file.

## Recovery and evidence

Seeds include entry points, text symbols, Mach-O function starts, linked DWARF frame descriptions and x64 PE runtime function records where available. Executable exports and direct calls are labeled as candidates. Traversal stays within the section, the next recorded start and an available symbol extent. Calls add references and possible whole-image work items. They also have a local fallthrough. Encountering a relocation in an instruction clears its encoded immediate destination and preserves the link symbol.

The walker queues branch destinations and records leaders before grouping instructions. This splits blocks at backward targets discovered after their first decode. A target inside another instruction, an undecodable byte and a traversal limit produce diagnostics. An indirect branch can retain an unknown target. The graph layer uses compact integer indices, iterative DFS and immediate-dominator intersection in reverse postorder. The reverse graph has a synthetic exit. Natural loops are recovered from edges whose destination dominates their source. Post-dominance is relative to modeled exits.

The graph query also reports irreducible cycle cores and their incoming entry blocks. The analyzer removes edges to dominating ancestors, then finds strongly connected components in the remaining reachable graph. This detects a multi-entry cycle even inside a natural loop. The renderer retains labels and explicit transfers at these blocks. Unknown indirect destinations and unavailable exception edges limit the graph on which this result is computed.

## Lifting, SSA and rendering

Each lifted operation carries an instruction address and a stable per-instruction ID. Bit-vector widths represent scalar machine values. Zero-width state represents flags or memory tokens. Memory reads consume an address and a memory version. Stores produce a new memory version. Subregister reads truncate explicitly. Supported architectural zero-extension writes define the corresponding full register.

The SSA builder assigns static names to definitions and block-entry phi values. Incoming values are identified by predecessor address. A back edge to the function entry also merges an explicit incoming machine state. Unknown instructions consume the tracked state and define fresh opaque outputs. ABI call clobbers use the selected convention. Raw-image conventions are inferred defaults.

The default pass sequence propagates constants and copies, folds fixed-width expressions, simplifies identities and redundant phis, normalizes conditional edges and removes dead scalar definitions. Loads, stores, calls, traps, opaque effects and return observations are retained. Provenance follows folded and substituted values. The eliminated-node table records instructions that lost a standalone IR definition.

Frame recovery computes affine offsets relative to the incoming stack pointer. Conflicting values join to unknown. An observed slot includes its offset, access width and read/write sites. Incoming argument registers carry width and address-use evidence. These are candidates for understanding an ABI, and original source declarations can require debug or user input.

The renderer recognizes two-arm diamonds, simple natural-loop shapes and equality-dispatch chains. Other blocks retain explicit labels. Each line has its instruction addresses and IR IDs. The reverse indexes use one-based output line numbers. An empty line list represents an instruction whose effects have no remaining source line.

## Storage and performance

A persistent project identifies a file by SHA-256 and includes the selected architecture, raw mode and base address in its image identity. Each open verifies the content hash. A warm open can deserialize the layout and reuse completed function, IR and index records. Inspection-only opens without a project skip the hash.

Stage revisions and traversal settings participate in cache keys. Component sets have a separate revision. Renames and comments are applied as presentation data. SQLite transactions cover migrations, annotations and incremental batches. Concurrent readers and writers use SQLite locking and a busy timeout. The cache keeps up to 128 MiB of serialized payload across images, evicting oldest records. Individual derived records larger than 16 MiB bypass persistence. Annotations and settings have independent tables.

Workers share the mapped image and own their decoder instances. The engine sorts results after parallel work. It checks cancellation during traversal and graph processing, bounds the number of instructions, blocks' SSA state, loop memberships and indexed records, and commits completed cache batches. Limits constrain analysis work and payload sizes. Allocator overhead and operating-system file cache are measured separately through process RSS.

## Registering components

Construct `Components::default()`, replace the desired components, give the configuration a distinct revision and pass it to `Engine::with_components`. The following library example registers a metadata query. A custom front end can dispatch that command through `cli::query`.

```rust
use serde_json::{json, Value};
use veyra::{components::Components, image::Image, metadata::MetadataParser, Result};

struct SectionCount;

impl MetadataParser for SectionCount {
    fn inspect(&self, image: &Image) -> Result<Value> {
        Ok(json!({ "sections": image.sections.len() }))
    }
}

let mut components = Components {
    revision: "section-count-v1".into(),
    ..Components::default()
};
components.metadata.insert("section-count".into(), Box::new(SectionCount));
```

| Extension | Registration and contract |
| --- | --- |
| Loader | Replace `components.loader`. Consume the read-only mapping and return a checked `Image` via `Image::from_layout`. Sort symbols by address and name |
| Decoder | Register an architecture name in `components.decoders`. The factory produces a decoder for one worker. Return an instruction at the requested PC or a decode failure |
| Lifter | Replace `components.lifter`. Emit source-tagged nodes, unique local IDs and explicit effects. Use an opaque node for unsupported semantics |
| Calling convention | Set `components.convention` to a selector for architecture and format. Supply argument registers, a result register and volatile registers with `Abi` |
| Transform | Implement `Pass` and insert it in `components.passes`. Preserve definition/use relationships, bit widths, effects and origin IDs |
| Metadata | Register a named `MetadataParser`. Borrow the image during a query |
| Renderer | Replace `components.renderer`. Map output lines back to assembly and IR |
| Storage | Set `components.storage` to a factory returning `ProjectStore`. Implement bounded cache reads, batch writes, settings and annotation operations |

The extension boundary is a compiled Rust API. Source compatibility is tracked by crate version. The default executable ships the built-in command catalog. The integration suite demonstrates dispatching a custom backend and metadata parser.

### Scalar and vector register semantics

Writes to x86 low bytes, high bytes and 16-bit registers merge into their parent value. A 32-bit write in long mode clears the high half. Sign-extending moves and ARM signed loads carry the input width in the expression. Constant subtraction flags can resolve signed, unsigned, overflow and parity conditions at the original operand width.

XMM and AArch64 SIMD registers have 128-bit backing values. Packed addition and subtraction wrap independently in each lane. The supported AArch64 arrangements come from decoder metadata. The legacy SSE scalar operations preserve upper destination lanes, and a legacy packed memory operand with an alignment requirement uses an explicit aligned read. Floating-point arithmetic produces an event with the control and status registers as inputs. The result bits and status update depend on that same event. The IR retains rounding and exception behavior symbolically. If a function defines the vector return register, the return expression exposes integer and vector register candidates. A recorded DWARF signature can identify the source return type.

## Native metadata extensions

A shared library can export `vra_plugin_v1` from the distributed C header. Its descriptor supplies an ABI version, structure size, command name and inspection callback. The host checks the descriptor before registering the command. Command names use 1–64 ASCII lowercase letters, digits, underscores or hyphens, beginning with a letter. Built-in and previously registered commands are reserved. [C ABI header](../include/veyra_plugin.h) · [Example implementation](../tests/fixtures/metadata_plugin.c)

The callback receives the selected image slice and its file offset, architecture, format, width, byte order and optional entry address. It sends one UTF-8 JSON value, in one or more chunks, to a synchronous host callback. Output is limited to 16 MiB per query. All spans and callback context expire when the inspector returns. A nonzero callback or inspector status signals an error. The descriptor must have static lifetime, and inspection must tolerate concurrent calls. Extensions run as native code in the host process. Load only libraries you trust.

V1 supports metadata queries. The Rust component interfaces also support replacing loaders, decoders and analysis stages at compile time. A future compatible V1 descriptor can append fields while retaining its prefix. A breaking change requires a new entry point.

## AArch32 instruction state and conditional effects

The loader records section-scoped ELF mapping intervals, function instruction-set evidence and the low bit of an ELF entry point. The decoder selects A32 or T32 for each instruction. A linear scan stops at a recorded data interval. A recursive scan propagates the instruction set along control-flow edges and diagnoses a transfer that contradicts the mapping. A Thumb `bx pc` veneer can transfer to a word-aligned ARM continuation. Direct `blx` calls carry the destination mode into whole-image indexing and its cache keys. An indirect register target remains unresolved. Big-endian ELF images with BE8 use little-endian instruction encoding. [Arm ELF mapping symbols](https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst#mapping-symbols)

Supported conditional assignments use `when(predicate, executed, skipped)`. Only the selected arm is evaluated, including for loads and stores. A flag-setting instruction with multiple outputs samples its predicate before changing flags. A conditional call or opaque operation consumes a machine-state snapshot and preserves that state on the skipped path. Disassembly retains the original condition and instruction-set mode. At an interior Thumb range start the decoder checks for a preceding IT instruction on an instruction boundary and replays its active slots. If it cannot establish a boundary within its synchronization budget, it stops the scan. [Thumb conditional execution](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/condition-codes-3-conditional-execution-in-thumb-2)

## Native PDB companions

The CodeView reader verifies the PE's RSDS GUID and age, translates image addresses through the PDB section and OMAP information, and reads private procedure symbols and C13 line contributions. The PDB's embedded path is informational. Input mapping follows the same `--snapshot` option as the binary. Contiguous MSF views borrow the mapping through a shared owner. Fragmented views use checked ranges and a bounded copy.

CodeView TPI/IPI records are length checked and indexed by type ID. Supported declarations include classes, structures, unions, enum values, base and member offsets, pointers, modifiers, arrays, bitfields and procedure argument lists. An unrecognized field prevents locating later fields in that list, so the catalog emits an unresolved-fields record. Forward declarations remain identifiable. Expansion and iteration have explicit limits, and cyclic field-list continuations return an error. Inlined source stacks, legacy C11 line tables, type-server merging and complete C++ declarations remain open. [CodeView format](https://github.com/microsoft/microsoft-pdb/blob/master/include/cvinfo.h)

## Split DWARF companions

The ELF reader recognizes individual and packaged split debug contributions by section name. It indexes skeleton offsets by DWO ID, looks up package contributions through the CU index and checks the unit's own ID before reading its declarations. It uses the linked address table and the skeleton's relocated attributes to resolve the split unit's address ranges. Each contribution has a separate type index so two units can reuse a DIE offset. The section expansion budget covers the skeleton and companion together.

The compiler fixtures exercise DWARF 4's GNU split format and DWARF 5 with two independently compiled source files. Separate type-unit definitions and cross-unit type-signature lookup remain open. [Split-unit validation](../tests/split_matrix.py)

## Stack parameter evidence

Frame recovery first computes entry-relative offsets using SSA. Signature inference considers reads in the argument area for the selected built-in ABI. On x86 it skips the saved return address. Microsoft x64 also reserves four register home slots. On ARM the entry stack pointer can point directly at the first stack argument. The analysis merges modeled writes into disjoint byte ranges and excludes all overlapping reads, including partial overwrites. It records the remaining offsets, widths and instruction addresses as heuristic evidence. The normal lifting path uses the frame it has already computed. [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [Arm AAPCS32](https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst) · [Arm AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)

## AArch64 memory transfers

Decoded memory operands retain the scale and the register extension as separate fields. The lifter extends the index to address width before scaling it. It distinguishes the effective address of the access from the new base in pre- and post-index forms. For a pair load it captures the address before writing the destinations. Each element has its own access width, and a load into the zero register emits an observable read. Supported operations include ordinary integer and FP/SIMD single and paired transfers, literal loads, sign-extending loads and non-temporal pairs. The IR describes successful memory accesses. Atomicity, tag checks, fault delivery and cache hints remain outside this memory model. [Arm A64 instruction reference](https://support.arm.com/documentation/ddi0602/2024-03/SIMD-FP-Instructions/LDP--SIMD-FP---Load-Pair-of-SIMD-FP-registers-)

## AArch64 switch recovery

For a guarded indirect branch, the analysis follows a bounded sequence of register copies, address materialization, table loads and address arithmetic. It checks which bits the comparison constrains. A comparison against a W register can bound an extended 32-bit index. An X-register index needs evidence about its upper bits. Scaled byte and halfword offsets, signed word offsets and linked absolute pointers share the same read-only range, relocation, target and budget checks as the x86 reader. Every inferred dispatch retains an unresolved edge.

The CFG's `jump_table.encoding` records the entry size in bytes, signedness, multiplier and relative base when present. Repeated destinations preserve the original case order. A known entry that bypasses the guard prevents structured switch rendering. [Compiler fixtures and damaged-table checks](../tests/a64_tables.py)

## Partial ELF recovery

When the normal loader rejects a linked ELF image and the section table is independently unreadable, the recovery path validates the class, version, machine, file type, program header table and load segments. It checks each load segment's address range, alignment, memory size and declared file range. The available file extent bounds instruction reads. The original mapping remains the basis for the project identity, raw header values and segment queries. Relocatable objects require their section layout. [ELF program headers](https://gabi.xinuos.com/elf/07-pheader.html)

AArch64 data endianness governs table values and scalars read from the file. The instruction decoder uses little-endian fetch. AArch32 uses its recorded instruction byte order, including the ELF BE8 flag. [Armv8-A memory model](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/Armv8-A%20memory%20model%20guide.pdf)
