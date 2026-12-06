#!/usr/bin/env python3
"""Compile self-authored fixtures and compare their machine analysis with known C behavior."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import a64_memory
import a64_tables
import call_matrix
import field_matrix
import return_matrix
import hfa_matrix
import byval_matrix
import callback_matrix
import member_callback_matrix
import message_matrix
import import_stub_matrix
import variadic_matrix
import stack_hfa_matrix
import indirect_result_matrix
import fp_call_matrix
import macho_matrix
import arm_matrix
import partial_elf
import pdb_matrix
import split_matrix
import vector_matrix

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/fixtures/portable.c"
TARGETS = [
    ("x86_64-unknown-linux-gnu", "x86-64", "Elf"),
    ("i386-unknown-linux-gnu", "x86", "Elf"),
    ("aarch64-unknown-linux-gnu", "arm64", "Elf"),
    ("armv7-unknown-linux-gnueabihf", "arm32", "Elf"),
    ("x86_64-pc-windows-msvc", "x86-64", "Coff"),
    ("x86_64-apple-darwin", "x86-64", "MachO"),
    ("arm64-apple-darwin", "arm64", "MachO"),
    ("arm64e-apple-ios14", "arm64e", "MachO"),
]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def inspect(vra, command, path, *flags):
    return json.loads(run(vra, command, path, "--json", *flags))


def eval_expr(expr, state, memory):
    op, args, bits = expr["op"], expr["args"], expr["bits"]
    if op == "value":
        return state[args]
    if op == "constant":
        return args
    assert op == "apply", expr
    name, inputs = args
    if name == "load":
        return memory[eval_expr(inputs[1], state, memory)]
    if name == "store":
        address = eval_expr(inputs[1], state, memory)
        memory[address] = eval_expr(inputs[2], state, memory)
        return 0
    if name.startswith("flags_"):
        return 0  # These leaf fixtures never consume flags.
    values = [eval_expr(x, state, memory) for x in inputs]
    if name in ("trunc", "zext"):
        result = values[0]
    elif name == "add":
        result = sum(values)
    elif name == "and":
        result = values[0] & values[1]
    elif name == "or":
        result = values[0] | values[1]
    elif name == "sub":
        result = values[0] - values[1]
    else:
        raise AssertionError(expr)
    return result & ((1 << bits) - 1)


def verify_leaf(vra, path, arch, fmt, opt):
    flags = ("--function", "add_three")
    asm = inspect(vra, "disasm", path, *flags)["instructions"]
    assert asm and asm[-1]["flow"] == "return", (path, asm)
    start, end = asm[0]["address"], asm[-1]["address"] + asm[-1]["size"]
    scan = inspect(vra, "disasm", path, "--start-address", hex(start), "--stop-address", hex(end))
    assert scan["instructions"] == asm and scan["stop_reason"] == "stop_address", (path, scan)
    cfg = inspect(vra, "cfg", path, *flags)
    assert len(cfg["blocks"]) == 1 and not cfg["diagnostics"], (path, cfg)
    ir = inspect(vra, "ir", path, *flags)
    pseudo = inspect(vra, "decompile", path, *flags)
    assert pseudo["assembly_to_lines"] and ir["blocks"]
    nodes = ir["blocks"][0]["nodes"]
    for x in [0, 1, 7, 0x80000000, 0xfffffffe, 0xffffffff]:
        state = dict(rax_in=0x12345678, x0_in=x, r0_in=x, rdi_in=x, rcx_in=x, esp_in=0x8000,
                     rsp_in=0x8000, sp_in=0x8000, rbp_in=0, ebp_in=0,
                     memory_in=0, flags_in=0, r11_in=0, lr_in=0, x29_in=0, x30_in=0)
        memory = {0x8004: x}
        result = None
        for n in nodes:
            assert n["kind"] != "opaque", (arch, fmt, opt, n)
            value = eval_expr(n["expr"], state, memory)
            if n["dest"]:
                state[n["dest"]] = value
            if n["kind"] == "return":
                result = value
        assert result == (x + 3) & 0xffffffff, (arch, fmt, opt, x, result)


class StackTrace(dict):
    def __init__(self):
        super().__init__()
        self.events = []

    def __setitem__(self, address, value):
        self.events.append(("store", address, value))
        super().__setitem__(address, value)

    def __getitem__(self, address):
        value = super().__getitem__(address)
        self.events.append(("load", address, value))
        return value


def verify_arm_stack(vra, obj, function, saved_reg):
    flags = ("--function", function)
    asm = inspect(vra, "disasm", obj, *flags)["instructions"]
    push, pop = asm[0], asm[-1]
    assert [push["flow"], pop["flow"]] == ["next", "return"]
    assert [op["name"] for op in push["operands"]] == [saved_reg, "lr"]
    assert [op["name"] for op in pop["operands"]] == [saved_reg, "pc"]
    assert not push["modified"] and not pop["modified"]
    cfg = inspect(vra, "cfg", obj, *flags)
    block, = cfg["blocks"]
    assert block["end"] == pop["address"] + pop["size"] and block["edges"] == [], block
    ir_block, = inspect(vra, "ir", obj, *flags, "--unoptimized")["blocks"]
    for sp, saved, lr, x in [(0x8000, 0x13572468, 0x80000101, 9),
                             (0x9000, 0xfedcba98, 0x40002000, 0xffffffff)]:
        registers = {"sp_in": sp, saved_reg + "_in": saved, "lr_in": lr,
                     "r0_in": x, "memory_in": 0, "flags_in": 0}
        memory = StackTrace()
        effects = {}
        for node in ir_block["nodes"]:
            assert node["kind"] != "opaque", node
            source, = node["sources"]
            start = len(memory.events)
            value = eval_expr(node["expr"], registers, memory)
            events = effects.setdefault(source, [])
            events.extend(memory.events[start:])
            if dest := node["dest"]:
                registers[dest] = value
                if not dest.startswith("memory_"):
                    events.append(("assign", dest.rsplit("_i", 1)[0], value))
            elif node["kind"] == "return":
                events.append(("return", value))
        assert effects[push["address"]] == [
            ("store", sp - 8, saved), ("store", sp - 4, lr), ("assign", "sp", sp - 8)]
        assert effects[pop["address"]] == [
            ("load", sp - 8, saved), ("assign", saved_reg, saved),
            ("load", sp - 4, lr), ("assign", "return_target", lr),
            ("assign", "sp", sp), ("return", (x + 3) & 0xffffffff)]


def verify_stack_encodings(vra, cc, root):
    # A C compiler may omit the frame in an ARM leaf even at -O0. Always
    # exercise the exact A32 prologue/epilogue as well as narrow and wide Thumb.
    for name, reg, directive in (("a32", "r11", ".arm"), ("narrow", "r4", ".thumb\n.thumb_func"),
                                 ("wide", "r11", ".thumb\n.thumb_func")):
        asm, obj = root / (name + ".s"), root / (name + ".o")
        asm.write_text(f".syntax unified\n.global stack_leaf\n{directive}\n"
                       f"stack_leaf:\n push {{{reg}, lr}}\n mov {reg}, r0\n"
                       f" adds r0, #3\n pop {{{reg}, pc}}\n")
        run(cc, "-target", "armv7-unknown-linux-gnueabihf", "-c", asm, "-o", obj)
        verify_arm_stack(vra, obj, "stack_leaf", reg)


def verify_stripped_dispatch(vra, cc, linker, root):
    obj, named, stripped = (root / name for name in ("dispatch.o", "named", "stripped"))
    for mode in ("-fPIC", "-fno-pic"):
        run(cc, "-target", TARGETS[0][0], "-O2", mode, "-fvisibility=hidden",
            "-fasynchronous-unwind-tables", "-c", ROOT / "tests/fixtures/dispatch.c", "-o", obj)
        run(linker, "-e", "dispatch", "-o", named, obj)
        run(linker, "-s", "-e", "dispatch", "-o", stripped, obj)
        symbols = {s["name"]: s["address"] for s in inspect(vra, "symbols", named)}
        assert not inspect(vra, "symbols", stripped)
        cfg = inspect(vra, "cfg", stripped)
        blocks = {b["address"]: b for b in cfg["blocks"]}
        assert cfg["entry"] == symbols["dispatch"]
        dispatch, = [b for b in blocks.values() if "jump_table" in b]
        table = dispatch["jump_table"]
        assert len(table["targets"]) == 6, (mode, cfg)
        for case, target in enumerate(table["targets"]):
            edge, = blocks[target]["edges"]
            assert (edge["kind"], edge["target"]) == ("tail_call_candidate", symbols[f"leaf{case}"])
        default, = [e for e in blocks[cfg["entry"]]["edges"] if e["kind"] == "taken"]
        assert blocks[default["target"]]["edges"][0]["target"] == symbols["leaf6"]
        calls = inspect(vra, "callgraph", stripped)
        assert {e["to"] for e in calls if e["kind"] == "tail_call_candidate"} == {
            symbols[f"leaf{i}"] for i in range(7)}
        pseudo = inspect(vra, "decompile", stripped)
        assert any("case 5:" in line["text"] for line in pseudo["lines"])
        table_map, = inspect(vra, "map", stripped, "--at", str(table["address"]))
        # Damage one offset/pointer. A partial list would silently omit a real case.
        damaged = bytearray(stripped.read_bytes())
        width = 4 if mode == "-fPIC" else 8
        offset = table_map["file_offset"]
        damaged[offset:offset + width] = (1 << (width * 8 - 2)).to_bytes(width, "little")
        stripped.write_bytes(damaged)
        uncertain = inspect(vra, "cfg", stripped)
        assert all("jump_table" not in b for b in uncertain["blocks"])
        assert any(e["target"] is None for b in uncertain["blocks"] for e in b["edges"])
    print("stripped switches, tail transfers and damaged tables passed")


def verify_stack_parameters(vra, cc, linker, root, windows):
    targets = [(TARGETS[4][0], 72)] if windows else [
        (TARGETS[0][0], 24), (TARGETS[1][0], 36),
        (TARGETS[2][0], 0), (TARGETS[3][0], 16)]
    obj, image = root / "arg9.o", root / ("arg9.exe" if windows else "arg9")
    for target, offset in targets:
        for opt in (0, 2):
            run(cc, "-target", target, f"-O{opt}", "-g", "-c",
                ROOT / "tests/fixtures/stack_parameter.c", "-o", obj)
            if windows:
                run(linker, "/entry:ninth", "/nodefaultlib", "/subsystem:console", f"/out:{image}", obj)
            else:
                run(linker, "-e", "ninth", "-o", image, obj)
                decl, = inspect(vra, "signature", image)["recorded"]
                assert len(decl["parameters"]) == 9 and decl["parameters"][-1]["name"] == "last"
                run(linker, "-s", "-e", "ninth", "-o", image, obj)
            data = inspect(vra, "signature", image)
            assert not data["recorded"]
            slots = data["inferred"]["stack_parameter_candidates"]
            assert any(s["entry_sp_offset"] == offset and s["observed_bits"] == 32 and s["evidence"]
                       for s in slots), (target, opt, slots)
            if windows:
                assert all(s["entry_sp_offset"] >= 40 for s in slots)
    print("stripped stack argument evidence passed on " + ", ".join(t for t, _ in targets))


def verify_debug_declarations(vra, cc, linker, root):
    obj, out = root / "declarations.o", root / "declarations"
    run(cc, "-target", TARGETS[0][0], "-O1", "-g", "-c", ROOT / "tests/fixtures/declarations.c", "-o", obj)
    baseline = None
    for compression in ("none", "zlib", "zstd"):
        run(linker, "--compress-debug-sections=" + compression, "-e", "score", obj, "-o", out)
        rows = inspect(vra, "types", out)
        pair, = [r for r in rows if r["kind"] == "structure_type" and r["name"] == "Pair"]
        assert pair["byte_size"] == 16
        assert [(m["name"], m["member_offset"]) for m in pair["children"]] == [("first", 0), ("label", 8)]
        mode, = [r for r in rows if r["name"] == "Mode" and r["kind"] == "enumeration_type"]
        assert [(v["name"], v["constant"]) for v in mode["children"]] == [("quiet", 2), ("verbose", 7)]
        signature = inspect(vra, "signature", out, "--function", "score")
        decl, = signature["recorded"]
        assert decl["name"] == "score" and decl["variadic"] and decl["type_name"] == "unsigned int"
        assert [(p["name"], p["type_name"]) for p in decl["parameters"]] == [("pair", "Pair const *"), ("mode", "Mode")]
        source = inspect(vra, "disasm", out, "--source")["instructions"]
        assert any((i.get("source") or {}).get("line") for i in source)
        assert inspect(vra, "decompile", out, "--source")["recorded_signatures"] == [decl]
        if baseline is None:
            baseline = (rows, signature, source)
        assert (rows, signature, source) == baseline
        if compression != "none":
            data = bytearray(out.read_bytes())
            section_table, = struct.unpack_from("<Q", data, 40)
            stride, count = struct.unpack_from("<HH", data, 58)
            headers = [section_table + i * stride for i in range(count)]
            compressed = [h for h in headers if struct.unpack_from("<Q", data, h + 8)[0] & 0x800]
            assert compressed, compression
            for h in compressed:
                offset, = struct.unpack_from("<Q", data, h + 24)
                struct.pack_into("<Q", data, offset + 8, 1 << 40)
            out.write_bytes(data)
            reject = subprocess.run([vra, "types", out], capture_output=True)
            assert reject.returncode == 1 and b"expansion limit" in reject.stderr
    print("DWARF aggregate layout, enum values, variadic signature, compressed source lines and bounds passed")


def main():
    opts = argparse.ArgumentParser()
    opts.add_argument("--vra", default=str(ROOT / "target/debug/vra"))
    opts.add_argument("--cc", default=os.getenv("CC", "clang"))
    opts.add_argument("--require-linked", action="store_true")
    args = opts.parse_args()
    vra = Path(args.vra).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        macho_matrix.verify(vra, args.cc, root)
        if sys.platform == "darwin":
            call_matrix.verify(vra, args.cc, root)
            field_matrix.verify(vra, args.cc, root)
            return_matrix.verify(vra, args.cc, root)
            fp_call_matrix.verify(vra, args.cc, root)
            hfa_matrix.verify(vra, args.cc, root)
            stack_hfa_matrix.verify(vra, args.cc, root)
            byval_matrix.verify(vra, args.cc, root)
            variadic_matrix.verify(vra, args.cc, root)
            callback_matrix.verify(vra, args.cc, root)
            member_callback_matrix.verify(vra, args.cc, root)
            import_stub_matrix.verify(vra, args.cc, root)
            message_matrix.verify(vra, args.cc, root)
            indirect_result_matrix.verify(vra, args.cc, root)
        a64_memory.verify(vra, args.cc, root)
        vector_matrix.verify(vra, args.cc, root)
        # Include a third-party object when a local Capstone static library is available.
        pc = shutil.which("pkg-config")
        libdir = subprocess.run([pc, "--variable=libdir", "capstone"], capture_output=True, text=True) if pc else None
        archive = Path(libdir.stdout.strip()) / "libcapstone.a" if libdir and libdir.returncode == 0 and libdir.stdout.strip() else None
        if archive and archive.is_file():
            members = run("ar", "t", archive).decode().splitlines()
            member = next(m for m in members if Path(m).name in ("cs.o", "cs.c.o"))
            obj = root / "capstone.o"
            obj.write_bytes(run("ar", "p", archive, member))
            version = inspect(vra, "disasm", obj, "--function", "cs_version")
            assert version["instructions"] and not version["diagnostics"]
            print("Capstone's cs_version object passed")
        objects = {}
        for triple, arch, fmt in TARGETS:
            for opt in (0, 2):
                path = root / f"{triple}-{opt}.o"
                run(args.cc, "-target", triple, f"-O{opt}", "-g", "-fno-stack-protector",
                    "-ffreestanding", "-c", SOURCE, "-o", path)
                header = inspect(vra, "info", path)["header"]
                assert (header["format"], header["arch"]) == (fmt, arch), header
                verify_leaf(vra, path, arch, fmt, opt)
                if arch == "arm32" and opt == 0:
                    listing = inspect(vra, "disasm", path, "--function", "add_three")["instructions"]
                    if listing[0]["mnemonic"] == "push" and listing[0]["arguments"] == "{r11, lr}":
                        verify_arm_stack(vra, path, "add_three", "r11")
                assert inspect(vra, "strings", path, "--filter", "Veyra portable")
                assert inspect(vra, "relocations", path)
                objects[triple] = path
        verify_stack_encodings(vra, args.cc, root)
        print("16 cross-compiled objects, 96 source/IR value comparisons and ARM/Thumb stack effects passed")
        macho = root / "metadata.o"
        run(args.cc, "-target", "arm64-apple-macos11", "-c", ROOT / "tests/fixtures/metadata.m", "-o", macho)
        metadata = inspect(vra, "metadata", macho)
        assert any(row.get("name") == "Meter" for row in metadata)
        assert any(row.get("name") == "value" for row in metadata)
        thumb = root / "thumb.o"
        run(args.cc, "-target", TARGETS[3][0], "-mthumb", "-O2", "-c", SOURCE, "-o", thumb)
        verify_leaf(vra, thumb, "thumb", "Elf", 2)
        # FAT header with two naturally aligned Mach-O slices, independent of host lipo.
        slices = [(0x1000007, 3, objects["x86_64-apple-darwin"].read_bytes()),
                  (0x100000c, 0, objects["arm64-apple-darwin"].read_bytes())]
        data = bytearray(4096)
        struct.pack_into(">II", data, 0, 0xcafebabe, 2)
        for i, (cpu, subtype, binary) in enumerate(slices):
            data.extend(bytes((-len(data)) % 4096))
            struct.pack_into(">IIIII", data, 8+20*i, cpu, subtype, len(data), len(binary), 12)
            data.extend(binary)
        fat = root / "fat"
        fat.write_bytes(data)
        assert len(inspect(vra, "slices", fat)) == 2
        assert inspect(vra, "info", fat, "--arch", "arm64")["header"]["slice"]["offset"] > 4096
        leaf = inspect(vra, "disasm", fat, "--arch", "arm64", "--function", "add_three")
        first = leaf["instructions"][0]
        scan = inspect(vra, "disasm", fat, "--arch", "arm64", "--start-address", hex(first["address"]),
                       "--stop-address", hex(first["address"] + first["size"]))
        assert scan["instructions"] == [first] and scan["stop_reason"] == "stop_address"
        print("Thumb, Objective-C records and universal Mach-O selection passed")
        if sys.platform == "darwin":
            library = root / "auth.dylib"
            run(args.cc, "-target", "arm64e-apple-macos14", "-dynamiclib", "-Wl,-fixup_chains",
                ROOT / "tests/fixtures/auth.c", "-o", library)
            auth = inspect(vra, "pac", library)
            assert any(r["authentication"]["diversity"] == 0x1234 for r in auth)
            run(args.cc, "-dynamiclib", ROOT / "tests/fixtures/metadata.m", "-lobjc", "-o", library)
            assert any((r.get("resolved") or {}).get("name") == "Meter"
                       for r in inspect(vra, "metadata", library))
            if shutil.which("swiftc"):
                run("swiftc", "-parse-as-library", "-emit-library", "-module-name", "VeyraFixture",
                    ROOT / "tests/fixtures/metadata.swift", "-o", library)
                assert any((r.get("descriptor") or {}).get("name") == "SampleCounter"
                           for r in inspect(vra, "metadata", library))
            print("linked Apple runtime metadata and authenticated fixups passed")
        for tool in ("ld.lld", "lld-link"):
            linker = shutil.which(tool)
            if not linker:
                if args.require_linked:
                    raise RuntimeError(f"missing {tool}")
                print(f"skipped linked fixture for {tool}")
                continue
            out = root / tool
            verify_stack_parameters(vra, args.cc, linker, root, tool == "lld-link")
            if tool == "ld.lld":
                arm_matrix.verify(vra, args.cc, linker, root)
                verify_stripped_dispatch(vra, args.cc, linker, root)
                a64_tables.verify(vra, args.cc, linker, root)
                verify_debug_declarations(vra, args.cc, linker, root)
                partial_elf.verify(vra, args.cc, linker, root)
                split_matrix.verify(vra, args.cc, linker, root, args.require_linked)
                run(linker, "-e", "entry", "-o", out, objects[TARGETS[0][0]])
                lines = inspect(vra, "disasm", out, "--function", "add_three", "--source")
                assert any((i.get("source") or {}).get("line") for i in lines["instructions"])
                verify_leaf(vra, out, "x86-64", "Elf", 2)
            else:
                pdb_matrix.verify(vra,args.cc,linker,root)
                run(linker, "/entry:entry", "/subsystem:console", "/nodefaultlib",
                    f"/out:{out}", objects[TARGETS[4][0]])
                assert any(s["name"] == "add_three" for s in inspect(vra, "exports", out))
                verify_leaf(vra, out, "x86-64", "Pe", 2)
            print(f"{tool} linked fixture passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
