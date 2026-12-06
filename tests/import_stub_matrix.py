"""Compare linked Mach-O stub calls against the linker, DWARF and native execution."""
import ctypes
from pathlib import Path
import re
import struct

from fp_call_matrix import execute
from macho_matrix import command_offsets, fat, query, run

FIXTURES = Path(__file__).parent / "fixtures"
INSTALL_NAME = "@loader_path/libOps.dylib"


def build(cc, folder, flags, opt):
    folder.mkdir()
    ops, use = folder / "libOps.dylib", folder / "libUse.dylib"
    for src, image in (("import_ops.c", ops), ("import_use.cc", use)):
        obj = image.with_suffix(".o")
        run(cc, *flags, "-g", f"-O{opt}", "-c", FIXTURES / src, "-o", obj)
        args = ["-Wl,-install_name," + INSTALL_NAME] if image == ops else [ops]
        run(cc, *flags, "-dynamiclib", obj, *args, "-o", image)
        run("dsymutil", image)
    return ops, use


def debug(image):
    return ("--debug-file", image.parent / (image.name + ".dSYM") / "Contents/Resources/DWARF" / image.name)


def stub_layout(image, section):
    result = {}
    in_stubs = False
    for line in run("otool", "-Iv", image).decode().splitlines():
        if line.startswith("Indirect symbols for"):
            in_stubs = f"(__TEXT,{section})" in line
        elif in_stubs and (m := re.fullmatch(r"\s*(0x[0-9a-fA-F]+)\s+(\d+)\s+(_imported_\w+)\s*", line)):
            result[m[3]] = (int(m[1], 16), int(m[2]))
    assert set(result) == {"_imported_sum", "_imported_diff"} and len(set(result.values())) == 2, result
    return result


def call_node(program):
    node, = (n for b in program["blocks"] for n in b["nodes"] if n["kind"] == "call")
    return node


def check(vra, ops, use, native, arch):
    section = "__auth_stubs" if arch == "arm64e" else "__stubs"
    layout = stub_layout(use, section)
    edges = query(vra, "callgraph", use)
    programs = {}
    observed = {}
    for which in ("diff", "sum"):
        wrapper, imported = "use_" + which, "imported_" + which
        symbol = "_" + imported
        at = ("--function", "_" + wrapper)
        instructions = query(vra, "disasm", use, *at)["instructions"]
        bl, = (i for i in instructions if i["mnemonic"] == "bl")
        pc, stub = bl["address"], bl["import_stub"]
        addr, symidx = layout[symbol]
        assert addr == bl["target"] == stub["address"] and addr != pc
        assert stub["section"] == section and stub["symbol"] == bl["symbol"] == symbol
        assert stub["library"] == INSTALL_NAME and stub["symbol_index"] == symidx
        edge, = (e for e in edges if e["from"] == pc)
        assert (edge["to"], edge["symbol"], edge["import_stub"]) == (addr, symbol, stub)
        linear, = query(vra, "disasm", use, "--start-address", hex(pc), "--stop-address", hex(pc+4))["instructions"]
        assert linear == bl
        observed[which] = (pc, stub)
        for flags in ((), debug(use)):
            program = query(vra, "ir", use, *at, *flags)
            node = call_node(program)
            record = node["import_call"]
            listing = query(vra, "decompile", use, *at, *flags)
            assert listing["import_calls"] == [record] and record["instruction"] == pc and record["stub"] == stub
            assert pc in node["sources"]
            line, = (l for l in listing["lines"] if imported in l["text"])
            assert pc in line["instructions"]
            if not flags:
                assert "call" not in node and record["prototype_status"] == "missing_declaration"
                assert f'call_unknown_signature("{symbol}")' in line["text"]
                continue
            assert record["prototype_status"] == "declared" and record["declaration_dies"]
            c = node["call"]
            assert c["target"] is None and c["name"] == imported and c["return_type"]["bits"] == 32
            assert [(p["abi_register"], p["bits"]) for p in c["parameters"]] == [("w0", 32), ("w1", 32)]
            assert imported + "(y, x)" in line["text"], line
            assert any("+ 5" in l["text"] for l in listing["lines"])
            programs[wrapper] = program
        programs[imported] = query(vra, "ir", ops, "--function", symbol, *debug(ops))

    for name, x, y, expected in (("diff", 9, 2, -2), ("diff", 2, 9, 12), ("sum", 9, 2, 16)):
        calls = []
        wrapper = "use_" + name
        result = execute(programs, wrapper, {"x0": x, "x1": y}, calls)
        assert calls == [("imported_" + name, {"x0": y, "x1": x})]
        assert ctypes.c_int32(result).value == getattr(native, wrapper)(x, y) == expected
    return observed


def damaged_neighbor(vra, image, observed):
    raw = bytearray(image.read_bytes())
    cmd = command_offsets(raw)[0xb]  # LC_DYSYMTAB
    indirect, count = struct.unpack_from("<II", raw, cmd + 56)
    idx = observed["diff"][1]["indirect_index"]
    assert idx < count
    struct.pack_into("<I", raw, indirect + 4*idx, 0x80000000)  # INDIRECT_SYMBOL_LOCAL
    path = image.with_name("damaged.dylib")
    path.write_bytes(raw)
    for name, (pc, stub) in observed.items():
        node = call_node(query(vra, "ir", path, "--function", "_use_"+name, *debug(image)))
        record = node["import_call"]
        assert record["instruction"] == pc and record["stub"]["address"] == stub["address"]
        if name == "diff":
            assert record["stub"]["symbol"] is None and record["stub"]["library"] is None
            assert record["prototype_status"] == "unresolved_import" and "call" not in node
        else:
            assert record["stub"] == stub and node["call"]["name"] == "imported_sum"
    return path


def conflicting(cc, vra, use):
    # An independent caller TU supplies an incompatible declaration for diff alone.
    obj = use.with_name("conflict.o")
    run(cc, "-arch", "arm64", "-O0", "-g", "-x", "c++", "-c", "-", "-o", obj, input=b"""
        extern "C" double imported_diff(double, double);
        namespace other { using ::imported_diff; }
        extern "C" int keep_conflict_unit() { return 1; }
    """)
    image = use.with_name("conflict.dylib")
    run(cc, "-arch", "arm64", "-dynamiclib", use.with_suffix(".o"), obj, use.with_name("libOps.dylib"), "-o", image)
    run("dsymutil", image)
    for name in ("diff", "sum"):
        n = call_node(query(vra, "ir", image, "--function", "_use_"+name, *debug(image)))
        rec = n["import_call"]
        assert rec["stub"]["symbol"] == "_imported_"+name
        if name == "diff":
            assert rec["prototype_status"] == "conflicting_declarations" and len(rec["declaration_dies"]) >= 2
            assert "call" not in n
        else:
            assert n["call"]["name"] == "imported_sum"


def verify(vra, cc, root):
    slices = []
    for opt in (0, 2):
        _, host = build(cc, root / f"imports-native-{opt}", [], opt)
        native = ctypes.CDLL(str(host))
        for arch in ("arm64", "arm64e"):
            ops, use = build(cc, root / f"imports-{arch}-{opt}", ["-arch", arch], opt)
            observed = check(vra, ops, use, native, arch)
            if opt == 0:
                if arch == "arm64":
                    conflicting(cc, vra, use)
                    use = damaged_neighbor(vra, use, observed)
                raw = use.read_bytes()
                slices.append((*struct.unpack_from("<II", raw, 4), raw))
    # The malformed arm64 entry must not affect the arm64e slice, even in a warm project.
    universal = root / "universal-imports"
    fat(universal, slices)
    for arch in ("arm64e", "arm64", "arm64e"):
        e, = (e for e in query(vra, "disasm", universal, "--arch", arch, "--function", "_use_diff",
                               "--project", root/"imports.sqlite")["instructions"] if e["mnemonic"] == "bl")
        assert e["import_stub"]["symbol"] == ("_imported_diff" if arch == "arm64e" else None)
    print("Mach-O import stub identities, declarations, reversed arguments and native results passed")
