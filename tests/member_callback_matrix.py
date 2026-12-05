"""Check typed member loads, their evaluation points and actual callback dispatch."""
import ctypes
from pathlib import Path

from callback_matrix import only_call
from fp_call_matrix import execute
from macho_matrix import query, run
from vector_matrix import bits_float, float_bits

SOURCE = Path(__file__).parent / "fixtures/member_callback.c"
TARGETS = ("member_sub", "member_add")


class Ops(ctypes.Structure):
    _fields_ = [("version", ctypes.c_ulong), ("primary", ctypes.c_void_p), ("secondary", ctypes.c_void_p)]


def check(vra, image, dsym, native, arch, opt):
    debug = ("--debug-file", dsym)
    def read(cmd, fn, evidence=debug, *flags):
        return query(vra, cmd, image, "--function", fn, *evidence, *flags)

    callees = {fn: read("ir", fn) for fn in TARGETS}
    addresses = {ctypes.cast(getattr(native, fn), ctypes.c_void_p).value: fn for fn in TARGETS}
    for fn in ("use", "replace", "volatile_use"):
        program = read("ir", fn)
        call_node = only_call(program)
        call = call_node["call"]
        target = call["indirect_target"]
        m = target["member"]
        assert call["target"] is None and call["result_register"] == "d0"
        assert [p["abi_register"] for p in call["parameters"]] == ["d0", "d1"]
        assert (m["object"], m["field"], m["byte_offset"], m["bytes"]) == ("ops", "secondary", 16, 8)
        assert m["volatile"] == (fn == "volatile_use")
        [obj] = [p for p in program["declaration"]["object_parameters"] if p["name"] == "ops"]
        fields = {f["name"]: f for f in obj["fields"]}
        assert fields["secondary"]["callback"] == {"pointer_die": m["pointer_die"], "member_die": m["member_die"]}
        assert fields["primary"]["offset"] == 8 and fields["primary"]["callback"]["member_die"] != m["member_die"]
        types = query(vra, "types", image, *debug)
        pointer = next(t for t in types if t["offset"] == m["pointer_die"])
        assert pointer["type_offset"] == m["subroutine_die"]
        raw = read("ir", fn, debug, "--unoptimized")
        assert only_call(raw)["call"]["indirect_target"] == target
        ops = [n for b in raw["blocks"] for n in b["nodes"]]
        load = next(n for n in ops if n["id"] == m["load"]["ir"])
        pc, branch = m["load"]["instruction"], target["instruction"]
        assert load["sources"] == [pc] and load["dest"] == m["loaded_ssa"]
        assert load["expr"]["args"][0] == "load" and load["expr"]["args"][1][0]["args"] == m["memory_ssa"]
        asm = {i["address"]: i for i in read("disasm", fn, ())["instructions"]}
        assert asm[pc]["operands"][-1]["displacement"] == 16 and asm[pc]["operands"][0]["width"] == 64
        assert asm[branch]["target"] is None and target["mnemonic"] == asm[branch]["mnemonic"]
        tail = asm[branch]["flow"] == "jump"
        assert call.get("tail_transfer", False) == tail
        assert not tail or fn == "replace"
        if arch == "arm64e":
            assert target["mnemonic"] == ("braaz" if tail else "blraaz")
            expr = call_node["expr"]["args"][1][target["operand"]]
            assert expr["args"][0] == "ptrauth_auth_ia" and expr["args"][1][1]["args"] == 0

        lines = read("decompile", fn)["lines"]
        [invoke] = [l for l in lines if branch in l["instructions"] and "(y, x)" in l["text"]]
        assert pc in invoke["instructions"] and m["load"]["ir"] in invoke["ir"]
        assert ("ptrauth_auth_ia(" in invoke["text"]) == (arch == "arm64e")
        if fn == "use" and opt == 2:
            assert "ops->secondary" in invoke["text"], (arch, opt, lines)
        if fn == "replace" or m["volatile"]:
            [saved] = [l for l in lines if "= ops->secondary;" in l["text"]]
            var = saved["text"].split(" = ")[0].split()[-1]
            assert var in invoke["text"] and "ops->secondary" not in invoke["text"]
            assert pc in saved["instructions"]
            if fn == "replace":
                [write] = [l for l in lines if "ops->secondary =" in l["text"]]
                assert lines.index(saved) < lines.index(write) < lines.index(invoke)
        if fn != "replace":
            result = invoke["text"].split(" = ")[0].split()[-1]
            assert any("x - " + result in l["text"] for l in lines), (arch, opt, lines)

        wrapper = getattr(native, fn)
        wrapper.argtypes = [ctypes.POINTER(Ops)] + ([ctypes.c_void_p] if fn == "replace" else []) + [ctypes.c_double]*2
        wrapper.restype = ctypes.c_double
        programs = callees | {fn: program}
        for secondary, impl in addresses.items():
            primary = next(addr for addr in addresses if addr != secondary)
            x, y, base = 9.0, 2.0, 0x22000
            obj = Ops(3, primary, secondary)
            memory = dict(enumerate(bytes(obj), base))
            registers = {"x0": base, "v0": float_bits(x, 64), "v1": float_bits(y, 64)}
            machine_args = [ctypes.byref(obj)]
            if fn == "replace":
                registers["x1"] = primary
                machine_args.append(primary)
            calls = []
            value = execute(programs, fn, registers, calls, memory=memory, runtime_targets=addresses)
            expected = (16.0 if impl == "member_sub" else -2.0) if fn != "replace" else (-7.0 if impl == "member_sub" else 11.0)
            assert bits_float(value, 64) == wrapper(*machine_args, x, y) == expected
            assert calls == [(impl, {"v0": float_bits(y, 64), "v1": float_bits(x, 64)})]
            assert bytes(memory[base+i] for i in range(ctypes.sizeof(obj))) == bytes(obj)
            assert obj.secondary == (primary if fn == "replace" else secondary)

        bare = read("ir", fn, ())
        transfers = [n for b in bare["blocks"] for n in b["nodes"] if branch in n["sources"] and n["kind"] in ("call", "jump")]
        assert len(transfers) == 1 and not transfers[0].get("call")
        assert any(pc in n["sources"] and n["expr"]["args"][0] == "load" for b in bare["blocks"] for n in b["nodes"])
        if arch == "arm64e":
            target_expr = transfers[0]["expr"] if tail else transfers[0]["expr"]["args"][1][0]
            assert target_expr["args"][0] == "ptrauth_auth_ia"

    for fn in ("ambiguous", "partial"):
        for flags in (debug, ()):
            n = only_call(read("ir", fn, flags))
            assert not n.get("call") and n["expr"]["args"][0] == "indirect_call"
            if arch == "arm64e":
                assert n["expr"]["args"][1][0]["args"][0] == "ptrauth_auth_ia"
            lines = read("decompile", fn, flags)["lines"]
            assert any("call_unknown_signature(" in l["text"] for l in lines)
            assert all("->second" not in l["text"] for l in lines)

    # Passing the private slot by address lets the helper replace its value.
    # The earlier field load cannot supply the target after that call.
    escaped = read("ir", "escaped")
    for b in escaped["blocks"]:
        for n in b["nodes"]:
            if n["kind"] == "call" and n.get("call"):
                assert "member" not in n["call"].get("indirect_target", {})

    db = image.with_suffix(".sqlite")
    for evidence in (debug, (), debug):
        n = only_call(read("ir", "use", evidence, "--project", db))
        if evidence:
            assert n["call"]["indirect_target"]["member"]["byte_offset"] == 16
        else:
            assert not n.get("call")


def verify(vra, cc, root):
    native_path = root / "member-native.dylib"
    run(cc, "-dynamiclib", SOURCE, "-o", native_path)
    native = ctypes.CDLL(str(native_path))
    for arch in ("arm64", "arm64e"):
        for opt in (0, 2):
            folder = root / f"member-{arch}-{opt}"
            folder.mkdir()
            obj, image = folder / "member.o", folder / "member.dylib"
            run(cc, "-arch", arch, "-g", f"-O{opt}", "-c", SOURCE, "-o", obj)
            run(cc, "-arch", arch, "-dynamiclib", obj, "-o", image)
            run("dsymutil", image)
            check(vra, image, folder/"member.dylib.dSYM/Contents/Resources/DWARF/member.dylib", native, arch, opt)
    print("ARM64/ARM64e member identity, callback snapshots, argument order and results passed")
