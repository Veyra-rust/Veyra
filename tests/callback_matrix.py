"""Compare lifted scalar callback dispatch and data flow against native C execution."""
import ctypes
from pathlib import Path

from fp_call_matrix import execute
from macho_matrix import query, run
from vector_matrix import bits_float, float_bits

SOURCE = Path(__file__).parent / "fixtures/callback.c"
CALLEES = ("subtract_pair", "add_pair_callback")


def only_call(program):
    [call] = [n for b in program["blocks"] for n in b["nodes"] if n["kind"] == "call"]
    return call


def check(vra, image, companion, arch, native, opt):
    debug = ("--debug-file", companion)
    graph = query(vra, "callgraph", image)
    for name, param, reg, argument_text in (
        ("apply_op", "op", "x0", "y, x"),
        ("apply_second", "selected", "x1", "x, y"),
        ("apply_raw", "callback", "x0", "y, x"),
    ):
        flags = ("--function", name)
        assembly = query(vra, "disasm", image, *flags)["instructions"]
        [branch] = [i for i in assembly if i["flow"] == "call"]
        pc = branch["address"]
        assert branch["mnemonic"] == ("blraaz" if arch == "arm64e" else "blr")
        [edge] = [edge for edge in graph if edge["from"] == pc]
        assert edge["to"] is None and edge["symbol"] is None

        declaration = query(vra, "signature", image, *flags, *debug)["declaration"]
        [callback] = [c for c in declaration["callback_parameters"] if c["entry_register"] == reg]
        program = query(vra, "ir", image, *flags, *debug)
        node = only_call(program)
        call = node["call"]
        raw_node = only_call(query(vra, "ir", image, *flags, *debug, "--unoptimized"))
        assert raw_node["call"]["indirect_target"] == call["indirect_target"]
        assert call["name"] == param and call["target"] is None
        origin = call["indirect_target"]
        assert (origin["entry_register"], origin["parameter_position"]) == (reg, int(reg[1:]))
        assert (origin["instruction"], origin["mnemonic"]) == (pc, branch["mnemonic"])
        assert origin["subroutine_die"] == callback["subroutine_die"]
        assert call["result_register"] == "d0" and call["result_ssa"] in node["outputs"]
        assert [a["abi_register"] for a in call["parameters"]] == ["d0", "d1"]
        operands = node["expr"]["args"][1]
        assert origin["operand"] == 3 and len(operands) == 4
        target = operands[origin["operand"]]
        callee = param
        if arch == "arm64e":
            auth, (_, modifier) = target["args"]
            assert auth == "ptrauth_auth_ia" and modifier == {"op": "constant", "bits": 64, "args": 0}
            callee = f"ptrauth_auth_ia({param}, 0)"
        rendered = query(vra, "decompile", image, *flags, *debug)
        [line] = [l for l in rendered["lines"] if pc in l["instructions"] and f"{callee}({argument_text})" in l["text"]]
        [sub] = [i for i in assembly if i["mnemonic"] == "fsub"]
        result_name = line["text"].split(" = ")[0].split()[-1]
        assert any(sub["address"] in l["instructions"] and result_name + " - " in l["text"]
                   for l in rendered["lines"])
        if name == "apply_raw":
            assert "double (*callback)(double, double)" in rendered["lines"][0]["text"]
        assert {s["instruction"] for s in origin["definitions"]} <= set(line["instructions"])
        if opt == 0:
            assert any(i["address"] in line["instructions"] and i["mnemonic"] in ("ldr", "ldur")
                       and i["operands"][0].get("name", "").startswith("x") for i in assembly)
        # Prove argument order and result use independently of the pseudocode spelling.
        programs = {name: program}
        addresses = {}
        for impl in CALLEES:
            programs[impl] = query(vra, "ir", image, "--function", impl, *debug)
            addresses[ctypes.cast(getattr(native, impl), ctypes.c_void_p).value] = impl
        wrapper = getattr(native, name)
        nargs = 2 if reg == "x1" else 1
        wrapper.argtypes = [ctypes.c_void_p] * nargs + [ctypes.c_double] * 2
        wrapper.restype = ctypes.c_double
        for addr, impl in addresses.items():
            other = next(a for a in addresses if a != addr)
            for x, y in ((2.0, 9.0), (9.0, 2.0)):
                ptrs = (other, addr) if nargs == 2 else (addr,)
                registers = {f"x{i}": a for i, a in enumerate(ptrs)}
                registers.update(v0=float_bits(x, 64), v1=float_bits(y, 64))
                calls = []
                raw = execute(programs, name, registers, calls, runtime_targets=addresses)
                expected_args = (x, y) if nargs == 2 else (y, x)
                assert calls == [(impl, {f"v{i}": float_bits(n, 64) for i, n in enumerate(expected_args)})]
                assert bits_float(raw, 64) == wrapper(*ptrs, x, y)
    # Same machine shape without a declaration, or a target fetched from a different object.
    for name, flags in (("apply_op", ()), ("from_slot", debug), ("choose_callback", debug),
                        ("apply_variadic", debug)):
        ir = query(vra, "ir", image, "--function", name, *flags)
        node = only_call(ir)
        assert not node.get("call") and node["expr"]["args"][0] == "indirect_call"
        if arch == "arm64e":
            assert node["expr"]["args"][1][0]["args"][0] == "ptrauth_auth_ia"
        pseudo = query(vra, "decompile", image, "--function", name, *flags)
        assert any("call_unknown_signature(" in l["text"] for l in pseudo["lines"])

    db = image.with_suffix(".sqlite")
    for evidence in ((), debug, debug, ()):
        node = only_call(query(vra, "ir", image, "--function", "apply_op", "--project", db, *evidence))
        assert bool(node.get("call")) == bool(evidence)


def verify(vra, cc, root):
    lib = root / "callback-native.dylib"
    run(cc, "-dynamiclib", SOURCE, "-o", lib)
    native = ctypes.CDLL(str(lib))
    for arch in ("arm64", "arm64e"):
        for opt in (0, 2):
            folder = root / f"callbacks-{arch}-{opt}"
            folder.mkdir()
            obj, image = folder / "callback.o", folder / "callback.dylib"
            run(cc, "-arch", arch, "-g", f"-O{opt}", "-c", SOURCE, "-o", obj)
            run(cc, "-arch", arch, "-dynamiclib", obj, "-o", image)
            run("dsymutil", image)
            check(vra, image, folder / "callback.dylib.dSYM/Contents/Resources/DWARF/callback.dylib",
                  arch, native, opt)
    print("ARM64/ARM64e callback argument order, scalar results, target provenance and authentication passed")
