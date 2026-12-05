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
    for name, flags in (("apply_op", ()), ("from_slot", debug), ("choose_conflict", debug), ("choose_pointee_conflict", debug),
                        ("choose_incomplete", debug), ("choose", ()),
                        ("apply_variadic", debug)):
        ir = query(vra, "ir", image, "--function", name, *flags)
        node = only_call(ir)
        assert not node.get("call") and node["expr"]["args"][0] == "indirect_call"
        if name in ("choose_conflict", "choose_pointee_conflict", "choose_incomplete"):
            evidence = node["unresolved_callback"]
            selection = evidence["selection"]
            origins = [selection["when_false"], selection["when_true"]]
            if name == "choose_incomplete":
                assert evidence["reason"] == "incomplete callback evidence"
                assert any("unresolved" in arm for arm in origins)
                assert any(arm.get("name") == "a" for arm in origins)
            else:
                assert evidence["reason"] == "conflicting callback declarations"
                assert {arm["name"] for arm in origins} == {"a", "b"}
        if arch == "arm64e":
            assert node["expr"]["args"][1][0]["args"][0] == "ptrauth_auth_ia"
        pseudo = query(vra, "decompile", image, "--function", name, *flags)
        assert any("call_unknown_signature(" in l["text"] for l in pseudo["lines"])

    check_selection(vra, image, debug, arch, native, opt)

    # Taking the address of a local makes the FP reload observable.
    local = query(vra, "decompile", image, "--function", "choose_local", *debug)
    assert all("return x;" not in l["text"] for l in local["lines"])
    programs = {f: query(vra, "ir", image, "--function", f, *debug)
                for f in ("choose_local", "clear_double")}
    raw = execute(programs, "choose_local", {"x0": 1, "x1": 0x110, "x2": 0x210, "v0": float_bits(9, 64)},
                  [], runtime_targets={0x110: "clear_double"})
    assert bits_float(raw, 64) == 0.0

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
    print("ARM64/ARM64e direct and selected callbacks, argument order, scalar results, memory writes and authentication passed")


def check_selection(vra, image, debug, arch, native, opt):
    def ir(name):
        return query(vra, "ir", image, "--function", name, *debug)

    for name in ("choose", "choose_alias", "choose_callback", "choose_join", "choose_writer"):
        writer = name == "choose_writer"
        old = name == "choose_callback"
        program = ir(name)
        node = only_call(program)
        call = node["call"]
        target = call["indirect_target"]
        choice = target["selection"]
        site = target["instruction"]
        assert call["target"] is None
        [edge] = [e for e in query(vra, "callgraph", image) if e["from"] == site]
        assert edge["to"] is None
        decls = program["declaration"]["callback_parameters"]
        leaves = (choice["when_true"], choice["when_false"])
        assert {p["name"] for p in leaves} == ({"first", "second"} if old else {"a", "b"})
        for leaf in leaves:
            [formal] = [p for p in decls if p["position"] == leaf["parameter_position"]]
            assert (leaf["entry_register"], leaf["pointer_die"], leaf["subroutine_die"]) == (
                formal["entry_register"], formal["pointer_die"], formal["subroutine_die"])
        if name == "choose_alias":
            assert decls[0]["signature"]["return_type"]["name"] != decls[1]["signature"]["return_type"]["name"]
        instructions = {i["address"]: i for i in query(vra, "disasm", image, "--function", name)["instructions"]}
        selection_pc = choice["instruction"]
        if "edges" in choice:
            edges = choice["edges"]
            assert instructions[selection_pc]["flow"] == "conditional"
            for pred in ("true_predecessor", "false_predecessor"):
                block = next(b for b in program["blocks"] if b["address"] == edges[pred])
                assert any(e["target"] == edges["join"] for e in block["edges"])
            if name == "choose_join":
                assert any(n["kind"] == "phi" and n["dest"].startswith("x")
                           for b in program["blocks"] if b["address"] == edges["join"] for n in b["nodes"])
        else:
            assert instructions[selection_pc]["mnemonic"] == "csel"
        assert (name != "choose_join" or "edges" in choice)
        if name == "choose":
            assert ("edges" in choice) == (opt == 0)
        lines = query(vra, "decompile", image, "--function", name, *debug)["lines"]
        [line] = [l for l in lines if site in l["instructions"] and " ? " in l["text"]]
        assert selection_pc in line["instructions"]
        assert ("which" if old else "flag") in line["text"]
        if arch == "arm64e":
            assert instructions[site]["mnemonic"] == "blraaz" and "ptrauth_auth_ia" in line["text"]
            expr = node["expr"]["args"][1][target["operand"]]
            assert expr["args"][0] == "ptrauth_auth_ia" and expr["args"][1][1]["args"] == 0
        names = ("put_three", "put_seven") if writer else CALLEES
        lookup = {ctypes.cast(getattr(native, n), ctypes.c_void_p).value: n for n in names}
        a, b = lookup
        programs = {n: ir(n) for n in names} | {name: program}
        wrapper = getattr(native, name)
        ptr = ctypes.c_void_p
        base_types = [ptr, ptr, ctypes.c_int] if old else [ctypes.c_int, ptr, ptr]
        wrapper.argtypes = base_types + ([ctypes.POINTER(ctypes.c_int)] if writer else [ctypes.c_double]*2)
        wrapper.restype = ctypes.c_int if writer else ctypes.c_double
        if writer:
            assert call["return_type"]["name"] == "void" and call.get("result_ssa") is None
            output = next(v for v in node["outputs"] if v.startswith("memory_"))
            def reads_after(e):
                if e["op"] != "apply":
                    return False
                op, kids = e["args"]
                return (op == "load" and kids[0]["args"] == output) or any(map(reads_after, kids))
            assert any(n["sources"] and n["sources"][0] > site and reads_after(n["expr"])
                       for block in program["blocks"] for n in block["nodes"])
        else:
            context = (arch, opt, name, call["result_register"],
                       [l["text"] for l in lines], [(i["mnemonic"], i["arguments"]) for i in instructions.values()])
            assert call["result_register"] == "d0" and "(y, x)" in line["text"], context
            result = line["text"].split(" = ")[0].split()[-1]
            subtraction = result + " - x" if old else "x - " + result
            assert any(subtraction in l["text"] for l in lines), context
        for flag in (0, 1, -3):
            args = (a, b, flag) if old else (flag, a, b)
            regs = {f"x{i}": v & ((1 << 64)-1) for i, v in enumerate(args)}
            calls = []
            callee = names[0 if flag else 1]
            if writer:
                obj = 0x21000
                regs["x3"] = obj
                mem = {obj+i: 0x55 for i in range(-1, 5)}
                cell = ctypes.c_int(0x55555555)
                expected = wrapper(*args, ctypes.byref(cell))
                actual = execute(programs, name, regs, calls, memory=mem, runtime_targets=lookup)
                assert cell.value == actual == expected == (3 if flag else 7)
                assert bytes(mem[obj+i] for i in range(-1, 5)) == b'\x55'+expected.to_bytes(4, "little")+b'\x55'
                assert calls == [(callee, {"x0": obj})]
            else:
                x, y = 9.0, 2.0
                regs.update(v0=float_bits(x, 64), v1=float_bits(y, 64))
                raw = execute(programs, name, regs, calls, runtime_targets=lookup)
                expected = 16.0 if flag else -2.0
                assert bits_float(raw, 64) == wrapper(*args, x, y) == (-expected if old else expected)
                assert calls == [(callee, {"v0": float_bits(y, 64), "v1": float_bits(x, 64)})]
