"""Value-level ABI checks for direct calls on Apple arm64 and arm64e."""
import argparse
import re
from pathlib import Path
import subprocess
import tempfile

from macho_matrix import query, run

MASK = (1 << 32) - 1
SOURCE = Path(__file__).parent / "fixtures/calls.c"


def evaluate(p, inputs, memory):
    """Execute the fixture's SSA, recording the arguments actually supplied to calls."""
    blocks = {b["address"]: b for b in p["blocks"]}
    state = {f"x{i}_in": v for i, v in enumerate(inputs)}
    state.update(sp_in=0x10000, memory_in=0, x29_in=0, x30_in=0, x19_in=0, x20_in=0)
    calls = []

    def expr(e):
        op, args, bits = e["op"], e["args"], e["bits"]
        if op == "constant":
            return args
        if op == "unknown":
            assert args == "unobserved argument slot"
            return None
        if op == "value":
            return state[args]
        name, args = args
        values = [expr(a) for a in args]
        if name == "store":
            memory[values[1]] = values[2]
            return 0
        if name == "load":
            return memory[values[1]] & ((1 << bits) - 1)
        if name == "void":
            return None
        if name == "eq":
            return int(values[0] == values[1])
        if name == "ne":
            return int(values[0] != values[1])
        if name in ("ptrauth_sign_ib", "ptrauth_auth_ib", "trunc", "zext"):
            val = values[0]
        elif name == "add":
            val = values[0] + values[1]
        elif name == "sub":
            val = values[0] - values[1]
        elif name == "shl":
            val = values[0] << values[1]
        else:
            raise AssertionError(e)
        return val & ((1 << bits) - 1)

    pc, pred = p["entry"], "entry"
    for _ in range(len(blocks) + 1):
        block = blocks[pc]
        branch = None
        # Choose all incoming values before applying this block's phi assignments.
        phis = {}
        for n in block["nodes"]:
            if n["kind"] == "phi" and n["expr"]["op"] == "apply" and n["expr"]["args"][0] == "phi":
                incoming = n["expr"]["args"][1][n["incoming"].index(pred)]
                phis[n["dest"]] = state.get(incoming["args"]) if incoming["op"] == "value" else expr(incoming)
        state.update(phis)
        for n in block["nodes"]:
            kind, dest = n["kind"], n["dest"]
            if dest in phis or kind in ("guard", "jump"):
                continue
            if kind == "call":
                call = n["call"]
                op, args = n["expr"]["args"]
                assert op == "call" and args[0]["op"] == "value" and args[0]["bits"] == 0
                assert "memory_" + n["id"] in n["outputs"]
                values = [expr(a) for a in args[1:]]
                name = call["name"].lstrip("_")
                calls.append((name, values))
                if name == "twice":
                    value = 2 * values[0] & MASK
                elif name == "offset":
                    value = (values[0] + 1) & ((1 << 64) - 1)
                elif name == "forwarded":
                    value = (values[0] * 2 + 1) & MASK
                elif name == "difference":
                    value = (values[0] - values[1]) & MASK
                elif name == "put":
                    memory[values[0]] = values[1]
                    value = None
                elif name == "next_word":
                    value = values[0] + 4
                elif name == "third":
                    value = (values[2] + 1) & MASK
                else:
                    raise AssertionError(call)
                state.update({out: None for out in n["outputs"]})
                state["memory_" + n["id"]] = 0
                if value is not None:
                    assert call["result_ssa"] in n["outputs"] and call["result_register"] == "x0"
                    state[call["result_ssa"]] = value
                continue
            value = expr(n["expr"])
            if dest:
                state[dest] = value
            if kind == "branch":
                branch = bool(value)
            if kind == "return":
                return calls, value
        edges = block["edges"]
        edge = edges[0 if branch is not False else 1]
        pred, pc = hex(pc), edge["target"]
    raise AssertionError("fixture did not return")


def check(vra, image, opt, companion):
    flags = ("--debug-file", companion) if companion else ()
    from frame_matrix import compiled
    compiled(vra, image, flags, opt)
    test_cases = [
        ("score", [8], ("twice", [11]), 29),
        ("score", [MASK], ("twice", [2]), 11),
        ("forward_again", [18], ("forwarded", [18]), 39),
        ("forwarded", [18], ("twice", [18]), 37),
        ("reversed", [3, 12], ("difference", [12, 3]), 10),
        ("chosen", [1, 6, 0x2000], ("twice", [9]), 20),
        ("chosen", [0, 6, 0x2000], ("twice", [42]), 86),
        ("maybe_replace", [9, 0, 0x2000], ("twice", [9]), 19),
        ("maybe_replace", [9, 1, 0x2000], ("twice", [41]), 83),
        ("write_constant", [0x2000], ("put", [0x2000, 17]), 17),
        ("read_next", [0x2000], ("next_word", [0x2000]), 79),
    ]
    for symbol, values, expected, answer in test_cases:
        for optimization in ((), ("--unoptimized",)):
            ir = query(vra, "ir", image, "--function", symbol, *optimization, *flags)
            calls, result = evaluate(ir, values, {0x2000: 41, 0x2004: 79})
            assert (calls, result) == ([expected], answer), (image, symbol, calls, result)
            n, = [n for b in ir["blocks"] for n in b["nodes"] if n["kind"] == "call"]
            contract = n["call"]
            assert contract["complete"] == bool(companion)
            assert [a["register"] for a in contract["parameters"]] == [
                f"x{i}" for i in range(len(expected[1]))]
            if expected[0] == "put":
                assert [a["bits"] for a in contract["parameters"]] == [64, 32]
                loads = [m["expr"]["args"][1][0]["args"] for b in ir["blocks"] for m in b["nodes"]
                         if m["expr"]["op"] == "apply" and m["expr"]["args"][0] == "load"]
                assert "memory_" + n["id"] in loads, (symbol, loads)
                if companion:
                    assert contract["return_type"]["name"] == "void" and contract["result_ssa"] is None
            if expected[0] == "twice":
                assert contract["parameters"][0]["bits"] == 32
            if companion and expected[0] == "next_word":
                assert contract["return_type"]["pointer"] and contract["parameters"][0]["pointer"]
        sig = query(vra, "signature", image, "--function", symbol, *flags)
        assert sig["inferred"] == ir["signature"]
        if companion:
            assert sig["declaration"] == ir["declaration"]
        if symbol == "forwarded":
            assert sig["inferred"]["parameters"][0]["register"] == "x0"
        if symbol == "maybe_replace":
            assert [p["register"] for p in sig["inferred"]["parameters"]] == ["x0", "x1", "x2"]

    opts = ("--function", "score", *flags)
    asm = query(vra, "disasm", image, *opts)["instructions"]
    add, = [i["address"] for i in asm if i["mnemonic"] == "add" and i["arguments"].endswith("#3")]
    bl, = [i["address"] for i in asm if i["mnemonic"] == "bl"]
    pseudo = query(vra, "decompile", image, *opts)
    line, = [i for i, l in enumerate(pseudo["lines"], 1) if "twice(" in l["text"]]
    assert all(line in pseudo["assembly_to_lines"][str(a)] for a in (add, bl))
    assert line in pseudo["ir_to_lines"][f"i{bl:x}_0"]
    if companion:
        assert "U32 score(U32 x)" in pseudo["lines"][0]["text"]
        assert "U32 value" in pseudo["lines"][line - 1]["text"]
        void = query(vra, "decompile", image, "--function", "put", *flags)["lines"]
        assert "void put(" in void[0]["text"] and any(l["text"].strip() == "return;" for l in void)
    else:
        assert "inferred" in pseudo["lines"][line - 1]["text"]

    if opt == 2:
        sparse = query(vra, "ir", image, "--function", "sparse", *flags)
        n, = [n for b in sparse["blocks"] for n in b["nodes"] if n["kind"] == "call"]
        if not companion:
            assert [a["position"] for a in n["call"]["parameters"]] == [2]
            assert [a["op"] for a in n["expr"]["args"][1][1:3]] == ["unknown", "unknown"]
            sparse_header = query(vra, "decompile", image, "--function", "third")["lines"][0]["text"]
            assert "(unknown arg0, unknown arg1, u32 x2_in)" in sparse_header
        selected = query(vra, "ir", image, "--function", "chosen", *flags)
        assert any(n["kind"] == "phi" for b in selected["blocks"] for n in b["nodes"])
    external = query(vra, "ir", image, "--function", "external_user", *flags)
    n, = [n for b in external["blocks"] for n in b["nodes"] if n["kind"] == "call"]
    stub = n["import_call"]["stub"]
    assert stub["symbol"] == "_external_value" and stub["library"] is None
    # Clang can omit the external declaration, especially at -O0.
    recorded = companion and re.search(rb'DW_AT_name\s+\("external_value"\)', run("dwarfdump", "--debug-info", companion))
    if recorded:
        assert n["call"]["name"] == "external_value" and n["call"]["target"] is None
        assert [p["abi_register"] for p in n["call"]["parameters"]] == ["w0"]
        assert n["call"]["return_type"]["bits"] == 32
    else:
        assert "call" not in n and n["expr"]["args"][0] == "machine_state"


def verify(vra, cc, root):
    for arch in ("arm64", "arm64e"):
        previous_debug = None
        for opt in (0, 2):
            folder = root / f"calls-{arch}-{opt}"
            folder.mkdir()
            obj, image = folder / "calls.o", folder / "calls.dylib"
            run(cc, "-arch", arch, "-g", f"-O{opt}", "-c", SOURCE, "-o", obj)
            run(cc, "-arch", arch, "-dynamiclib", "-Wl,-undefined,dynamic_lookup", obj, "-o", image)
            run("dsymutil", image)
            companion = folder / "calls.dylib.dSYM/Contents/Resources/DWARF/calls.dylib"
            for debug in (None, companion):
                check(vra, image, opt, debug)
            db = folder / "analysis.sqlite"
            for debug in (None, companion, companion, None):
                flags = ("--debug-file", debug) if debug else ()
                p = query(vra, "ir", image, "--function", "score", "--project", db, *flags)
                assert ("declaration" in p) == bool(debug)
            if previous_debug:
                for cmd in ("ir", "signature", "decompile"):
                    result = subprocess.run([vra, cmd, image, "--function", "score", "--project", db,
                                             "--debug-file", previous_debug], capture_output=True)
                    assert result.returncode and b"does not match" in result.stderr, result
            previous_debug = companion
    print("ARM64/ARM64e argument values, return values, provenance and dSYM cache isolation passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
