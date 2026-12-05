"""Compare ARM64 Mach-O aggregate SSA with native execution of the same two TUs."""
import ctypes
import platform
from pathlib import Path
import tempfile

from fp_call_matrix import execute, POISON
from macho_matrix import query, run
from vector_matrix import float_bits

FIXTURES = Path(__file__).parent / "fixtures"


class Point(ctypes.Structure):
    _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]


def declarations(vra, image, flags):
    def declaration(name):
        results = [query(vra, command, image, "--function", name, *flags)
                   for command in ("signature", "ir", "decompile")]
        a, b, c = (r["declaration"] for r in results)
        assert a == b == c
        return a

    for name, fields, bits in [("rotate", ["a[0]", "a[1]", "last.b"], 32),
                               ("pass_one", ["a"], 32), ("pass_four", list("abcd"), 64)]:
        d = declaration(name)
        assert d["complete"]
        for parts in (d["parameters"], d["result_lanes"]):
            assert [(p["register"], p["bits"], p["offset"], p["field"]) for p in parts] == [
                (f"v{i}", bits, i * bits // 8, field) for i, field in enumerate(fields)]
        program = query(vra, "ir", image, "--function", name, *flags)
        inputs = [float_bits(v, bits) for v in (2., 9., -3., 5.)[:len(fields)]]
        params = {f"v{i}": (POISON >> bits << bits) | v for i,v in enumerate(inputs)}
        expected = inputs[-1:] + inputs[:-1] if name == "rotate" else inputs
        assert execute({name:program}, name, params, []) == dict(zip(params, expected))
    shifted = declaration("shifted")
    assert [p["abi_register"] for p in shifted["parameters"]] == ["d0","d1","d2","w0","d3"]
    assert [(p["field"],p["abi_register"]) for p in shifted["result_lanes"]] == [("x","d0"),("y","d1")]
    overlay = declaration("pass_overlay")
    for parts in (overlay["parameters"], overlay["result_lanes"]):
        assert [(p.get("field"), p["offset"], p["abi_register"]) for p in parts] == [
            (None,0,"s0"), ("z",4,"s1")]
    mixed = declaration("mixed_arg")
    assert not mixed["complete"] and mixed["return_type"]["name"] == "double"
    assert [f["type_name"] for f in mixed["formals"]] == ["Mixed", "double"]
    assert [p["abi_register"] for p in mixed["parameters"]] == ["d0"]
    five = declaration("five_arg")
    assert five["result_storage"]["byte_size"] == 20 and five["return_type"]["name"] == "Five"
    assert [p["abi_register"] for p in five["parameters"]] == ["x0"] and "result_lanes" not in five
    assert five["object_parameters"][0]["kind"] == "by_value"
    d = declaration("overflow")
    assert d["formals"][7]["mapping"] == "stack" and d["formals"][7]["operand_count"] == 2 and d["formals"][8]["operand_count"] == 1
    assert [p["abi_register"] for p in d["parameters"]] == [f"d{i}" for i in range(7)] + ["w0"]
    assert d["return_type"]["name"] == "double" and not d.get("register_arguments_only")
    caller = query(vra, "ir", image, "--function", "call_overflow", *flags)
    call, = [n for b in caller["blocks"] for n in b["nodes"] if n["kind"] == "call"]
    assert call["call"]["formals"] == d["formals"]
    args = call["expr"]["args"][1][1:]
    assert all(arg["args"][0] == "stack_argument" for arg in args[7:10])
    assert [p["offset"] for p in d["stack_parameters"]] == [0,8,16]
    assert args[10]["bits"] == 32 and call["call"]["result_register"] == "d0"


def check(vra, image, flags, native):
    if flags:
        declarations(vra, image, flags)
    for raw in [False, True]:
        programs = {}
        for name in ["swap_xy", "spread"]:
            args = ["--function", name, *flags] + (["--unoptimized"] if raw else [])
            p = programs[name] = query(vra, "ir", image, *args)
            sig = query(vra, "signature", image, *args)
            dec = query(vra, "decompile", image, *args)
            assert sig.get("declaration") == p.get("declaration") == dec.get("declaration")
            e = p["return_evidence"]
            assert sig["return_evidence"] == e == dec["return_evidence"]
            text = "\n".join(l["text"] for l in dec["lines"])
            if name == "spread":
                node, = [n for b in p["blocks"] for n in b["nodes"] if n["kind"] == "call"]
                parts = node["call"]["result_members"]
                assert [(m["abi_register"], m.get("field")) for m in parts] == [
                    ("d0", "x" if flags else None), ("d1", "y" if flags else None)]
                if not raw:
                    call_line, = [l for l in dec["lines"] if "swap_xy(" in l["text"]]
                    assert node["sources"][0] in call_line["instructions"]
                    if flags:
                        assert ".x = p.x" in call_line["text"] and ".y = p.y" in call_line["text"]
                        assert f"result_{node['id']}.x - result_{node['id']}.y" in text
                continue
            asm = query(vra, "disasm", image, "--function", name)["instructions"]
            code = {i["address"]: i for i in asm}
            exit_, = e["exits"]
            members = exit_["members"]
            assert e["register"] == "d0, d1" and bool(e["declared_type"]) == bool(flags)
            assert p["signature"]["candidate_result_register"] == e["register"]
            assert {(u["register"], u["observed_bits"]) for u in e["caller_uses"]} == {("v0",64), ("v1",64)}
            for i, m in enumerate(members):
                assert m["abi_register"] == f"d{i}" and m["bits"] == 64
                assert m["value"] == {"op":"apply","bits":64,"args":["trunc",[
                    {"op":"value","bits":128,"args":f"v{1-i}_in"}]]}
                pcs = m["definition_instructions"]
                assert pcs and all(pc in code for pc in pcs) and m["trace_complete"]
                # Last writer to this member is the corresponding move or reload.
                assert code[max(pcs)]["arguments"].split(",")[0] in (f"d{i}", f"v{i}.16b")
                if flags:
                    assert (m["field"], m["offset"]) == ("xy"[i], i*8)
                else:
                    assert "field" not in m and "offset" not in m
            if not raw:
                ret, = [l for l in dec["lines"] if l["text"].lstrip().startswith("return")]
                assert all(set(m["definition_instructions"]) <= set(ret["instructions"]) for m in members)
                if flags:
                    assert "Point swap_xy(Point p)" in text and ".x = p.y, .y = p.x" in text
                else:
                    assert "d0 = d1_in, d1 = d0_in" in text and "grouping" in text
        for x, y, expected in [(2.,9.,7.), (9.,2.,-7.)]:
            q = native.swap_xy(Point(x,y))
            assert (q.x,q.y) == (y,x) and native.spread(Point(x,y)) == expected
            regs = {f"v{i}": (POISON >> 64 << 64) | float_bits(v,64) for i,v in enumerate((x,y))}
            assert execute(programs, "swap_xy", regs, []) == {"v0":float_bits(q.x,64),"v1":float_bits(q.y,64)}
            calls = []
            assert execute(programs, "spread", regs, calls) == float_bits(expected,64)
            assert calls == [("swap_xy", {"v0":float_bits(x,64),"v1":float_bits(y,64)})]


def verify(vra, cc, root):
    for opt in (0,2):
        for arch in ("arm64", "arm64e"):
            folder = root / f"hfa-{arch}-{opt}"
            folder.mkdir()
            objects = []
            for name in ("hfa","hfa_caller"):
                obj = folder / (name+".o")
                run(cc,"-arch",arch,f"-O{opt}","-g","-fno-optimize-sibling-calls","-c",FIXTURES/(name+".c"),"-o",obj)
                objects.append(obj)
            image = folder / "hfa.dylib"
            run(cc,"-arch",arch,"-dynamiclib",*objects,"-o",image)
            run("dsymutil",image)
            if arch == "arm64":
                reference = image
                if platform.machine() != "arm64":
                    reference = folder / "native.dylib"
                    run(cc, f"-O{opt}", "-dynamiclib", FIXTURES/"hfa.c", FIXTURES/"hfa_caller.c", "-o", reference)
                native = ctypes.CDLL(str(reference))
                native.swap_xy.argtypes, native.swap_xy.restype = [Point], Point
                native.spread.argtypes, native.spread.restype = [Point], ctypes.c_double
            debug = folder / "hfa.dylib.dSYM/Contents/Resources/DWARF/hfa.dylib"
            for flags in ([], ["--debug-file", debug]):
                check(vra,image,flags,native)
    print("ARM64/ARM64e HFA layout, source mapping, caller uses and numeric swap/spread passed")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
