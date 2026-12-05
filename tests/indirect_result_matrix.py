"""Exercise x8 at real call boundaries with the separately compiled caller and callee."""
import argparse
import ctypes
from pathlib import Path
import platform
import tempfile

from fp_call_matrix import execute
from macho_matrix import query, run
from vector_matrix import float_bits

FIXTURES = Path(__file__).parent / "fixtures"
FIELDS = ("first", "second", "diff")
CALLERS = ("weigh", "weigh_forward", "overwrite", "partial_overwrite")


class Triplet(ctypes.Structure):
    _fields_ = [(name, ctypes.c_double) for name in FIELDS]


def nodes(program):
    return [n for b in program["blocks"] for n in b["nodes"]]


def check(vra, image, flags, native):
    def inspect(command, name, *extra):
        return query(vra, command, image, "--function", name, *flags, *extra)

    for raw in ([], ["--unoptimized"]):
        names = ("pack", "staged", "forward_words", "fp_pack", "nested_pack", "paired_pack", *CALLERS)
        programs = {name: inspect("ir", name, *raw) for name in names}
        leaf = programs["pack"]
        storage = leaf["result_storage"]
        assert storage["entry_address"]["args"] == "x8_in"
        assert storage["byte_size"] == (24 if flags else None)
        assert [(f["offset"], f["size"], f.get("name")) for f in storage["fields"]] == [
            (8*i, 8, name if flags else None) for i, name in enumerate(FIELDS)]
        assert inspect("signature", "pack", *raw)["result_storage"] == storage
        dec = inspect("decompile", "pack", *raw)
        assert dec["result_storage"] == storage
        writes = {w["offset"]: w for w in storage["writes"]}
        diff = writes[16]
        assert diff["value"]["args"][0] == "sub"
        assert [v["args"] for v in diff["value"]["args"][1]] == ["x0_in", "x1_in"]
        assert diff["instruction"] in diff["definition_instructions"]
        assert len({w["ir"] for w in writes.values()}) == 3
        if flags:
            assert leaf["declaration"]["return_type"]["name"] == "Words"
            assert [p["name"] for p in leaf["declaration"]["parameters"]] == ["a", "b"]
            assert leaf["return_evidence"]["exits"][0]["register_value"]["args"] == "x8_in"
            assert [p["abi_register"] for p in programs["fp_pack"]["declaration"]["result_lanes"]] == [
                "d0", "d1", "d2"]
            assert "result_storage" not in programs["fp_pack"]
            assert programs["nested_pack"]["declaration"]["result_storage"]["byte_size"] == 24
            assert programs["nested_pack"]["result_storage"]["writes"]
            native_fp = native.fp_pack(11., 3.)
            regs = {"v0": float_bits(11., 64), "v1": float_bits(3., 64)}
            assert execute(programs, "fp_pack", regs, []) == {
                f"v{i}": float_bits(getattr(native_fp, field), 64) for i, field in enumerate(FIELDS)}

            assert any("result_storage->diff" in l["text"] for l in dec["lines"])
        else:
            assert "grouping unknown" in " ".join(l["text"] for l in dec["lines"])

        pair = {w["offset"]:w for w in programs["paired_pack"]["result_storage"]["writes"]}
        assert set(pair) == {0, 8, 16}
        assert pair[0]["instruction"] == pair[8]["instruction"] and pair[0]["ir"] != pair[8]["ir"]
        assert [pair[off]["value"]["args"] for off in (0, 8)] == ["x0_in", "x1_in"]

        staged = programs["staged"]["result_storage"]
        assert [w["offset"] for w in staged["writes"]] == [16, 0, 8]
        ranges = {r["offset"]: r for r in staged["exits"][0]["ranges"]}
        assert all(not r["unknown"] and len(r["definitions"]) == 1 for r in ranges.values())
        assert {off for off, r in ranges.items() if r["may_be_unwritten"]} == {8}
        edge, = ranges[8]["unwritten_paths"]
        assert edge["function"] == programs["staged"]["entry"]
        assert int(edge["predecessor"], 16) != edge["join_block"]

        for name in (*CALLERS, "forward_words"):
            p = programs[name]
            call, = [n for n in nodes(p) if n["kind"] == "call"]
            interface = call["call"]
            site = call["sources"][0]
            assert interface["result_location"] == {"operand": 3, "instruction": site, "register": "x8"}
            assert [(a["register"], a["position"]) for a in interface["parameters"]] == [("x0",0), ("x1",1)]
            if name == "forward_words":
                code = inspect("disasm", name)["instructions"]
                insn = next(i for i in code if i["address"] == site)
                assert interface.get("tail_transfer", False) == (insn["mnemonic"] == "b")
                for r in p["result_storage"]["exits"][0]["ranges"]:
                    origin, = r["definitions"]
                    assert origin["function"] == leaf["entry"] and origin["via_calls"] == [site]
                continue
            accesses = p["storage_accesses"]
            loads = {a["offset"]: a for a in accesses if a["kind"] == "load"}
            assert set(loads) == ({8} if name == "partial_overwrite" else {0, 8, 16})
            for offset, load in loads.items():
                assert load["call_site"] == site and load["size"] == 8
                assert load.get("name") == (FIELDS[offset//8] if flags else None)
                r = load["reaching"]
                if name == "partial_overwrite":
                    assert r["unknown"] and not r["definitions"]
                    pieces = load["byte_pieces"]
                    assert [(part["offset"],part["size"]) for part in pieces] == [(8,1),(9,1),(10,6)]
                    for part, writer in zip(pieces, [leaf["entry"],p["entry"],leaf["entry"]]):
                        w, = part["definitions"]
                        assert w["function"] == writer and not part["unknown"]
                    assert any(a["kind"] == "store" and a["offset"] == 9 and a["size"] == 1 for a in accesses)
                    continue
                origin, = r["definitions"]
                assert not r["unknown"] and not r["may_be_unwritten"]
                if name == "overwrite" and offset == 8:
                    assert origin["function"] == p["entry"]
                    val = origin["value"]
                    if val["op"] == "apply" and val["args"][0] == "zext":
                        val, = val["args"][1]
                    assert val["op"] == "constant" and val["args"] == 17
                else:
                    assert origin["instruction"] == writes[offset]["instruction"]
                    assert origin["ir"] == writes[offset]["ir"]
                    assert origin["via_calls"][0] == site
                    assert len(origin["via_calls"]) == (2 if name == "weigh_forward" else 1)
            if name == "weigh":
                rendered = inspect("decompile", name, *raw)
                assert rendered["storage_accesses"] == accesses
                for load in loads.values():
                    assert any(load["instruction"] in l["instructions"] for l in rendered["lines"])
                assert any(a["caller"] == p["entry"] and a["ir"] == loads[16]["ir"]
                           for a in storage["caller_reads"])

        for a, b, expected in ((11,3,49), (9,5,35)):
            for name in CALLERS:
                reference = getattr(native, name)(a, b)
                if name in ("weigh", "weigh_forward"):
                    assert reference == expected
                assert execute(programs, name, {"x0":a, "x1":b}, []) == reference, (name, a, b, reference)
        for b in (0, 3):
            base = 0x4000
            memory = {base+i: 0xa5 for i in range(24)}
            execute(programs, "staged", {"x0":11, "x1":b, "x8":base}, [], memory)
            words = [int.from_bytes(bytes(memory[base+off+i] for i in range(8)), "little")
                     for off in (0,8,16)]
            assert words == [11, b or 0xa5a5a5a5a5a5a5a5, 11-b]


def verify(vra, cc, root):
    for opt in (0, 2):
        for arch in ("arm64", "arm64e"):
            folder = root / f"result-{arch}-{opt}"
            folder.mkdir(exist_ok=True)
            objects = []
            for name in ("indirect_result", "indirect_caller"):
                obj = folder / (name+".o")
                run(cc, "-arch", arch, f"-O{opt}", "-g", "-c", FIXTURES/(name+".c"), "-o", obj)
                objects.append(obj)
            image = folder / "words.dylib"
            run(cc, "-arch", arch, "-dynamiclib", *objects, "-o", image)
            run("dsymutil", image)
            if arch == "arm64":
                reference = image
                if platform.machine() != "arm64":
                    reference = folder / "host.dylib"
                    run(cc, f"-O{opt}", "-dynamiclib", FIXTURES/"indirect_result.c",
                        FIXTURES/"indirect_caller.c", "-o", reference)
                native = ctypes.CDLL(str(reference))
                native.fp_pack.argtypes, native.fp_pack.restype = [ctypes.c_double]*2, Triplet
                for name in CALLERS:
                    f = getattr(native, name)
                    f.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                    f.restype = ctypes.c_uint64
            dwarf = folder/"words.dylib.dSYM/Contents/Resources/DWARF/words.dylib"
            for flags in ([], ["--debug-file", dwarf]):
                check(vra, image, flags, native)
    print("ARM64/ARM64e x8 result storage, forwarding, overwrites, conditional writes and native values passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
