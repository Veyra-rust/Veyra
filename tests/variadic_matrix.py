"""Compare Apple scalar variadic stack snapshots, callee reads and executed IR."""

import argparse
import ctypes
from pathlib import Path
import platform
import tempfile

from fp_call_matrix import execute
from macho_matrix import query, run
from stack_hfa_matrix import offsets_from_otool
from vector_matrix import float_bits

FIXTURES = Path(__file__).parent / "fixtures"
NAMES = (
    "weighted",
    "relay",
    "relay_extra",
    "relay_loaded",
    "optional",
    "relay_optional",
    "relay_skip",
    "relay_none",
    "no_reads",
    "after_fixed",
    "relay_fixed",
)


def check(vra, image, dwarf, opt, reference):
    flags = ["--debug-file", dwarf] if dwarf else []

    def inspect(cmd, name, *args):
        return query(vra, cmd, image, "--function", name, *flags, *args)

    asm = {
        name: {i["address"]: i for i in inspect("disasm", name)["instructions"]} for name in NAMES
    }
    stores, call_sp, _ = offsets_from_otool(image)
    for raw in ([], ["--unoptimized"]):
        programs = {name: inspect("ir", name, *raw) for name in NAMES}
        leaf = programs["weighted"]
        dec = inspect("decompile", "weighted", *raw)
        sig = inspect("signature", "weighted", *raw)
        assert sig["stack_parameters"] == dec["stack_parameters"] == leaf["stack_parameters"]
        if dwarf:
            d = leaf["declaration"]
            assert d == sig["declaration"] == dec["declaration"]
            assert all(view["return_evidence"]["register"] == "d0" for view in (sig, leaf, dec))
            assert d["variadic"] and d["unnamed_stack_start"] == 0
            assert [(f["name"], f["type_name"]) for f in d["formals"]] == [("base", "int")]
            assert (
                d["return_type"]["name"] == "double" and leaf["signature"]["fp_result_bits"] == 64
            )
            assert "double weighted(int base, ...)" in dec["lines"][0]["text"]
            assert "..." in inspect("decompile", "no_reads", *raw)["lines"][0]["text"]
        else:
            assert "declaration" not in leaf and "..." not in dec["lines"][0]["text"]

        for name in ("relay", "relay_extra", "relay_loaded"):
            (c,) = programs[name]["stack_calls"]
            (call,) = [n for b in programs[name]["blocks"] for n in b["nodes"] if n.get("call")]
            assert call["call"]["result_register"] == "d0"
            if dwarf:
                assert call["call"]["return_type"]["name"] == "double" and call["call"]["variadic"]
            assert c["instruction"] in asm[name] and c in leaf["stack_callers"]
            assert c["source_arity"] is None
            members = c["members"]
            assert [(m["offset"], m["bits"]) for m in members] == [(0, 32), (8, 64), (16, 32)]
            output = inspect("decompile", name, *raw)
            assert output["stack_calls"] == [c]
            sites = {c["instruction"]}
            for m, operation in zip(members, ("add", "aarch64_mul_f64", "sub")):
                if dwarf:
                    assert m["unnamed_slot_bytes"] == 8
                else:
                    assert "unnamed_slot_bytes" not in m and m.get("source_position") is None
                assert m["supply"] == "observed_store", (name, m)
                (w,) = m["reaching"]["definitions"]
                assert w["offset"] == m["offset"] and w["size"] in (4, 8)
                assert (call_sp[c["instruction"]] + m["offset"], w["size"]) in stores[
                    w["instruction"]
                ]
                assert asm[name][w["instruction"]]["mnemonic"].startswith("st")
                sites.add(w["instruction"])
                (r,) = m["reads"]
                assert r["bits"] == m["bits"] and asm["weighted"][r["instruction"]][
                    "mnemonic"
                ].startswith("ld")
                assert not r.get("guards")
                (use,) = r["uses"]
                assert use["operation"] == operation and use["stack_offset"] == m["offset"]
                assert use["instruction"] in asm["weighted"] and r["instruction"] in [
                    p["instruction"] for p in use["path"]
                ]
                if opt == 2 and m["offset"] in (8, 16):
                    assert asm["weighted"][r["instruction"]]["writeback"] != 0
            scale = members[1]["value_flow"]
            (conversion,) = scale["conversions"]
            assert (conversion["operation"], conversion["from_bits"], conversion["to_bits"]) == (
                "fcvt",
                32,
                64,
            )
            assert (
                asm[name][conversion["instruction"]]["mnemonic"] == "fcvt"
                and scale["source_register"] == "v0"
            )
            sites.add(conversion["instruction"])
            if dwarf:
                assert scale["source_parameter"] == "scale" and scale["promoted_to"] == "double"
                assert members[0]["value_flow"]["promoted_to"] == "int"
            else:
                assert scale["source_type"] is None
            if name == "relay_loaded":
                assert members[2]["reaching"]["definitions"][0]["value_uncertain"]
            else:
                assert [m["value_flow"]["source_register"] for m in (members[0], members[2])] == [
                    "x1",
                    "x2",
                ]
            extra = c.get("unconsumed_candidates", [])
            assert [v["offset"] for v in extra] == ([24] if name == "relay_extra" else [])
            for v in extra:
                (w,) = v["reaching"]["definitions"]
                sites.add(w["instruction"])
                assert v["stored_bytes"] == w["size"] and w["size"] in (4, 8)
                assert (call_sp[c["instruction"]] + 24, w["size"]) in stores[w["instruction"]]
                assert "x3_in" in str(w["value"])
            assert any(sites <= set(line["instructions"]) for line in output["lines"])
        (opt_slot,) = programs["optional"]["stack_parameters"]
        (r,) = opt_slot["reads"]
        (guard,) = r["guards"]
        branch = next(b for b in programs["optional"]["blocks"] if b["address"] == guard["from"])
        (edge,) = [e for e in branch["edges"] if e["target"] == guard["to"]]
        assert edge["kind"] == guard["kind"] and guard["to"] == r["block"]
        # No stack storage is needed on the branch that skips va_arg.
        assert execute(programs, "optional", {"x0": 0}, [], {}) == 17
        (skipped,) = programs["relay_skip"]["stack_calls"][0]["members"]
        assert skipped["supply"] in ("unconfirmed", "overlaps_caller_read")
        assert execute(programs, "relay_skip", {}, []) == reference.relay_skip() == 19
        if dwarf:
            (line,) = [
                l["text"]
                for l in inspect("decompile", "relay_skip", *raw)["lines"]
                if "optional(" in l["text"]
            ]
            assert "argument supply unconfirmed" in line and "unknown_unnamed_at" not in line
            mixed = inspect("ir", "read_width", *raw)
            (widths,) = mixed["stack_parameters"]
            assert widths["offset"] == 0 and widths["unnamed_slot_bytes"] == 8
            if opt == 0:
                assert {r["bits"] for r in widths["reads"]} == {32, 64}
            (zero,) = programs["relay_none"]["stack_calls"]
            assert not zero["members"] and not zero.get("unconsumed_candidates")
            prefix = programs["after_fixed"]["declaration"]
            assert prefix["unnamed_stack_start"] == 8
            assert [
                (s["offset"], s.get("unnamed_slot_bytes"))
                for s in programs["after_fixed"]["stack_parameters"]
            ] == [(0, None), (8, 8)]
        for base, left, scale, right, expected in ((10, -3, 1.5, 2, 7.5), (4, 6, 0.5, -2, 6.0)):
            regs = {
                "x0": base,
                "x1": left & 0xFFFFFFFF,
                "x2": right & 0xFFFFFFFF,
                "v0": float_bits(scale, 32),
            }
            for name in ("relay", "relay_extra", "relay_loaded"):
                extra = [143] if name == "relay_extra" else []
                mem = {}
                if name == "relay_loaded":
                    edge_value = ctypes.c_int(right)
                    ref = reference.relay_loaded(base, left, scale, ctypes.byref(edge_value))
                    supplied = regs | {"x2": 0x4000}
                    mem.update({0x4000 + i: b for i, b in enumerate(bytes(edge_value))})
                else:
                    supplied = regs | {"x3": 143}
                    ref = getattr(reference, name)(base, left, scale, right, *extra)
                assert ref == expected + (scale if extra else 0)
                calls = []
                got = execute(programs, name, supplied, calls, mem)
                assert got == float_bits(ref, 64), (image, name, raw, got, ref)
                target, values = calls[0]
                assert target == "weighted" and values["sp+8"] == float_bits(scale, 64)
                assert [values[k] for k in ("sp+0", "sp+16")] == [
                    left & 0xFFFFFFFF,
                    right & 0xFFFFFFFF,
                ]
        for take in (0, 1):
            got = execute(programs, "relay_optional", {"x0": take, "x1": 65}, [])
            assert got == reference.relay_optional(take, 65) == (66 if take else 17)
        if dwarf:
            assert (
                execute(programs, "relay_fixed", {"x0": 9, "x1": 23}, [])
                == reference.relay_fixed(9, 23)
                == 14
            )
            assert execute(programs, "relay_none", {"v0": float_bits(1.25, 64)}, []) == float_bits(
                2.5, 64
            )


def verify(vra, cc, root):
    for opt in (0, 2):
        for arch in ("arm64", "arm64e"):
            folder = root / f"varargs-{arch}-{opt}"
            folder.mkdir(exist_ok=True)
            objects = []
            for stem in ("weighted", "weighted_caller"):
                obj = folder / (stem + ".o")
                run(cc, "-arch", arch, f"-O{opt}", "-g", "-c", FIXTURES / (stem + ".c"), "-o", obj)
                objects.append(obj)
            image = folder / "weighted.dylib"
            run(cc, "-arch", arch, "-dynamiclib", *objects, "-o", image)
            run("dsymutil", image)
            if arch == "arm64":
                host = image
                if platform.machine() != arch:
                    host = folder / "host.dylib"
                    run(
                        cc,
                        f"-O{opt}",
                        "-dynamiclib",
                        FIXTURES / "weighted.c",
                        FIXTURES / "weighted_caller.c",
                        "-o",
                        host,
                    )
                ref = ctypes.CDLL(str(host))
                args = [ctypes.c_int, ctypes.c_short, ctypes.c_float, ctypes.c_byte]
                for name, types in (
                    ("relay", args),
                    ("relay_extra", args + [ctypes.c_int]),
                    ("relay_loaded", args[:3] + [ctypes.POINTER(ctypes.c_int)]),
                ):
                    fun = getattr(ref, name)
                    fun.argtypes, fun.restype = types, ctypes.c_double
            debug = folder / "weighted.dylib.dSYM/Contents/Resources/DWARF/weighted.dylib"
            for companion in (None, debug):
                check(vra, image, companion, opt, ref)
    print(
        "ARM64/ARM64e variadic declarations, stack byte provenance, guarded reads, promotions and native weighted results passed"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
