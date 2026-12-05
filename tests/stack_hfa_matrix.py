"""Check the Apple ABI stack boundary, machine addresses, and executable SSA."""

import argparse
import ctypes
from pathlib import Path
import platform
import re
import tempfile

from fp_call_matrix import execute
from macho_matrix import query, run
from vector_matrix import float_bits

FIXTURES = Path(__file__).parent / "fixtures"
CALLERS = ("invoke_delta", "invoke_offset", "invoke_twice", "patch_delta")


def offsets_from_otool(image):
    """Resolve SP-relative machine addresses independently of Veyra, in these straight-line TUs."""
    memory, calls, instructions = {}, {}, {}
    regs = {}
    for line in run("otool", "-tvV", image).decode().splitlines():
        if line.startswith("_") and line.endswith(":"):
            regs = {"sp": 0}
        ins = re.match(r"^([0-9a-f]+)\s+(\S+)\s*(.*)", line)
        if not ins:
            continue
        pc, op, args = int(ins[1], 16), ins[2], ins[3].split(";")[0].strip()
        args = re.sub(r"\bfp\b", "x29", re.sub(r"\blr\b", "x30", args))
        instructions[pc] = op
        if op == "bl":
            calls[pc] = regs["sp"]
            for i in range(19):
                regs.pop(f"x{i}", None)
        elif op in ("add", "sub", "mov"):
            values = args.split(", ")
            if values[1] in regs and (len(values) == 2 or values[2].startswith("#")):
                delta = int(values[2][1:], 0) if len(values) > 2 else 0
                regs[values[0]] = regs[values[1]] + (-delta if op == "sub" else delta)
            else:
                regs.pop(values[0], None)
        elif op.startswith(("st", "ld")):
            m = re.fullmatch(
                r"(.*), \[(\w+)(?:, #(-?(?:0x[0-9a-f]+|\d+)))?\](!)?(?:, #(-?(?:0x[0-9a-f]+|\d+)))?",
                args,
            )
            if not m or m[2] not in regs:
                continue
            base = regs[m[2]]
            off = int(m[3] or "0", 0)
            if m[4] or m[5]:
                regs[m[2]] = base + (off if m[4] else int(m[5], 0))
            spans = memory[pc] = []
            for reg in m[1].split(", "):
                width = 1 if op.endswith("b") else {"w": 4, "s": 4, "x": 8, "d": 8, "q": 16}[reg[0]]
                spans.append((base + off, width))
                off += width
                if op.startswith("ld"):
                    regs.pop(reg, None)
    return memory, calls, instructions


def check(vra, image, debug, native):
    flags = ["--debug-file", debug] if debug else []
    machine, sp, instructions = offsets_from_otool(image)
    names = (
        "delta",
        "delta_six",
        "delta_offset",
        "delta_wide",
        "invoke_six",
        "packed_offset",
        "invoke_packed",
        "word_delta",
        "invoke_words",
        *CALLERS,
    )

    def inspect(command, name, *more):
        return query(vra, command, image, "--function", name, *flags, *more)

    for raw in ([], ["--unoptimized"]):
        programs = {n: inspect("ir", n, *raw) for n in names}
        if debug:
            assert [arg["abi_register"] for arg in programs["delta_six"]["declaration"]["parameters"]][
                -2:
            ] == ["d6", "d7"]
            assert "stack_parameters" not in programs["delta_six"]
        (word_call,) = programs["invoke_words"]["stack_calls"]
        assert [(m["offset"], m["bits"], m.get("field")) for m in word_call["members"]] == [
            (0, 64, "x" if debug else None),
            (8, 64, "y" if debug else None),
        ]
        assert (
            execute(programs, "invoke_words", {"x0": 2, "x1": 9}, []) == native.invoke_words(2, 9) == 7
        )
        narrow = programs["packed_offset"]
        if debug:
            assert [(s["offset"], s["bits"]) for s in narrow["stack_parameters"]] == [
                (0, 8),
                (4, 32),
                (8, 32),
            ]
        sources = [
            (u["operand"], u["stack_offset"])
            for s in narrow["stack_parameters"]
            for r in s["reads"]
            for u in r["uses"]
            if u["operation"] == "aarch64_sub_f32"
        ]
        assert sorted(sources) == [(0, 8), (1, 4)]
        for s in narrow["stack_parameters"]:
            for r in s["reads"]:
                assert (r["offset"], r["bits"] // 8) in machine[r["instruction"]]
        for name, base in (("delta", 0), ("delta_wide", 0), ("delta_offset", 8)):
            p = programs[name]
            dec = inspect("decompile", name, *raw)
            sig = inspect("signature", name, *raw)
            slots = p["stack_parameters"]
            assert sig["stack_parameters"] == slots == dec["stack_parameters"]
            if name == "delta":
                assert sig["stack_callers"] == p["stack_callers"] == dec["stack_callers"]
            if debug:
                assert p["declaration"]["complete"] and not p["declaration"].get(
                    "register_arguments_only"
                )
                assert [(s["offset"], s["field"]) for s in slots if s.get("name") == "p"] == [
                    (base, "x"),
                    (base + 8, "y"),
                ]
            else:
                assert all(
                    "name" not in s and "field" not in s and "source_position" not in s for s in slots
                )
            uses = []
            for slot in slots:
                for r in slot["reads"]:
                    pc = r["instruction"]
                    assert (r["offset"], r["bits"] // 8) in machine[pc], (name, r, machine[pc])
                    for u in r["uses"]:
                        if u["operation"] != "aarch64_sub_f64":
                            continue
                        assert instructions[u["instruction"]] == "fsub"
                        assert u["bits"] == 64 and any(s["ir"] == r["ir"] for s in u["path"])
                        uses.append((u["operand"], u["stack_offset"]))
                        if debug and not raw:
                            (line,) = [l for l in dec["lines"] if "p.y - p.x" in l["text"]]
                            assert {pc, u["instruction"]} <= set(line["instructions"])
            assert sorted(uses) == [(0, base + 8), (1, base)], (name, uses)

        for name in CALLERS:
            p = programs[name]
            dest = "delta_offset" if name == "invoke_offset" else "delta"
            calls = p["stack_calls"]
            assert len(calls) == (2 if name == "invoke_twice" else 1)
            dec = inspect("decompile", name, *raw)
            assert dec["stack_calls"] == calls
            for call in calls:
                pc = call["instruction"]
                assert call in programs[dest]["stack_callers"]
                assert call["callee"] == programs[dest]["entry"]
                assert instructions[pc] == "bl"
                for m in call["members"]:
                    assert m["reads"] and bool(m.get("name")) == bool(debug)
                    if name == "patch_delta" and m["offset"] == 8:
                        parts = m["byte_pieces"]
                        assert [(s["offset"], s["size"]) for s in parts] == [(8, 7), (15, 1)]
                        assert not parts[0]["definitions"][0].get("value_uncertain")
                        assert parts[1]["definitions"][0]["value_uncertain"]
                        origins = [q["definitions"][0] for q in parts]
                    else:
                        assert not m["reaching"]["unknown"] and not m["reaching"]["may_be_unwritten"]
                        (origin,) = m["reaching"]["definitions"]
                        origins = [origin]
                    for w in origins:
                        assert (sp[pc] + w["offset"], w["size"]) in machine[w["instruction"]]
                        assert w["function"] == p["entry"] and w["instruction"] < pc
                        if call is calls[-1] and len(calls) == 2:
                            assert w["instruction"] > calls[0]["instruction"]
                        assert any(
                            {pc, w["instruction"]} <= set(l["instructions"]) for l in dec["lines"]
                        )
                if debug and name == "invoke_delta" and not raw:
                    assert any("(Point){ .x = x, .y = y }" in l["text"] for l in dec["lines"])

        for x, y, expected in ((2.0, 9.0, 7.5), (9.0, 2.0, -6.5)):
            regs = {f"v{i}": float_bits(v, 64) for i, v in enumerate((x, y, 0.5))}
            regs32 = {f"v{i}": float_bits(v, 32) for i, v in enumerate((x, y, 0.5))}
            assert (
                execute(programs, "invoke_packed", regs32, [])
                == float_bits(native.invoke_packed(x, y, 0.5), 32)
                == float_bits(expected, 32)
            )
            assert "stack_calls" not in programs["invoke_six"]
            assert (
                execute(programs, "invoke_six", regs, [])
                == float_bits(native.invoke_six(x, y, 0.5), 64)
                == float_bits(expected, 64)
            )
            for name in CALLERS:
                args = [x, y, 0.5]
                memory = {}
                if name == "patch_delta":
                    byte = ctypes.c_ubyte(0xC0)
                    args.append(ctypes.byref(byte))
                    memory[0x4000] = byte.value
                calls = []
                result = execute(programs, name, regs | {"x0": 0x4000}, calls, memory)
                want = getattr(native, name)(*args)
                assert result == float_bits(want, 64), (name, x, y, want, result)
                if name in ("invoke_delta", "invoke_offset"):
                    assert want == expected
                    off = 8 if name == "invoke_offset" else 0
                    assert [calls[0][1][f"sp+{off+i*8}"] for i in (0, 1)] == [
                        float_bits(v, 64) for v in (x, y)
                    ]
                if name == "invoke_twice":
                    assert want == 2 * (y - x)
                    assert [[args[f"sp+{i}"] for i in (0, 8)] for _, args in calls] == [
                        [float_bits(a, 64), float_bits(b, 64)] for a, b in ((x, y), (y, x))
                    ]


def verify(vra, cc, root):
    for opt in (0, 2):
        for arch in ("arm64", "arm64e"):
            folder = root / f"stack-{arch}-{opt}"
            folder.mkdir(exist_ok=True)
            objects = []
            for n in ("stack_hfa", "stack_hfa_caller"):
                obj = folder / (n + ".o")
                run(
                    cc,
                    "-arch",
                    arch,
                    f"-O{opt}",
                    "-g",
                    "-fno-optimize-sibling-calls",
                    "-c",
                    FIXTURES / (n + ".c"),
                    "-o",
                    obj,
                )
                objects.append(obj)
            image = folder / "delta.dylib"
            run(cc, "-arch", arch, "-dynamiclib", *objects, "-o", image)
            run("dsymutil", image)
            if arch == "arm64":
                ref = image
                if platform.machine() != "arm64":
                    ref = folder / "host.dylib"
                    run(
                        cc,
                        f"-O{opt}",
                        "-dynamiclib",
                        FIXTURES / "stack_hfa.c",
                        FIXTURES / "stack_hfa_caller.c",
                        "-o",
                        ref,
                    )
                native = ctypes.CDLL(str(ref))
                native.invoke_packed.argtypes = [ctypes.c_float] * 3
                native.invoke_packed.restype = ctypes.c_float
                native.invoke_words.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
                native.invoke_words.restype = ctypes.c_ulong
                for n in (*CALLERS, "invoke_six"):
                    f = getattr(native, n)
                    f.restype = ctypes.c_double
                    f.argtypes = [ctypes.c_double] * 3 + (
                        [ctypes.POINTER(ctypes.c_ubyte)] if n == "patch_delta" else []
                    )
            for debug in (None, folder / "delta.dylib.dSYM/Contents/Resources/DWARF/delta.dylib"):
                check(vra, image, debug, native)
    print(
        "ARM64/ARM64e stack arguments, paired transfers, byte overwrite, otool offsets and native results passed"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
