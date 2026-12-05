"""Verify AArch32 predicates, byte-range decoding, and interworking against known fixtures."""
import json
from pathlib import Path
import subprocess

MASK = (1 << 32) - 1
CONDITIONS = ("eq", "ne", "arm_hs", "arm_lo", "negative", "nonnegative", "overflow",
              "no_overflow", "arm_hi", "arm_ls", "sge", "slt", "sgt", "sle")


def flags(a, b, subtract):
    total = a - b if subtract else a + b
    value = total & MASK
    negative = bool(value & (1 << 31))
    zero = value == 0
    carry = total >= 0 if subtract else total > MASK
    signed = lambda x: x if x < 1 << 31 else x - (1 << 32)
    exact = signed(a) - signed(b) if subtract else signed(a) + signed(b)
    overflow = not -(1 << 31) <= exact < (1 << 31)
    return dict(zip(CONDITIONS, (zero, not zero, carry, not carry, negative, not negative,
                                 overflow, not overflow, carry and not zero, not carry or zero,
                                 negative == overflow, negative != overflow,
                                 not zero and negative == overflow, zero or negative != overflow)))


def execute(ir, initial, memory):
    state = {**initial, "memory_in": 0}
    def evaluate(expr):
        op, args = expr["op"], expr["args"]
        if op == "value":
            return state[args]
        if op == "constant":
            return args
        assert op == "apply", expr
        kind, xs = args
        if kind == "when":
            return evaluate(xs[1] if evaluate(xs[0]) else xs[2])
        if kind == "store":
            ptr = evaluate(xs[1])
            assert ptr in memory, ("unexpected store", ptr)
            memory[ptr] = evaluate(xs[2])
            return 0
        if kind == "load":
            return memory[evaluate(xs[1])]
        vs = [evaluate(x) for x in xs]
        if kind.startswith("cc_"):
            return int(vs[0][kind[3:]])
        if kind.startswith("flags_"):
            assert kind in ("flags_sub", "flags_add"), kind
            return flags(*vs, kind == "flags_sub")
        if kind == "or":
            return vs[0] | vs[1]
        if kind == "add":
            return (vs[0] + vs[1]) & MASK
        if kind == "sub":
            return (vs[0] - vs[1]) & MASK
        raise AssertionError(expr)
    for n in ir["blocks"][0]["nodes"]:
        if n["kind"] == "return":
            return evaluate(n["expr"])
        assert n["kind"] in ("assign", "store", "nop"), n
        value = evaluate(n["expr"])
        if n["dest"] is not None:
            state[n["dest"]] = value
    raise AssertionError("missing return")


def verify(vra, cc, linker, root):
    source = Path(__file__).parent / "fixtures" / "arm_modes.s"
    obj, linked, stripped = [root / path for path in ("modes.o", "modes.elf", "stripped-arm.elf")]
    subprocess.run([cc, "-target", "armv7-none-linux-gnueabihf", "-c", source, "-o", obj], check=True)
    for path, options in [(linked, []), (stripped, ["--strip-all"])]:
        subprocess.run([linker, "-e", "call_thumb", *options, obj, "-o", path], check=True)
    def query(cmd, *args, path=linked):
        return json.loads(subprocess.check_output([vra, cmd, path, *args, "--json"]))
    syms = {s["name"]: s["address"] for s in query("symbols")}
    for mode in ("arm", "thumb"):
        compiled = root / ("conditional-" + mode + ".o")
        subprocess.run([cc, "-target", "armv7-none-linux-gnueabihf", "-m" + mode, "-O2",
                        "-ffreestanding", "-c", source.with_name("conditional.c"), "-o", compiled], check=True)
        ir = query("ir", "--function", "choose", path=compiled)
        for a, b in [(1, 3), (4, 3), (0xffffffff, 0xffffffff), (0xfffffffe, 0xffffffff)]:
            assert execute(ir, {"r0_in": a, "r1_in": b}, {}) == ((a + 3) & MASK if a < b else b)
    for name in ("choose_thumb", "wide_slots"):
        insns = query("disasm", "--function", name)["instructions"]
        for ins in insns:
            start, size = ins["address"], ins["size"]
            part = query("disasm", "--start-address", str(start), "--stop-address", str(start + size))
            assert part["instructions"] == [ins], (name, ins, part)
    pool = query("disasm", "--start-address", str(syms["literal_pool"]), "--limit", "1")
    assert pool["stop_reason"] == "mapped_data" and not pool["instructions"], pool
    scan = query("disasm", "--start-address", str(syms["guarded"]), "--stop-address", str(syms["literal_pool"] + 4))
    assert {i["arm_mode"] for i in scan["instructions"]} == {"arm", "thumb"}
    assert scan["next_address"] == syms["literal_pool"] and scan["stop_reason"] == "mapped_data"
    veneer = query("disasm", "--function", "veneer")
    assert [(i["mnemonic"], i["arm_mode"]) for i in veneer["instructions"]] == [
        ("bx", "thumb"), ("add", "arm"), ("bx", "arm")], veneer
    for opt in [[], ["--unoptimized"]]:
        for name in ("guarded", "flag_mask", "choose_thumb", "wide_slots"):
            ir = query("ir", "--function", name, *opt)
            for a in (0, 1, 4, 5, 0x7fffffff, 0x80000000, 0xfffffffc, 0xffffffff):
                b = 0x80000000
                if name == "guarded":
                    value = (a - 1 if a < 5 else a + 4) & MASK
                    read = a >= 5 and value == 0
                    memory = {8: 123} if read else {4: 0}
                    answer = execute(ir, {"r0_in": a, "r1_in": 4, "r2_in": 8}, memory)
                    assert answer == (123 if read else value)
                    assert memory == ({8: 123} if read else {4: value})
                elif name == "flag_mask":
                    for b in (a, b, 1, 0xffffffff):
                        bits = flags(a, b, True)
                        expected = sum(1 << n for n, cc in enumerate(CONDITIONS) if bits[cc])
                        assert execute(ir, {"r0_in": a, "r1_in": b}, {}) == expected
                else:
                    expected = ((a - 1 if a < 5 else a + 4) if name == "choose_thumb"
                                else (10 if a == 0 else a - 10))
                    assert execute(ir, {"r0_in": a}, {}) == expected & MASK
    cfg = query("cfg", "--function", "maybe_call")
    assert any(e["kind"] == "return" for block in cfg["blocks"] for e in block["edges"])
    ir = query("ir", "--function", "maybe_call")
    assert any(n["kind"] == "call_if" and n["expr"]["args"][0] == "guarded_effect"
               for b in ir["blocks"] for n in b["nodes"])
    for workers in (1, 4):
        functions = query("functions", "--workers", str(workers), path=stripped)
        assert {(f["address"], f["arm_mode"]) for f in functions} == {
            (syms["call_thumb"], "arm"), (syms["choose_thumb"], "thumb")}, functions
    decoded = query("disasm", "--function", str(syms["choose_thumb"]), path=stripped)
    assert decoded["instructions"] == query("disasm", "--function", "choose_thumb")["instructions"], decoded
    print("ARM predicates, skipped memory access, Thumb IT range starts, mapped data, veneers and stripped BLX calls passed")
