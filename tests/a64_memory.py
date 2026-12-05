"""Check A64 effective addresses, memory access order and successful writeback."""
import json
from pathlib import Path
import subprocess

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MASK = (1 << 64) - 1


def execute(ir, initial, memory):
    state = {f"{k}_in": v for k, v in initial.items()}
    state["memory_in"] = 0
    accesses = []

    def evaluate(e):
        kind, args, bits = e["op"], e["args"], e["bits"]
        if kind == "value":
            return state[args]
        if kind == "constant":
            return args
        assert kind == "apply", e
        op, inputs = args
        v = [evaluate(x) for x in inputs]
        mask = (1 << bits) - 1
        if op == "load":
            ptr = v[1]
            accesses.append(("read", ptr, bits))
            return int.from_bytes(bytes(memory[ptr + j] for j in range(bits // 8)), "little")
        if op == "store":
            width = inputs[2]["bits"]
            accesses.append(("write", v[1], width))
            for j, byte in enumerate(v[2].to_bytes(width // 8, "little")):
                memory[v[1] + j] = byte
            return 0
        if op == "sext":
            sign = 1 << (inputs[0]["bits"] - 1)
            return ((v[0] ^ sign) - sign) & mask
        if op in ("trunc", "zext"):
            return v[0] & mask
        if op in ("shl", "lshr", "ashr", "ror"):
            x, n = v
            if op == "shl":
                return (x << n) & mask
            if op == "lshr":
                return x >> n
            if op == "ashr":
                sign = 1 << (bits - 1)
                return (((x ^ sign) - sign) >> n) & mask
            return ((x >> n) | (x << (bits - n))) & mask
        if op == "sub":
            return (v[0] - v[1]) & mask
        if op == "xor":
            return v[0] ^ v[1]
        if op in ("add", "mul"):
            return (v[0] + v[1] if op == "add" else v[0] * v[1]) & mask
        if op == "abi_return_candidates":
            return v[0]
        raise AssertionError(e)

    for n in ir["blocks"][0]["nodes"]:
        assert n["kind"] in ("assign", "read", "store", "return"), n
        value = evaluate(n["expr"])
        if n["kind"] == "return":
            return value, accesses
        if n["dest"]:
            state[n["dest"]] = value
    raise AssertionError("missing return")


def verify(vra, cc, root):
    obj = root / "a64-memory.o"
    def compile_file(source, *flags):
        subprocess.run([cc, "-target", "aarch64-unknown-linux-gnu", *flags, "-c",
                        FIXTURES / source, "-o", obj], check=True)
    def query(cmd, fn, *options):
        return json.loads(subprocess.check_output([vra, cmd, obj, "--function", fn, "--json", *options]))
    def check(fn, regs, contents, expected, trace, written=None):
        for options in ([], ["--unoptimized"]):
            mem = dict(contents)
            value, accesses = execute(query("ir", fn, *options), regs, mem)
            assert value == expected and accesses == trace, (fn, value, expected, accesses, trace)
            if written is not None:
                assert mem == written, (fn, mem, written)
    def segment(address, value, width):
        return dict(enumerate(value.to_bytes(width // 8, "little"), address))

    compile_file("a64_memory.s")
    idx = query("disasm", "indexed")["instructions"]
    assert [(m["index_extend"], m["scale"]) for m in (idx[0]["operands"][1], idx[1]["operands"][1])] == [
        ("sxtw", 4), ("uxtw", 1)]
    base = 0x4000
    mem = segment(base - 4, 100, 32) | {base + 2: 5}
    check("indexed", {"x0": base, "x1": 0xffffffff, "x2": (7 << 32) | 2}, mem, 105,
          [("read", base - 4, 32), ("read", base + 2, 8)])
    written = segment(base - 2, 0xff81, 16) | {base + 2: 0x81}
    check("writeback", {"x0": base, "x1": 0xff81}, {}, (-127) & MASK,
          [("write", base - 2, 16), ("read", base - 2, 16),
           ("write", base + 2, 8), ("read", base + 2, 8)], written)
    mem = segment(base, 23, 64) | segment(base + 8, 4, 64)
    check("pair_base", {"x0": base}, mem, 27, [("read", base, 64), ("read", base + 8, 64)])
    mem = segment(base + 8, 0xfffffff9, 32) | segment(base + 12, 3, 32)
    check("signed_pair", {"x0": base}, mem, (-4) & MASK,
          [("read", base + 8, 32), ("read", base + 12, 32), ("write", base + 24, 64),
           ("write", base + 32, 64), ("read", base + 24, 64), ("read", base + 32, 64)],
          mem | segment(base + 24, (-7) & MASK, 64) | segment(base + 32, 3, 64))
    mem = {base + i: i + 7 for i in range(36)}
    dest = base + 256
    check("vector_copy", {"x0": base, "x1": dest + 32, "x2": 3}, mem, base + 32,
          [("read", base, 128), ("read", base + 16, 128), ("write", dest, 128),
           ("write", dest + 16, 128), ("read", base + 35, 8), ("write", dest + 32, 128)],
          mem | {dest + i: i + 7 for i in range(32)} | segment(dest + 32, 42, 128))
    mem = segment(base, 9, 64) | segment(base + 8, 11, 64) | segment(base + 16, 12, 64)
    check("discarded", {"x0": base}, mem, base + 20,
          [("read", base, 64), ("read", base + 8, 64), ("read", base + 16, 64)])
    pc = query("disasm", "literal")["instructions"][0]["operands"][1]["value"]
    check("literal", {}, segment(pc, 0xfffffffb, 32), (-5) & MASK, [("read", pc, 32)])
    overlap = subprocess.run([vra, "ir", obj, "--function", "overlap", "--json"], capture_output=True)
    if overlap.returncode == 0:
        assert any(n["kind"] == "opaque" for n in json.loads(overlap.stdout)["blocks"][0]["nodes"])
    else:
        assert overlap.returncode == 1 and b"no decodable instruction" in overlap.stderr

    compile_file("indexed.c", "-O2", "-ffreestanding")
    check("read_signed", {"x0": base, "x1": 0xfffffffd}, segment(base - 6, 0xfffe, 16),
          0xfffffffe, [("read", base - 6, 16)])
    offset = 0xfffffff0
    check("read_unsigned", {"x0": base, "x1": offset}, segment(base + 4*offset, 0xdeadbeef, 32),
          0xdeadbeef, [("read", base + 4*offset, 32)])
    print("AArch64 indexed, offset, pre/post-index, pair, literal and discarded reads passed")

    compile_file("a64_alu.s")
    for a, b, c, d in [(7, 2, 9, 0), (MASK, 0xffff, 0, 0x80000000),
                       (0x7fffffffffffffff, 0xffffff80, 1, 0xfedcba9876543210)]:
        sign_byte = ((b & 255) ^ 128) - 128
        acc = (a + 4 * sign_byte) & MASK
        word = (c - 2 * (b & 65535)) & 0xffffffff
        acc ^= ((d >> 13) | (d << 51)) & MASK
        signed_word = ((d & 0xffffffff) ^ 0x80000000) - 0x80000000
        word = (word + (signed_word >> 7)) & 0xffffffff
        check("transformed", {"x0": a, "x1": b, "x2": c, "x3": d},
              {}, (acc + (word >> 4)) & MASK, [])
    print("AArch64 scalar register extensions, shifts and rotates passed")
