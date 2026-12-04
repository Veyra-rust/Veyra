"""Compare lowered vector and floating-point results with known-source operations."""
import struct
import subprocess
import json
from pathlib import Path


def float_bits(value, width):
    return int.from_bytes(struct.pack("<f" if width == 32 else "<d", value), "little")


def bits_float(bits, width):
    return struct.unpack("<f" if width == 32 else "<d", bits.to_bytes(width // 8, "little"))[0]


def run_ir(ir, state):
    def evaluate(e):
        kind, args, width = e["op"], e["args"], e["bits"]
        if kind == "value":
            return state[args]
        if kind == "constant":
            return args
        assert kind == "apply", e
        op, inputs = args
        v = [evaluate(x) for x in inputs]
        if op == "packed_add_i32":
            return sum(((((v[0] >> bit) & 0xffffffff) + ((v[1] >> bit) & 0xffffffff)) & 0xffffffff) << bit
                       for bit in range(0, width, 32))
        if op in ("trunc", "zext"):
            return v[0] & ((1 << width) - 1)
        if op in ("arm_scalar_fp_write", "insert_low"):
            if op == "arm_scalar_fp_write":
                assert v[0] == 0
                return v[2]
            return (v[0] & ~((1 << inputs[1]["bits"]) - 1)) | v[1]
        if op == "abi_return_candidates":
            return v[1]
        if op == "fp_result":
            return v[0][0]
        if op == "fp_status":
            return v[0][1]
        family, operation, precision = op.split("_")
        assert family in ("aarch64", "sse") and operation in ("add", "mul")
        bits = int(precision[1:])
        x, y = bits_float(v[2], bits), bits_float(v[3], bits)
        return float_bits(x + y if operation == "add" else x * y, bits), v[1]

    for node in ir["blocks"][0]["nodes"]:
        assert node["kind"] != "opaque", node
        value = evaluate(node["expr"])
        if node["kind"] == "return":
            return value
        state[node["dest"]] = value
    raise AssertionError("missing return")


def verify(vra, cc, root):
    source = Path(__file__).resolve().parent / "fixtures/vector.c"
    obj = root / "vectors.o"
    for triple, vec, integer in [("x86_64-unknown-linux-gnu", "xmm", "rax"),
                                  ("aarch64-unknown-linux-gnu", "v", "x0")]:
        subprocess.run([cc, "-target", triple, "-O2", "-ffp-contract=off", "-ffreestanding",
                        "-c", source, "-o", obj], check=True)
        for name in ("lanes", "weighted", "sum_float"):
            ir = json.loads(subprocess.check_output([vra, "ir", obj, "--function", name, "--json"]))
            if name == "lanes":
                inputs = [(0, (1 << 128) - 1), (0x100000003, (1 << 128) - 1),
                          (0xfeedface00000000ffffffff80000000, 0x01010101eeeeeeee0000000180000000)]
            else:
                inputs = [(1.25, 2.0), (-3.5, .25), (0.0, -0.0), (1.0, 2**-24)]
            for a, b in inputs:
                if name == "lanes":
                    xs, ys = struct.unpack("<4I", a.to_bytes(16, "little")), struct.unpack("<4I", b.to_bytes(16, "little"))
                    expected = int.from_bytes(struct.pack("<4I", *[(x+y) % 2**32 for x,y in zip(xs,ys)]), "little")
                else:
                    width = 32 if name == "sum_float" else 64
                    expected = float_bits(a+b if width == 32 else (a+b)*b,width)
                    a, b = float_bits(a,width), float_bits(b,width)
                state = {vec+"0_in":a, vec+"1_in":b, integer+"_in":0, "mxcsr_in":0x1f80, "fpsr_in":0, "fpcr_in":0}
                assert run_ir(ir,state) == expected, (name,triple,a,b)
    print("SSE and AArch64 FP and packed integer value comparisons passed")
