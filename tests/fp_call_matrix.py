"""Execute scalar FP SSA across direct calls and supplied runtime callbacks and compare the resulting bits."""
import ctypes
from pathlib import Path
import tempfile

from macho_matrix import query, run
from vector_matrix import bits_float, float_bits

FIXTURES = Path(__file__).parent / "fixtures"
POISON = 0xdeadbeefc0ffeeead15ea5edabad1dea


def execute(programs, name, registers, calls, memory=None, sp=0x10000, *, candidate_register=None, runtime_targets=None):
    p = programs[name]
    blocks = {b["address"]: b for b in p["blocks"]}
    state = {f"{r}_in": v for r, v in registers.items()}
    state.update(sp_in=sp, memory_in=0, fpcr_in=0, fpsr_in=0)
    if memory is None:
        memory = {}

    def read(e):
        op, v, w = e["op"], e["args"], e["bits"]
        if op == "value":
            if v.endswith("_in"):
                return state.get(v, POISON)
            return state[v]
        if op == "constant":
            return v
        if op == "unknown":
            assert v == "call-clobbered upper SIMD bits", e
            return POISON
        op, args = v
        a = [read(x) for x in args]
        if op == "abi_return_candidates":
            # The test harness knows the real caller ABI even in a stripped image.
            assert candidate_register in ("x0", "v0")
            return a[0 if candidate_register == "x0" else 1]
        if op in ("hfa_return", "observed_fp_lanes"):
            lanes = p["signature"]["result_lanes"]
            assert len(lanes) == len(a)
            return {lane["register"]: value for lane, value in zip(lanes, a)}
        if op in ("zext", "trunc"):
            return a[0] % (1 << w)
        if op == "sext":
            width = args[0]["bits"]
            return ((a[0] ^ (1 << (width-1))) - (1 << (width-1))) % (1 << w)
        if op == "or":
            return a[0] | a[1]
        if op == "insert_low":
            mask = (1 << args[1]["bits"]) - 1
            return a[0] & ~mask | a[1] & mask
        if op == "arm_scalar_fp_write":
            assert a[0] == 0
            return a[2]
        if op == "fp_result":
            return a[0][0]
        if op == "fp_status":
            return a[0][1]
        if op.startswith("aarch64_"):
            _, operation, fmt = op.split("_")
            width = int(fmt[1:])
            assert a[0] == 0
            if operation in ("fcvt", "scvtf"):
                src_width = args[2]["bits"]
                if operation == "fcvt":
                    num = bits_float(a[2], src_width)
                else:
                    num = (a[2] ^ (1 << (src_width-1))) - (1 << (src_width-1))
                return float_bits(num, width), a[1]
            x, y = (bits_float(v, width) for v in a[2:])
            return float_bits({"add": lambda: x+y, "sub": lambda: x-y, "mul": lambda: x*y}[operation](), width), a[1]
        if op in ("load", "stack_argument"):
            return int.from_bytes(bytes(memory[a[1]+i] for i in range(w//8)), "little")
        if op == "store":
            size = args[2]["bits"]//8
            for i, byte in enumerate((a[2] % (1 << (8*size))).to_bytes(size, "little")):
                memory[a[1]+i] = byte
            return a[0]+1
        if op in ("add", "sub"):
            return (a[0]+a[1] if op == "add" else a[0]-a[1]) % (1 << w)
        if op == "mul":
            return (a[0]*a[1]) % (1 << w)
        if op == "shl":
            return (a[0] << a[1]) % (1 << w)
        if op == "select":
            return a[1] if a[0] else a[2]
        if op in ("cc_eq", "cc_ne"):
            left, right = a[0]
            return (left == right) == (op == "cc_eq")
        if op == "void":
            return None
        if op == "flags_sub":
            return tuple(a)
        if op == "indirect_result":
            return a[0]
        if op in ("eq", "ne"):
            return (a[0] == a[1]) == (op == "eq")
        if op.startswith("ptrauth_"):
            return a[0]
        raise AssertionError((name, op))

    pc, pred = p["entry"], "entry"
    for _ in range(len(blocks)+1):
        block = blocks[pc]
        phis = {}
        for n in block["nodes"]:
            if n["kind"] == "phi" and n["expr"]["args"][0] == "phi":
                val = n["expr"]["args"][1][n["incoming"].index(pred)]
                phis[n["dest"]] = read(val)
        state.update(phis)
        taken = True
        for n in block["nodes"]:
            kind = n["kind"]
            if n["dest"] in phis or kind in ("jump", "guard"):
                continue
            if kind == "call":
                c = n["call"]
                inputs = n["expr"]["args"][1]
                if "indirect_target" in c:
                    address = read(inputs[c["indirect_target"]["operand"]])
                    target = runtime_targets[address]
                else:
                    target = c["name"].lstrip("_")
                supplied = {a["register"]: read(inputs[a["position"]+1]) for a in c["parameters"]}
                if "message" in n:
                    target = runtime_targets[(supplied["x0"], supplied["x1"])]
                location = c.get("result_location")
                if location:
                    supplied[location["register"]] = read(inputs[location["operand"]])
                stack = {}
                child_sp = sp
                for slot in c.get("stack_parameters", []):
                    expr = inputs[slot["position"]+1]
                    assert expr["args"][0] == "stack_argument"
                    child_sp = read(expr["args"][1][1])-slot["offset"]
                    stack[f'sp+{slot["offset"]}'] = read(expr)
                calls.append((target, supplied | stack))
                low = execute(programs, target, supplied, calls, memory, child_sp,
                              candidate_register=candidate_register, runtime_targets=runtime_targets)
                for out in n["outputs"]:
                    state[out] = 0 if out.startswith(("fpcr_", "fpsr_", "memory_")) else POISON
                if (c.get("return_type") or {}).get("name") == "void":
                    assert low is None and c.get("result_ssa") is None
                    continue
                if location:
                    if c["result_ssa"]:
                        state[c["result_ssa"]] = low
                    continue
                if c.get("result_members"):
                    assert set(low) == {m["register"] for m in c["result_members"]}
                    for member in c["result_members"]:
                        dest, reg, bits = member["ssa"], member["register"], member["bits"]
                        assert dest == f"{reg}_{n['id']}" and dest in n["outputs"]
                        mask = (1 << bits) - 1
                        state[dest] = (POISON & ~mask) | (low[reg] & mask)
                    continue
                assert c["result_ssa"] in n["outputs"]
                if c["result_register"] in ("w0","x0"):
                    state[c["result_ssa"]] = low
                    continue
                width = 64 if c["result_register"] == "d0" else 32
                assert c["result_register"] in ("s0", "d0") and c["result_ssa"].startswith("v0_")
                state[c["result_ssa"]] = POISON >> width << width | low
                continue
            value = read(n["expr"])
            if kind == "return":
                return value
            if kind == "branch":
                taken = bool(value)
            if n["dest"]:
                state[n["dest"]] = value
                if n["dest"].startswith("sp_"):
                    sp = value
        edge = block["edges"][0 if taken else 1]
        pred, pc = hex(pc), edge["target"]
    raise AssertionError(name)


def check(vra, image, debug, opt, ref):
    flags = ("--debug-file", debug) if debug else ()
    names = ("add_pair", "sub_pair", "adjust", "mixed", "single_caller", "fp_identity", "single_identity", "forward_pair")
    asm = {s: query(vra, "disasm", image, "--function", s)["instructions"] for s in names}
    for raw in (False, True):
        extra = ("--unoptimized",) if raw else ()
        programs = {}
        for s in names:
            opts = ("--function", s, *flags, *extra)
            p = programs[s] = query(vra, "ir", image, *opts)
            sig = query(vra, "signature", image, *opts)
            dec = query(vra, "decompile", image, *opts)
            assert sig["return_evidence"] == dec["return_evidence"] == p["return_evidence"]
            e = p["return_evidence"]
            width = 32 if s in ("sub_pair", "single_caller", "single_identity") else 64
            if s == "fp_identity" and not debug and opt == 2:
                assert e["declared_type"] is None and "fp_result_bits" not in p["signature"]
                continue
            reg = "s0" if width == 32 else "d0"
            assert e["register"] == reg and e["backing_register"] == "v0", (s, e)
            assert all(x["register_value"]["bits"] == 128 and x["value"]["bits"] == width for x in e["exits"])
            assert p["signature"]["fp_result_bits"] == width
            decl = e["declared_type"]
            if debug:
                assert decl["floating_point"] and decl["bits"] == width
                if s == "adjust":
                    assert [x["abi_register"] for x in p["declaration"]["parameters"]] == ["w0", "d0", "d1"]
            else:
                assert decl is None
            if s.endswith("identity"):
                assert all(x["origin"] == "unchanged_input" for x in e["exits"]), (s,e)
            elif s == "forward_pair":
                assert all(x["origin"] == "forwarded_call_result" for x in e["exits"])
            else:
                nodes = [n for b in p["blocks"] for n in b["nodes"]]
                assert any(n["kind"] == "fp_status" for n in nodes)
                assert all(n["expr"]["args"][1][0]["bits"] == 32 and n["expr"]["args"][1][1]["bits"] == 32
                           for n in nodes if n["kind"] == "fp_eval")
                assert all(n["kind"] != "opaque" for n in nodes)
            text = "\n".join(l["text"] for l in dec["lines"])
            if s == "add_pair" and not raw:
                if debug:
                    assert "double add_pair(double a, double b)" in text and "a + b" in text, text
                else:
                    assert "d0_in + d1_in" in text and "source return type unknown" in text, text
            if s == "mixed":
                c, = [n["call"] for b in p["blocks"] for n in b["nodes"] if n["kind"] == "call"]
                assert [x["abi_register"] for x in c["parameters"]] == ["w0", "d0", "d1"]
                if not debug:
                    assert c["source_order_unknown"] and "source order unknown" in text
                if not raw and opt == 2:
                    moves = [i for i in asm[s] if i["mnemonic"] == "mov" and ".16b" in i["arguments"]]
                    if moves:
                        lines = [l for l in dec["lines"] if "adjust(" in l["text"]]
                        assert {i["address"] for i in moves} <= set(lines[0]["instructions"]), lines
                    bl, = [i for i in asm[s] if i["mnemonic"] == "bl"]
                    assert any("adjust(" in l["text"] and bl["address"] in l["instructions"] for l in dec["lines"])
            if s in ("adjust", "sub_pair"):
                caller = "mixed" if s == "adjust" else "single_caller"
                call, = [i for i in asm[caller] if i["mnemonic"] == "bl"]
                use, = [i for i in asm[caller] if i["mnemonic"] in ("fadd", "fmul")]
                assert any(u["call_instruction"] == call["address"] and u["use_instruction"] == use["address"]
                           and u["observed_bits"] == width for u in e["caller_uses"]), e
        if debug:
            declared = query(vra,"signature",image,"--function","interleaved",*flags)["declaration"]
            assert [a["abi_register"] for a in declared["parameters"]] == ["d0","w0","s1","w1","d2","s3","d4","s5","d6"]
            ninth = query(vra,"ir",image,"--function","ninth_fp",*flags)["declaration"]
            assert ninth["return_type"]["name"] == "double" and ninth["complete"]
            assert len(ninth["parameters"]) == 8 and ninth["formals"][8]["operand_count"] == 1
            slot, = ninth["stack_parameters"]
            assert (slot["name"],slot["offset"],slot["bits"]) == ("stack_arg",0,64)
        other = query(vra,"ir",image,"--function","store_sum",*flags,*extra)
        assert other["return_evidence"]["register"] == "x0" and "fp_result_bits" not in other["signature"]

        for a,b in [(5.25,1.75), (-3.75, 0.5), (1.0,2**-24)]:
            for width, name in ((64,"mixed"),(32,"single_caller")):
                raw_a, raw_b = float_bits(a,width), float_bits(b,width)
                for mode in (0,1):
                    regs = {"x0":mode, "v0": (POISON >> width << width) | raw_a,
                            "v1": (POISON >> width << width) | raw_b}
                    calls = []
                    actual = execute(programs,name,regs,calls)
                    if width == 64:
                        expected = ref.mixed(mode,a,b)
                        assert calls == [("adjust",{"x0":mode, "v0":raw_b,"v1":raw_a})]
                    else:
                        expected = ref.single_caller(a,b)
                        assert calls == [("sub_pair",{"v0":raw_b,"v1":raw_a})]
                    assert actual == float_bits(expected,width), (name,actual,expected,calls)
            for width, name in ((32,"single_identity"),(64,"fp_identity"),(64,"add_pair"),(64,"forward_pair")):
                if name == "fp_identity" and not debug and opt == 2:
                    continue
                actual = execute(programs,name,{"v0":float_bits(a,width),"v1":float_bits(b,width)},[])
                assert actual == float_bits(ref.add_pair(a,b) if name in ("add_pair","forward_pair") else a,width)


def verify(vra, cc, root):
    native = root / "fp-reference.dylib"
    run(cc, "-dynamiclib", FIXTURES / "fp_calls.c", FIXTURES / "fp_caller.c", "-o", native)
    ref = ctypes.CDLL(str(native))
    for name, args, ret in [("mixed",[ctypes.c_uint,ctypes.c_double,ctypes.c_double],ctypes.c_double),
                            ("add_pair",[ctypes.c_double]*2,ctypes.c_double),
                            ("single_caller",[ctypes.c_float]*2,ctypes.c_float)]:
        f = getattr(ref,name)
        f.argtypes, f.restype = args, ret
    for arch in ("arm64","arm64e"):
        for opt in (0,2):
            folder = root / f"fp-{arch}-{opt}"
            folder.mkdir()
            objs = []
            for s in ("fp_calls","fp_caller"):
                obj = folder / (s+".o")
                run(cc,"-arch",arch,"-g",f"-O{opt}","-fno-optimize-sibling-calls","-c",FIXTURES/(s+".c"),"-o",obj)
                objs.append(obj)
            image = folder / "fp.dylib"
            run(cc,"-arch",arch,"-dynamiclib",*objs,"-o",image)
            run("dsymutil",image)
            for debug in (None, folder/"fp.dylib.dSYM/Contents/Resources/DWARF/fp.dylib"):
                check(vra,image,debug,opt,ref)
            db = folder / "fp.sqlite"
            companion = folder / "fp.dylib.dSYM/Contents/Resources/DWARF/fp.dylib"
            for debug in (None, companion, companion, None):
                flags = ("--debug-file", debug) if debug else ()
                cached = query(vra, "decompile", image, "--function", "add_pair", "--project", db, *flags)
                evidence = cached["return_evidence"]
                assert evidence["register"] == "d0" and bool(evidence["declared_type"]) == bool(debug)
                assert ("double add_pair(double a, double b)" in cached["lines"][0]["text"]) == bool(debug)
    print("ARM64/ARM64e float and double call operands, preserved lanes, return values and DWARF passed")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
