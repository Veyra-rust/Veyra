"""Check the machine value, declaration and direct caller observations independently."""
from pathlib import Path
from macho_matrix import query, run

FIXTURES = Path(__file__).parent / "fixtures"


def ret(vra, image, cmd, name, flags=()):
    return query(vra, cmd, image, "--function", name, *flags)


def check(vra, image, debug, opt):
    flags = ("--debug-file", debug) if debug else ()
    asm = {s: ret(vra, image, "disasm", s)["instructions"] for s in
           ("write_a", "write_b", "identity", "arithmetic", "consume", "overwrite", "ignore",
            "forward", "dereference")}
    for caller in ("overwrite", "ignore", "forward", "consume"):
        assert sum(i["mnemonic"] == "bl" for i in asm[caller]) == 1
    if opt == 2:
        data = image.read_bytes()
        def body(name):
            inst = asm[name]
            off = query(vra, "map", image, "--at", hex(inst[0]["address"]))[0]["file_offset"]
            return data[off:off + sum(i["size"] for i in inst)]
        assert body("write_a") == body("write_b") and len(body("write_a")) == 8
    observations = {}
    for name, ty in (("write_a", "void"), ("write_b", "U32 *"), ("identity", "U32 *"),
                     ("forward", "U32"), ("arithmetic", "U32")):
        sig = ret(vra, image, "signature", name, flags)["return_evidence"]
        ir = ret(vra, image, "ir", name, flags)
        raw = ret(vra, image, "ir", name, ("--unoptimized", *flags))
        view = ret(vra, image, "decompile", name, flags)
        assert sig == ir["return_evidence"] == raw["return_evidence"] == view["return_evidence"]
        assert sig["register"] == "x0" and "caller_diagnostic" not in sig, sig
        declared = sig["declared_type"]
        if debug:
            assert declared["name"].replace(" ", "") == ty.replace(" ", ""), (name, declared)
            assert "matched debug companion" in sig["declaration_provenance"]
        else:
            assert declared is None and sig["declaration_provenance"] is None
        e, = sig["exits"]
        end = asm[name][-1]["address"]
        assert e["instruction"] == end and e["register_value"]["bits"] == 64 and e["trace_complete"]
        lines = [view["lines"][i-1]["text"] for i in view["assembly_to_lines"][str(end)]]
        src = list(e["definition_instructions"])
        assert all(site in {i["address"] for i in asm[name][:-1]} for site in src)
        if name in ("write_a", "write_b", "identity") and (opt == 2 or name != "write_b"):
            assert e["origin"] == "unchanged_input" and e["value"]["args"] == "x0_in"
            if opt == 2:
                assert src == [] and e["register_value"]["args"] == "x0_in"
            if debug:
                statement = "return;" if name == "write_a" else "return p;"
                assert any(statement in line for line in lines), lines
            else:
                assert any("return_control();" in line and "x0 = x0_in" in line
                           and "source return type unknown" in line for line in lines), lines
        if name == "arithmetic":
            add, = [i for i in asm[name] if i["mnemonic"] == "add" and "#7" in i["arguments"]]
            assert "32-bit caller use of x0" in view["lines"][0]["text"]
            assert e["origin"] == "computed" and e["observed_bits"] == 32
            assert e["value"]["args"][0] == "zext" and add["address"] in src
            call, = [i for i in asm["consume"] if i["mnemonic"] == "bl"]
            use, = [i for i in asm["consume"] if i["mnemonic"] == "add" and "#3" in i["arguments"]]
            expected = [{"kind": "operand", "caller": asm["consume"][0]["address"],
                "call_instruction": call["address"], "use_instruction": use["address"],
                "observed_bits": 32}]
            if debug:
                forwarded, = [i for i in asm["forward"] if i["mnemonic"] == "bl"]
                expected.append({"kind": "declared_return", "caller": asm["forward"][0]["address"],
                                 "call_instruction": forwarded["address"], "use_instruction": asm["forward"][-1]["address"],
                                 "observed_bits": 32})
            assert sorted(sig["caller_uses"], key=lambda u: u["caller"]) == sorted(expected, key=lambda u: u["caller"]), sig
        if name == "identity":
            call, = [i for i in asm["dereference"] if i["mnemonic"] == "bl"]
            use, = [i for i in asm["dereference"] if "[x0]" in i["arguments"]]
            assert sig["caller_uses"] == [{"kind": "operand", "caller": asm["dereference"][0]["address"],
                "call_instruction": call["address"], "use_instruction": use["address"],
                "observed_bits": 64}]
        if name == "forward":
            call, = [i for i in asm[name] if i["mnemonic"] == "bl"]
            assert e["origin"] == "forwarded_call_result" and src == [call["address"]], e
        observations[name] = (e["value"], e["origin"], e["observed_bits"], declared)
    if opt == 2 and not debug:
        assert observations["write_a"] == observations["write_b"]


def verify(vra, cc, root):
    for arch in ("arm64", "arm64e"):
        for opt in (0, 2):
            folder = root / f"returns-{arch}-{opt}"
            folder.mkdir()
            objects = []
            for name in ("returns", "return_callers"):
                obj = folder / (name + ".o")
                run(cc, "-arch", arch, "-g", f"-O{opt}", "-fno-optimize-sibling-calls", "-c",
                    FIXTURES / (name + ".c"), "-o", obj)
                objects.append(obj)
            image = folder / "returns.dylib"
            run(cc, "-arch", arch, "-dynamiclib", *objects, "-o", image)
            run("dsymutil", image)
            companion = folder / "returns.dylib.dSYM/Contents/Resources/DWARF/returns.dylib"
            for debug in (None, companion):
                check(vra, image, debug, opt)
            db = folder / "return.sqlite"
            for debug in (None, companion, companion, None):
                flags = ("--project", db) + (("--debug-file", debug) if debug else ())
                for cmd in ("signature", "ir", "decompile"):
                    report = ret(vra, image, cmd, "write_a", flags)
                    assert report["return_evidence"]["declared_type"] == (
                        {"name": "void", "bits": 0, "pointer": False} if debug else None)
                    if cmd == "decompile":
                        last = "\n".join(l["text"] for l in report["lines"])
                        assert ("return_control();" if not debug else "return;") in last
    print("ARM64/ARM64e return evidence, byte-identical setters, caller widths and dSYM cache passed")
