"""Compare memory and results across real Darwin indirect argument calls."""
import argparse
import ctypes
from pathlib import Path
import platform
import tempfile

from fp_call_matrix import execute
from macho_matrix import query, run

FIXTURES = Path(__file__).parent / "fixtures"
PAIRS = {"use_value": "change_value", "use_pointer": "change_pointer",
         "use_stacked": "change_stacked", "use_transform": "transform",
         "pointer_to_copy": "change_pointer"}
Words = ctypes.c_uint64 * 3


def check(vra, image, dwarf, opt, native):
    flags = ["--debug-file", dwarf] if dwarf else []

    def inspect(cmd, name, *extra):
        return query(vra, cmd, image, "--function", name, *flags, *extra)

    code = {name: inspect("disasm", name)["instructions"]
            for name in (*PAIRS, *set(PAIRS.values()))}
    if opt == 2:
        data = image.read_bytes()
        def body(name):
            inst = code[name]
            offset = query(vra, "map", image, "--at", hex(inst[0]["address"]))[0]["file_offset"]
            length = sum(i["size"] for i in inst)
            assert inst[-1]["address"] + inst[-1]["size"] == inst[0]["address"] + length
            return data[offset:offset + length]
        assert body("change_value") == body("change_pointer")
    for raw in ([], ["--unoptimized"]):
        programs = {n: inspect("ir", n, *raw) for n in (*code, "triplet_sum", "possible_alias", "patch_copy")}
        if dwarf:
            hfa = programs["triplet_sum"]
            assert "object_parameters" not in hfa
            assert [a["abi_register"] for a in hfa["declaration"]["parameters"]] == ["d0","d1","d2"]

        for caller, callee in PAIRS.items():
            p, leaf = programs[caller], programs[callee]
            call, = p["object_calls"]
            arg, = call["arguments"]
            private = caller != "use_pointer"
            pointer_decl = callee == "change_pointer"
            assert arg["carrier"] == ({"stack": 0} if callee == "change_stacked" else {"register": "x0"})
            assert arg["kind"] == (("explicit_pointer" if pointer_decl else "by_value") if dwarf else "observed_address")
            assert arg["observation"] == ("copied_bytes" if private else "forwarded_address")
            base = arg["object"]
            assert base["base"] == ("sp_in" if private else "x0_in")
            writes = [a for a in arg["accesses"] if a["kind"] == "store"]
            assert len(writes) == 1 and writes[0]["offset"] == 16 and writes[0]["size"] == 8
            w = writes[0]
            assert w["caller_address"] == {"base": base["base"], "offset": base["offset"]+16}
            assert w["instruction"] in {i["address"] for i in code[callee] if i["mnemonic"].startswith("st")}
            assert w.get("field") == ("last" if dwarf else None)
            if dwarf:
                last, = [m for m in arg["fields"] if m["offset"] == 16]
                assert last["qualifiers"]["is_volatile"] and arg["name"] == "w"
            else:
                assert arg["source_position"] is None and arg["type_name"] is None
            assert call["callee"] == leaf["entry"] and call["caller"] == p["entry"]
            assert call in leaf["object_callers"]
            assert inspect("signature", callee, *raw)["object_parameters"] == leaf["object_parameters"]
            dec = inspect("decompile", caller, *raw)
            assert dec["object_calls"] == [call]
            sites = {call["instruction"], *(s["instruction"] for s in arg["address_sites"])}
            if callee == "change_stacked":
                pointer_slot, = p["stack_calls"][0]["members"]
                pointer_store, = pointer_slot["reaching"]["definitions"]
                assert pointer_store["instruction"] in sites
            if dwarf:
                assert arg["byte_size"] == 24 and arg["source_position"] == (8 if callee == "change_stacked" else 0)
            assert call["instruction"] in {i["address"] for i in code[caller] if i["mnemonic"] == "bl"}
            copied = []
            for s in arg["copies"]:
                assert s["source"] == {"base":"x0_in", "offset":s["offset"]}
                for field, mnemonic in (("load","ld"), ("store","st")):
                    site = s[field]["instruction"]
                    assert site in {i["address"] for i in code[caller] if i["mnemonic"].startswith(mnemonic)}
                    sites.add(site)
                copied.extend(range(s["offset"], s["offset"] + s["size"]))
            assert copied == (list(range(24)) if private else [])
            assert any(sites <= set(l["instructions"]) for l in dec["lines"])
            if caller == "use_transform":
                result = call["result_object"]
                assert result["base"] == base["base"] and abs(result["offset"] - base["offset"]) >= 24
                assert leaf["result_storage"]["entry_address"]["args"] == "x8_in"
            if dwarf and callee in ("change_value","change_stacked"):
                text = "\n".join(l["text"] for l in inspect("decompile", callee, *raw)["lines"])
                assert "Words w" in text and "w.last =" in text, text

            for last in (11, 0x12345678):
                orig = Words(0x11223344, 0x8877665544332211, last)
                addr = 0x4000
                memory = {addr+i: b for i,b in enumerate(bytes(orig))}
                calls = []
                got = execute(programs, caller, {"x0":addr}, calls, memory, candidate_register="x0")
                target, supplied = calls[0]
                assert target == callee
                dest = supplied["sp+0" if callee == "change_stacked" else "x0"]
                assert dest == (0x10000+base["offset"] if private else addr)
                native_result = getattr(native, caller)(orig)
                assert got == native_result == 2*last + (5 if private else 10), (caller, got, native_result)
                assert bytes(memory[addr+i] for i in range(24)) == bytes(orig)
                assert list(orig) == [0x11223344, 0x8877665544332211, last + (0 if private else 5)]
                if caller == "use_transform":
                    assert supplied["x8"] == 0x10000+result["offset"]
                    expected = Words(orig[0], orig[1], last+5)
                    assert bytes(memory[supplied["x8"]+i] for i in range(24)) == bytes(expected)
        patch, = programs["patch_copy"]["object_calls"][0]["arguments"]
        assert patch["observation"] == "partial_copy"
        assert [off for s in patch["copies"] for off in range(s["offset"], s["offset"] + s["size"])] == [
            off for off in range(24) if off != 11]
        unknown, = programs["possible_alias"]["object_calls"][0]["arguments"]
        assert unknown["observation"] == "private_storage" and not unknown["copies"], unknown


def verify(vra, cc, root):
    for opt in (0, 2):
        for arch in ("arm64", "arm64e"):
            folder = root / f"byval-{arch}-{opt}"
            folder.mkdir(exist_ok=True)
            objects = []
            for stem in ("byval", "byval_caller"):
                obj = folder / (stem + ".o")
                run(cc, "-arch", arch, f"-O{opt}", "-g", "-fno-optimize-sibling-calls",
                    "-c", FIXTURES / (stem + ".c"), "-o", obj)
                objects.append(obj)
            image = folder / "words.dylib"
            run(cc, "-arch", arch, "-dynamiclib", *objects, "-o", image)
            run("dsymutil", image)
            # The host Python process can load only ABI-compatible dylibs.
            if arch == "arm64":
                reference = image
                if platform.machine() != "arm64":
                    reference = folder / "host.dylib"
                    run(cc, f"-O{opt}", "-dynamiclib", FIXTURES/"byval.c", FIXTURES/"byval_caller.c", "-o", reference)
                native = ctypes.CDLL(str(reference))
                for name in PAIRS:
                    f = getattr(native, name)
                    f.argtypes, f.restype = [ctypes.POINTER(ctypes.c_uint64)], ctypes.c_uint64
            dwarf = folder / "words.dylib.dSYM/Contents/Resources/DWARF/words.dylib"
            for companion in (None, dwarf):
                check(vra, image, companion, opt, native)
    print("ARM64/ARM64e object copies, pointer forwarding, stack carriers, independent x8 results and native bytes passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), args.cc, Path(tmp))
