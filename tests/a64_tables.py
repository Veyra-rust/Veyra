"""Compare recovered switch destinations with the bodies of known-source callees."""
from pathlib import Path
import json
import subprocess


def verify(vra, cc, linker, root):
    def query(command, path, *args):
        return json.loads(subprocess.check_output([vra, command, path, "--json", *args]))

    def tables(image, *args):
        blocks = query("cfg", image, *args)["blocks"]
        return [b["jump_table"] for b in blocks if "jump_table" in b]

    def compile_source(path):
        flags = ["-O2", "-fPIC", "-fasynchronous-unwind-tables"] if path.suffix == ".c" else []
        subprocess.run([cc, "-target", "aarch64-unknown-linux-gnu", *flags, "-c", path, "-o", obj], check=True)

    def link(path, entry, *options):
        subprocess.run([linker, *options, "-e", entry, obj, "-o", path], check=True)

    obj, named, stripped = (root / n for n in ("table64.o", "table64", "table64-stripped"))
    source = root / "dense.c"
    source.write_text("volatile int salt;\n" + "\n".join(
        f"__attribute__((noinline)) unsigned step{i}(unsigned x) {{ return (x ^ {3*i+1}u) + salt; }}"
        for i in range(32)) + "\nunsigned choose(unsigned index, unsigned x) { switch (index) {\n"
        + "\n".join(f"case {i}: return step{i}(x);" for i in range(32)) + "\ndefault: return 42; }}\n")
    compile_source(source)
    for relaxation in ([], ["--no-relax"]):
        link(named, "choose", *relaxation)
        link(stripped, "choose", "-s", *relaxation)
        names = {s["address"]: s["name"] for s in query("symbols", named) if s["name"].startswith("step")}
        assert not query("symbols", stripped)
        table, = tables(stripped)
        assert len(table["targets"]) == 32 and not table["guard_bypassed"]
        instructions = {i["address"]: i for i in query("disasm", stripped)["instructions"]}
        for n, target in enumerate(table["targets"]):
            while instructions[target]["flow"] == "next":
                target += instructions[target]["size"]
            assert names[instructions[target]["target"]] == f"step{n}"
        pseudo = query("decompile", stripped)
        assert any("case 31:" in line["text"] for line in pseudo["lines"])
        assert any("unresolved_branch" in line["text"] for line in pseudo["lines"])
        assert not tables(stripped, "--max-instructions", "8")
        mapping, = query("map", stripped, "--at", str(table["address"]))
        data = bytearray(stripped.read_bytes())
        off = mapping["file_offset"]
        width = table["encoding"]["entry_bytes"]
        data[off:off+width] = bytes([0x7f]) * width
        # A signed 8-bit or unsigned compressed displacement must leave the function.
        if width == 1:
            data[off] = 0xff
        stripped.write_bytes(data)
        assert not tables(stripped)

    compile_source(Path(__file__).parent / "fixtures/a64_tables.s")
    for fn, width, signed, scale in (("half_table", 2, False, 4), ("signed_table", 4, True, 1),
                                      ("absolute_table", 8, False, 1)):
        link(stripped, fn, "-s")
        table, = tables(stripped)
        encoding = table["encoding"]
        assert (encoding["entry_bytes"], encoding["signed"], encoding["scale"]) == (width, signed, scale)
        assert (encoding["relative_base"] is None) == (width == 8)
        ops = {i["address"]: i for i in query("disasm", stripped)["instructions"]}
        assert [ops[t]["operands"][1]["value"] for t in table["targets"]] == [71, 83, 71]
        assert len(set(table["targets"])) == 2
    link(stripped, "unbounded", "-s")
    assert not tables(stripped)
    print("AArch64 stripped dense switches, compressed, signed and absolute tables, corrupt entries and index width passed")
