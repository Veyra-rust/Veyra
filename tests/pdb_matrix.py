"""Build a PE and matching PDB and check CodeView declarations, layout and lines."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def verify(vra, cc, linker, root):
    source = Path(__file__).resolve().parent / "fixtures/declarations.c"
    line = next(i for i, text in enumerate(source.read_text().splitlines(), 1)
                if "return (unsigned)pair->first" in text)
    for opt in (0, 2):
        obj, image, pdb = (root / f"declarations-{opt}.{suffix}" for suffix in ("obj", "exe", "pdb"))
        subprocess.run([cc, "-target", "x86_64-pc-windows-msvc", f"-O{opt}", "-g", "-gcodeview",
                        "-fstandalone-debug", "-fno-stack-protector", "-c", source, "-o", obj], check=True)
        # No export or COFF symbol table. Resolving 'score' exercises the PDB procedure name path.
        subprocess.run([linker, "/entry:score", "/subsystem:console", "/nodefaultlib",
                        "/debug:full", f"/pdb:{pdb}", f"/out:{image}", obj], check=True)
        def inspect(cmd, *args):
            return json.loads(subprocess.check_output([vra, cmd, image, "--debug-file", pdb, "--json", *args]))
        types = inspect("types")
        pair, = (r for r in types if r.get("name") == "Pair" and not r["forward_reference"])
        assert pair["byte_size"] == 16
        assert [(m["name"], m["member_offset"], m["type_name"]) for m in pair["children"]] == [
            ("first", 0, "int"), ("label", 8, "char const *")]
        enum, = (r for r in types if r.get("name") == "Mode" and not r["forward_reference"])
        assert [(m["name"], m["constant"]) for m in enum["children"]] == [("quiet", 2), ("verbose", 7)]
        declaration, = inspect("signature", "--function", "score")["recorded"]
        assert declaration["name"] == "score" and declaration["type_name"] == "unsigned int"
        assert declaration["variadic"] and [(p["name"], p["type_name"]) for p in declaration["parameters"]] == [
            ("pair", "Pair const *"), ("mode", "Mode")]
        assembly = inspect("disasm", "--function", "score")["instructions"]
        locations = [s for i in assembly if i.get("source")
                     for s in i["source"].get("candidates", [i["source"]])]
        assert any(s["line"] == line and s["file"].endswith("declarations.c") for s in locations), locations
        assert inspect("decompile", "--function", "score")["recorded_signatures"] == [declaration]
        assert declaration["address"] == assembly[0]["address"]
    data = bytearray(image.read_bytes())
    identity = data.index(b"RSDS") + 4
    for field in (0, 16):
        broken = data.copy()
        broken[identity + field] ^= 1
        damaged = root / "mismatched.exe"
        damaged.write_bytes(broken)
        out = subprocess.run([vra, "types", damaged, "--debug-file", pdb], capture_output=True)
        assert out.returncode == 1 and b"GUID or age" in out.stderr, out
    short = root / "truncated.pdb"
    short.write_bytes(pdb.read_bytes()[:45])
    out = subprocess.run([vra, "types", image, "--debug-file", short], capture_output=True)
    assert out.returncode == 1 and b"panic" not in out.stderr, out
    print("PDB source lines, declarations, layouts, private procedure names and companion identity passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.vra.resolve(), "clang", "lld-link", Path(tmp))
