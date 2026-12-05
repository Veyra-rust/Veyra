"""Verify separate compiler units and packaged contributions against two source files."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def verify(vra, cc, linker, root, require_tools=False):
    def query(command, image, *flags):
        return json.loads(subprocess.check_output([vra, command, image, "--json", *flags]))

    packer = shutil.which("llvm-dwp")
    if require_tools and sys.platform.startswith("linux") and not packer:
        raise RuntimeError("llvm-dwp is required for the Linux split DWARF matrix")
    for version in (4, 5):
        path = root / f"split-{version}"
        path.mkdir()
        for stem in ("declarations", "portable"):
            subprocess.run([cc, "-target", "x86_64-unknown-linux-gnu", f"-gdwarf-{version}",
                            "-gsplit-dwarf", "-O1", "-c", FIXTURES / f"{stem}.c",
                            "-o", path / f"{stem}.o"], check=True)
        image = path / "linked"
        first = path / "first"
        subprocess.run([linker, "-e", "score", "-o", image, path / "declarations.o",
                        path / "portable.o"], check=True)
        subprocess.run([linker, "-e", "score", "-o", first, path / "declarations.o"], check=True)
        catalogs = []
        ids = []
        for stem, name in (("declarations", "score"), ("portable", "add_three")):
            companion = path / f"{stem}.dwo"
            flags = ("--debug-file", companion)
            rows = query("types", image, *flags)
            unit_id, = {r["dwo_id"] for r in rows}
            ids.append(unit_id)
            catalogs.extend(rows)
            decl, = query("signature", image, "--function", name, *flags)["recorded"]
            assert decl["name"] == name and decl["dwo_id"] == unit_id
            if name == "score":
                pair, = [r for r in rows if r["name"] == "Pair"]
                assert [(m["name"], m["member_offset"]) for m in pair["children"]] == [
                    ("first", 0), ("label", 8)]
                assert decl["variadic"] and [p["type_name"] for p in decl["parameters"]] == [
                    "Pair const *", "Mode"]
            source = query("disasm", image, "--function", name, *flags)["instructions"]
            assert any((i.get("source") or {}).get("line") for i in source)
            assert query("decompile", image, "--function", name, *flags)["recorded_signatures"] == [decl]
        assert len(set(ids)) == 2
        # A matching CU never supplies types or parameters for the other CU.
        assert query("signature", image, "--function", "score", "--debug-file",
                     path / "portable.dwo")["recorded"] == []
        for command in ("types", "disasm"):
            rejected = subprocess.run([vra, command, first, "--debug-file", path / "portable.dwo"],
                                      capture_output=True)
            assert rejected.returncode == 1 and b"does not match" in rejected.stderr, rejected
        if packer:
            package = path / "debug.pkg"
            subprocess.run([packer, path / "portable.dwo", path / "declarations.dwo",
                            "-o", package], check=True)
            def key(row):
                return row["dwo_id"], row["offset"]
            assert sorted(query("types", image, "--debug-file", package), key=key) == sorted(catalogs, key=key)
            assert {r["dwo_id"] for r in query("types", first, "--debug-file", package)} == {ids[0]}
            for name, unit_id in zip(("score", "add_three"), ids):
                sig, = query("signature", image, "--function", name, "--debug-file", package)["recorded"]
                assert (sig["name"], sig["dwo_id"]) == (name, unit_id)
            if version == 5:
                # Keep the package index intact while changing a contribution's header ID.
                data = bytearray(package.read_bytes())
                shoff, = struct.unpack_from("<Q", data, 40)
                stride, count, strings = struct.unpack_from("<HHH", data, 58)
                names, = struct.unpack_from("<Q", data, shoff + strings * stride + 24)
                for i in range(count):
                    header = shoff + i * stride
                    name, = struct.unpack_from("<I", data, header)
                    if data.startswith(b".debug_info.dwo\0", names + name):
                        offset, = struct.unpack_from("<Q", data, header + 24)
                        assert data[offset + 6] == 5  # DW_UT_split_compile
                        data[offset + 12] ^= 1
                        break
                else:
                    raise AssertionError("missing package contributions")
                broken = path / "damaged.dwp"
                broken.write_bytes(data)
                rejected = subprocess.run([vra, "types", image, "--debug-file", broken],
                                          capture_output=True)
                assert rejected.returncode == 1 and b"IDs disagree" in rejected.stderr, rejected
    print("DWARF 4/5 split unit identity, layouts, signatures and linked source lines passed")
    if packer:
        print("DWARF 4/5 multi-unit packages and isolated contribution offsets passed")
