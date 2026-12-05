"""Check a downloaded binary archive from an empty working directory."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from native_plugin import verify as verify_plugin

folder = Path(sys.argv[1]).resolve()
checksum, = folder.glob("*.sha256")
digest, name = checksum.read_text().strip().split()
archive = folder / name
assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    shutil.unpack_archive(archive, root)
    exe, = root.glob("*/vra.exe" if os.name == "nt" else "*/vra")
    version = subprocess.check_output([exe, "--version"], cwd=root, text=True).strip()
    assert name.startswith("vra-" + version.split()[1] + "-")
    assert (exe.parent / "PROGRESS.md").is_file()
    fixtures = exe.parent / "tests/fixtures"
    source = fixtures / "sample.c"
    sample = root / ("sample.exe" if os.name == "nt" else "sample")
    subprocess.run(["clang", "-O1", str(source), "-o", str(sample)], cwd=root, check=True)
    info = json.loads(subprocess.check_output([exe, "info", sample, "--json"], cwd=root))
    assert info["header"]["entry"] is not None
    code = root / "sum.bin"
    code.write_bytes(bytes.fromhex("b8 04 00 00 00 83 c0 03 c3"))
    base = [exe, "--raw", "--arch", "x86-64", "--base", "0x1000", "--json"]
    decoded = json.loads(subprocess.check_output(base + ["disasm", code, "--stop-address", "0x1009"], cwd=root))
    assert [i["mnemonic"] for i in decoded["instructions"]] == ["mov", "add", "ret"]
    pseudo = json.loads(subprocess.check_output(base + ["decompile", code], cwd=root))
    assert any("return 7;" in line["text"] for line in pseudo["lines"])
    opstone_licenses, = (exe.parent / "licenses").glob("opstone-*")
    assert all((opstone_licenses / doc).is_file() for doc in
               ("LICENSE", "NOTICE", "licenses/Capstone.txt", "licenses/LLVM.txt", "licenses/LLVM-NCSA.txt"))
    code.write_bytes(bytes.fromhex("80008052000c0011c0035fd6"))
    a64 = json.loads(subprocess.check_output([exe, "decompile", code, "--raw", "--arch", "arm64", "--json"], cwd=root))
    assert any("return 7;" in line["text"] for line in a64["lines"])
    modes = {
        "x86": ("4890c3", ["dec", "nop", "ret"]),
        "x86-64": ("4890c3", ["nop", "ret"]),
        "arm32": ("1eff2fe1", ["bx"]),
        "thumb": ("7047", ["bx"]),
        "arm64": ("c0035fd6", ["ret"]),
        "arm64e": ("ff0f5fd6", ["retab"]),
    }
    for mode, (encoding, mnemonics) in modes.items():
        code.write_bytes(bytes.fromhex(encoding))
        cmd = [exe, "disasm", code, "--raw", "--arch", mode, "--base", "0x1000", "--json"]
        rows = json.loads(subprocess.check_output(cmd, cwd=root))["instructions"]
        assert [r["mnemonic"] for r in rows] == mnemonics, (mode, rows)
        assert rows[-1]["flow"] == "return", (mode, rows)
    print("packaged native decoder exercised all six modes")
    if os.name != "nt":
        asm = json.loads(subprocess.check_output([exe, "disasm", sample, "--function", "add_three", "--json"], cwd=root))
        assert asm["instructions"][-1]["flow"] == "return"
    verify_plugin(exe, exe.parent / "include", fixtures / "metadata_plugin.c")
    print(version, info["header"]["format"], "archive smoke test passed")
