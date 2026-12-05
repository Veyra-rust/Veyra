"""Compile an external C extension against the supplied CLI distribution."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def verify(executable, include, fixture=None):
    fixture = Path(fixture).resolve() if fixture else Path(__file__).resolve().parent / "fixtures/metadata_plugin.c"
    exe, include = Path(executable).resolve(), Path(include).resolve()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        ext, flags = {
            "win32": (".dll", ["-shared"]),
            "darwin": (".dylib", ["-dynamiclib", "-fPIC"]),
        }.get(sys.platform, (".so", ["-shared", "-fPIC"]))
        plugin = root / ("metadata" + ext)
        wrong = root / ("incompatible" + ext)
        for output, version in [(plugin, 1), (wrong, 2)]:
            subprocess.run(["clang", *flags, "-std=c11", "-I", include, fixture,
                            f"-DABI_VERSION={version}", "-o", output], cwd=root, check=True)
        code = root / "fixture.bin"
        code.write_bytes(bytes.fromhex("90 c3"))
        args = [exe, "--raw", "--arch", "x86-64", "--json", "--plugin", plugin]
        def run(*command, script=None):
            return subprocess.run([*args, *command], input=script, cwd=root,
                                  env={**os.environ, "XDG_STATE_HOME": str(root)},
                                  capture_output=True, text=True)
        expected = {"bytes": 2, "bits": 64, "first": 144, "arch": "x86-64"}
        result = run("image-summary", code)
        assert result.returncode == 0 and json.loads(result.stdout) == expected, result
        assert "image-summary" in run("help").stdout
        result = run("open", code, script="image-summary\nquit\n")
        assert result.returncode == 0 and json.loads(result.stdout) == expected, result
        for extra, message in [(plugin, "duplicate"), (wrong, "incompatible")]:
            result = run("--plugin", extra, "help")
            assert result.returncode != 0 and message in result.stderr, result
        for data, message in [(0, "expected value"), (1, "16 MiB")]:
            code.write_bytes(bytes([data]))
            result = run("image-summary", code)
            assert result.returncode != 0 and message in result.stderr, result
    print("Native plugin CLI, shell and ABI compatibility checks passed")


if __name__ == "__main__":
    verify(*sys.argv[1:])
