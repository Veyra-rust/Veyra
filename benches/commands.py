#!/usr/bin/env python3
"""Measure full CLI latency and peak resident size on a generated, known-source binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import tempfile
import time


def sample(cmd, expected_status=0):
    start = time.perf_counter_ns()
    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        error = process.stderr.read()
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        if process.returncode != expected_status:
            raise RuntimeError((cmd, error.decode()))
    rss = usage.ru_maxrss * (1 if platform.system() == "Darwin" else 1024)
    return (time.perf_counter_ns() - start) / 1e6, rss


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vra", default="target/release/vra")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--functions", type=int, default=512)
    parser.add_argument("--binary", type=Path, help="measure an existing binary instead of compiling the fixture")
    parser.add_argument("--function", help="function to decompile in an existing binary")
    parser.add_argument("--max-instructions", type=int, default=8192)
    args = parser.parse_args()
    if min(args.samples, args.functions) <= 0:
        parser.error("samples and functions must be positive")
    if not 1 <= args.max_instructions <= 100000 or (args.binary and not args.function):
        parser.error("use a budget in 1..100000 and pass --function with --binary")
    vra = str(Path(args.vra).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source, binary = root / "bench.c", root / "fixture"
        if args.binary:
            binary = args.binary.resolve(strict=True)
        else:
            source.write_text("".join(
                f"__attribute__((noinline, used)) unsigned f{i}(unsigned x)"
                f"{{return (x+{i}u)*3u;}}\n" for i in range(args.functions)
            ) + "int main(int argc,char**argv){return (int)f0(argc);}\n")
            subprocess.run([args.cc, "-O2", source, "-o", binary], check=True)
        with binary.open("rb") as stream:
            identity = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            damaged = root / "short-header"
            damaged.write_bytes(stream.read(12))
        report = {"os": platform.platform(), "machine": platform.machine(),
                  "compiler": subprocess.check_output([args.cc, "--version"], text=True).splitlines()[0],
                  "functions_generated": None if args.binary else args.functions,
                  "input": binary.name, "sha256": identity, "binary_bytes": binary.stat().st_size,
                  "max_instructions": args.max_instructions,
                  "samples": args.samples, "measurements": {}}

        def measure(name, make_cmd, expected_status=0):
            values = [sample(make_cmd(i), expected_status) for i in range(args.samples)]
            report["measurements"][name] = {
                "median_ms": statistics.median(x[0] for x in values),
                "peak_rss_bytes": max(x[1] for x in values), "latencies_ms": [x[0] for x in values]}

        for cmd in ("info", "sections", "symbols"):
            measure(cmd, lambda i: [vra, cmd, binary])
        for cmd in ("symbols", "strings"):
            measure(cmd + "_first_50", lambda i: [vra, cmd, binary, "--json", "--limit", "50"])
        measure("truncated_header", lambda i: [vra, "info", damaged], 1)
        budget = ["--max-instructions", str(args.max_instructions)]
        for n in (1, 2, 4):
            measure(f"functions_{n}_workers", lambda i: [vra, "functions", binary, "--workers", str(n), *budget])
        measure("decompile_leaf", lambda i: [vra, "decompile", binary, "--function", args.function or "f0", *budget])
        for state in ("cold", "warm"):
            measure("project_" + state, lambda i: [vra, "functions", binary, "--project", root / f"p{i}.sqlite", *budget])
        # Comparable symbol listing, including startup, parsing, formatting and output to /dev/null.
        if shutil.which("nm"):
            measure("nm_symbols", lambda i: ["nm", binary])
        for tool in ("rabin2", "rz-bin"):
            if shutil.which(tool):
                measure(f"{tool}_symbols", lambda i: [tool, "-s", binary])
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
