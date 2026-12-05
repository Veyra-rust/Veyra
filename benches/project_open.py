#!/usr/bin/env python3
"""Compare full-process project reopen cost while checking the stored content identity."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import sqlite3
import statistics
import subprocess
import tempfile

from commands import sample


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--binary", type=Path, action="append", default=[])
    parser.add_argument("--samples", type=int, default=9)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    builds = {"before": args.before.resolve(strict=True), "after": args.after.resolve(strict=True)}
    report = {"host": platform.platform(), "machine": platform.machine(), "samples": args.samples,
              "build_sha256": {k: digest(path) for k, path in builds.items()}, "inputs": []}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        raw = root / "raw-64mib.bin"
        with raw.open("wb") as f:
            chunk = bytes(range(256)) * 4096
            for _ in range(64):
                f.write(chunk)
        for n, image in enumerate([raw, *args.binary]):
            project = root / f"sample-{n}.sqlite"
            flags = ["--raw", "--arch", "x86-64"] if image == raw else []
            cmd = ["info", image, "--project", project, "--cache-stats", *flags]
            def stats(build):
                return subprocess.run([build, *cmd], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                      text=True, check=True).stderr.strip()
            assert stats(builds["before"]) == "cache hits=0 misses=1"
            for build in builds.values():
                assert stats(build) == "cache hits=1 misses=0"
            sha = digest(image)
            with sqlite3.connect(project) as db:
                rows = db.execute("SELECT id FROM images").fetchall()
            assert len(rows) == 1 and rows[0][0].split("/")[0] == sha, rows
            measurements = {tag: [] for tag in builds}
            for i in range(args.samples):
                for tag in (list(builds) if i % 2 == 0 else list(reversed(builds))):
                    measurements[tag].append(sample([builds[tag], *cmd]))
            report["inputs"].append({"file": image.name, "bytes": image.stat().st_size, "sha256": sha,
                                     "warm_info": {tag: {"median_ms": statistics.median(t for t, _ in values),
                                     "peak_rss_bytes": max(r for _, r in values),
                                     "latencies_ms": [t for t, _ in values]} for tag, values in measurements.items()}})
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
