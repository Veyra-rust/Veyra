"""Archive the native executable, documentation and dependency notices."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    exe = ROOT / "target/release" / ("vra.exe" if platform.system() == "Windows" else "vra")
    version = subprocess.check_output([exe, "--version"], text=True).strip().split()[1]
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    name = f"vra-{version}-{platform.system().lower()}-{machine}"
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp) / name
        stage.mkdir()
        for path in [exe, ROOT / "LICENSE", ROOT / "README.md", ROOT / "PROGRESS.md", ROOT / "THIRD_PARTY.md"]:
            shutil.copy2(path, stage)
        fixtures = stage / "tests/fixtures"
        fixtures.mkdir(parents=True)
        for name_source in ("sample.c", "metadata_plugin.c"):
            shutil.copy2(ROOT / "tests/fixtures" / name_source, fixtures)
        shutil.copytree(ROOT / "include", stage / "include")
        shutil.copytree(ROOT / "docs", stage / "docs")
        shutil.copytree(ROOT / "licenses", stage / "licenses")
        meta = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
        for pkg in meta["packages"]:
            if pkg["name"] == "veyra" and not pkg["source"]:
                continue
            package_dir = Path(pkg["manifest_path"]).parent
            license_dir = stage / "licenses" / f"{pkg['name']}-{pkg['version']}"
            names = [path for path in package_dir.iterdir() if path.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "UNLICENSE"))]
            for path in names:
                license_dir.mkdir(exist_ok=True)
                if path.is_dir():
                    shutil.copytree(path, license_dir / path.name)
                else:
                    shutil.copy2(path, license_dir)
        if exe.suffix == ".exe":
            archive = dest / (name + ".zip")
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, strict_timestamps=False) as zipped:
                for path in sorted(stage.rglob("*")):
                    if path.is_file():
                        zipped.write(path, path.relative_to(temp))
        else:
            archive = Path(shutil.make_archive(str(dest / name), "gztar", root_dir=temp, base_dir=name))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (dest / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n")
        print(archive.name, digest)


if __name__ == "__main__":
    main()
