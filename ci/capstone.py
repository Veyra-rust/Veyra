"""Build the pinned static decoder for the hosted runner."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile

root = Path(os.environ["RUNNER_TEMP"])
prefix = root / "capstone"
archive = root / "capstone-5.0.9.tar.gz"
url = "https://codeload.github.com/capstone-engine/capstone/tar.gz/refs/tags/5.0.9"
subprocess.run(["curl", "--fail", "--location", "--retry", "3", url, "-o", archive], check=True)
if hashlib.sha256(archive.read_bytes()).hexdigest() != "0619da31af08152600af95c481527ef6d756c0a8404fca7544a4fdf6dfc2c0f9":
    raise RuntimeError("Capstone source checksum mismatch")
with tarfile.open(archive) as source:
    source.extractall(root, filter="data")
build = root / "capstone-build"
subprocess.run(["cmake", "-S", root / "capstone-5.0.9", "-B", build,
                "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={prefix}", "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DCAPSTONE_ARCHITECTURE_DEFAULT=OFF", "-DCAPSTONE_ARM_SUPPORT=ON",
                "-DCAPSTONE_ARM64_SUPPORT=OFF", "-DCAPSTONE_X86_SUPPORT=ON", "-DBUILD_SHARED_LIBS=OFF",
                "-DCAPSTONE_BUILD_TESTS=OFF", "-DCAPSTONE_BUILD_CSTOOL=OFF",
                "-DCAPSTONE_BUILD_MACOS_THIN=ON"], check=True)
subprocess.run(["cmake", "--build", build, "--config", "Release", "--parallel", "4"], check=True)
subprocess.run(["cmake", "--install", build, "--config", "Release"], check=True)
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
    print(f"VEYRA_CAPSTONE_ROOT={prefix}", file=env)
    print(f"PKG_CONFIG_PATH={prefix / 'lib' / 'pkgconfig'}", file=env)
