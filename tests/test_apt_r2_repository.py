"""Local packaging regression checks (skip where Debian tools are unavailable)."""

import gzip
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not shutil.which("dpkg-deb") or not shutil.which("dpkg-scanpackages"),
    reason="Debian package tooling is required",
)
SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_apt_r2.py"


def package(root, version, name="loglens", arch="amd64"):
    tree = root / f"build-{version}"
    (tree / "DEBIAN").mkdir(parents=True)
    (tree / "DEBIAN" / "control").write_text(
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
        "Maintainer: Test <test@example.invalid>\nDescription: test package\n"
    )
    pool = root / "apt" / "pool" / "main" / "l" / "loglens"
    pool.mkdir(parents=True, exist_ok=True)
    dest = pool / f"{name}_{version}_{arch}.deb"
    subprocess.run(["dpkg-deb", "--build", str(tree), str(dest)], check=True)


def build(root):
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(root / "apt")],
        capture_output=True,
        text=True,
    )


def test_preserves_versions_and_by_hash(tmp_path):
    package(tmp_path, "1.0.0")
    package(tmp_path, "1.0.1")
    result = build(tmp_path)
    assert result.returncode == 0, result.stderr
    binary = tmp_path / "apt" / "dists" / "stable" / "main" / "binary-amd64"
    index = (binary / "Packages").read_bytes()
    assert b"Version: 1.0.0" in index and b"Version: 1.0.1" in index
    assert b"Filename: pool/main/l/loglens/loglens_1.0.0_amd64.deb" in index
    assert gzip.decompress((binary / "Packages.gz").read_bytes()) == index
    dist = binary.parents[1]
    release = (dist / "Release").read_text()
    assert "Acquire-By-Hash: yes" in release
    for name in ("Packages", "Packages.gz"):
        content = (binary / name).read_bytes()
        for algorithm in ("sha256", "sha512"):
            digest = hashlib.new(algorithm, content).hexdigest()
            assert digest in release
            assert (binary / "by-hash" / algorithm.upper() / digest).read_bytes() == content


def test_rejects_unexpected_package(tmp_path):
    package(tmp_path, "1.0.0", name="other")
    result = build(tmp_path)
    assert result.returncode != 0
    assert "Unexpected package" in result.stderr


def test_refuses_duplicate_version(tmp_path):
    package(tmp_path, "1.0.0")
    path = tmp_path / "apt" / "pool"
    src = next(path.rglob("*.deb"))
    shutil.copy(src, path / src.name)
    result = build(tmp_path)
    assert result.returncode != 0
    assert "Duplicate package version" in result.stderr
