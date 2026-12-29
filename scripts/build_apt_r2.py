#!/usr/bin/env python3
"""Build deterministic package indexes and SHA-addressed metadata for a static APT repo."""
import argparse
import email.utils
import gzip
import hashlib
import shutil
import subprocess
from pathlib import Path


def build(root: Path) -> Path:
    root = root.resolve()
    pool = root / "pool"
    packages = sorted(pool.rglob("*.deb"))
    if not packages:
        raise ValueError("No Debian packages in the pool")
    seen = set()
    for package in packages:
        # Reject anything outside our distribution scope before signing it.
        name = subprocess.check_output(["dpkg-deb", "-f", str(package), "Package"], text=True).strip()
        version = subprocess.check_output(["dpkg-deb", "-f", str(package), "Version"], text=True).strip()
        arch = subprocess.check_output(["dpkg-deb", "-f", str(package), "Architecture"], text=True).strip()
        if name != "loglens" or arch != "amd64" or package.name != f"loglens_{version}_amd64.deb":
            raise ValueError(f"Unexpected package: {package.name}")
        if version in seen:
            raise ValueError(f"Duplicate package version: {version}")
        seen.add(version)
    binary = root / "dists/stable/main/binary-amd64"
    binary.mkdir(parents=True, exist_ok=True)
    index = subprocess.check_output(
        ["dpkg-scanpackages", "--multiversion", "--arch", "amd64", "pool", "/dev/null"],
        cwd=root,
    )
    if not index:
        raise ValueError("Empty Packages index")
    (binary / "Packages").write_bytes(index)
    (binary / "Packages.gz").write_bytes(gzip.compress(index, mtime=0))
    dist = root / "dists/stable"
    paths = [binary / "Packages", binary / "Packages.gz"]
    release = [
        "Origin: LogLens AI",
        "Label: LogLens AI",
        "Suite: stable",
        "Codename: stable",
        "Architectures: amd64",
        "Components: main",
        "Acquire-By-Hash: yes",
        f"Date: {email.utils.formatdate(usegmt=True)}",
    ]
    for algorithm in ("sha256", "sha512"):
        release.append(f"{algorithm.upper()}:")
        for path in paths:
            checksum = hashlib.new(algorithm, path.read_bytes()).hexdigest()
            release.append(f" {checksum} {path.stat().st_size:16d} {path.relative_to(dist).as_posix()}")
            by_hash = binary / "by-hash" / algorithm.upper()
            by_hash.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, by_hash / checksum)
    (dist / "Release").write_text("\n".join(release) + "\n", encoding="utf-8")
    return dist


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="repository root containing pool/")
    build(parser.parse_args().root)
