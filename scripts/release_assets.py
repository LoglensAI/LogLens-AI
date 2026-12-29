"""Select and validate the exact release assets required by a build leg."""

from __future__ import annotations

import argparse
import re
from pathlib import Path


def required_assets(runner_os: str, asset: str, version: str) -> list[str]:
    if not re.fullmatch(r"loglens-[a-z0-9_-]+", asset):
        raise ValueError("Invalid release asset name")
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+~-]*", version):
        raise ValueError("Invalid release version")
    if runner_os == "Linux":
        return [f"{asset}.tar.gz", f"loglens_{version}_amd64.deb"]
    if runner_os == "macOS":
        return [f"{asset}.tar.gz"]
    if runner_os == "Windows":
        return [f"{asset}.zip", f"{asset}.msi"]
    raise ValueError(f"Unsupported release runner: {runner_os}")


def validate_assets(directory: Path, runner_os: str, asset: str, version: str) -> list[str]:
    names = required_assets(runner_os, asset, version)
    for name in names:
        path = directory / name
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Required release asset missing or empty: {name}")
    return names


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner_os")
    parser.add_argument("asset")
    parser.add_argument("version")
    parser.add_argument("--directory", type=Path, default=Path("."))
    args = parser.parse_args()
    try:
        names = validate_assets(args.directory, args.runner_os, args.asset, args.version)
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    print("\n".join(names))


if __name__ == "__main__":
    main()
