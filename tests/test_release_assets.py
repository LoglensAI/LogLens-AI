"""Platform-specific release manifests must omit unrelated paths and fail closed."""

import pytest
from scripts.release_assets import validate_assets

MATRIX = [
    ("Linux", "loglens-linux-x86_64", ["loglens-linux-x86_64.tar.gz", "loglens_1.0.0_amd64.deb"]),
    ("macOS", "loglens-macos-arm64", ["loglens-macos-arm64.tar.gz"]),
    (
        "Windows",
        "loglens-windows-x86_64",
        ["loglens-windows-x86_64.zip", "loglens-windows-x86_64.msi"],
    ),
]


@pytest.mark.parametrize("runner_os,asset,names", MATRIX)
def test_platform_specific_assets(tmp_path, runner_os, asset, names):
    for name in names:
        (tmp_path / name).write_bytes(b"built")
    (tmp_path / "unrelated.zip").write_bytes(b"unrelated")
    assert validate_assets(tmp_path, runner_os, asset, "1.0.0") == names


@pytest.mark.parametrize("runner_os,asset,names", MATRIX)
def test_missing_or_empty_required_asset_fails(tmp_path, runner_os, asset, names):
    for name in names[:-1]:
        (tmp_path / name).write_bytes(b"built")
    with pytest.raises(ValueError, match="missing or empty"):
        validate_assets(tmp_path, runner_os, asset, "1.0.0")
    (tmp_path / names[-1]).touch()
    with pytest.raises(ValueError, match="missing or empty"):
        validate_assets(tmp_path, runner_os, asset, "1.0.0")


@pytest.mark.parametrize(
    "runner_os,asset,version",
    [
        ("Other", "loglens-linux-x86_64", "1.0.0"),
        ("Linux", "../file", "1.0.0"),
        ("Windows", "loglens-windows-x86_64", "../1.0.0"),
    ],
)
def test_invalid_asset_inputs_fails(tmp_path, runner_os, asset, version):
    with pytest.raises(ValueError):
        validate_assets(tmp_path, runner_os, asset, version)
