"""PyPI accepts files only from a workflow that was started itself, and no password is stored."""

import re
from pathlib import Path

FOLDER = Path(__file__).parents[1] / ".github/workflows"


def job(text: str, name: str) -> str:
    return re.split(r"(?m)^  (?=[\w-]+:$)", text.split(f"\n  {name}:\n", 1)[1], maxsplit=1)[0]


def test_the_release_uploads_itself():
    release = (FOLDER / "release.yml").read_text(encoding="utf-8")
    called = job(release, "pypi-files")
    assert "uses: ./.github/workflows/publish-pypi.yml" in called and "only_build: true" in called
    upload = job(release, "pypi")
    assert "gh-action-pypi-publish@" in upload and "name: pypi\n" in upload
    assert "id-token: write" in upload and "needs: pypi-files" in upload


def test_the_other_workflow_does_not_upload_when_it_is_called():
    text = (FOLDER / "publish-pypi.yml").read_text(encoding="utf-8")
    assert "gh-action-pypi-publish@" not in job(text, "build")
    assert "if: ${{ !inputs.only_build }}" in job(text, "publish")


def test_no_password_for_pypi_is_used():
    for file in FOLDER.glob("*.yml"):
        text = file.read_text(encoding="utf-8")
        assert "PYPI_API_TOKEN" not in text and "TWINE_PASSWORD" not in text, file.name
