"""The files for Homebrew, Scoop and winget, without asking GitHub."""

import base64
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("publish", ROOT / "scripts/publish_packages.py")
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)
SUMS = {k: c * 64 for k, c in zip(publish.FILES, "abcd", strict=True)}


class GitHub:
    """Remembers what was sent, and answers like `gh`."""

    def __init__(self, assets=None, there=()):
        self.assets = publish.FILES if assets is None else assets
        self.there, self.sent = dict.fromkeys(there, ""), []

    def __call__(self, *args, data=None, may_fail=False):
        where = next((a for a in args if a.startswith("repos/")), "")
        if "/releases/tags/" in where:
            assets = [{"name": n, "digest": f"sha256:{SUMS[k]}"} for k, n in self.assets.items()]
            return json.dumps({"draft": False, "assets": assets})
        if args[:2] == ("api", "user"):
            return "paras"
        if data is not None or args[0] == "repo":
            self.sent.append((args, data))
            if "/contents/" in where:
                self.there[where] = data["content"]
            return "https://github.com/x"
        if where in self.there:
            return json.dumps({"private": False, "content": self.there[where], "sha": "1"})
        return "abc" if where.endswith("heads/master") else "" if "/pulls" in where else None


def test_every_file_names_the_version_and_the_right_checksum():
    found = publish.packages("1.2.3", SUMS, ["homebrew", "scoop", "winget"])
    text = "\n".join(t for files in found.values() for t in files.values())
    assert "REPLACED_BY" not in text and "0.13.0" not in text
    formula = found["homebrew"]["Formula/loglens.rb"]
    assert 'version "1.2.3"' in formula
    assert re.search(rf'v1\.2\.3/loglens-macos-arm64\.tar\.gz"\s+sha256 "{"a" * 64}"', formula)
    assert re.search(rf'v1\.2\.3/loglens-linux-x86_64\.tar\.gz"\s+sha256 "{"b" * 64}"', formula)
    scoop = json.loads(found["scoop"]["loglens.json"])
    assert scoop["version"] == "1.2.3" and scoop["architecture"]["64bit"]["hash"] == "c" * 64
    assert "$version" in scoop["autoupdate"]["architecture"]["64bit"]["url"]
    folder = "manifests/l/LoglensAI/LogLens/1.2.3/LoglensAI.LogLens"
    assert set(found["winget"]) == {f"{folder}{x}.yaml" for x in ("", ".installer", ".locale.en-US")}  # fmt: skip
    installer = found["winget"][f"{folder}.installer.yaml"]
    assert "PackageVersion: 1.2.3" in installer and f"InstallerSha256: {'D' * 64}" in installer


def test_homebrew_has_already_gone_into_the_folder():
    """With libexec/loglens/loglens the install worked and the command did not."""
    formula = (ROOT / "packaging/homebrew/loglens.rb").read_text()
    assert 'write_exec_script libexec/"loglens"' in formula


def test_new_repositories_and_a_second_time(monkeypatch, capsys):
    github = GitHub()
    monkeypatch.setattr(publish, "gh", github)
    assert publish.main(["homebrew", "scoop", "1.2.3"]) == 0
    made = [a[2] for a, _ in github.sent if a[:2] == ("repo", "create")]
    assert made == ["LoglensAI/homebrew-tap", "LoglensAI/scoop-bucket"]
    path = "repos/LoglensAI/homebrew-tap/contents/Formula/loglens.rb"
    assert b"1.2.3" in base64.b64decode(github.there[path])
    github.there |= {f"repos/{r}": "" for r in made}
    github.sent.clear()
    assert publish.main(["homebrew", "scoop", "v1.2.3"]) == 0
    assert not github.sent and "like this already" in capsys.readouterr().out


def test_winget_gets_a_pull_request(monkeypatch):
    github = GitHub()
    monkeypatch.setattr(publish, "gh", github)
    assert publish.main(["winget", "1.2.3"]) == 0
    files = [d for a, d in github.sent if any("/contents/" in x for x in a)]
    assert len(files) == 3 and {f["branch"] for f in files} == {"loglens-1.2.3"}
    assert github.sent[-1][1]["head"] == "paras:loglens-1.2.3"


def test_what_cannot_work_is_said_before_anything_is_sent(monkeypatch, capsys):
    github = GitHub(assets={"LINUX": publish.FILES["LINUX"]})
    monkeypatch.setattr(publish, "gh", github)
    assert publish.main(["scoop", "1.2.3"]) == 1
    assert "has no loglens-windows-x86_64.zip" in capsys.readouterr().err and not github.sent
    for wrong in ([], ["scoop"], ["brew", "1.2.3"], ["scoop", "1.2"]):
        assert publish.main(wrong) == 2
    assert not github.sent


@pytest.mark.parametrize("dry", [True, False])
def test_settings(monkeypatch, dry):
    github = GitHub()
    monkeypatch.setattr(publish, "gh", github)
    assert publish.main(["settings", *(["--dry-run"] if dry else [])]) == 0
    assert len(github.sent) == (0 if dry else 2)
    assert len(publish.TOPICS) <= 20 and len(publish.ABOUT) <= 350  # GitHub's limits
    assert all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,49}", t) for t in publish.TOPICS)
