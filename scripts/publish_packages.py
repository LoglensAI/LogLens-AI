"""Sets up what GitHub shows about LogLens, and publishes a release to Homebrew, Scoop and winget.

    python scripts/publish_packages.py settings              # description, website and topics
    python scripts/publish_packages.py homebrew scoop 1.0.0  # makes the repositories if needed
    python scripts/publish_packages.py winget 1.0.0          # opens a pull request at Microsoft

Add --dry-run to only see it: the files are written to dist-packages/, nothing is sent.
Needs GitHub's command line tool with your own login: https://cli.github.com, `gh auth login`.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OWNER, REPO = "LoglensAI", "LoglensAI/LogLens-AI"
ABOUT = "Local AI log analyzer: finds what is wrong in your logs, explains it in plain words, and watches apps and containers. No cloud."
TOPICS = (
    "log-analyzer log-analysis log-monitoring logs logging anomaly-detection root-cause-analysis "
    "observability monitoring alerting opentelemetry docker kubernetes grafana devops sre "
    "machine-learning self-hosted privacy python"
).split()
FILES = {
    "ARM64": "loglens-macos-arm64.tar.gz", "LINUX": "loglens-linux-x86_64.tar.gz",
    "WIN64": "loglens-windows-x86_64.zip", "MSI": "loglens-windows-x86_64.msi",
}  # fmt: skip


class Failed(Exception):
    pass


def gh(*args: str, data: Any = None, may_fail: bool = False) -> str | None:
    command = ["gh", *args, *(["--input", "-"] if data is not None else [])]
    try:
        done = subprocess.run(
            command, input=json.dumps(data) if data is not None else None, capture_output=True,
            text=True, encoding="utf-8",
        )  # fmt: skip
    except FileNotFoundError:
        raise Failed("This needs GitHub's command line tool: https://cli.github.com") from None
    if done.returncode:
        if may_fail:
            return None
        raise Failed(f"gh {' '.join(args[:4])}: {(done.stderr or done.stdout).strip()}")
    return done.stdout.strip()


def checksums(version: str) -> dict[str, str]:
    """The SHA-256 of each file of the release, which GitHub has worked out itself."""
    found = gh("api", f"repos/{REPO}/releases/tags/v{version}", may_fail=True)
    if not found:
        raise Failed(f"There is no release v{version}. Run Actions > Release first.")
    release = json.loads(found)
    if release.get("draft"):
        raise Failed(f"The release v{version} is still a draft.")
    has = {a["name"]: (a.get("digest") or "").removeprefix("sha256:") for a in release["assets"]}
    return {key: has[name] for key, name in FILES.items() if has.get(name)}


def filled(text: str, version: str, sums: dict[str, str]) -> str:
    """One of the templates in packaging/ for this version."""
    text = re.sub(r'(?m)^(\s*"?version"?:? ")[^"]+(")', rf"\g<1>{version}\g<2>", text)
    text = re.sub(r"(?m)^(PackageVersion: ).*", rf"\g<1>{version}", text)
    text = re.sub(r"/download/v\d[^/]*/", f"/download/v{version}/", text)
    for key in re.findall(r"REPLACED_BY_CI_(\w+)", text):
        if key not in sums:
            raise Failed(f"The release v{version} has no {FILES[key]}.")
        text = text.replace(f"REPLACED_BY_CI_{key}", sums[key].upper() if key == "MSI" else sums[key])  # fmt: skip
    return text


def template(name: str) -> str:
    return (ROOT / "packaging" / name).read_text(encoding="utf-8")


def packages(version: str, sums: dict[str, str], wanted: list[str]) -> dict[str, dict[str, str]]:
    """For each way to install: the files, with their place in the repository."""
    out: dict[str, dict[str, str]] = {}
    if "homebrew" in wanted:
        out["homebrew"] = {
            "Formula/loglens.rb": filled(template("homebrew/loglens.rb"), version, sums),
            "README.md": "# LogLens AI for Homebrew\n\n```bash\nbrew install loglensai/tap/loglens\n```\n\n"
            f"macOS (Apple Silicon) and Linux (x86-64). About LogLens: https://github.com/{REPO}\n",
        }
    if "scoop" in wanted:
        out["scoop"] = {
            "loglens.json": filled(template("scoop/loglens.json"), version, sums),
            "README.md": "# LogLens AI for Scoop\n\n```powershell\nscoop bucket add loglens "
            f"https://github.com/{OWNER}/scoop-bucket\nscoop install loglens\n```\n\nAbout LogLens: https://github.com/{REPO}\n",
        }  # fmt: skip
    if "winget" in wanted:
        folder = f"manifests/l/LoglensAI/LogLens/{version}"
        out["winget"] = {
            f"{folder}/{p.name}": filled(p.read_text(encoding="utf-8"), version, sums)
            for p in sorted((ROOT / "packaging/winget").glob("*.yaml"))
        }
    return out


def put(repo: str, path: str, text: str, message: str, branch: str = "") -> None:
    """Write one file, if it is not there like this already."""
    where = f"repos/{repo}/contents/{path}"
    old = gh("api", where + (f"?ref={branch}" if branch else ""), may_fail=True)
    now = json.loads(old) if old else {}
    if base64.b64decode(now.get("content", "")) == text.encode():
        print(f"  {path}: is like this already")
        return
    data = {"message": message, "content": base64.b64encode(text.encode()).decode()}
    if now.get("sha"):
        data["sha"] = now["sha"]
    if branch:
        data["branch"] = branch
    gh("api", "-X", "PUT", where, data=data)
    print(f"  {path}: written")


def own_repository(name: str, about: str, files: dict[str, str], version: str) -> None:
    repo = f"{OWNER}/{name}"
    found = gh("api", f"repos/{repo}", may_fail=True)
    if not found:
        gh("repo", "create", repo, "--public", "--description", about)
        print(f"  made https://github.com/{repo}")
    elif json.loads(found)["private"]:
        raise Failed(f"{repo} is private, so nobody can install from it. Make it public: Settings > General.")
    for path, text in files.items():
        put(repo, path, text, f"loglens {version}")


def winget(files: dict[str, str], version: str) -> None:
    theirs, me = "microsoft/winget-pkgs", gh("api", "user", "--jq", ".login")
    mine, branch = f"{me}/winget-pkgs", f"loglens-{version}"
    if not gh("api", f"repos/{mine}", may_fail=True):
        gh("repo", "fork", theirs, "--clone=false")
        print(f"  made your copy https://github.com/{mine}")
    gh("repo", "sync", mine)
    if not gh("api", f"repos/{mine}/git/ref/heads/{branch}", may_fail=True):
        head = gh("api", f"repos/{mine}/git/ref/heads/master", "--jq", ".object.sha")
        gh("api", f"repos/{mine}/git/refs", data={"ref": f"refs/heads/{branch}", "sha": head})
    for path, text in files.items():
        put(mine, path, text, f"LoglensAI.LogLens version {version}", branch)
    old = gh("api", f"repos/{theirs}/pulls?state=open&head={me}:{branch}", "--jq", ".[0].html_url // empty")
    link = old or gh(
        "api", f"repos/{theirs}/pulls", "--jq", ".html_url",
        data={"title": f"LoglensAI.LogLens version {version}", "head": f"{me}:{branch}", "base": "master",
              "body": f"The files of the release https://github.com/{REPO}/releases/tag/v{version}"},
    )  # fmt: skip
    print(f"  pull request: {link}")
    print("  Microsoft's bot asks you once to accept their agreement: answer there. Then people check it.")


def settings(dry: bool) -> None:
    print(f"About: {ABOUT}\nTopics: {' '.join(TOPICS)}")
    if not dry:
        gh("api", "-X", "PATCH", f"repos/{REPO}", data={"description": ABOUT, "homepage": "https://loglensai.com"})  # fmt: skip
        gh("api", "-X", "PUT", f"repos/{REPO}/topics", data={"names": TOPICS})
        print("  set. The share image needs one upload by hand: Settings > General > Social preview")


def main(args: list[str]) -> int:
    dry = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    version = next((a.removeprefix("v") for a in args if re.fullmatch(r"v?\d+\.\d+\.\d+", a)), "")
    wanted = [a for a in args if a in ("settings", "homebrew", "scoop", "winget")]
    rest = [w for w in wanted if w != "settings"]
    if not wanted or len(wanted) + bool(version) != len(args) or (rest and not version):
        print(__doc__)
        return 2
    try:
        if "settings" in wanted:
            settings(dry)
        found = packages(version, checksums(version), rest) if rest else {}
        for name, files in found.items():
            print(f"{name}:")
            if dry:
                for path, text in files.items():
                    file = ROOT / "dist-packages" / name / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(text, encoding="utf-8", newline="\n")
                    print(f"  {file.relative_to(ROOT)}")
            elif name == "winget":
                winget(files, version)
            else:
                repo = {"homebrew": "homebrew-tap", "scoop": "scoop-bucket"}[name]
                own_repository(repo, f"LogLens AI for {name.capitalize()}", files, version)
    except Failed as exc:
        print(f"\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
