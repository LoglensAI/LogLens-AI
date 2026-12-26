"""Protects the branch main and the version tags on GitHub.

    python scripts/protect_repo.py cla      # once: puts the contributor agreement where CLA assistant reads it
    python scripts/protect_repo.py key      # once: the key with which the release pushes
    python scripts/protect_repo.py pypi     # once: the environment from which PyPI accepts files
    python scripts/protect_repo.py rules    # sets the rules; run it again after a change here
    python scripts/protect_repo.py off      # switches them off, for an emergency

Add --dry-run to only see it. Needs GitHub's command line tool with the login of an owner:
https://cli.github.com, `gh auth login`.

The rules: others change main only through pull requests with passing checks and the approval of
the owner, who is named in .github/CODEOWNERS. An administrator may push to main and merge without
an approval. Nobody can delete main or change its history. Only the release makes version tags,
and it waits until the person who ran `key` has approved it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from publish_packages import REPO, Failed, gh  # noqa: E402

CLA = "license/cla"  # what CLA assistant reports
# Only checks that run for every pull request: GitHub waits forever for one that does not come.
CHECKS = [
    "tests (py3.10)", "tests (py3.11)", "tests (py3.12)", "tests (py3.13)", "accuracy gate (BGL)",
    "consistency", "Windows watch smoke",
    "tests (windows-latest, py3.10)", "tests (windows-latest, py3.13)",
    "macOS",  # an Apple chip, or an Intel chip when GitHub has no other Mac
    "python", "javascript-typescript", "actions",  # CodeQL
]  # fmt: skip
GITHUB_ACTIONS = 15368  # only it may report these checks
ADMIN = 5  # GitHub's number for the role
KEY, STORED_AS, ENVIRONMENT = "LogLens release", "RELEASE_KEY", "release"

RELEASE = {"actor_type": "DeployKey", "actor_id": None, "bypass_mode": "always"}
# "always": the rule is looked at, and GitHub asks before a merge that breaks it. "exempt": it is not.
MAY_BREAK_IT = {"actor_type": "RepositoryRole", "actor_id": ADMIN, "bypass_mode": "always"}
NOT_FOR_ADMINS = {**MAY_BREAK_IT, "bypass_mode": "exempt"}
MAIN = {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}


def pull_request(approvals: int) -> dict[str, Any]:
    return {"type": "pull_request", "parameters": {
        "required_approving_review_count": approvals, "dismiss_stale_reviews_on_push": approvals > 0,
        "require_code_owner_review": approvals > 0, "require_last_push_approval": False,
        "required_review_thread_resolution": False,
    }}  # fmt: skip


def rulesets(with_cla: bool) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = [
        {"context": name, "integration_id": GITHUB_ACTIONS} for name in CHECKS
    ]
    if with_cla:
        checks.append({"context": CLA})
    return [
        {
            "name": "main: pull request and checks", "target": "branch", "enforcement": "active",
            "conditions": MAIN, "bypass_actors": [RELEASE, MAY_BREAK_IT],
            "rules": [
                pull_request(0),
                {"type": "required_status_checks", "parameters": {
                    "strict_required_status_checks_policy": False, "required_status_checks": checks,
                }},
                {"type": "code_scanning", "parameters": {"code_scanning_tools": [
                    {"tool": "CodeQL", "alerts_threshold": "errors",
                     "security_alerts_threshold": "high_or_higher"},
                ]}},
            ],
        },
        {
            # On its own: administrators are not asked for an approval, but still see failed checks.
            "name": "main: one approval", "target": "branch", "enforcement": "active",
            "conditions": MAIN, "bypass_actors": [RELEASE, NOT_FOR_ADMINS],
            "rules": [pull_request(1)],
        },
        {
            "name": "main: history stays", "target": "branch", "enforcement": "active",
            "conditions": MAIN, "bypass_actors": [],
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
        },
        {
            "name": "version tags", "target": "tag", "enforcement": "active",
            "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
            "bypass_actors": [RELEASE],
            "rules": [{"type": t} for t in ("creation", "update", "deletion", "non_fast_forward")],
        },
    ]  # fmt: skip


def ask(path: str) -> Any:
    return json.loads(gh("api", f"repos/{REPO}/{path}") or "null")


def reported() -> set[str]:
    """The checks that the last pull requests really had."""
    names: set[str] = set()
    for pull in ask("pulls?state=all&sort=updated&direction=desc&per_page=5"):
        commit = f"commits/{pull['head']['sha']}"
        names |= {c["name"] for c in ask(f"{commit}/check-runs?per_page=100")["check_runs"]}
        names |= {s["context"] for s in ask(f"{commit}/status?per_page=100")["statuses"]}
    return names


def existing() -> dict[str, int]:
    return {r["name"]: r["id"] for r in ask("rulesets?per_page=100&includes_parents=false")}


def rules(dry: bool) -> None:
    seen = reported()
    missing = [c for c in CHECKS if c not in seen]
    if missing:
        raise Failed(
            f"None of the last pull requests had the check {missing[0]!r}. Required, it would block "
            "every merge. Correct the names in CHECKS, or open a pull request first."
        )
    if not dry and not [k for k in ask("keys?per_page=100") if k["title"] == KEY]:
        raise Failed("The release could not push any more. First: protect_repo.py key")
    known = existing()
    for ruleset in rulesets(CLA in seen):
        name = ruleset["name"]
        if dry:
            print(json.dumps(ruleset, indent=2))
        elif name in known:
            gh("api", "-X", "PUT", f"repos/{REPO}/rulesets/{known[name]}", data=ruleset)
        else:
            gh("api", "-X", "POST", f"repos/{REPO}/rulesets", data=ruleset)
        print(f"{'Would set' if dry else 'Set'}: {name}")
    if CLA in seen:
        print("The contributor agreement is a required check.")
    else:
        print("The contributor agreement is NOT required yet: no pull request had a report of CLA")
        print("assistant. Connect it, open a pull request, then run this again.")
    print(f"To look at them: https://github.com/{REPO}/rules")


def off(dry: bool) -> None:
    ours = {r["name"] for r in rulesets(False)}
    for name, number in existing().items():
        if name in ours:
            if not dry:
                gh("api", "-X", "PUT", f"repos/{REPO}/rulesets/{number}", data={"enforcement": "disabled"})  # fmt: skip
            print(f"{'Would switch' if dry else 'Switched'} off: {name}")
    print("Switch them on again with: python scripts/protect_repo.py rules")


def environment(name: str, **rules: Any) -> None:
    """A place for jobs that only runs on main can enter."""
    place = f"repos/{REPO}/environments/{name}"
    only_some = {"protected_branches": False, "custom_branch_policies": True}
    gh("api", "-X", "PUT", place, data={"deployment_branch_policy": only_some, **rules})
    policies = json.loads(gh("api", f"{place}/deployment-branch-policies") or "{}")
    if "main" not in {p["name"] for p in policies.get("branch_policies", [])}:
        gh("api", "-X", "POST", f"{place}/deployment-branch-policies", data={"name": "main"})


def pypi(dry: bool) -> None:
    """PyPI then trusts the workflows themselves, and no password for it has to be stored."""
    if not dry:
        environment("pypi")
    owner, name = REPO.split("/")
    print(f"{'Would make' if dry else 'Made'} the environment 'pypi'. Now open")
    print(
        "https://pypi.org/manage/project/loglensai/settings/publishing/ and add these two (GitHub):"
    )
    for file in ("release.yml", "publish-pypi.yml"):
        print(f"    Owner: {owner}   Repository: {name}   Workflow: {file}   Environment: pypi")


def key(dry: bool) -> None:
    """The private half goes from a temporary folder into a secret that only runs on main get."""
    if dry:
        print(f"Would make a key for the release and keep it in the environment {ENVIRONMENT!r}.")
        return
    if not shutil.which("ssh-keygen"):
        raise Failed("This needs ssh-keygen. In Ubuntu: sudo apt install openssh-client")
    me = json.loads(gh("api", "user") or "{}")["id"]
    environment(ENVIRONMENT, prevent_self_review=False, reviewers=[{"type": "User", "id": me}])
    old = [k["id"] for k in ask("keys?per_page=100") if k["title"] == KEY]
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", KEY, "-f", str(file)], check=True
        )
        public = file.with_suffix(".pub").read_text().strip()
        try:
            made = gh("api", "-X", "POST", f"repos/{REPO}/keys", data={"title": KEY, "key": public, "read_only": False})  # fmt: skip
        except Failed as exc:
            raise Failed(
                f"{exc}\nIf it says that deploy keys are disabled: organization > Settings > Member "
                "privileges > Deploy keys > Enabled, then run this again."
            ) from None
        done = subprocess.run(
            ["gh", "secret", "set", STORED_AS, "--repo", REPO, "--env", ENVIRONMENT],
            input=file.read_text(), capture_output=True, text=True,
        )  # fmt: skip
        if done.returncode:
            gh("api", "-X", "DELETE", f"repos/{REPO}/keys/{json.loads(made or '{}')['id']}")
            raise Failed(f"The secret was not saved: {done.stderr.strip()}")
    for number in old:
        gh("api", "-X", "DELETE", f"repos/{REPO}/keys/{number}")
    print("The release has its key.")


# What CLA assistant asks for. https://github.com/cla-assistant/cla-assistant#request-more-information-from-the-cla-signer
SIGNER = {
    "name": {"title": "Full name", "type": "string", "githubKey": "name", "required": True},
    "email": {"title": "Email", "type": "string", "githubKey": "email", "required": True},
    "allowed": {
        "title": "I wrote my contributions myself or may hand them in, and my employer agrees if it has rights in them",
        "type": "boolean", "required": True,
    },
}  # fmt: skip


def cla(dry: bool) -> None:
    text = (Path(__file__).resolve().parents[1] / "CLA.md").read_text(encoding="utf-8")
    files = {"CLA.md": {"content": text}, "metadata": {"content": json.dumps(SIGNER, indent=2)}}
    about = "LogLens AI: contributor agreement"
    mine = json.loads(gh("api", "gists?per_page=100") or "[]")
    old = next((g["id"] for g in mine if g["description"] == about), None)
    if dry:
        print(f"Would {'update' if old else 'make'} the public gist {about!r}:\n{files['metadata']['content']}")  # fmt: skip
        return
    if old:
        link = gh("api", "-X", "PATCH", f"gists/{old}", "--jq", ".html_url", data={"files": files})
        print("Changed. Everybody has to sign the new text with their next pull request.")
    else:
        new = {"description": about, "public": True, "files": files}
        link = gh("api", "-X", "POST", "gists", "--jq", ".html_url", data=new)
    print(f"The agreement: {link}")
    print(
        "Now open https://cla-assistant.io > Configure CLA, and choose this repository and this gist."
    )


def main(args: list[str]) -> int:
    dry = "--dry-run" in args
    wanted = [a for a in args if a != "--dry-run"]
    todo = {"cla": cla, "key": key, "pypi": pypi, "rules": rules, "off": off}
    if len(wanted) != 1 or wanted[0] not in todo:
        print(__doc__)
        return 2
    try:
        todo[wanted[0]](dry)
    except (Failed, FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
