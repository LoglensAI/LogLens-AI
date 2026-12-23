"""`make help` must list the targets (Stage 1 re-run F-09: it printed nothing).

Every .PHONY target needs a recipe line with a `## description` comment; `lint`
and `fmt` were declared but had no rule, so `make lint` did nothing and exited 0.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

MAKEFILE = pathlib.Path(__file__).resolve().parents[1] / "Makefile"
_HELP_RE = re.compile(r"^([a-zA-Z_-]+):.*?## (.+)$")


def _phony() -> list[str]:
    for line in MAKEFILE.read_text(encoding="utf-8").splitlines():
        if line.startswith(".PHONY:"):
            return line.split(":", 1)[1].split()
    raise AssertionError(".PHONY line missing")


def test_every_phony_target_has_a_rule_and_a_description():
    described = {
        m.group(1)
        for line in MAKEFILE.read_text(encoding="utf-8").splitlines()
        if (m := _HELP_RE.match(line))
    }
    assert set(_phony()) <= described, set(_phony()) - described


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
def test_make_help_lists_targets():
    # Run from the repo root: make splits a -f path that contains spaces.
    out = subprocess.run(
        ["make", "-s", "help"], cwd=MAKEFILE.parent, capture_output=True, text=True, check=True
    ).stdout
    for target in _phony():
        assert target in out
