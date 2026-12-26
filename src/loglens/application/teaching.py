"""Keeps what people said about kinds of messages, and which ones they could be asked about.

Encrypted like everything that is learned from your logs. ``analyze``, ``watch``, ``serve`` and
``agent`` use the answers, also while they run: they look every few seconds for new ones.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from loglens import _vault
from loglens.application.audit import _Lock
from loglens.detection.kinds import Kinds
from loglens.detection.reads_bad import reads_bad
from loglens.detection.taught import Answer, Taught, family_of, template_of
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry
from loglens.domain.redact import redact

MOST_ANSWERS, MOST_ASKED = 5_000, 500
LOOK_AGAIN = 5.0  # seconds
_KIND = "taught"


def _has_words(template: str) -> bool:
    return any(c.isalpha() for c in re.sub(r"<\w+>", "", template))


def path() -> Path:
    return _vault.home() / "answers.taught"


def _read() -> dict[str, Any]:
    file = path()
    if not file.is_file():
        return {"answers": [], "asked": {}, "log": ""}
    try:
        data = json.loads(_vault.load(file, _KIND))
        return {
            "answers": list(data["answers"]), "asked": dict(data["asked"]),
            "log": str(data.get("log", "")),  # the file that was analysed last
        }  # fmt: skip
    except (ValueError, KeyError, TypeError):
        raise LogLensError(f"{file} can't be read by this version of LogLens.") from None


def _write(data: dict[str, Any]) -> None:
    data["answers"] = data["answers"][-MOST_ANSWERS:]
    newest = sorted(data["asked"].items(), key=lambda kv: -kv[1]["last"])[:MOST_ASKED]
    data["asked"] = dict(newest)
    _vault.save(path(), json.dumps(data).encode(), _KIND)


def _alone() -> _Lock:
    """One writer at a time: several programs and commands may learn at the same moment."""
    _vault.private_dir(path().parent)
    return _Lock(path())


def load() -> Taught:
    return Taught(Answer(**row) for row in _read()["answers"])


_seen: tuple[float, tuple[str, int, int] | None, Taught] = (-1e9, None, Taught())


def current() -> Taught:
    """The answers, for a program that runs for a long time. What can't be read changes nothing."""
    global _seen
    looked, state, taught = _seen
    now = time.monotonic()
    file = path()
    if now - looked < LOOK_AGAIN and state is not None and state[0] == str(file):
        return taught
    try:
        s = file.stat()
        new = (str(file), s.st_mtime_ns, s.st_size)
    except OSError:
        new = (str(file), 0, 0)
    if new != state:
        try:
            taught = load() if new[1] else Taught()
        except (OSError, LogLensError, _vault.VaultError):
            if state is None or state[0] != str(file):
                taught = Taught()
    _seen = (now, new, taught)
    return taught


def answer(
    message: str, bad: bool, app: str = "", family: str = "", part: bool = False
) -> Answer:  # fmt: skip
    """Remember what somebody said about this kind of message, about its whole family, or (``part``)
    about all messages that have this text in them."""
    global _seen
    template = template_of(message)
    if not _has_words(template):
        raise LogLensError("There are no words in this message to know it by.")
    said = Answer(template, bad, redact(message.strip())[:300], app, family=family, part=part)
    with _alone():
        data = _read()
        data["answers"] = [
            a for a in data["answers"]
            if (a["template"], a["app"], a.get("family", "")) != (template, app, family)
        ]  # fmt: skip
        data["answers"].append(said.__dict__)
        data["asked"].pop(template, None)
        _write(data)
    _seen = (-1e9, None, Taught())
    return said


def forget(number: int) -> Answer:
    """Take an answer back, by its number in the list."""
    global _seen
    with _alone():
        data = _read()
        if not 1 <= number <= len(data["answers"]):
            raise LogLensError(f"There is no answer {number}. See: loglens teach --list")
        gone = Answer(**data["answers"].pop(number - 1))
        _write(data)
    _seen = (-1e9, None, Taught())
    return gone


def take_back(said: Answer) -> None:
    """The last answer was a slip of the finger: it can be asked again."""
    global _seen
    with _alone():
        data = _read()
        data["answers"] = [a for a in data["answers"] if a != said.__dict__]
        _write(data)
    _seen = (-1e9, None, Taught())


def rows_of(
    found: Iterable[LogEntry | Any], app: str = "", times: Sequence[int] = ()
) -> dict[str, dict[str, Any]]:
    """What was told, by kind."""
    rows: dict[str, dict[str, Any]] = {}
    for i, e in enumerate(found):
        template = template_of(e.message or "")
        if not _has_words(template):
            continue
        row = rows.setdefault(template, {"level": e.level, "app": app, "sample": redact(e.message)[:300], "count": 0, "last": 0.0})  # fmt: skip
        row["count"] += times[i] if times else 1
    return rows


def told(app: str = "") -> dict[str, dict[str, Any]]:
    """What somebody was told about lately, by kind."""
    asked: dict[str, dict[str, Any]] = _read()["asked"]
    return {t: r for t, r in asked.items() if not app or r["app"] == app}


def last_log() -> str:
    return str(_read()["log"])


def note(
    found: Iterable[LogEntry | Any], app: str = "", times: Sequence[int] = (), log: str = ""
) -> None:
    """Somebody was told about these. They can be asked whether it was right. ``log``: the file."""
    rows = rows_of(found, app, times)
    if not rows:
        return
    now = time.time()
    with _alone():
        data = _read()
        data["log"] = log or data["log"]
        said = {a["template"] for a in data["answers"]}
        for template, row in rows.items():
            if template not in said:
                before = data["asked"].get(template, {}).get("count", 0)
                data["asked"][template] = {**row, "count": before + row["count"], "last": now}
        _write(data)


def open_questions(limit: int = 5, app: str = "") -> list[dict[str, Any]]:
    """What to ask, the kinds behind most lines first. Variants of one another are one question."""
    data = _read()
    return questions(data["asked"], Taught(Answer(**row) for row in data["answers"]), limit, app)


def questions(
    rows: Mapping[str, dict[str, Any]], taught: Taught, limit: int = 5, app: str = ""
) -> list[dict[str, Any]]:
    """The answers that change most come first: many lines, a large family, and a message that does
    not already read like a failure."""
    families = Counter(family_of(t) for t in rows)
    families[""] = 1

    def worth(template: str) -> float:
        lines = math.log2(1 + rows[template]["count"]) + math.log2(families[family_of(template)])
        return lines * (1.3 - 0.6 * reads_bad(template))

    out: list[dict[str, Any]] = []
    asked = Kinds.learn({})
    for template in sorted(rows, key=lambda t: (-worth(t), t)):
        row = rows[template]
        if app and row["app"] != app:
            continue
        if taught.says(template, row["app"]) is not None or asked.like(template) is not None:
            continue
        out.append({"template": template, **row})
        if len(out) == limit:
            break
        asked = Kinds.learn({q["template"]: 1.0 for q in out})
    return out
