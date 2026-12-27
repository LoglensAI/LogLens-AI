"""Several programs in one text, each line with the name of its program in front, as
``docker compose logs`` and ``kubectl logs --prefix`` write it."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence

JOINED = "JOINED"

# "web-1  | ", "shop_web_1  | " and "[pod/web-7d9f/app] ".
_COMPOSE = re.compile(r"^(?P<who>[A-Za-z0-9][\w.-]{0,120}?)\s{0,60}\| ?(?P<rest>.*)$", re.DOTALL)
_KUBECTL = re.compile(r"^\[?(?P<who>(?:pod|container)/[\w./-]{1,250}?)\]? (?P<rest>.*)$", re.DOTALL)
# "0|shop-api  | " of pm2, with the number of the process
_PM2 = re.compile(r"^\d{1,4}\|(?P<who>[A-Za-z][\w.-]{0,60}?)\s{0,40}\| ?(?P<rest>.*)$", re.DOTALL)
_PM2_TIME = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?) ?([+-]\d\d:\d\d): ")
_NUMBERED = re.compile(r"[-_]\d{1,4}$")
_LEVELS = frozenset(
    "trace debug info notice warn warning error critical fatal severe success emerg alert".split()
)


def split(line: str) -> tuple[str, str] | None:
    """The name in front and what the program itself wrote. None: there is no name."""
    if (m := _PM2.match(line)) is not None:
        return m["who"], _PM2_TIME.sub(r"\1\2 ", m["rest"], count=1)
    m = _KUBECTL.match(line) or _COMPOSE.match(line)
    if m is None or m["who"].lower() in _LEVELS or m["who"].isdigit():
        return None
    return m["who"], m["rest"]


def certain(line: str) -> bool:
    """One line is enough to know: "web-1  | " and "[pod/web/app] " are written by nothing else."""
    found = split(line)
    return found is not None and (
        _PM2.match(line) is not None
        or found[0].startswith(("pod/", "container/"))
        or _NUMBERED.search(found[0]) is not None
    )


def of_several(lines: Sequence[str]) -> bool:
    """Is this text put together from programs? Nearly all lines have a name, and there are few
    names: "a | b | c" is a table, and "10:01:02 | INFO | ..." one program."""
    if len(lines) < 2:
        return bool(lines) and certain(lines[0])
    names: Counter[str] = Counter()
    sure = 0
    for line in lines:
        if (found := split(line)) is not None:
            names[found[0]] += 1
            sure += certain(line)
    if sum(names.values()) < 0.9 * len(lines):
        return False
    return sure >= 0.5 * len(lines) or (len(lines) >= 5 and len(names) <= max(2, len(lines) // 5))


def program(who: str) -> str:
    """ "web-1" is the first of the containers of web, and "pod/web-7d9f/app" the container app."""
    if who.startswith(("pod/", "container/")):
        return who.rsplit("/", 1)[1]
    return _NUMBERED.sub("", who) or who
