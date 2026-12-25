"""Log files of servers -> one JSON row [server, level, message, n] for each kind of line in which
the server itself says how serious it is. Counts honestly: lines, kinds, kinds with a level.

    python label.py servers.jsonl nginx.log postgres.log ...
"""

from __future__ import annotations

import collections
import json
import re
import sys
from pathlib import Path

_HEAD = re.compile(
    r"^.{0,75}?(?:\b(?P<a>EMERG|ALERT|CRIT(?:ICAL)?|FATAL|SEVERE|ERROR|ERR|WARN(?:ING)?|WRN|NOTICE|INFO|INF|DEBUG|DBG|TRACE|TRC|LOG)\b"
    r"|\[(?:\w+:)?(?P<b>emerg|alert|crit|error|err|warn|[Ww]arning|notice|Note|info|debug|trace\d)\]"
    r"|level=(?P<c>\w+)|lvl=(?P<d>\w+)|\d (?P<e>[IWEND]) \| )"
)
_LEVELS = {
    "emer": "fatal", "aler": "fatal", "crit": "fatal", "fata": "fatal", "seve": "error", "erro": "error",
    "err": "error", "e": "error", "warn": "warn", "wrn": "warn", "w": "warn",
}  # fmt: skip
_COLOUR = re.compile(r"\x1b\[[\d;]{0,20}m")
_VALUE = re.compile(r"[^\W_]*\d[^\W_]*")


def level_of(word: str) -> str:
    word = word.lower()[:4]
    return _LEVELS.get(word, "debug" if word[0] in "dt" else "info")


def main() -> None:
    out, files = Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]]
    lines, kinds = 0, {}
    for file in files:
        server = "server-" + re.split(r"[-.]", file.name)[0]
        with file.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                lines += 1
                if len(kinds) < 400_000 or (server, _VALUE.sub("0", line[:600])) in kinds:
                    kinds.setdefault((server, _VALUE.sub("0", line[:600])), line.rstrip("\n"))
    rows: collections.Counter[tuple[str, str, str]] = collections.Counter()
    for (server, _shape), line in kinds.items():
        line = _COLOUR.sub("", line)
        m = _HEAD.match(line)
        if m is None or line[:1] in " \t":
            continue
        named = re.search(r'msg="?(.*)', line)
        text = named[1] if named else line[m.end() :].strip(" ]:|[-")
        if len(text) > 8:
            rows[server, level_of(next(g for g in m.groups() if g)), text[:600]] += 1
    with out.open("w", encoding="utf-8") as fh:
        for (server, level, text), n in sorted(rows.items()):
            fh.write(json.dumps([server, level, text, min(n, 3)]) + "\n")
    print(f"{lines:,} lines of {len({s for s, _ in kinds})} servers, {len(kinds):,} different, {len(rows):,} with a level")  # fmt: skip


if __name__ == "__main__":
    main()
