"""Does LogLens find the problems in the logs of many programs, whatever their format?

    python scripts/format_accuracy.py               # downloads 14 public logs once (5 MB)
    python scripts/format_accuracy.py --servers     # only the logs in benchmarks/formats
    python scripts/format_accuracy.py --turbo -v    # -v lists what is missed and what is wrong

49 real logs: 14 of Loghub (2,000 lines each), and 35 that real servers wrote when they were
used and broken on purpose (scripts/server_logs). An AI assistant read every *kind* of line, that
is its text without numbers, and said what it is before LogLens was asked. Look at the labels and
correct them where you disagree:

* a problem that a person wants to be told: something failed, was refused, lost or ended,
* or debatable, such as a deprecated option or the lines after a problem: these do not count,
* or routine.

"Found" is the share of the kinds of problems that `loglens analyze` tells, in its list or under it
as failures that come all the time. "Right" is the share of the kinds it tells that are problems.
Exits 1 when one of them is below its floor.
"""

from __future__ import annotations

import asyncio
import csv
import gzip
import json
import re
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import NamedTuple

from loglens.application.api import analyze_entries
from loglens.application.problems import left_out
from loglens.detection.run import RunConfig
from loglens.detection.shown import is_shown
from loglens.interface import cli

HERE = Path(__file__).parents[1] / "benchmarks"
RAW = "https://raw.githubusercontent.com/logpai/loghub/master"
FLOORS = (0.90, 0.90)  # found, right


class Log(NamedTuple):
    lines: list[str]
    kinds: list[str]
    problems: set[str]
    debatable: set[str]


def kind_of(line: str) -> str:
    line = re.sub(r"\x1b\[[\d;]{0,20}m", "", line)
    return re.sub(r"\d+", "#", re.sub(r"0x[0-9a-f]+|\b[0-9a-f]{8,}\b", "#", line))[:200]


def servers() -> dict[str, Log]:
    out = {}
    for name, one in json.loads(gzip.open(HERE / "formats/servers.json.gz").read()).items():
        kinds = [kind_of(x) for x in one["lines"]]
        said = {w: {k for k, x in zip(kinds, one["labels"], strict=True) if x == w} for w in "PD"}
        out[name] = Log(one["lines"], kinds, said["P"], said["D"])
    return out


def loghub(folder: Path) -> dict[str, Log]:
    out = {}
    folder.mkdir(parents=True, exist_ok=True)
    for name, said in json.loads((HERE / "formats/loghub.json").read_text()).items():
        for file in (f"{name}_2k.log", f"{name}_2k.log_structured.csv"):
            if not (folder / file).exists():
                print(f"Downloading {file}")
                urllib.request.urlretrieve(f"{RAW}/{name}/{file}", folder / file)
        text = (folder / f"{name}_2k.log").read_bytes().decode("utf-8", "replace")
        lines = [x for x in text.replace("\r\n", "\n").split("\n") if x.strip()]
        with open(folder / f"{name}_2k.log_structured.csv", encoding="utf-8", errors="replace") as fh:
            kinds = [r["EventId"] for r in csv.DictReader(fh)]
        assert len(kinds) == len(lines), name
        out[name] = Log(lines, kinds, {f"E{i}" for i in said["P"]}, {f"E{i}" for i in said["D"]})
    return out


def told(log: Log, mode: str) -> tuple[set[str], set[str]]:
    """The kinds that are told, and those that are in what is told (the lines of a stack trace)."""
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "one.log"
        file.write_text("\n".join(log.lines) + "\n", encoding="utf-8")
        entries, _n, fmt, _sure, _layout = asyncio.run(cli._collect_entries(str(file)))
    result = analyze_entries(entries, RunConfig(mode=mode), None, fmt)
    found = [entries[a.index] for a in result.anomalies if a.index is not None and is_shown(entries[a.index])]  # fmt: skip
    constant = {(p.level, p.text) for p in left_out(entries, found)}
    ids = {id(e) for e in found}
    heads, parts, at = set(), set(), 0
    for e in entries:
        own = (e.raw or "").split("\n")
        while log.lines[at].strip() != own[0].strip():
            at += 1
        if id(e) in ids or (e.level, e.message) in constant:
            heads.add(log.kinds[at])
            parts.update(log.kinds[at : at + len(own)])
        at += len(own)
    return heads, parts


def main() -> int:
    mode = "turbo" if "--turbo" in sys.argv else "fast"
    cli._load()
    logs = servers()
    if "--servers" not in sys.argv:
        logs = loghub(HERE / "real/loghub") | logs
    sums = [0, 0, 0, 0]
    print(f"{'':16}{'lines':>7}{'problems':>10}{'found':>7}{'wrong':>7}")
    for name, log in logs.items():
        heads, parts = told(log, mode)
        there = log.problems & set(log.kinds)
        wrong = heads - log.problems - log.debatable
        row = (len(log.lines), len(there), len(there & parts), len(wrong))
        sums = [a + b for a, b in zip(sums, row, strict=True)]
        print(f"{name:16}{row[0]:7,}{row[1]:10}{row[2]:7}{row[3]:7}")
        if "-v" in sys.argv:
            first = dict(zip(reversed(log.kinds), reversed(log.lines), strict=True))
            for word, kinds in (("missed", there - parts), ("wrong", wrong)):
                for k in sorted(kinds):
                    print(f"    {word}: {first[k].strip()[:150]}")
    found, right = sums[2] / sums[1], sums[2] / (sums[2] + sums[3])
    print(f"{'all':16}{sums[0]:7,}{sums[1]:10}{sums[2]:7}{sums[3]:7}")
    print(f"found {found:.3f}  right {right:.3f}  F1 {2 * found * right / (found + right):.3f}")
    return int(found < FLOORS[0] or right < FLOORS[1])


if __name__ == "__main__":
    sys.exit(main())
