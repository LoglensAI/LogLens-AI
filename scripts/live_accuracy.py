"""How right and how early the live detection is: `loglens watch` and, with --serve, `serve`.

    python scripts/live_accuracy.py            # downloads about 55 MB once, then measures

Labelled logs are replayed in their own time, line by line. "Right": the share of alerts that are
about a problem. "Found": the share of problems that were told, or named in the alert of another. In BGL a problem is one kind of
line until it is silent for an hour; in HDFS it is a block. Half of the bad blocks of HDFS go wrong
after the part that is replayed here, and until then look like thousands of good ones: "of those that
show it" leaves them out. BGL's labels follow the operators'
list: errors of its users ("no such file") count as wrong here.

Then a made-up web program runs for three healthy days, and for seven others in which something
breaks after 34 hours. Exits 1 when a result falls below its floor.
"""

from __future__ import annotations

import csv
import math
import random
import re
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from real_accuracy import fetch

from loglens.application.live import LiveDetector
from loglens.application.stream import StreamWatch
from loglens.detection.judge import sort_of
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.templates import template_key

Row = tuple[float, str]
SERVE = "--serve" in sys.argv


def replay(rows: list[Row]) -> tuple[list, object, float]:
    """(number of the line, time, alert) for all alerts, in the time of the log."""
    clock, told, began = [rows[0][0]], [], time.perf_counter()
    watch = (StreamWatch if SERVE else LiveDetector)(clock=lambda: clock[0])
    at = 0
    while at < len(rows):
        end = at + 1
        while SERVE and end < len(rows) and end - at < 2_000 and rows[end][0] < rows[at][0] + 60:
            end += 1
        when = rows[end - 1][0]
        for _ in range(int(min(when - clock[0], 3_600) // 30)):  # silence: at most one hour of it
            clock[0] += 30
            told += [(at, clock[0], a) for a in watch.idle()]
        clock[0] = max(clock[0], when)
        text = "\n".join(line for _t, line in rows[at:end])
        told += [(end, clock[0], a) for a in watch.feed(text.encode() if SERVE else text)]
        at = end
    if not SERVE:
        told += [(at, clock[0], a) for a in watch.flush()]
    return told, watch, len(rows) / (time.perf_counter() - began)


def bgl(lines: list[str]) -> dict[str, float]:
    rows, bad = [], []
    for line in lines:
        label, rest = line.split(" ", 1)
        rows.append((float(rest.split(" ", 1)[0]), rest))
        bad.append(label != "-")
    fmt, _sure, layout = sniff_format([r[1] for r in rows[:200]])
    said = [e.message if (e := parse_line(r[1], fmt, layout)) else r[1] for r in rows]
    problems: list[list] = []  # [kind, first, last, was it told]
    open_: dict[str, list] = {}
    places = defaultdict(list)
    for i, (t, _line) in enumerate(rows):
        places[said[i][:300]].append(i)
        if bad[i]:
            kind = template_key(said[i])
            p = open_.get(kind)
            if p is None or t - rows[p[2]][0] > 3_600:
                p = open_[kind] = [kind, i, i, False]
                problems.append(p)
            p[2] = i
    told, _watch, speed = replay(rows)
    right = 0
    for n, _t, a in told:
        for name in re.findall(r"'(.+?)'(?: and |$)", " ".join(a.reasons[1:2])):
            for p in problems:  # "it came together with ...": these are not told by themselves
                begins = p[0].startswith(template_key(name.removesuffix("...")))
                p[3] |= begins and p[1] <= n + 2_000 and n <= p[2]
        i = max((i for i in places[a.message[:300]] if i <= n), default=None)
        if i is not None and bad[i]:
            right += 1
            for p in problems:
                p[3] |= p[0] == template_key(said[i]) and p[1] <= i <= p[2]
    return {"alerts": len(told), "right": right / max(1, len(told)),
            "found": sum(p[3] for p in problems) / len(problems), "speed": speed}  # fmt: skip


def hdfs(folder: Path) -> dict[str, float]:
    with open(folder / "anomaly_label.csv") as fh:
        bad = {r["BlockId"] for r in csv.DictReader(fh) if r["Label"] == "Anomaly"}
    rows, here, steps = [], set(), defaultdict(set)
    with open(folder / "HDFS_100k.csv") as fh:
        for r in csv.DictReader(fh):
            t = datetime.strptime(r["Date"] + r["Time"].zfill(6), "%y%m%d%H%M%S").timestamp()
            head = " ".join(r[k] for k in ("Date", "Time", "Pid", "Level", "Component"))
            rows.append((t, f"{head}: {r['Content']}"))
            for block in re.findall(r"blk_-?\d+", r["Content"])[:1]:
                here.add(block)
                steps[block].add(template_key(re.sub(r"\S*[/\d]\S*", "#", r["Content"])))
    good = Counter(frozenset(steps[b]) for b in here - bad)
    shows = {b for b in here & bad if good[frozenset(steps[b])] < 20}
    told, watch, speed = replay(rows)
    odd = {k for k, s in watch.judge.sessions.open.items() if s.told}
    return {"alerts": len(told), "right": len(odd & bad) / max(1, len(odd)),
            "found": len(odd & bad) / len(here & bad), "speed": speed,
            "shown": len(odd & shows) / len(shows)}  # fmt: skip


FAULTS = {
    "bug": "a new error in one request of five", "soft": "failures that are only said in INFO lines",
    "slow": "the API and its database take three times as long",
    "more": "a known error, 25 times as often", "retry": "three retries for each request",
    "stop": "the worker stops", "silence": "everything stops",
}  # fmt: skip


def program(days: float, seed: int, fault: str = "") -> Iterator[Row]:
    """A web program with day and night, rare errors, a worker and jobs."""
    r, start = random.Random(seed), datetime(2026, 12, 1).timestamp()
    for minute in range(int(days * 1440)):
        base, on = start + minute * 60, fault if 34 <= minute / 60 < 37 else ""
        if on == "silence":
            continue
        load = 8 + 90 * max(0.0, math.sin((minute / 60 % 24 - 6) / 24 * 2 * math.pi))
        rows = []
        for _ in range(max(0, int(r.gauss(load, load**0.5)))):
            t, path = base + r.random() * 60, r.choice(["/", "/cart", "/api/items", "/api/users", "/login"])  # fmt: skip
            slow = 3 if on == "slow" else 1
            took = r.lognormvariate(3.6, 0.5) * (1 + load / 200) * (slow if "api" in path else 1)
            rows.append((t, f"INFO [web] GET {path} {404 if r.random() < 0.01 else 200} {took:.0f}ms request_id=req-{r.getrandbits(32):08x}"))  # fmt: skip
            if r.random() < 0.3:
                rows.append((t, f"INFO [db] query took {r.lognormvariate(1.5, 0.6) * slow:.1f} ms"))
            if r.random() < (0.05 if on == "more" else 0.002):
                rows.append((t, f"ERROR [web] payment gateway timed out after {r.randint(3000, 9000)} ms"))  # fmt: skip
            for _ in range(3 if on == "retry" else r.random() < 0.004):
                rows.append((t, f"WARN [web] retrying connection to redis-{r.randint(1, 3)}, attempt {r.randint(1, 9)}"))  # fmt: skip
            if on == "bug" and r.random() < 0.2:
                rows.append((t, f"ERROR [web] TypeError: total is undefined in order {r.randint(1, 9999)}"))  # fmt: skip
            if on == "soft" and r.random() < 0.1:
                rows.append((t, f"INFO [web] could not send mail to customer {r.randint(1, 9999)}"))
        for _ in range(0 if on == "stop" else 3):
            rows.append((base + r.random() * 60, f"INFO [worker] job {r.randint(1, 10**6)} done in {r.lognormvariate(0, 0.3):.2f}s"))  # fmt: skip
        if minute % 60 == 5:
            rows.append((base, f"INFO [cron] backup finished, {r.randint(100, 200)} MB"))
        for t, text in sorted(rows):
            yield t, f"{datetime.fromtimestamp(t):%Y-%m-%d %H:%M:%S} {text}"


def made_up() -> bool:
    rows = list(program(3, 1))
    told, _watch, _speed = replay(rows)
    print(f"\nThree healthy days, {len(rows):,} lines: {len(told)} alerts")
    good = len(told) <= 10
    for fault, what in FAULTS.items():
        rows = list(program(1.6, 3, fault))
        begin = datetime(2026, 12, 1).timestamp() + 34 * 3_600
        news = [t for _n, t, a in replay(rows)[0] if sort_of(a.reasons) not in ("on", "back")]
        first = next((t - begin for t in news if begin <= t < begin + 3.2 * 3_600), None)
        said = "not told" if first is None else f"told after {first / 60:.1f} minutes"
        print(f"  {what:50} {said}")
        good &= first is not None
    return good


def main() -> int:
    named = [a for a in sys.argv[1:] if not a.startswith("-")]
    folder = Path(named[0] if named else "benchmarks/real")
    fetch(folder)
    lines = (folder / "bgl2_100k").read_text(errors="replace").splitlines()
    half, good = len(lines) // 2, True
    floors = {"BGL first half": (0.45, 0.8), "BGL second half": (0.5, 1.0), "HDFS": (0.8, 0.27)}
    for name, m in (
        ("BGL first half", bgl(lines[:half])), ("BGL second half", bgl(lines[half:])), ("HDFS", hdfs(folder)),
    ):  # fmt: skip
        print(f"{name:16} {m['alerts']:4} alerts  right {m['right']:.3f}  found {m['found']:.3f}  {m['speed']:,.0f} lines/s" + (f"  (of those that show it: {m['shown']:.3f})" if "shown" in m else ""), flush=True)  # fmt: skip
        good &= m["right"] >= floors[name][0] and m["found"] >= floors[name][1]
    good &= made_up()
    print("" if good else "\nBelow the floor.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
