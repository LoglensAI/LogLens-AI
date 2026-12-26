"""A company of many services for some days, with accidents: what is told, and what is told wrongly?

    python scripts/enterprise_sim.py messages.jsonl [services] [days] [seed] [--fast] [-v]

``--fast`` leaves out the closer look at samples: 15 times faster, and it finds a little less.

The messages are those of real programs (see wording_corpus.py), three programs for each service. A
service has its own format, its own noise (warnings and errors that are routine there) and traffic
that is five times higher by day than at night. Deployments bring new messages that mean nothing.
Then accidents happen. Everything runs with a clock that is set, so days take minutes. It uses
the same code as ``loglens serve`` and the agent.
"""

from __future__ import annotations

import collections
import json
import math
import random
import re
import sys
import time
from datetime import datetime, timezone

from loglens.application.stream import StreamWatch

START = 1_766_620_800  # a midnight
KINDS = ("new error", "known error, far more", "stopped", "crash loop", "slow", "quiet failure")
LAYOUTS = ("logback", "json", "logfmt", "python", "klog", "columns")
_HOLE = re.compile(r"\$?\{[^{}]*\}|%[-+#0-9.*]*[a-zA-Z]|<\w+>")
_BAD = re.compile(r"error|fail|lost|reject|invalid|cannot|can't|could not|unable|timeout|timed out|denied|abort|miss|warn|slow|drop|corrupt|unexpected|not |no |bad|illegal|refus|stale|exceed|unknown|kill|dead|crash", re.IGNORECASE)  # fmt: skip
QUIET = [
    "gave up on {} after 5 tries, will not be tried again", "{} is not responding, using the old value",
    "dropped {} because the queue is full", "could not reach {}, answered with an empty list",
    "lost the connection to {} and could not come back", "checksum of {} does not match, skipped it",
]  # fmt: skip


def fill(text: str, rng: random.Random) -> str:
    def value(m: re.Match[str]) -> str:  # the same place has the same sort of value each time
        sort = (len(text) + m.start()) % 3
        return str(rng.randint(1, 99_999)) if not sort else f"{rng.getrandbits(48):012x}" if sort == 1 else f"item-{rng.randint(1, 400)}"  # fmt: skip

    return _HOLE.sub(value, text)


def write(layout: str, t: float, level: str, name: str, text: str) -> str:
    when = datetime.fromtimestamp(t, timezone.utc)
    if layout == "json":
        return json.dumps({"timestamp": when.isoformat(), "level": level.lower(), "service": name, "message": text})  # fmt: skip
    if layout == "logfmt":
        return f"time={when.isoformat()} level={level.lower()} app={name} msg={json.dumps(text)}"
    if layout == "python":
        return f"{when:%Y-%m-%d %H:%M:%S},{int(t * 1000) % 1000:03d} - {name} - {level} - {text}"
    if layout == "klog":
        return (
            f"{level[0]}{when:%m%d %H:%M:%S}.{int(t * 1e6) % 10**6:06d}       1 main.go:42] {text}"
        )
    if layout == "columns":
        return f"[{when:%d/%m/%Y %H:%M:%S}] <{name}> ({level}) {text}"
    return f"{when:%Y-%m-%d %H:%M:%S}.{int(t * 1000) % 1000:03d} {level:5} [main] com.acme.{name} - {text}"


class Service:
    def __init__(self, i: int, pool: list[dict[str, list[str]]], rng: random.Random):
        self.name, self.layout, self.rng = f"svc-{i:03d}", LAYOUTS[i % len(LAYOUTS)], rng
        good = [m for p in pool for m in p["info"]]
        bad = [m for p in pool for m in p["error"]]
        rng.shuffle(good)
        rng.shuffle(bad)
        self.usual = good[:40]
        self.weights = [1 / (k + 1) for k in range(len(self.usual))]
        self.noise = [(rng.choice(("WARN", "ERROR")), m, rng.uniform(0.002, 0.03)) for m in bad[: rng.randint(0, 3)]]  # fmt: skip
        self.later, self.unseen = good[40:46], bad[3:9]
        self.rate = math.exp(rng.uniform(math.log(0.2), math.log(6)))  # lines a minute at night
        self.down = self.deployed = False

    def lines(self, t: float, more: float) -> list[tuple[str, str]]:
        """One minute of an ordinary day."""
        if self.down:
            return []
        rng, out = self.rng, []
        for _ in range(_poisson(self.rate * more, rng)):
            kinds = self.usual + (self.later if self.deployed else [])
            weights = self.weights + ([0.1] * len(self.later) if self.deployed else [])
            out.append(("INFO", fill(rng.choices(kinds, weights)[0], rng)))
            for level, text, share in self.noise:
                if rng.random() < share:
                    out.append((level, fill(text, rng)))
        if rng.random() < 0.5:
            out.append(("INFO", f"request handled in {int(rng.lognormvariate(3.4, 0.4))} ms"))
        return out


def _poisson(mean: float, rng: random.Random) -> int:
    if mean > 30:
        return max(0, round(rng.gauss(mean, math.sqrt(mean))))
    limit, n, p = math.exp(-mean), 0, rng.random()
    while p > limit:
        n, p = n + 1, p * rng.random()
    return n


def programs(path: str) -> list[dict[str, list[str]]]:
    of: dict[str, dict[str, list[str]]] = collections.defaultdict(lambda: {"info": [], "error": []})
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            program, level, text, _n = json.loads(line)
            kind = "info" if level == "info" else "error" if level in ("error", "warn") else ""
            if kind and 15 < len(text) < 160 and len(re.findall(r"[a-z]{3,}", _HOLE.sub(" ", text))) >= 3:  # fmt: skip
                if kind == "info" and _BAD.search(text):
                    continue  # nobody could say whether that is healthy
                of[program][kind].append(" ".join(text.split()))
    return [p for _k, p in sorted(of.items()) if len(p["info"]) >= 25 and len(p["error"]) >= 6]


def main() -> None:
    count, days = int((sys.argv[2:] or [300])[0]), float((sys.argv[3:] or [3])[0])
    seed = int((sys.argv[4:] or [1])[0])
    rng = random.Random(seed)
    pool = programs(sys.argv[1])
    rng.shuffle(pool)
    services = [Service(i, [pool[(3 * i + k) % len(pool)] for k in range(3)], random.Random(seed * 1000 + i)) for i in range(count)]  # fmt: skip
    minutes = int(days * 1_440)
    accidents = []
    for i in range(int(count * days * 0.08)):  # after half a day, one for each 12 services a day
        service = services[rng.randrange(count)]
        begin = rng.randint(720, minutes - 90)
        if all(a[0] is not service or abs(a[2] - begin) > 240 for a in accidents):
            accidents.append((service, KINDS[i % len(KINDS)], begin, begin + rng.randint(8, 40)))
    calm = {}  # what looks different but is not a problem
    for service in rng.sample(services, int(count * 0.2)):
        calm[service.name] = rng.randint(720, minutes - 1)
    rush = {rng.randint(1, max(1, int(days))) * 1_440 - rng.randint(100, 600) for _ in range(2)}

    now = [0.0]
    watches = {
        s.name: StreamWatch(
            lambda: now[0], deeper="--fast" not in sys.argv, taught=None, app=s.name
        )
        for s in services
    }
    by_service = collections.defaultdict(list)
    for a in accidents:
        by_service[a[0].name].append(a)
    alerts, total, took = [], 0, time.perf_counter()
    for minute in range(minutes):
        t = START + minute * 60
        day = 1 + 4 * max(0.0, math.sin((minute % 1_440 - 360) / 1_440 * 2 * math.pi))
        for r in rush:
            day *= 2.5 if r <= minute < r + 60 else 1
        for s in services:
            s.deployed = minute >= calm.get(s.name, minutes)
            active = [a for a in by_service[s.name] if a[2] <= minute < a[3]]
            s.down = any(a[1] == "stopped" for a in active)
            said = s.lines(t, day)
            if minute == calm.get(s.name):
                said = [("INFO", "stopping"), ("INFO", "starting version 2"), *said]
            for _s, kind, begin, _end in active:
                if kind == "new error":
                    said += [("ERROR", fill(s.unseen[begin % len(s.unseen)], s.rng))] * 1 * s.rng.randint(1, 6)  # fmt: skip
                elif kind == "known error, far more":
                    level, text, _x = s.noise[0] if s.noise else ("ERROR", s.unseen[0], 0)
                    said += [(level, fill(text, s.rng)) for _ in range(20 + 3 * int(s.rate * day))]
                elif kind == "crash loop" and (minute - begin) % 2 == 0:
                    said += [("INFO", "starting"), ("ERROR", "panic: runtime error: index out of range [3] with length 3")]  # fmt: skip
                elif kind == "slow":
                    said += [("INFO", f"request handled in {s.rng.randint(2_000, 9_000)} ms")] * s.rng.randint(4, 9)  # fmt: skip
                elif kind == "quiet failure":
                    said += [("INFO", QUIET[begin % len(QUIET)].format(f"node-{s.rng.randint(1, 40)}"))] * s.rng.randint(1, 3)  # fmt: skip
            watch = watches[s.name]
            now[0] = float(t)
            if said:
                total += len(said)
                blob = "\n".join(write(s.layout, t + 60 * k / len(said), lv, s.name, x) for k, (lv, x) in enumerate(said))  # fmt: skip
                alerts += [(minute, s.name, a) for a in watch.feed(blob.encode())]
            now[0] = t + 30.0
            alerts += [(minute, s.name, a) for a in watch.idle()]
    took = time.perf_counter() - took

    found, other = {}, []
    for minute, name, a in alerts:
        hit = next((x for x in by_service[name] if x[2] <= minute <= x[3] + 20), None)
        if hit is not None:
            found.setdefault(id(hit), minute - hit[2])
        else:
            other.append((minute, name, a))
    print(f"{count} services, {days:g} days, {total:,} lines, {len(accidents)} accidents, in {took:.0f} s ({total / took:,.0f} lines/s)")  # fmt: skip
    for kind in KINDS:
        of = [a for a in accidents if a[1] == kind]
        waits = sorted(found[id(a)] for a in of if id(a) in found)
        if of:
            print(f"  {kind:24} found {len(waits):3} of {len(of):3}" + (f", after {waits[len(waits) // 2]} min (median)" if waits else ""))  # fmt: skip
    warm = [x for x in other if x[0] >= 720]
    print(f"  other alerts: {len(other) - len(warm)} while it learned (first half day), {len(warm)} later: {1_440 * len(warm) / max(1, minutes - 720) / count:.2f} for each service a day")  # fmt: skip
    for (why, level), n in collections.Counter((re.sub(r"[\d.,]+", "0", str((a.reasons or ["?"])[0]))[:70], a.level) for _m, _n, a in warm).most_common(14):  # fmt: skip
        print(f"    {n:4} {level:8} {why}")
    if "-v" in sys.argv:
        for m, name, a in warm[:40]:
            print(
                "   ",
                m,
                name,
                a.level,
                (a.entry.message if a.entry else str(a))[:110],
                a.reasons[:2],
            )
        for a in accidents:
            if id(a) not in found:
                print("    MISSED", a[0].name, a[0].layout, a[1], a[2], a[3], f"{a[0].rate:.1f}")


if __name__ == "__main__":
    main()
