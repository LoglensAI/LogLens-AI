"""Counters, gauges and timings of a running program, in the form Prometheus uses."""

from __future__ import annotations

import bisect
import math
import re
import threading
import time
from collections.abc import Iterable

Labels = dict[str, str]
Sample = tuple[str, Labels, float, float]

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
MAX_SERIES = 1_000  # per metric: an id used as a label must not eat the memory
_BAD = re.compile(r"[^a-zA-Z0-9_:]")


def metric_name(text: str) -> str:
    name = _BAD.sub("_", text) or "_"
    return name if not name[0].isdigit() else "_" + name


def label_name(text: str) -> str:
    return metric_name(text).replace(":", "_")


class Metrics:
    def __init__(self, **common: str):
        self.common = {k: str(v) for k, v in common.items()}
        self._lock = threading.Lock()
        self._kinds: dict[str, str] = {}
        self._values: dict[str, dict[tuple, float]] = {}
        self._timings: dict[str, dict[tuple, list]] = {}

    def _key(self, known: dict, labels: dict[str, object]) -> tuple:
        key = tuple(
            sorted((label_name(k), str(v)[:200]) for k, v in labels.items() if v is not None)
        )
        if key not in known and len(known) >= MAX_SERIES:
            return (("overflow", "true"),)
        return key

    def count(self, name: str, n: float = 1, **labels: object) -> None:
        if not (n >= 0 and math.isfinite(n)):
            raise ValueError("a counter only goes up; use gauge() for a value that also falls")
        name = metric_name(name)
        name = name if name.endswith("_total") else name + "_total"
        with self._lock:
            self._kinds[name] = "counter"
            known = self._values.setdefault(name, {})
            key = self._key(known, labels)
            known[key] = known.get(key, 0.0) + n

    def gauge(self, name: str, value: float, **labels: object) -> None:
        name = metric_name(name)
        with self._lock:
            self._kinds[name] = "gauge"
            known = self._values.setdefault(name, {})
            known[self._key(known, labels)] = float(value)

    def timing(self, name: str, seconds: float, **labels: object) -> None:
        name = metric_name(name)
        name = name if name.endswith("_seconds") else name + "_seconds"
        with self._lock:
            self._kinds[name] = "histogram"
            known = self._timings.setdefault(name, {})
            key = self._key(known, labels)
            entry = known.get(key)
            if entry is None:
                entry = known[key] = [[0] * (len(BUCKETS) + 1), 0.0]
            entry[0][bisect.bisect_left(BUCKETS, seconds)] += 1
            entry[1] += seconds

    def samples(self, now: float | None = None) -> list[Sample]:
        now = time.time() if now is None else now
        out: list[Sample] = []
        with self._lock:
            for name, known in self._values.items():
                out += [(name, {**self.common, **dict(key)}, now, v) for key, v in known.items()]
            for name, timings in self._timings.items():
                for key, (counts, total) in timings.items():
                    labels, below = {**self.common, **dict(key)}, 0
                    for bound, n in zip((*BUCKETS, math.inf), counts, strict=True):
                        below += n
                        le = "+Inf" if bound == math.inf else repr(bound).removesuffix(".0")
                        out.append((f"{name}_bucket", {**labels, "le": le}, now, below))
                    out.append((f"{name}_sum", labels, now, total))
                    out.append((f"{name}_count", labels, now, below))
        return out

    def text(self) -> str:
        """The page that Prometheus reads."""
        lines, told = [], set()
        for name, labels, _when, value in self.samples():
            family = re.sub(r"_(?:bucket|sum|count)$", "", name)
            family = family if self._kinds.get(family) == "histogram" else name
            if family not in told:
                told.add(family)
                lines.append(f"# TYPE {family} {self._kinds.get(family, 'untyped')}")
            inside = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            lines.append(f"{name}{{{inside}}} {value}" if inside else f"{name} {value}")
        return "\n".join(lines) + "\n"


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


_LINE = re.compile(
    r'^([a-zA-Z_:][\w:]*)\s*(?:\{((?:[^"}]|"(?:[^"\\]|\\.)*")*)\})?\s+(\S+)(?:\s+(-?\d+))?'
)
_PAIR = re.compile(r'(?<!\w)([a-zA-Z_]\w*)\s*=\s*"((?:[^"\\]|\\.)*)"')
_CODES = {"n": "\n", "\\": "\\", '"': '"'}


def read_text(text: str, extra: Labels, now: float | None = None) -> Iterable[Sample]:
    """Samples of a page in Prometheus' text format, as every exporter serves it."""
    now = time.time() if now is None else now
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        m = _LINE.match(line)
        if m is None:
            continue
        try:
            value = float(m[3])
        except ValueError:
            continue
        labels = {
            k: re.sub(r"\\(.)", lambda c: _CODES.get(c[1], c[0]), v)
            for k, v in _PAIR.findall(m[2] or "")
        }
        for name in extra.keys() & labels.keys():  # what Prometheus does with a clash
            labels[f"exported_{name}"] = labels.pop(name)
        yield m[1], {**labels, **extra}, now, value
