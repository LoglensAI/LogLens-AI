"""How requests ended tells which messages matter: training without anybody marking a line.

A service that writes the id of a request and its status ("status=500") has said itself which
requests failed. A warning that was in 343 requests that all went well does no harm. A message
that is there only when requests fail is a sign, whatever its level says.

Only what was there *before* can be called harmless: an error that is new is told even if the
requests still succeed, because that is how many failures begin.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from loglens.detection.reads_bad import reads_bad
from loglens.detection.sequence import session_of
from loglens.detection.taught import HARMLESS, SIGN
from loglens.detection.templates import key_of, parse_timestamp
from loglens.domain.models import LogEntry
from loglens.domain.scoring import has_catastrophe, needs_a_hand
from loglens.domain.severity import get_severity

ENOUGH_OK = 20  # requests with a message that ended well, before it is called harmless
ENOUGH_FAILED = 5
HOURS = 12.0  # of log, before anything is called harmless without a person asking for it
EARLY = 0.25  # share of the known time in which a kind has to be there first
MOST_KINDS = 20_000

_FIELDS = (
    "status", "status_code", "statuscode", "http_status", "http.status_code", "httpstatus",
    "http.response.status_code", "response_code", "response_status", "responsestatus",
)  # fmt: skip
_STATUS = re.compile(
    r"\bstatus(?:[ _-]?code)?[\"']?\s{0,2}[=:]?\s{0,2}[\"']?([1-5]\d\d)\b"
    r"|HTTP/\d(?:\.\d)?\"? ([1-5]\d\d)\b"
    r"|\b(?:completed|returned|responded|finished|ended)(?: with)?(?: code| status)? ([1-5]\d\d)\b",
    re.IGNORECASE,
)


def _code(value: Any) -> int | None:
    if isinstance(value, dict):  # {"response": {"status": 500}}
        return next((c for k in _FIELDS if (c := _code(value.get(k))) is not None), None)
    text = str(value)
    return int(text) if len(text) == 3 and text.isdigit() and "1" <= text[0] <= "5" else None


def status_of(entry: LogEntry) -> int | None:
    """The HTTP status that a line tells, None if it tells none."""
    meta = entry.metadata or {}
    for key, value in meta.items():
        name = str(key).lower()
        if (name in _FIELDS or name in ("response", "res", "http")) and (code := _code(value)):
            return code
    m = _STATUS.search(entry.message[:2_000])
    return int(next(g for g in m.groups() if g)) if m else None


def endings(entries: Iterable[LogEntry]) -> dict[str, bool]:
    """request -> did it fail? The last status counts: who answers last is who was asked first, and
    a call that failed and was tried again did no harm. 4xx is the caller's mistake: not told."""
    last: dict[str, int] = {}
    for e in entries:
        code = status_of(e)
        if code is not None and (request := session_of(e)):
            last[request] = code
    return {r: c >= 500 for r, c in last.items() if c >= 500 or 200 <= c < 400}


@dataclass
class Evidence:
    """For each kind of message: in how many requests it was that ended well, and that failed."""

    # LEVEL|template -> [requests that ended well, that failed, when it was there first]
    kinds: dict[str, list[float]] = field(default_factory=dict)
    well: int = 0
    failed: int = 0
    since: float = 0.0  # seconds since 1970; what is known of the time before is nothing
    until: float = 0.0

    @property
    def requests(self) -> int:
        return self.well + self.failed

    def learn(self, entries: Sequence[LogEntry], ended: Mapping[str, bool] | None = None) -> int:
        """Returns the number of requests whose ending is known, without those of a log that was
        looked at before. ``ended``: from elsewhere, such as the traces of the same requests."""
        ended = endings(entries) if ended is None else ended
        if not ended:
            return 0
        in_request: dict[str, dict[str, float]] = defaultdict(dict)
        for e in entries:
            request = session_of(e)
            if request is not None and request in ended:
                at = parse_timestamp(e.timestamp) if e.timestamp else None
                in_request[request].setdefault(f"{e.level.upper()}|{key_of(e)}", float(at or 0.0))
        known_until = self.until
        for request, kinds in list(in_request.items()):
            last, first = max(kinds.values()), min(kinds.values())
            if known_until and last <= known_until:
                del in_request[request]
                continue
            self.until = max(self.until, last)
            self.since = min(self.since or first, first) if first else self.since
            self.note(kinds, ended[request])
        self.fade()
        return len(in_request)

    def note(self, kinds: Mapping[str, float], failed: bool) -> None:
        """One request: its kinds of messages, with the time of each, and how it ended."""
        self.failed += failed
        self.well += not failed
        for kind, when in kinds.items():
            row = self.kinds.setdefault(kind, [0, 0, when])
            row[failed] += 1
            row[2] = min(row[2], when)

    def fade(self) -> None:
        if self.requests > 200_000:  # what was long ago fades
            self.kinds = {
                k: [a // 2, b // 2, t] for k, (a, b, t) in self.kinds.items() if a + b > 1
            }
            self.well, self.failed = self.well // 2, self.failed // 2
        if len(self.kinds) > MOST_KINDS:
            best = sorted(self.kinds.items(), key=lambda kv: -sum(kv[1][:2]))[:MOST_KINDS]
            self.kinds = dict(best)

    def often_well(self) -> set[str]:
        return {k for k, row in self.kinds.items() if row[0] >= ENOUGH_OK}

    def verdicts(
        self, before: Collection[str] = (), hours: float = HOURS
    ) -> dict[str, tuple[bool, str]]:
        """LEVEL|template -> (is it a problem, why), for the kinds with a clear answer. ``before``:
        kinds that were there in earlier logs, and were told then. In a log that is looked at for
        the first time, only what is there from its beginning can be harmless."""
        long_enough = self.until > self.since > 0 and self.until - self.since >= hours * 3_600
        early = self.since + EARLY * (self.until - self.since)
        out: dict[str, tuple[bool, str]] = {}
        share = self.failed / self.requests if self.requests else 0.0
        for kind, row in self.kinds.items():
            well, failed = int(row[0]), int(row[1])
            level, template = kind.split("|", 1)
            n, severity = well + failed, get_severity(level)
            # Requests with a harmless message fail as often as others, not more often.
            by_chance = min(0.2 * n, n * (0.02 + share) + 2 * math.sqrt(n * share))
            if failed >= ENOUGH_FAILED and failed >= 0.9 * n and share <= 0.5:
                # An ordinary step of a request type that is down is no sign: it must sound so too.
                if severity <= 4 or reads_bad(template) >= 0.4:
                    out[kind] = (True, f"{SIGN}: {failed:,} of {n:,} requests with it failed")
            elif (kind in before or (long_enough and row[2] <= early)) and 3 <= severity <= 4 and well >= ENOUGH_OK and failed <= by_chance:  # fmt: skip
                if not needs_a_hand(template) and not has_catastrophe(template):
                    out[kind] = (False, f"{HARMLESS}: {well:,} of {n:,} requests with it ended well")  # fmt: skip
        return out

    def share(self, kind: str) -> float:
        """The share of the requests that have this kind of message."""
        return sum(self.kinds.get(kind, (0, 0))[:2]) / max(1, self.requests)

    def steady(self, now: Evidence) -> set[str]:
        """What is not much more frequent now than it was: there is no news in it, even if its
        lines come close together."""
        if self.requests < ENOUGH_OK or now.requests < ENOUGH_OK:
            return set()
        most = 3 * math.sqrt(1 / now.requests)
        return {k for k in now.kinds if k in self.kinds and now.share(k) <= 2 * self.share(k) + most * math.sqrt(self.share(k))}  # fmt: skip

    def as_dict(self) -> dict[str, Any]:
        return {"kinds": self.kinds, "well": self.well, "failed": self.failed, "since": self.since, "until": self.until}  # fmt: skip

    @classmethod
    def of(cls, data: Any) -> Evidence:
        """What was saved before; nothing if there is none or it is not readable."""
        if not isinstance(data, dict) or not isinstance(data.get("kinds"), dict):
            return cls()
        kinds = {
            str(k): [float(x) for x in v] for k, v in data["kinds"].items()
            if isinstance(v, list) and len(v) == 3 and "|" in str(k)
        }  # fmt: skip
        numbers = (float(data.get(k) or 0) for k in ("well", "failed", "since", "until"))
        well, failed, since, until = numbers
        return cls(kinds, int(well), int(failed), since, until)
