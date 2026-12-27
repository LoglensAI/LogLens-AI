from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache

from loglens.domain.models import Anomaly, LogEntry

_TS_PATTERNS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S,%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d-%H.%M.%S.%f",  # BGL
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S",
    "%a %b %d %H:%M:%S %Y",
    "%a %b %d %H:%M:%S.%f %Y",
    "%y%m%d %H%M%S",
    "%y/%m/%d %H:%M:%S",
    "%b %d %H:%M:%S",
    "%b %d %H:%M:%S.%f",
)

_ISO_TZ = re.compile(r"([+-]\d{2}:?\d{2}|Z)$")
_DUR = re.compile(r"(?<!\d)(\d+(?:\.\d+)?)\s*([smhdw])", re.IGNORECASE)
_DUR_SECS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

_SPARK = "▁▂▃▄▅▆▇█"


def _parse_yearless(core: str, fmt: str) -> datetime | None:
    """Syslog-style stamps ("Jan  1 10:00:00") carry no year. Assume the current
    year, stepping back when that would land in the future (a December log read
    in January) or the day doesn't exist (Feb 29). Parsing without a year fails
    on leap days and is deprecated (changes in Python 3.15)."""
    now = datetime.now()
    for year in range(now.year, now.year - 5, -1):
        try:
            dt = datetime.strptime(f"{year} {core}", f"%Y {fmt}")
        except ValueError:
            continue
        if dt <= now + timedelta(days=1):
            return dt
    return None


_ISO = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(?::\d\d)?)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?$", re.IGNORECASE)  # fmt: skip


def epoch(text: str) -> float | None:
    """Seconds since 1970 of an ISO time. Without a zone it is this computer's time."""
    m = _ISO.match(text.strip())
    if not m:
        return None
    zone = m[4] or ""
    if zone.upper() == "Z":
        zone = "+00:00"
    elif zone and ":" not in zone:
        zone = f"{zone[:3]}:{zone[3:]}"
    try:
        whole = datetime.fromisoformat(f"{m[1]}T{m[2]}{zone}").timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return whole + float(f"0.{m[3] or 0}")


_ZEROS = str.maketrans("123456789", "000000000")
_SHAPE = re.compile(r"[A-Za-z]")
_forms: dict[str, str] = {}
_never: dict[str, int] = {}


_CLOCK = re.compile(r"\d\d:\d\d:\d\d", re.ASCII)


@lru_cache(maxsize=1_024)
def _syslog_day(text: str, _today: int) -> datetime | None:
    """The beginning of "Dec 24", None if its year depends on the time of the day."""
    begin = _parse_yearless(f"{text} 00:00:00", "%b %d %H:%M:%S")
    end = _parse_yearless(f"{text} 23:59:59", "%b %d %H:%M:%S")
    return begin if begin and end and begin.year == end.year else None


_ISO_FORMATS = frozenset(_TS_PATTERNS[:5])


def _by(core: str, fmt: str) -> datetime | None:
    if fmt in _ISO_FORMATS and len(core) in (19, 23, 26):
        try:  # the same, twenty times faster
            return datetime.fromisoformat(core.replace(",", "."))
        except ValueError:
            return None
    if "%Y" not in fmt and "%y" not in fmt:
        if fmt == "%b %d %H:%M:%S" and len(core) == 15 and core[6] == " ":  # syslog
            day = _syslog_day(core[:6], date.today().toordinal())
            if day is not None and _CLOCK.fullmatch(core, 7):
                h, m, s = int(core[7:9]), int(core[10:12]), int(core[13:])
                if h < 24 and m < 60 and s < 60:
                    return day.replace(hour=h, minute=m, second=s)
        return _parse_yearless(core, fmt)
    try:
        return datetime.strptime(core, fmt)
    except ValueError:
        return None


_ZONE_NAME = re.compile(r"(?<=\d) ?[A-Z]{2,5}$")
_EPOCH = re.compile(r"1\d{9}\.\d{1,9}")
_YEAR_FIRST = re.compile(r"(\d{4})[/._](\d\d)[/._](\d\d)[T _](\d{1,2}:\d\d:\d\d)")
_DAY_FIRST = re.compile(r"(\d\d)[-/. ](\d\d|[A-Z][a-z]{2})[-/. ](\d{4})[ :T](\d{1,2}:\d\d:\d\d)")
_IN_ONE = re.compile(r"(\d{4})(\d\d)(\d\d)[-T _](\d{1,2}):?(\d{1,2}):?(\d{1,2})(?=\D|$)")
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_PART_OF_SECOND = re.compile(r"\s{0,3}[:.,](\d{1,9})")


def as_iso(text: str) -> str:
    """Times as some programs write them, in the usual form: 2026.12.25 or 2026/12/25, 25-Dec-2026,
    25/12/2026 (the day comes first), 20261225-02:14:57:606. Others come back as they are."""
    if m := _YEAR_FIRST.search(text):
        year, month, day, clock = m.groups()
    elif m := _DAY_FIRST.search(text):
        day, name, year, clock = m.groups()
        month = f"{_MONTHS[name]:02d}" if name in _MONTHS else name
        if name.isdigit() and int(name) > 12:  # written the American way
            day, month = name, day
    elif m := _IN_ONE.search(text):
        year, month, day = m[1], m[2], m[3]
        clock = f"{m[4]}:{int(m[5]):02d}:{int(m[6]):02d}"
    else:
        return text
    part = _PART_OF_SECOND.match(text, m.end())
    clock = clock if len(clock) == 8 else f"0{clock}"
    return f"{year}-{month}-{day} {clock}{f'.{part[1][:6]:0<6}' if part else ''}"


def parse_ts(value: str) -> datetime | None:
    """Offline timestamps are naive UTC. A missing offset is treated as UTC, as
    in the detector's epoch representation; explicit offsets are never discarded."""
    if not value:
        return None
    s = value.strip().strip("[]")
    offset = _ISO_TZ.search(s)
    delta = timedelta()
    if offset and offset[0] != "Z":
        zone_text = offset[0].replace(":", "")
        hours, minutes = int(zone_text[1:3]), int(zone_text[3:5])
        if hours > 23 or minutes > 59:
            return None
        delta = timedelta(hours=hours, minutes=minutes) * (1 if zone_text[0] == "+" else -1)
    if offset:
        s = s[: offset.start()].rstrip()

    def normalized(dt: datetime) -> datetime | None:
        try:
            return (dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt) - delta
        except (ValueError, OverflowError):
            return None

    if s[-1:].isupper() and (zone := _ZONE_NAME.search(s)):
        s = s[: zone.start()]
    if s[4:5] != "-" and not s.isdigit():
        if _EPOCH.fullmatch(s):
            return datetime.fromtimestamp(float(s), timezone.utc).replace(tzinfo=None)
        s = as_iso(s)
    if not s:
        return None
    if s.isdigit():
        n = int(s)
        try:
            return datetime.fromtimestamp(
                n / 1000 if n > 10_000_000_000 else n, timezone.utc
            ).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    if s[4:5] == "-" and s[10:11] in ("T", " "):  # by far the most common, so without searching
        core = s
        if core[19:20] in (".", ",") and core[20:].isdigit():  # Docker and Go write nine digits
            core = f"{core[:19]}.{core[20:26]:0<6}"
        if len(core) in (19, 26):
            try:
                return datetime.fromisoformat(core) - delta
            except (ValueError, OverflowError):
                pass
    core = s.strip()
    # The lines of a log all have the same form, so that is worked out only once.
    form = _SHAPE.sub("a", core.translate(_ZEROS))[:60]
    known = _forms.get(form)
    if known and (dt := _by(core, known)) is not None:
        return normalized(dt)
    if _never.get(form, 0) > 20:
        return None
    for fmt in _TS_PATTERNS:
        if (dt := _by(core, fmt)) is not None:
            if len(_forms) < 1_000:
                _forms[form] = fmt
            return normalized(dt)
    if len(_never) < 1_000:
        _never[form] = _never.get(form, 0) + 1
    try:
        from dateutil import parser as _p

        return normalized(_p.parse(s, fuzzy=True))
    except (ValueError, OverflowError, TypeError, ImportError):
        return None


def time_of(entry: LogEntry | Anomaly) -> datetime | None:
    """When a line was written, also if its form is unknown and it only begins with a time."""
    if entry.timestamp:
        return parse_ts(entry.timestamp)
    source = entry.entry if isinstance(entry, Anomaly) else entry
    return parse_ts(str(source.metadata.get("time", ""))) if source is not None else None


def parse_duration(value: str) -> timedelta | None:
    if not value:
        return None
    total = 0.0
    matched = False
    for num, unit in _DUR.findall(value):
        total += float(num) * _DUR_SECS[unit.lower()]
        matched = True
    if not matched:
        return None
    return timedelta(seconds=total)


def humanize_delta(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    if secs < 0:
        return "in the future"
    if secs < 5:
        return "just now"
    if secs < 60:
        return f"{secs}s ago"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def humanize_span(start: datetime, end: datetime) -> str:
    secs = int(abs((end - start).total_seconds()))
    if secs == 0:
        return "instant"
    parts: list[str] = []
    for label, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if secs >= size:
            parts.append(f"{secs // size}{label}")
            secs %= size
        if len(parts) == 2:
            break
    return " ".join(parts)


def bucketize(times: list[datetime], start: datetime, end: datetime, n: int = 24) -> list[int]:
    n = max(1, n)
    counts = [0] * n
    span = (end - start).total_seconds()
    if span <= 0:
        for t in times:
            if start <= t <= end:
                counts[-1] += 1
        return counts
    for t in times:
        if t < start or t > end:
            continue
        idx = int((t - start).total_seconds() / span * n)
        counts[min(idx, n - 1)] += 1
    return counts


def sparkline(counts: list[int]) -> str:
    if not counts:
        return ""
    hi = max(counts)
    if hi == 0:
        return _SPARK[0] * len(counts)
    out = []
    for c in counts:
        level = 0 if c == 0 else 1 + int((c / hi) * (len(_SPARK) - 2))
        out.append(_SPARK[min(level, len(_SPARK) - 1)])
    return "".join(out)
