from __future__ import annotations

import json
import logging
import re
from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from functools import lru_cache

from loglens.detection import joined, popular, structured
from loglens.detection.cloud import map_cloud_json
from loglens.detection.templates import plain, shape, template_key
from loglens.domain.models import LogEntry
from loglens.domain.scoring import (
    benign_assertion,
    has_failure,
    is_settled,
    needs_a_hand,
    operation_degraded,
    tells_of_none,
)
from loglens.domain.severity import get_severity

logger = logging.getLogger("loglens.parser")

# JSON is detected/parsed separately (see detect_format/parse_line), so it is
# intentionally not in this regex table — keeping every value a real Pattern.
PATTERNS: dict[str, re.Pattern[str]] = {
    "NGINX": re.compile(
        r'(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)(?:\s[^"]*)?" (?P<status>\d+) (?P<bytes>\d+)'
    ),
    "APACHE": re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)(?:\s[^"]*)?" (?P<status>\d+) (?P<bytes>\d+)'
    ),
    "NGINX_ERR": re.compile(
        r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>[a-z]+)\] \d+#\d+: (?:\*\d+ )?(?P<message>.+)"
    ),
    # Also with user@database, and as Amazon RDS writes it: "UTC:10.0.0.4(5432):shop@orders:[51]:".
    "POSTGRES": re.compile(
        r"^(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? (?:[A-Z]{2,5}|[+-]\d{2,4}))(?::\S{0,200}?:)? ?"
        r"\[(?P<pid>\d+)(?:-\d+)?\]:? ?(?:[^:\]]{0,200} )??"
        r"(?P<level>DEBUG\d?|LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC|DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION):\s{1,2}(?P<message>.*)"
    ),
    # The parts of Kubernetes itself: "E1225 02:14:57.213456   24162 kubelet.go:2466] ..."
    "KLOG": re.compile(
        r"^(?P<level>[IWEF])(?P<month>[01]\d)(?P<day>[0-3]\d) (?P<time>\d\d:\d\d:\d\d(?:\.\d+)?)\s+\d+ "
        r"(?P<service>[\w./-]+?)(?:\.go)?:\d+\] (?P<message>.*)"
    ),
    "IIS": re.compile(
        r"^(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \S+ (?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) "
        r"(?P<path>\S+) \S+ \d+ .{0,2000}? (?P<status>[1-5]\d\d) \d+ \d+(?: \d+){0,3}$"
    ),
    "APP_LOG": re.compile(
        r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[,\.]\d+)\s+"
        r"(?P<level>[A-Z]+)\s+\[(?P<thread>[^\]]*)\]\s+"
        r"(?P<service>[^:\s]+):\s*(?P<message>.*)"
    ),
    "ZK_LOG": re.compile(
        r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[,\.]\d+)\s+-\s+"
        r"(?P<level>[A-Z]+)\s+\[(?P<thread>.+)\]\s+-\s+(?P<message>.+)"
    ),
    "SPARK_LOG": re.compile(
        r"^(?P<time>\d\d/\d\d/\d\d \d\d:\d\d:\d\d)\s+"
        r"(?P<level>[A-Z]+)\s+(?P<service>[^:]+):\s*(?P<message>.*)"
    ),
    "APACHE_ERR": re.compile(
        r"^\[(?P<time>\w{3} \w{3} \d+ [\d:]+ \d{4})\]\s+"
        r"\[(?P<level>\w+)\]\s+(?P<message>.+)"
    ),
    "WINCBS": re.compile(
        r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\s+"
        r"(?P<level>\w+)\s+(?P<service>\w+)\s+(?P<message>.+)"
    ),
    "HDFS": re.compile(
        r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+"
        r"(?P<level>[A-Z]+)\s+(?P<service>\S+?):\s+(?P<message>.+)"
    ),
    "HPC": re.compile(
        r"^(?:(?P<label>-|[A-Z0-9_]+)\s+)?(?P<epoch>\d{9,10})\s+"
        r"(?P<date>\d{4}\.\d\d\.\d\d)\s+(?P<node>\S+)\s+(?P<message>.+)"
    ),
    "HEALTHAPP": re.compile(
        r"^(?P<time>\d{8}-\d{1,2}:\d{1,2}:\d{1,2}:\d+)\|"
        r"(?P<service>[^|]+)\|(?P<pid>[^|]+)\|(?P<message>.+)"
    ),
    "PROXIFIER": re.compile(
        r"^\[(?P<time>[\d.]+ [\d:]+)\]\s+"
        r"(?P<service>\S+?\.exe(?:\s+\*\d+)?)\s+-\s+(?P<message>.+)"
    ),
    "SYSLOG": re.compile(
        r"(?P<time>\w+\s+\d+\s+[\d:]+) (?P<host>\S+) "
        # "Microsoft Word[14463]:" has a space in its name.
        r"(?P<service>[^\s:\[\]]+(?: [^\s:\[\]]+){1,3}\[\d+\](?=:)|\S+?):? (?P<message>.+)"
    ),
    "KUBE": re.compile(
        r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
        r"(?P<stream>stdout|stderr)\s+(?P<flag>[FP])\s+(?P<message>.*)$"
    ),
    "STANDARD": re.compile(
        r"(?P<time>\d{4}-\d{2}-\d{2}T[\d:]+Z)\s+(?P<level>\w+)\s+\[(?P<service>[^\]]+)\]\s+(?P<message>.+)"
    ),
    "LOGLENS": re.compile(
        r"(?P<time>\d{4}-\d{2}-\d{2}T[\d:]+Z)\s+(?P<level>\w+)\s+(?P<service>\S+)\s+(?P<message>.+)"
    ),
}


_PRI_RE = re.compile(r"^<(\d{1,3})>\s*")
_FACILITY_SEV_RE = re.compile(
    r"\b(?:kern|user|mail|daemon|auth(?:priv)?|syslog|lpr|news|uucp|cron|ftp"
    r"|local[0-7])\.(emerg|alert|crit|err|error|warning|warn|notice|info"
    r"|debug)\b",
    re.IGNORECASE,
)
SYSLOG_SEVERITY = {
    0: "EMERGENCY",
    1: "ALERT",
    2: "CRITICAL",
    3: "ERROR",
    4: "WARN",
    5: "NOTICE",
    6: "INFO",
    7: "DEBUG",
}
_TEXT_SEVERITY = {
    "emerg": "EMERGENCY",
    "alert": "ALERT",
    "crit": "CRITICAL",
    "err": "ERROR",
    "error": "ERROR",
    "warning": "WARN",
    "warn": "WARN",
    "notice": "NOTICE",
    "info": "INFO",
    "debug": "DEBUG",
}


def _syslog_level(line: str) -> str:
    m = _PRI_RE.match(line)
    if m:
        return SYSLOG_SEVERITY[int(m.group(1)) % 8]
    m = _FACILITY_SEV_RE.search(line)
    if m:
        return _TEXT_SEVERITY[m.group(1).lower()]
    return "INFO"


_PLAINTEXT_LEVEL_RE = re.compile(
    r"\b(EMERG(?:ENCY)?|ALERT|CRIT(?:ICAL)?|FATAL|SEVERE|ERROR|ERR|EXCEPTION"
    r"|WARN(?:ING)?|FAIL(?:ED|URE)?|NOTICE|DEBUG|TRACE|INFO)\b",
    re.IGNORECASE,
)
_PLAINTEXT_LEVEL_MAP = {
    "emerg": "EMERGENCY",
    "emergency": "EMERGENCY",
    "alert": "ALERT",
    "crit": "CRITICAL",
    "critical": "CRITICAL",
    "fatal": "CRITICAL",
    "severe": "CRITICAL",
    "error": "ERROR",
    "err": "ERROR",
    "exception": "ERROR",
    "fail": "ERROR",
    "failed": "ERROR",
    "failure": "ERROR",
    "warn": "WARN",
    "warning": "WARN",
    "notice": "NOTICE",
    "debug": "DEBUG",
    "trace": "DEBUG",
    "info": "INFO",
}


# Lines that carry no level word but always mean a process or host died:
# kernel OOM killer, segfaults, core dumps, panics.
_CRASH_RE = re.compile(
    r"kernel panic|\bpanic(?:ked)?\b|segmentation fault|\bsegfault|\bsigsegv\b|core dumped"
    r"|out of memory|\boom[- _]?kill|killed process|kernel bug|stack overflow"
    r"|double free|bus error|illegal instruction|fatal signal|watchdog timeout"
    # The shell, when the system has ended a program: mostly because the memory was full.
    r"|^\W{0,3}killed\W{0,3}$|: line \d+: +\d+ (?:killed|aborted)\b|^\W{0,3}aborted\W{0,3}$",
    re.IGNORECASE,
)


# A line that begins with the name of an exception: "KeyError: 'id'", "java.sql.SQLException: ...".
# Every repeat has a limit, so that a hostile line cannot make this slow.
_EXCEPTION_RE = re.compile(
    r"^\s{0,40}(?:Caused by: |Uncaught |Unhandled |E {3}|Exception in thread \"[^\"]{0,80}\" )?"
    r"(?P<name>[\w.$:]{0,160}(?:Error|Exception|Warning|Fault))(?::\s|\s?$|\s\[)"
)
# What programs write when something did not work, without the word "error" in it.
_FAULT_RE = re.compile(
    r"\bpermission denied\b|: command not found\b|\bbad interpreter\b|\bread-only file system\b"
    r"|\bcould not resolve host\b|\btemporary failure in name resolution\b|\bcannot connect to\b"
    r"|\baddress already in use\b|\bport is already allocated\b|\bconnection to the server\b.{0,80}\bwas refused\b"
    r"|\bconnect to (?:host )?\S+(?: port \S+)?: connection (?:timed out|refused)|\bcontext deadline exceeded\b"
    r"|\btask timed out after\b|\bstart request repeated too quickly\b|\bnot in the sudoers file\b"
    r"|\bblocked by cors policy\b|\bthis request has been blocked\b|\bnet::err_[a-z_]+"
    r"|\bunable to persist to disk\b|\bcluster_block_exception\b|unwrap\(\)` on an? `"
    r"|^\s*http/[\d.]+ 5\d\d\b|^[\w.]{1,120}\.exceptions?\.[A-Z]\w{1,80}: |\bcurl: \(\S{1,4}\) |^\s*conflict \([^)]*\): |^\s*! \[(?:remote )?rejected\]|\bwas removed on \w+ \S+, \S+",
    re.IGNORECASE,
)


# "[02:14:57 WRN] slow query", as Serilog writes it for .NET programs.
_SHORT_LEVEL = re.compile(r"^.{0,40}?\[(?:[\d:.,\- TZ+]{0,40} )?(VRB|DBG|INF|WRN|ERR|FTL)\]")
_SHORT_LEVELS = {"VRB": "DEBUG", "DBG": "DEBUG", "INF": "INFO", "WRN": "WARN", "ERR": "ERROR", "FTL": "CRITICAL"}  # fmt: skip
# A detail, the query, where it was: they belong to the line before.
_PG_LEVELS = {"LOG": "INFO", "PANIC": "CRITICAL", "FATAL": "CRITICAL"} | dict.fromkeys(
    ("DETAIL", "HINT", "STATEMENT", "CONTEXT", "QUERY", "LOCATION"), "DEBUG"
)
# "LOG" says who should read a line, and not that all is well: "terminated by signal 9" is one.
_PG_QUERY = re.compile(r"^\s{0,9}(?:duration|statement|execute|parse|bind|parameters|fastpath)\b")


def _log_level(message: str) -> str:
    return "WARN" if get_severity(infer_level(message)) <= 4 else "INFO"


_KLOG_LEVELS = {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "CRITICAL"}
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def infer_level(text: str) -> str:
    text = plain(text)
    if (short := _SHORT_LEVEL.match(text)) is not None:
        return _SHORT_LEVELS[short[1]]
    if (proxy := _PROXY_STATUS.search(text)) is not None:
        return status_to_level(int(proxy[1]))
    return _level_by_words(shape(text))


# Squid: "TCP_MISS/503 322 GET http://...". The number tells how it went.
_PROXY_STATUS = re.compile(r"\b[A-Z]{3,5}_[A-Z_]{2,40}/(\d{3}) \d{1,15} [A-Z]{1,20} ")
# "type = fail-over", "error-page": a name, not something that happened.
_NAMES = re.compile(
    r"-(?:over|fast|open|safe|back|closed|handler|handling|pages?|logs?|reporting|correction|rate|budget)\b"
)
_PROSE = {"alert", "info", "notice", "debug", "trace"}
# "Enabling FPU exception support... done.": it worked.
_DONE = re.compile(r"\.{3} ?(?:done|ok)\W{0,3}$", re.IGNORECASE)
# Whatever the model thinks: these are failures.
# "space usage limit = if greater than 80%": a list of settings. "status = failed" says more.
_CONFIG_LINE = re.compile(
    r"^(?!.{0,40}(?:err|fail|status|result|state|reason))\w[\w /.-]{0,40}\s=\s"
)
_NORMAL_END = re.compile(
    r"\bnormal(?:ly)? (?:shutdown|exit|terminat\w+)\b|\b(?:exit\w*|terminated|completed|finished|stopped) normally\b|\bgraceful"
)
_REGISTER = re.compile(
    r"\.{3,}\s?(?:<\w+>|\w+)$"
)  # "illegal instruction......0": one of many values
_SURELY_RE = re.compile(
    r"\bauthentication failures?\b|\bterminated by signal\b|\bexited with (?:an )?(?:abnormal|non-?zero|error)\b|\bkilled by signal\b|\bdetected deadlock\b|\bdeadlock detected\b"
    r"|\b(?:process|worker|child|service|daemon|thread) .{1,80}\b(?:has died|has crashed|died unexpectedly|exited unexpectedly)\b"
    r"|\b(?:server|backend|host|node|peer|upstream|service|database|link|interface) \S{1,120} (?:is|went) (?:now )?(?:down|unreachable|dead)\b"
    r"|\bno server (?:is )?available\b|\bnot properly shut down\b|\bflag provided but not defined\b"
    r"|\bno such file or directory\b|\bnetwork (?:is )?(?:unreachable|not reachable)\b|\bnot loaded due to errors?\b"
    r"|\b(?:domain|disk|volume|file ?system|partition|queue|buffer|pool|table|storage|quota)(?: \S{1,80})? is full\b",
    re.IGNORECASE,
)
# Words that are about a failure more often than not. The default model has to agree, but it
# does not have to be as sure as without them.
_SOFT_RE = re.compile(
    r"\b(?:couldn't|didn't|won't|doesn't|(?<!tty=)unknown|invalid|illegal|undefined|broken|missing|killed|stuck|violat\w*|mismatch\w*"
    r"|conflict\w*|overflow\w*|corrupt\w*|attacks?|break-in|dropped|dropping|gave up|giving up"
    r"|abnormal(?:ly)?|unexpected(?:ly)?|inconsistent|bad|died|no longer|no response|not able to|there is no)\b"
    r"|\bnot (?:found|connected|allowed|permitted|available|supported|running|reachable|known|valid|ready|loaded)\b"
    r"|\bno (?:\w+ ){1,3}(?:available|left|found|reachable)\b|\bstill waiting\b|\bsignal (?:<num>|\d+)",
    re.IGNORECASE,
)


@lru_cache(maxsize=65_536)
def _level_by_words(text: str) -> str:
    found = None
    for m in _PLAINTEXT_LEVEL_RE.finditer(text):
        word = m.group(1)
        if word.islower() and _NAMES.match(text, m.end()):
            continue
        if text[m.start() - 1 : m.start()] == ":" == text[m.end() : m.end() + 1]:
            continue  # "-[Task launchedForPath:error:]", the name of a method on a Mac
        # "closed after an alert", "cannot get user info: error": a word, not the level.
        if word.lower() in _PROSE and not word.isupper() and text[: m.start()].strip(" \t[(<\"'"):
            before = text[m.start() - 1]
            if before.isspace() and text[m.end() : m.end() + 1] not in (":", "]", ">", ")"):
                continue
        found = _PLAINTEXT_LEVEL_MAP.get(word.lower(), "INFO")
        break
    if found:
        return "INFO" if _DONE.search(text) else found
    if _CRASH_RE.search(text):
        return "CRITICAL"
    named = _EXCEPTION_RE.match(text)
    if named and re.split(r"[.:$]", named["name"])[-1][:1].isupper():
        return "WARN" if named["name"].endswith("Warning") else "ERROR"
    if _FAULT_RE.search(text):
        return "ERROR"
    return _level_by_meaning(template_key(text))


_SETTING = re.compile(
    r"[\w)\]]\s*[=:]\s*(?:no|off|false|none|null|disabled|<num>|0+|not set|not defined|unset|undefined)\W*$",
    re.IGNORECASE,
)
SURE = 0.85  # of the default model, to call a line without a level a warning
FINE_BELOW = 0.1
SURE_WITH_WORDS = 0.36  # that a seldom line is about a failure, when it has words of one


@lru_cache(maxsize=65_536)
def _level_by_meaning(template: str) -> str:
    """For lines that say no level, and none of the words above: what the default model thinks."""
    if needs_a_hand(template):
        return "ERROR"
    if (
        _SETTING.search(template[-60:])
        or is_settled(template)
        or tells_of_none(template)
        or benign_assertion(template)
    ):
        return "INFO"
    from loglens.detection.reads_bad import reads_bad, words

    if _SURELY_RE.search(template):
        return "WARN"
    if len(words(template)) < 3:
        return "INFO"
    return "WARN" if reads_bad(template) >= SURE else "INFO"


# "timeout=30", "session timeout set to 5": a setting, not a failure
TIMEOUT_NAME = re.compile(
    r"(?<![\w.\-])[\w.\-]*time-?outs?\b(?!\s*(?:!|after|while|waiting|occur|expired|exceeded|reached))"
)


# "ERROR could not open the file": no program is called "could".
_NO_PROGRAM = frozenset(
    "a an the this that it there is was are were no not none nothing could couldn't can can't cannot did didn't "
    "does doesn't has have had will won't unable failed failure failing invalid unexpected missing too got "
    "received connection connecting connected disconnected request starting started stopping stopped lost "
    "retrying trying waiting while when after before during out unknown unhandled uncaught caught".split()
)  # fmt: skip


def _program(service: str, message: str) -> tuple[str, str]:
    if service.lower() in _NO_PROGRAM:
        return "unknown", f"{service} {message}"
    return service, message


# "upstream answered 401", "got HTTP 503 from billing". Not 404: many programs ask whether it is there.
_BAD_ANSWER = re.compile(
    r"\b(?:answered|responded|returned|replied|got|received|came back|response|status(?: code)?)(?: with)?(?: (?:an?|http|status|code|error))*[ :=]{1,2}(?:http[ /]?)?(?:40[137]|429|5\d\d)\b(?! ?(?:ms|s|rows?|items?|bytes|kb|mb|lines?|results?|records?|files?|entries|users?|orders?|messages?|%|\.\d|,\d))",
    re.IGNORECASE,
)


def says_a_failure(template: str, message: str = "") -> bool:
    """Is a line about a failure although nothing calls it one? For lines that come seldom: words
    of a failure in it are enough if the default model finds that likely. ``message``: the line
    itself, because "0 failed" and "7 failed" have the same template."""
    if operation_degraded(message or template):
        return True
    if benign_assertion(message or template):
        return False
    if message and _BAD_ANSWER.search(message[:1_000]):
        return True
    return _says_a_failure(template) and not (message and tells_of_none(message))


@lru_cache(maxsize=65_536)
def _says_a_failure(template: str) -> bool:
    if (
        _SETTING.search(template[-60:])
        or is_settled(template)
        or tells_of_none(template)
        or benign_assertion(template)
    ):
        return False
    if any(x.search(template) for x in (_DONE, _REGISTER, _CONFIG_LINE, _NORMAL_END)):
        return False
    if _SURELY_RE.search(template):
        return True
    from loglens.detection.reads_bad import reads_bad, words

    if len(words(template)) < 3:
        return False
    named = has_failure(TIMEOUT_NAME.sub(" ", template)) or _SOFT_RE.search(template)
    return reads_bad(template) >= (SURE_WITH_WORDS if named else SURE)


def sounds_bad(template: str) -> bool:
    """Does a line that its program calls harmless read like a failure? None of the words of the
    lists has to be in it: "gave up on the order, will not be tried again"."""
    if (
        _SETTING.search(template[-60:])
        or is_settled(template)
        or tells_of_none(template)
        or benign_assertion(template)
    ):
        return False
    from loglens.detection.reads_bad import reads_bad, words

    return len(words(template)) >= 4 and reads_bad(template) >= SURE


@lru_cache(maxsize=4096)
def _norm_level(tok: str) -> str:
    return _PLAINTEXT_LEVEL_MAP.get(tok.lower(), tok.upper())


def status_to_level(status: int) -> str:
    if status in (503, 504):
        return "CRITICAL"
    if status >= 500:
        return "ERROR"
    if status == 404:
        return "INFO"
    if status >= 400:
        return "WARN"
    return "INFO"


_GENERIC_TS = re.compile(
    r"^(?P<ts>"
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\d{4}/\d{2}/\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
    r"|\d{2}/\d{2}/\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")(?=\s)"
)

_LEVEL_TOKENS = {
    "emerg",
    "emergency",
    "alert",
    "crit",
    "critical",
    "fatal",
    "severe",
    "error",
    "err",
    "warn",
    "warning",
    "notice",
    "info",
    "debug",
    "trace",
}

# Keys only start at a token boundary: without the lookbehind, findall retries
# from every character of a long word run, which is quadratic in line length.
_LOGFMT_PAIR = re.compile(r"(?<![\w.\-])(\w[\w.\-]*)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)")
_LOGFMT_KEYS = {
    "level",
    "lvl",
    "severity",
    "msg",
    "message",
    "time",
    "ts",
    "timestamp",
    "logger",
    "service",
    "caller",
}
_COMPONENT_RE = re.compile(r"^[A-Za-z][\w.\-/]*(?:\[\d+\])?:?$")


def _is_logfmt(line: str) -> bool:
    pairs = _LOGFMT_PAIR.findall(line)
    if len(pairs) < 2:
        return False
    keys = {k.lower() for k, _ in pairs}
    if {"method", "status"} <= keys and keys & {"path", "uri", "url"}:  # a line for each request
        return len(pairs) >= 0.7 * len(line.split())
    if not (keys & {"level", "lvl", "severity", "msg", "message"}):
        return False
    return len(keys & _LOGFMT_KEYS) >= 2


def _looks_like_component(tok: str) -> bool:
    core = tok.rstrip(":")
    if not core or len(core) > 60 or not _COMPONENT_RE.match(tok):
        return False
    return (
        any(c in core for c in "._-/")
        or core.endswith("]")
        or tok.endswith(":")
        or (core.isupper() and len(core) >= 2)
        or any(ch.isdigit() for ch in core)
    )


def detect_format(line: str) -> str:
    line = clip_line(line).strip()
    if not line:
        return "UNKNOWN"
    probe = _PRI_RE.sub("", line)
    if probe.startswith(("{", "[")):
        try:
            json.loads(probe)
            return "JSON"
        except (ValueError, RecursionError):
            pass
    for fmt, pattern in PATTERNS.items():
        if fmt == "JSON":
            continue
        if pattern and pattern.match(probe):
            return fmt
    if _is_logfmt(probe):
        return "LOGFMT"
    if _GENERIC_TS.match(probe):
        return "GENERIC"
    return "PLAINTEXT"


def _parse_kube(line: str) -> LogEntry | None:
    m = PATTERNS["KUBE"].match(line)
    if not m:
        return None
    msg = m.group("message").strip()
    return LogEntry(
        timestamp=m.group("time"),
        level=infer_level(msg),
        service="unknown",
        message=msg,
        raw=line,
        metadata={"stream": m.group("stream")},
    )


# What follows date and node in the logs of Blue Gene/L, and in those of other clusters.
_HPC_RAS = re.compile(
    r"(\d{4}-\d\d-\d\d)-(\d\d)\.(\d\d)\.(\d\d(?:\.\d+)?)\s+\S+\s+(?:(?:RAS|NULL)\s+)?"
    r"([A-Z_]+)\s+(FATAL|FAILURE|SEVERE|ERROR|WARNING|INFO)\s+(.+)"
)
_HPC_SYSLOG = re.compile(
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+(\d\d:\d\d:\d\d)\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.+)"
)


def _parse_hpc(m: re.Match[str], line: str) -> LogEntry:
    """The part of the system is the service, not the node: a cluster has thousands of those,
    and what happens on many of them at once is one problem."""
    text, node = m["message"].strip(), m["node"]
    date, level, service = m["date"].replace(".", "-"), None, node
    if ras := _HPC_RAS.match(text):
        date = f"{ras[1]}T{ras[2]}:{ras[3]}:{ras[4]}"
        level, service, text = _norm_level(ras[6]), ras[5].lower(), ras[7]
    elif sys := _HPC_SYSLOG.match(text):
        date, service, text = f"{date}T{sys[1]}", sys[2], sys[3]
    return LogEntry(
        timestamp=date,
        level=level or infer_level(text),
        service=service,
        message=text,
        raw=line,
        metadata={"host": node, "alert_label": m["label"] or "-"},
    )


def _parse_logfmt(line: str) -> LogEntry:
    pairs: dict[str, str] = {}
    for k, v in _LOGFMT_PAIR.findall(line):
        if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
            v = v[1:-1]
        pairs[k.lower()] = v
    when, level, service, message = structured.read(pairs, line)
    reserved = _LOGFMT_KEYS | {"component", "app"}
    meta = {k: v for k, v in pairs.items() if k not in reserved}
    return LogEntry(
        timestamp=when,
        level=level or infer_level(message),
        service=service or "unknown",
        message=message,
        raw=line,
        metadata=meta,
    )


def _parse_learned(line: str, how: dict) -> LogEntry | None:
    from loglens.detection.layout import read

    found = read(line, how)
    if found is None:
        return None
    return LogEntry(
        timestamp=found.time,
        level=found.level,
        service=found.service or "unknown",
        message=found.message,
        raw=line,
        metadata=dict(found.more),
    )


def _parse_generic(line: str, layout: dict | None = None) -> LogEntry | None:
    if layout and layout.get("line") and (entry := _parse_learned(line, layout["line"])):
        return entry
    m = _GENERIC_TS.match(line)
    if not m:
        return None
    ts = m.group("ts")
    rest = line[m.end() :].strip()
    tokens = rest.split()
    if not tokens:
        return LogEntry(timestamp=ts, level="INFO", service="unknown", message="", raw=line)

    idx = 0
    level: str | None = None
    first = tokens[0].strip("[]").rstrip(":")
    if first.lower() in _LEVEL_TOKENS:
        level = _norm_level(first)
        idx = 1

    service = "unknown"
    want_service = bool(layout and layout.get("service_col"))
    if want_service and layout and layout.get("has_level") and level is None:
        # Sniff learned the column sits after a level; this line has none, so
        # don't misread the first message word as a service.
        want_service = False
    if idx < len(tokens) and (len(tokens) - idx) >= 2:
        cand = tokens[idx].rstrip(":")
        if want_service and cand and cand.lower() not in _NO_PROGRAM:
            service = cand
            idx += 1
        elif layout is None and _looks_like_component(tokens[idx]):
            service = cand
            idx += 1

    message = " ".join(tokens[idx:]) if idx < len(tokens) else rest
    if level is None:
        level = infer_level(rest)
    return LogEntry(
        timestamp=ts,
        level=level,
        service=service or "unknown",
        message=message,
        raw=line,
    )


MAX_LINE_CHARS = 65_536


def clip_line(line: str) -> str:
    """Cap one log line so a pathological line (a dumped blob, minified bundle)
    can't swamp parsing, output or memory. Marks how much was dropped. Without its colours."""
    line = plain(line)
    if len(line) <= MAX_LINE_CHARS:
        return line
    return f"{line[:MAX_LINE_CHARS]} …[+{len(line) - MAX_LINE_CHARS:,} chars]"


# A line of no known form that begins with its time: seconds since 1970, or date and time.
_PID = re.compile(r"\[\d{1,9}\]$")  # "sshd[812]" is sshd, whichever process it was
_FIRST_TIME = re.compile(
    r"\W{0,2}(1\d{9}(?=\s)|\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
)


# What stands in front of a JSON line: "web-1  | {", "[pod/web-7d9/app] {", "checkout {".
_WHO_FIRST = re.compile(r"^\W{0,2}([\w./:@-]{1,120})\]?:?$")


def _open_json(entry: LogEntry) -> None:
    """A message that is a JSON object by itself, as kubectl, Docker Compose and the collectors
    that put a time and a name in front of it write it."""
    text = entry.message
    at = text.find("{")
    if not 0 <= at <= 130:
        return
    who = _WHO_FIRST.match(text[:at].rstrip(" \t|")) if at else None
    if at and who is None:
        return
    try:
        data = json.loads(text[at:])
    except (ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    when, level, service, message = structured.read(data, "")
    if not message:
        return
    entry.message = message
    entry.level = level or infer_level(message)
    if entry.service == "unknown" and (who or service):
        entry.service = who[1] if who else service
    entry.timestamp = entry.timestamp or when
    entry.parsed = True


# The beginning of a line in one of the known formats, or a request with its answer in it.
_MAY_BE_KNOWN = re.compile(
    r"[\d{\[<]|[A-Z][a-z]{2} [ \d]\d |[IWEF][01]\d[0-3]\d |\S{1,200} \S{1,80} \S{1,80} \["
)


def _another_format(line: str, fmt: str) -> LogEntry | None:
    """A line that is not written like the others: the access log of nginx among the lines of a
    Java program. Without this its status is lost, and an outage with it."""
    if _MAY_BE_KNOWN.match(line) is None:
        return None
    other = detect_format(line)
    if other in ("GENERIC", "PLAINTEXT", "UNKNOWN", "JSON", fmt):
        plain_text = "GENERIC" if other == "GENERIC" else ""
        other = popular.name_of([line]) or plain_text
        if not other or other == fmt or (other == "GENERIC" and fmt in ("PLAINTEXT", "UNKNOWN")):
            return None
    entry = _parse_line(line, other)
    return entry if entry is not None and entry.parsed else None


def _parse_joined(line: str, layout: dict | None) -> LogEntry | None:
    """One line of several programs: read as its program writes."""
    found = joined.split(line)
    if found is None:
        return _parse_line(line, detect_format(line))
    who, rest = found
    if not rest.strip():
        return None
    fmt, own = (layout or {}).get("programs", {}).get(who) or (None, None)
    if fmt is None:
        fmt = popular.name_of([rest.strip()]) or detect_format(rest)
        if layout is not None and fmt not in ("PLAINTEXT", "UNKNOWN", "GENERIC"):
            layout.setdefault("programs", {})[who] = fmt, None
    entry = parse_line(rest, fmt, own)
    if entry is None:
        return None
    entry.raw = line
    said = f"{entry.service} {entry.message}"
    if entry.service.isalnum() and entry.service != joined.program(who) and said in rest:
        entry.message = said  # "getaddrinfo ENOTFOUND": the program is known, so this is no name
    entry.service = joined.program(who)
    entry.metadata["container"] = who
    return entry


def parse_line(line: str, fmt: str, layout: dict | None = None) -> LogEntry | None:
    entry = _parse_line(line, fmt, layout)
    if entry is not None and entry.message[-1:] == "}" and '":' in entry.message:
        _open_json(entry)
    return entry


def _parse_line(line: str, fmt: str, layout: dict | None = None) -> LogEntry | None:
    line = clip_line(line).strip()
    if not line:
        return None
    try:
        if fmt == joined.JOINED:
            return _parse_joined(line, layout)
        if fmt == "JSON":
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("not an object")
            cloud = map_cloud_json(data, line)
            if cloud is not None:
                return cloud
            when, level, service, message = structured.read(data, line)
            return LogEntry(
                timestamp=when,
                level=level or infer_level("" if message is line else message),
                service=service or "unknown",
                message=message,
                raw=line,
                metadata={
                    k: v
                    for k, v in data.items()
                    if k
                    not in (
                        "timestamp",
                        "time",
                        "level",
                        "severity",
                        "service",
                        "logger",
                        "message",
                        "msg",
                    )
                },
            )
        if fmt == "STANDARD":
            m = PATTERNS["STANDARD"].match(line)
            if m:
                service, message = _program(m.group("service"), m.group("message").strip())
                return LogEntry(
                    timestamp=m.group("time"),
                    level=m.group("level").upper(),
                    service=service,
                    message=message,
                    raw=line,
                )
        if fmt == "POSTGRES":
            m = PATTERNS[fmt].match(line)
            if m:
                level = m["level"]
                known = _PG_LEVELS.get(level) or _norm_level(level.rstrip("12345"))
                if level == "LOG" and not _PG_QUERY.match(m["message"]):
                    known = _log_level(m["message"])
                return LogEntry(
                    timestamp=m["time"],
                    level=known,
                    service="postgres",
                    message=m["message"].strip(),
                    raw=line,
                )
        if fmt in ("NGINX", "NGINX_ERR"):  # a container writes both into one stream
            m = PATTERNS["NGINX_ERR"].match(line)
            if m:
                return LogEntry(
                    timestamp=m["time"].replace("/", "-"),
                    level=_norm_level(m["level"]),
                    service="nginx",
                    message=m["message"].strip(),
                    raw=line,
                )
        if fmt == "NGINX_ERR":
            fmt = "NGINX"
        if fmt == "KLOG":
            m = PATTERNS[fmt].match(line)
            if m and 1 <= int(m["month"]) <= 12:
                return LogEntry(
                    timestamp=f"{_MONTHS[int(m['month']) - 1]} {m['day']} {m['time']}",
                    level=_KLOG_LEVELS[m["level"]],
                    service=m["service"],
                    message=m["message"].strip(),
                    raw=line,
                )
        if fmt == "IIS":
            m = PATTERNS[fmt].match(line)
            if m:
                return LogEntry(
                    timestamp=m["time"],
                    level=status_to_level(int(m["status"])),
                    service="iis",
                    message=f"{m['method']} {m['path']} {m['status']}",
                    raw=line,
                    metadata={"status": m["status"]},
                )
        if fmt in ("NGINX", "APACHE"):
            # With the name of a user where nginx has a "-", it looks like Apache.
            m = PATTERNS[fmt].match(line) or PATTERNS["APACHE"].match(line)
            if m:
                status = int(m.group("status"))
                return LogEntry(
                    timestamp=m.group("time"),
                    level=status_to_level(status),
                    service=fmt.lower(),
                    message=f"{m.group('method')} {m.group('path')} {status}",
                    raw=line,
                    metadata={"ip": m.group("ip"), "status": m.group("status")},
                )
        if fmt == "HDFS":
            m = PATTERNS["HDFS"].match(line)
            if m:
                return LogEntry(
                    timestamp=f"{m.group('date')} {m.group('time')}",
                    level=_norm_level(m.group("level")),  # FATAL->CRITICAL
                    service=m.group("service").rstrip(":"),
                    message=m.group("message").strip(),
                    raw=line,
                    metadata={"pid": m.group("pid")},
                )
        if fmt in popular.FORMATS:
            found = popular.read(line, fmt)
            if found is not None:
                return LogEntry(
                    timestamp=found.time,
                    level=_level_in(fmt, found),
                    service=found.service or "unknown",
                    message=found.message or line.strip(),
                    raw=line,
                    metadata={} if found.message else {"only_head": True},
                )
            fmt = "GENERIC"  # another line among them
        if fmt == "SYSLOG":
            stripped = _PRI_RE.sub("", line)
            m = PATTERNS["SYSLOG"].match(stripped)
            if m:
                msg = m.group("message").strip()
                lvl = _syslog_level(line)
                if lvl == "INFO":
                    lvl = infer_level(msg)
                return LogEntry(
                    timestamp=m.group("time"),
                    level=lvl,
                    service=_PID.sub("", m.group("service").rstrip(":")),
                    message=msg,
                    raw=line,
                    metadata={"host": m.group("host")},
                )
        if fmt == "LOGLENS":
            m = PATTERNS["LOGLENS"].match(line)
            if m:
                return LogEntry(
                    timestamp=m.group("time"),
                    level=m.group("level").upper(),
                    service=m.group("service").strip("[]"),
                    message=m.group("message").strip(),
                    raw=line,
                )
        if fmt in ("APP_LOG", "ZK_LOG", "SPARK_LOG"):
            m = PATTERNS[fmt].match(line)
            if m:
                gd = m.groupdict()
                svc = (gd.get("service") or "").strip() or "zookeeper"
                return LogEntry(
                    timestamp=m.group("time"),
                    level=_norm_level(m.group("level")),
                    service=svc,
                    message=m.group("message").strip(),
                    raw=line,
                    metadata={"thread": gd.get("thread", "")},
                )
        if fmt == "APACHE_ERR":
            m = PATTERNS["APACHE_ERR"].match(line)
            if m:
                return LogEntry(
                    timestamp=m.group("time"),
                    level=_norm_level(m.group("level")),
                    service="apache",
                    message=m.group("message").strip(),
                    raw=line,
                )
        if fmt == "WINCBS":
            m = PATTERNS["WINCBS"].match(line)
            if m:
                return LogEntry(
                    timestamp=m.group("time"),
                    level=_norm_level(m.group("level")),
                    service=m.group("service"),
                    message=m.group("message").strip(),
                    raw=line,
                )
        if fmt == "HPC":
            m = PATTERNS["HPC"].match(line)
            if m:
                return _parse_hpc(m, line)
        if fmt == "HEALTHAPP":
            m = PATTERNS["HEALTHAPP"].match(line)
            if m:
                return LogEntry(
                    timestamp=m.group("time"),
                    level=infer_level(m.group("message")),
                    service=m.group("service").strip(),
                    message=m.group("message").strip(),
                    raw=line,
                )
        if fmt == "PROXIFIER":
            m = PATTERNS["PROXIFIER"].match(line)
            if m:
                return LogEntry(
                    timestamp=m.group("time"),
                    level=infer_level(m.group("message")),
                    service=m.group("service").strip(),
                    message=m.group("message").strip(),
                    raw=line,
                )
        if fmt == "KUBE":
            entry = _parse_kube(line)
            if entry is not None:
                return entry
        if fmt == "LOGFMT":
            return _parse_logfmt(line)
        if fmt == "GENERIC" and PATTERNS["POSTGRES"].match(line):
            return _parse_line(line, "POSTGRES")
        if fmt == "GENERIC":
            entry = _parse_generic(line, layout)
            if entry is not None:
                return entry
        if (foreign := _another_format(line, fmt)) is not None:
            return foreign
        begins = _FIRST_TIME.match(line)
        return LogEntry(
            timestamp="",
            level=infer_level(line),
            service="unknown",
            message=line,
            raw=line,
            parsed=False,
            metadata={"time": begins[1]} if begins else {},
        )
    except Exception as exc:
        # Never let one malformed line abort a whole file — degrade to an
        # unparsed entry. Logged at debug since noisy logs are the norm.
        logger.debug("parse fell back to raw (%s: %s)", type(exc).__name__, exc)
        if fmt == "JSON":  # the start of a program and its crash are plain text among the JSON
            other = detect_format(line)
            return _parse_line(line, "PLAINTEXT" if other == "JSON" else other)
        return LogEntry(
            timestamp="",
            level="INFO",
            service="unknown",
            message=line,
            raw=line,
            parsed=False,
        )


def _level_in(fmt: str, found: popular.Read) -> str:
    """The level of a line in one of the popular formats."""
    if found.level == "WARN" and fmt == "REDIS":  # it also marks its start and its end with "#"
        from loglens.detection.reads_bad import reads_bad

        template = template_key(found.message)
        return "WARN" if has_failure(template) or reads_bad(template) >= FINE_BELOW else "INFO"
    return found.level or _said_or_not(fmt, found.message)


def _said_or_not(fmt: str, message: str) -> str:
    return _log_level(message) if fmt == "PGBOUNCER" else infer_level(message)


def _sniff_generic_layout(samples: list[str]) -> dict:
    with_level = 0
    cands: list[str] = []
    for s in samples:
        m = _GENERIC_TS.match(s)
        if not m:
            continue
        tokens = s[m.end() :].strip().split()
        if not tokens:
            continue
        idx = 0
        first = tokens[0].strip("[]").rstrip(":")
        if first.lower() in _LEVEL_TOKENS:
            with_level += 1
            idx = 1
        if idx < len(tokens) and (len(tokens) - idx) >= 2:
            cands.append(tokens[idx].rstrip(":"))

    has_level = bool(samples) and with_level >= 0.6 * len(samples)
    service_col = False
    if len(cands) >= 3:
        distinct = set(cands)
        id_like = sum(1 for c in cands if _COMPONENT_RE.match(c))
        low_cardinality = len(distinct) <= 40 and len(distinct) <= 0.5 * len(cands)
        mostly_id = id_like >= 0.8 * len(cands)
        service_col = low_cardinality and mostly_id
    return {"service_col": service_col, "has_level": has_level}


def sniff_format(
    lines: list[str], sample: int = 200, *, learn: bool = True
) -> tuple[str, float, dict]:
    """The format, how sure that is, and the layout. ``learn``: also of formats that are unknown."""
    texts = [s for raw in lines[: 2 * sample] if (s := plain(raw).rstrip())]
    if joined.of_several(texts[:sample]):
        return joined.JOINED, 1.0, {"programs": _programs(texts, learn)}
    heads: list[str] = []
    parts: list[str] = []  # of stack traces: these say nothing about the format
    for raw in lines:
        s = plain(raw).rstrip()
        if s.strip():
            (parts if is_continuation(s) else heads).append(s.strip())
        if len(heads) >= sample:
            break
    heads = heads or parts[:sample]
    if not heads:
        return "PLAINTEXT", 0.0, {}
    seen = [(s, detect_format(s)) for s in heads]
    counts: dict[str, int] = {}
    for _s, f in seen:
        counts[f] = counts.get(f, 0) + 1
    # Prefer a concrete format over the PLAINTEXT/UNKNOWN catch-alls when a real
    # one is present on a meaningful share of lines (headers/blank noise aside).
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    fmt, hits = ranked[0]
    if fmt != "JSON" and (named := popular.name_of(heads)):
        return named, round(sum(popular.FORMATS[named].match(s) is not None for s in heads) / len(heads), 3), {}  # fmt: skip
    if fmt in ("PLAINTEXT", "UNKNOWN"):
        for cand, n in ranked:
            if cand not in ("PLAINTEXT", "UNKNOWN") and n >= 0.4 * len(seen):
                fmt, hits = cand, n
                break
    confidence = round(hits / len(seen), 3)
    layout: dict = {}
    if fmt == "GENERIC":
        layout = _sniff_generic_layout([s for s, f in seen if f == "GENERIC"])
    if learn and fmt in ("GENERIC", "PLAINTEXT", "UNKNOWN") and (learned := _learned(seen, layout)):
        fmt, layout = "GENERIC", learned
    return fmt, confidence, layout


def _programs(lines: list[str], learn: bool) -> dict[str, tuple[str, dict]]:
    """The format of each program in a text of several."""
    by: dict[str, list[str]] = {}
    for line in lines:
        if (found := joined.split(line)) is not None:
            by.setdefault(found[0], []).append(found[1])
    out = {}
    for who, texts in by.items():
        fmt, _sure, layout = sniff_format(texts, learn=learn and len(texts) >= LAYOUT_LINES)
        if fmt not in ("PLAINTEXT", "UNKNOWN", joined.JOINED):  # else each line by itself
            out[who] = (fmt, layout)
    return out


def _learned(seen: Sequence[tuple[str, str]], layout: dict) -> dict | None:
    """The order of the fields in lines that are in no known format, where that is of use."""
    from loglens.detection.layout import learn

    how = learn([s for s, _f in seen if not is_continuation(s)])
    if how is None or (layout.get("has_level") and not (how.get("service") or how.get("request"))):
        return None
    if layout.get("service_col"):
        return None
    return {"service_col": False, "has_level": True, "line": how}


_CONTINUATION_RE = re.compile(
    # Not a line that only lines up its levels ("   INFO 2026-12-25 05:02:34 ...") or its times.
    r"^[ \t]+(?!(?:(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)[ \t]{1,4})?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)[^\s]"
    r"|^(?:at\s+\S"
    r"|Caused by:"
    r"|\.\.\.\s*\d+\s+more"
    r"|Traceback \(most recent call last\)"
    r"|File \")"
    # The exception line that ends a Python trace or heads a Java one, e.g.
    # "ZeroDivisionError: division by zero", "java.lang.NullPointerException: x".
    r"|^(?:[A-Za-z_][\w$]*\.)*[A-Za-z_][\w$]*(?:Error|Exception|Exit|Interrupt|Throwable)"
    r"(?::\s|:?$)"
    r"|^During handling of the above exception"
    r"|^The above exception was the direct cause"
    # Go, PHP, Dart, C++, Rust and browsers write parts of a trace without spaces before them.
    r"|^goroutine \d{1,12} \[|^created by [\w./]|^\[signal SIG|^(?:[Ss]tack (?:back)?trace|stack backtrace):?\s*$"
    r"|^[^\s:]{1,300}\.(?:rb|erb|rake|ru):\d{1,7}:in [`'][^'\n]{1,200}'\s*$"
    r"|^#\d{1,4}\s{1,10}\S|^[\w./-]{1,200}\.(?:\(\*?[\w.]{1,100}\)\.)?[\w.\[\]]{1,120}\((?:0x[\da-f]|\{0x|\.\.\.\)|\)$)"
    r"|^Suppressed: |^called `(?:Option|Result)::|^note: run with `RUST_BACKTRACE|^[\w$./<>-]{0,120}@(?:https?|file)://\S{1,300}:\d{1,7}:\d"
    # What PostgreSQL adds to an error on lines of their own.
    r"|^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? [A-Z+-]\S{1,200} ?(?:\[\d+(?:-\d+)?\]:? ?)?(?:\S{1,100} )?"
    r"(?:DETAIL|HINT|STATEMENT|CONTEXT|QUERY|LOCATION):  "
)

_MAX_CONTINUATION = 200
HELD_LINES = 200  # in a text of several programs, before a line of one that is silent is given on
LAYOUT_LINES = 30  # of a stream, before it is clear which word is the program


def is_continuation(line: str) -> bool:
    """True for a line that continues the previous entry (stack frame, exception
    line, indented detail) rather than starting a new one."""
    return bool(_CONTINUATION_RE.match(line))


# Where a crash begins that nothing announces: Python, Node, Java, .NET, Ruby and others.
_EXCEPTION_HEAD = re.compile(
    r"^(?:Uncaught |Unhandled |\[?Unhandled exception:? ?)?(?:[A-Za-z_][\w$]{0,80}[.:]{1,2}){0,12}[A-Z][\w$]{0,80}(?:Error|Exception)\b(?: \[\w{1,60}\])?(?::\s|:?$)"
)
_TRACEBACK = "Traceback (most recent call last)"
_ANNOUNCED = re.compile(r":\s*$|\b(?:exception|traceback|stack ?trace)\b", re.IGNORECASE)


def is_own_crash(entry: LogEntry, line: str) -> bool:
    """Does ``line`` begin the trace of a crash that has nothing to do with the entry before it?
    A program that dies writes its trace below whatever it said last: "request 41 handled".
    Joined to that harmless line, nobody would ever see it."""
    if get_severity(entry.level) < 5 or not (
        line.startswith(_TRACEBACK) or _EXCEPTION_HEAD.match(line)
    ):
        return False
    if "\n" in entry.raw and _TRACEBACK in entry.raw:  # it has a trace of its own already
        return False
    return not (_ANNOUNCED.search(entry.message) or has_failure(template_key(entry.message)))


def crash_entry(before: LogEntry, line: str, raw: str = "") -> LogEntry:
    """The trace gets an entry of its own. Its time is that of the last line before it."""
    entry = LogEntry(
        timestamp=before.timestamp,
        level="ERROR",
        service=before.service,
        message=line.strip(),
        raw=raw or line.rstrip("\n"),
        metadata={"crash": True},
    )
    if "container" in before.metadata:
        entry.metadata["container"] = before.metadata["container"]
    return entry


class Together:
    """Finds the lines that belong to the line before: of the same program, if there are several."""

    def __init__(self, fmt: str, *, into_message: bool = False) -> None:
        self.joined, self.into_message = fmt == joined.JOINED, into_message
        self._last: dict[str, LogEntry] = {}
        self._more: dict[str, int] = {}

    def take(self, line: str) -> LogEntry | bool:
        """True: the line was joined to its entry. An entry: it begins one, the trace of a crash.
        False: it is a line of its own, and what it is read as has to be given to ``new``."""
        who, text = "", line
        if self.joined and (found := joined.split(plain(line))) is not None:
            who, text = found
        last = self._last.get(who)
        if last is None:  # the text begins with a crash
            if not text.startswith(_TRACEBACK):
                return False
            last = LogEntry(timestamp="", level="INFO", service="unknown", message="", raw="")
            if who:
                last.service, last.metadata["container"] = joined.program(who), who
        elif not is_continuation(text):
            return False
        if is_own_crash(last, text):
            entry = crash_entry(last, text)
            self._last[who], self._more[who] = entry, 0
            return entry
        if self._more[who] >= _MAX_CONTINUATION:
            return False
        attach_continuation(last, text, into_message=self.into_message)
        self._more[who] += 1
        return True

    def new(self, entry: LogEntry) -> None:
        who = entry.metadata.get("container", "") if self.joined else ""
        self._last[who], self._more[who] = entry, 0

    def forget(self, who: str) -> None:
        """Nothing is joined to this one any more. A crash that comes now still is one."""
        if who in self._last:
            self._more[who] = _MAX_CONTINUATION


def attach_continuation(entry: LogEntry, line: str, *, into_message: bool = True) -> None:
    """Join a continuation line to ``entry``. ``into_message=False`` keeps the
    message as the clean one-line summary and adds the line to ``raw`` only."""
    if entry.metadata.get("crash"):  # Python says at the end of a trace what it was
        if entry.raw.startswith(_TRACEBACK) and _EXCEPTION_HEAD.match(line):
            entry.message, entry.template = line.strip(), ""
        entry.raw += "\n" + line.rstrip("\n")
        return
    if entry.metadata.pop("only_head", None):  # .NET writes the message below this line
        entry.message, entry.template = line.strip(), ""
    elif into_message:
        entry.message += " | " + line.strip()
        entry.template = ""
    entry.raw += "\n" + line.rstrip("\n")


class StreamParser:
    def __init__(self, fmt: str | None = None, learn_layout: bool = False):
        """``learn_layout``: after some lines, tell the column of the program from the text, as
        the analysis of a whole file does. ``layout`` is None until then."""
        self.forced_fmt = fmt
        self.layout: dict | None = None
        self.may_learn = True  # also the order of the fields in an unknown format
        self._first: list[str] | None = [] if learn_layout else None
        self.sticky: str | None = fmt
        self.first_format: str | None = None
        self._looked = 0  # lines that were compared with the formats of popular programs
        # What may still get more lines, by program, with the number of the line it began at.
        self._pending: dict[str, tuple[LogEntry, int]] = {}
        self._ready: deque[LogEntry] = deque()
        self._together = Together("PLAINTEXT", into_message=True)
        self.stats = {
            "lines": 0,
            "blank": 0,
            "continuations": 0,
            "fallback": 0,
            "format_switches": 0,
        }

    def _sticky_matches(self, line: str) -> bool:
        fmt = self.sticky
        if fmt is None:
            return False
        if fmt == "JSON":
            return line.lstrip().startswith("{")
        if fmt == joined.JOINED:
            return joined.split(line) is not None
        if fmt in ("PLAINTEXT", "UNKNOWN"):
            return False
        if fmt in popular.FORMATS:
            return popular.FORMATS[fmt].match(line.strip()) is not None
        probe = _PRI_RE.sub("", line)
        if fmt == "GENERIC":
            return bool(_GENERIC_TS.match(probe))
        if fmt == "LOGFMT":
            return _is_logfmt(probe)
        pattern = PATTERNS.get(fmt)
        return bool(pattern and pattern.match(probe))

    def _format_for(self, line: str) -> str:
        if self.forced_fmt:
            return self.forced_fmt
        if self._sticky_matches(line):
            assert self.sticky is not None  # _sticky_matches is False when sticky is None
            return self.sticky
        if self.sticky is None and self._several(line):
            self.of_several({"programs": {}})
            return joined.JOINED
        detected = detect_format(line)
        if detected != "JSON" and self._looked < LAYOUT_LINES and not is_continuation(line):
            self._looked += 1  # these are many rules, and a program has its format from the start
            detected = popular.name_of([line.strip()]) or detected
        if detected in ("PLAINTEXT", "UNKNOWN"):
            return self.sticky or detected
        if self.sticky is not None and detected != self.sticky:
            self.stats["format_switches"] += 1
        self.sticky = detected
        return detected

    def feed(self, line: str) -> LogEntry | None:
        self.stats["lines"] += 1
        if not line.strip():
            self.stats["blank"] += 1
            return None

        taken = self._together.take(line)
        if taken is True:
            self.stats["continuations"] += 1
            return self._next()
        if taken:
            return self._begin(taken)

        fmt = self._format_for(line)
        if self.first_format is None:
            self.first_format = fmt
        if self._first is not None and self.layout is None and fmt in ("GENERIC", "PLAINTEXT"):
            self._first.append(line.strip())
            if len(self._first) >= LAYOUT_LINES:
                first, self._first = self._first, None
                if fmt == "GENERIC":
                    self.layout = _sniff_generic_layout(first)
                if self.may_learn and (
                    learned := _learned([(s, fmt) for s in first], self.layout or {})
                ):
                    self.layout = learned
        if fmt == "PLAINTEXT" and self.layout is not None and self.layout.get("line"):
            fmt = "GENERIC"
        entry = parse_line(line, fmt, self.layout)
        if entry is not None and not entry.parsed:
            self.stats["fallback"] += 1

        if entry is None:
            return self._next()
        self._together.new(entry)
        return self._begin(entry)

    def of_several(self, layout: dict) -> None:
        """The lines come from several programs. What was read before stays with itself."""
        self.sticky, self.layout = joined.JOINED, layout
        self._first = None
        self._together = Together(joined.JOINED, into_message=True)

    def _several(self, line: str) -> bool:
        """Do the lines come from several programs, with their names in front?"""
        return joined.certain(plain(line))

    def _begin(self, entry: LogEntry) -> LogEntry | None:
        """``entry`` may get more lines. The one before it of the same program is complete."""
        who, n = entry.metadata.get("container", ""), self.stats["lines"]
        if (before := self._pending.pop(who, None)) is not None:
            self._ready.append(before[0])
        self._pending[who] = entry, n
        for other, (waiting, since) in list(self._pending.items()):
            if n - since > HELD_LINES:  # its program says nothing more
                self._ready.append(waiting)
                del self._pending[other]
                self._together.forget(other)
        return self._next()

    def _next(self) -> LogEntry | None:
        return self._ready.popleft() if self._ready else None

    def flush(self) -> LogEntry | None:
        """The next entry that was held back. None when there is no more."""
        self._ready.extend(entry for entry, _since in self._pending.values())
        for who in self._pending:
            self._together.forget(who)
        self._pending.clear()
        return self._next()

    def parse_all(self, lines: Iterable[str]) -> Iterator[LogEntry]:
        for line in lines:
            entry = self.feed(line)
            if entry is not None:
                yield entry
        while (entry := self.flush()) is not None:
            yield entry
