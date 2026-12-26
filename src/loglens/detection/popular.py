"""The formats of popular loggers and servers that no general rule reads well.

One row for each: how its lines look. ``t`` is the time, ``l`` the level, ``s`` who says it, ``m``
the message. Where a format has letters, numbers or signs for the level, they are translated.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import NamedTuple

_T = r"\d{4}[-/.]\d\d[-/.]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?: ?(?:Z|UTC|[+-]\d\d:?\d\d))?"
_CLOCK = r"\d\d:\d\d:\d\d(?:[.,]\d{1,9})?"
_L = r"TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|SEVERE|CRITICAL|FATAL"
_JUL = r"SEVERE|WARNING|INFO|CONFIG|FINE|FINER|FINEST"
_NAME = r"[A-Za-z_][\w.$/-]{0,150}"
_UUID = r"[0-9a-f]{8}-[0-9a-f-]{27}"

_WORDS = {
    "trace": "TRACE", "verbose": "DEBUG", "fine": "DEBUG", "finer": "TRACE", "finest": "TRACE", "debug": "DEBUG", "config": "INFO",
    "info": "INFO", "information": "INFO", "success": "INFO", "note": "INFO", "system": "INFO", "log": "INFO", "display": "INFO",
    "notice": "INFO", "deprecated": "WARN", "warn": "WARN", "warning": "WARN",
    "error": "ERROR", "severe": "ERROR", "parse error": "ERROR", "crit": "CRITICAL", "critical": "CRITICAL", "alert": "CRITICAL",
    "emerg": "CRITICAL", "emergency": "CRITICAL", "fatal": "CRITICAL", "fatal error": "CRITICAL",
    "trce": "TRACE", "dbug": "DEBUG", "fail": "ERROR", "any": "INFO",  # .NET, Ruby
    "trc": "TRACE", "dbg": "DEBUG", "inf": "INFO", "wrn": "WARN", "err": "ERROR", "ftl": "CRITICAL", "pnc": "CRITICAL",
    "trac": "TRACE", "debu": "DEBUG", "erro": "ERROR", "fata": "CRITICAL", "pani": "CRITICAL",
    "v": "DEBUG", "d": "DEBUG", "i": "INFO", "w": "WARN", "e": "ERROR", "f": "CRITICAL",
    "n": "INFO", "c": "CRITICAL",  # etcd
    "#": "WARN", "*": "INFO", "-": "DEBUG", ".": "DEBUG",  # Redis
}  # fmt: skip


class Read(NamedTuple):
    time: str
    level: str  # "" when the line says none
    service: str
    message: str


FORMATS: dict[str, re.Pattern[str]] = {
    name: re.compile(rule)
    for name, rule in {
        "PYTHON": rf"^(?P<l>DEBUG|INFO|WARNING|ERROR|CRITICAL):(?P<s>{_NAME}):(?P<m>.*)",
        "PYTHON_DASH": rf"^(?P<t>{_T}) - (?P<s>{_NAME}) - (?P<l>{_L}) - (?P<m>.*)",
        "LOGURU": rf"^(?P<t>{_T}) \| (?P<l>{_L}|SUCCESS)\s{{0,9}}\| (?P<s>{_NAME}):[\w<>.]{{1,100}}:\d{{1,6}} - (?P<m>.*)",
        "ZOOKEEPER": rf"^(?P<t>{_T}) \[myid:[\w-]{{0,20}}\] - (?P<l>{_L})\s{{1,3}}\[.{{0,200}}?:?(?P<s>[\w$]{{1,80}})@\d{{1,6}}\] - (?P<m>.*)",
        "SPRING": rf"^(?P<t>{_T})\s{{1,3}}(?P<l>{_L})\s{{1,3}}(?:\[[^\]\n]{{0,200}}\] )?\d{{1,9}} --- (?:\[[^\]\n]{{0,200}}\] ?){{1,3}}(?P<s>[\w.$/\[\]-]{{1,150}})\s{{0,60}}: (?P<m>.*)",
        "RUBY": rf"^[A-Z], \[(?P<t>{_T}) #\d{{1,9}}\]\s{{1,3}}(?P<l>{_L}|ANY) -- (?P<s>[^:\n]{{0,80}}): (?P<m>.*)",
        "DOTNET": rf"^(?:(?P<t>{_T}) )?(?P<l>trce|dbug|info|warn|fail|crit): (?P<s>[A-Za-z_][\w.+`]{{0,200}})\[\d{{1,9}}\](?: (?P<m>.*)|\s*$)",
        "TRACING": rf"^(?P<t>\d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{{3,9}}Z)\s{{1,3}}(?P<l>{_L})\s{{1,3}}(?:[\w-]{{1,60}}(?:\{{[^}}\n]{{0,300}}\}})?:){{0,6}}? ?(?P<s>\w{{1,60}}(?:::\w{{1,60}}){{0,8}}): (?P<m>.*)",
        "LOG4J": rf"^(?:(?P<t>{_T}|{_CLOCK}) )?(?:(?P<l>{_L})\s{{1,3}}\[[^\]\n]{{0,150}}\]|\[[^\]\n]{{0,150}}\] (?P<l2>{_L}))\s{{1,3}}(?P<s>{_NAME})(?::\d{{1,6}})?\s{{1,3}}- (?P<m>.*)",
        "CASSANDRA": rf"^(?P<l>{_L})\s{{1,3}}\[[^\]\n]{{0,150}}\] (?P<t>{_T}) (?P<s>\w{{1,80}})\.java:\d{{1,6}} - (?P<m>.*)",
        "TOMCAT": rf"^(?P<t>\d\d-[A-Z][a-z]{{2}}-\d{{4}} {_CLOCK}) (?P<l>{_JUL}) \[[^\]\n]{{0,150}}\] (?P<s>{_NAME}) (?P<m>.*)",
        "JAVA_UTIL": rf"^(?P<l>{_JUL}): (?P<m>.*)",
        "JENKINS": rf"^(?P<t>{_T}) \[id=\d{{1,9}}\]\s(?P<l>{_JUL})\s(?P<s>[\w.$#-]{{1,200}}): (?P<m>.*)",
        "OPENSTACK": rf"^(?P<t>{_T}) \d{{1,9}} (?P<l>{_L}) (?P<s>{_NAME}) (?P<m>\[.*)",
        "REDIS": rf"^\d{{1,9}}:[A-Z] (?P<t>\d\d [A-Z][a-z]{{2}} \d{{4}} {_CLOCK}) (?P<l>[#*.-]) (?P<m>.*)",
        "MYSQL": rf"^(?P<t>{_T}|\d{{4}}-\d\d-\d\d  \d:\d\d:\d\d) \d{{1,12}} \[(?P<l>Note|System|Warning|ERROR|Error)\] (?:\[MY-\d{{1,8}}\] )?(?:\[(?P<s>\w{{1,30}})\] )?(?P<m>.*)",
        "SQL_SERVER": rf"^(?P<t>{_T})\s{{1,3}}(?P<s>spid\d{{1,6}}s?|Server|Logon|Backup)\s{{2,12}}(?P<m>.*)",
        "MONOLOG": rf"^\[(?P<t>{_T})\] [\w-]{{1,60}}\.(?P<l>{_L}|ALERT|EMERGENCY): (?P<m>.*)",
        "PHP": r"^\[(?P<t>\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d)(?: [\w/+-]{1,40})?\] (?:PHP )?(?P<l>Fatal error|Parse error|Warning|Notice|Deprecated|ERROR|WARNING|NOTICE|ALERT|DEBUG):\s{1,3}(?P<m>.*)",
        "HTTPD_ERROR": rf"^\[(?P<t>[A-Z][a-z]{{2}} [A-Z][a-z]{{2}} \d\d {_CLOCK} \d{{4}})\] \[(?P<s>\w{{0,40}}):(?P<l>[a-z]{{4,6}})\d?\] (?P<m>.*)",
        "MINECRAFT": rf"^\[(?P<t>{_CLOCK})\] \[[^\]\n]{{1,100}}?/(?P<l>{_L})\]: (?P<m>.*)",
        "SHORT_LEVEL": rf"^(?P<t>{_T}|\d{{1,2}}:\d\d(?:AM|PM)) (?P<l>TRC|DBG|INF|WRN|ERR|FTL|PNC) (?P<m>.*)",
        "LOGRUS": r"^(?P<l>TRAC|DEBU|INFO|WARN|ERRO|FATA|PANI)\[\d{4,12}\] (?P<m>.*)",
        "ENV_LOGGER": rf"^\[(?P<t>{_T}) (?P<l>{_L})\s{{1,3}}(?P<s>[\w:.-]{{1,150}})\] (?P<m>.*)",
        "SYSLOG_5424": rf"^<(?P<p>\d{{1,3}})>1 (?P<t>{_T}|-) \S{{1,255}} (?P<s>\S{{1,48}}) \S{{1,128}} \S{{1,32}} (?:-|\[.{{1,2000}}?\]) ?(?P<m>.*)",
        "SYSLOG_ISO": rf"^(?P<t>\d{{4}}-\d\d-\d\dT{_CLOCK}(?:Z|[+-]\d\d:?\d\d)) [\w.-]{{1,120}} (?P<s>[\w./@-]{{1,100}})\[\d{{1,9}}\]: (?P<m>.*)",
        "LOGCAT": rf"^(?P<t>\d\d-\d\d {_CLOCK})\s{{1,6}}\d{{1,6}}\s{{1,6}}\d{{1,6}} (?P<l>[VDIWEF]) (?P<s>[^:\n]{{1,80}}?)\s{{0,30}}: (?P<m>.*)",
        "LAMBDA": rf"^\[(?P<l>{_L})\]\t(?P<t>{_T})\t{_UUID}\t(?P<m>.*)",
        "NEST": r"^\[Nest\] \d{1,9}\s{1,3}- (?P<t>\d\d/\d\d/\d{4}, \d{1,2}:\d\d:\d\d(?: [AP]M)?)\s{1,9}(?P<l>LOG|ERROR|WARN|DEBUG|VERBOSE|FATAL) (?:\[(?P<s>[^\]\n]{1,100})\] )?(?P<m>.*)",
        "WINDOWS_EVENT": rf"^(?P<t>{_T})[\s,](?P<l>Information|Error|Warning|Critical|Verbose)[\s,](?P<m>.*)",
        "MOSQUITTO": r"^(?P<t>\d{10}): (?:(?P<l>Error|Warning|Notice): )?(?P<m>.*)",
        "ETCD": rf"^(?P<t>{_T}) (?P<l>[DNIWEC]) \| (?P<s>[\w/.-]{{1,80}}): (?P<m>.*)",
        "BIND": rf"^(?P<t>\d\d-[A-Z][a-z]{{2}}-\d{{4}} {_CLOCK}) (?:(?P<s>[a-z-]{{3,20}}): )?(?:(?P<l>debug|info|notice|warning|error|critical)(?: \d{{1,3}})?: )?(?P<m>.*)",
        "LIGHTTPD": rf"^(?P<t>{_T}): \((?P<s>[\w.-]{{1,60}}\.c)\.\d{{1,6}}\) (?P<m>.*)",
        "SQUID_CACHE": rf"^(?P<t>{_T})(?: kid\d{{1,4}})?\| (?:(?P<l>WARNING|ERROR|FATAL|CRITICAL): )?(?P<m>.*)",
        "PGBOUNCER": rf"^(?P<t>{_T}) \[\d{{1,9}}\] (?:(?P<l>NOISE|DEBUG|INFO|WARNING|ERROR|FATAL)|LOG) (?P<m>.*)",
        "HAPROXY": rf"^(?:(?P<t>[A-Z][a-z]{{2}} [ \d]\d {_CLOCK}|{_T}) \S{{1,255}} (?P<s>haproxy)\[\d{{1,9}}\]: )?(?P<m>\S{{1,60}} \[[^\]\n]{{10,40}}\] \S{{1,100}} \S{{1,200}} [\d/+-]{{5,60}} (?P<h>-?\d{{1,3}}) .*)",
        "LOAD_BALANCER": rf"^(?:https?|h2|grpcs?|wss?) (?P<t>{_T}) (?P<s>\S{{1,200}}) \S{{3,60}} \S{{1,60}} (?P<m>(?:-?[\d.]{{1,12}} ){{3}}(?P<h>\d{{3}}|-) .*)",
        "SQUID": r"^(?P<t>\d{10}\.\d{3})\s{1,8}\d{1,9} \S{3,60} (?P<m>[A-Z_]{3,60}/(?P<h>\d{3}) \d{1,15} .*)",
    }.items()
}  # fmt: skip
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_US = re.compile(r"^(\d\d)/(\d\d)/(\d{4}), (\d{1,2}):(\d\d:\d\d)(?: ([AP])M)?$")


def name_of(lines: Sequence[str]) -> str:
    """The format that at least six of ten lines have, "" if there is none."""
    best, most = "", 0
    for name, rule in FORMATS.items():
        # A few lines are enough to rule most formats out.
        if sum(rule.match(x) is not None for x in lines[:12]) * 4 < min(len(lines), 12):
            continue
        n = sum(rule.match(x) is not None for x in lines)
        if n > most:
            best, most = name, n
    return best if most >= 0.6 * len(lines) and most else ""


def read(line: str, name: str) -> Read | None:
    m = FORMATS[name].match(line)
    if m is None:
        return None
    g = m.groupdict()
    said = g.get("l") or g.get("l2") or ""
    level = _WORDS.get(said.lower(), "")
    if p := g.get("p"):
        n = int(p) % 8
        level = "CRITICAL" if n <= 2 else "ERROR" if n == 3 else "WARN" if n == 4 else "INFO" if n <= 6 else "DEBUG"  # fmt: skip
        level = "" if n in (5, 6) else level  # what is only "info" by its number may still say more
    if h := g.get("h"):
        level = "ERROR" if h.startswith("5") or h in ("-1", "-", "000") else "WARN" if h.startswith("4") and h != "404" else "INFO"  # fmt: skip
    who = (g.get("s") or "").strip()
    if name in (
        "SPRING",
        "DOTNET",
    ):  # "o.s.b.w.embedded.tomcat.TomcatWebServer": the class says enough
        who = who.rpartition(".")[2] or who
    return Read(_time(g.get("t") or "", name), level, who, (g["m"] or "").strip())


def _time(text: str, name: str) -> str:
    """As the rest of LogLens reads times; "" for a clock without a day."""
    if name == "LOGCAT":
        return f"{_MONTHS[int(text[:2]) - 1]} {text[3:]}" if 1 <= int(text[:2]) <= 12 else ""
    if name == "NEST" and (m := _US.match(text)):
        hour = int(m[4]) % 12 + 12 * (m[6] == "P") if m[6] else int(m[4])
        return f"{m[3]}-{m[1]}-{m[2]} {hour:02d}:{m[5]}"
    if "  " in text:  # MariaDB: "2026-12-25  2:14:57"
        return text.replace("  ", " 0")
    return text if len(text) >= 10 and (text[:4].isdigit() or not text[2:3] == ":") else ""
