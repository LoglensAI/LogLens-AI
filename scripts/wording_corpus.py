"""Log messages of open-source programs, with the level that their developers gave them.

    python scripts/wording_corpus.py messages.jsonl [folder]

Clones the programs of scripts/wording_corpus.txt into ``folder`` (about 9 GB without their
history) and writes one line for each message: [program, level, message, how often]. The programs
have licences that allow this (Apache, MIT, BSD, PostgreSQL); files under the GPL, LGPL, CDDL, MPL
or EPL that some of them contain are left out. ``scripts/train_default_model.py`` learns from it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

# fmt: off
LEVELS = {
    "trace": "debug", "debug": "debug", "fine": "debug", "finer": "debug", "finest": "debug", "verbose": "debug", "vlog": "debug",
    "info": "info", "notice": "info", "information": "info",
    "warn": "warn", "warning": "warn",
    "error": "error", "err": "error", "severe": "error", "exception": "error",
    "critical": "fatal", "fatal": "fatal", "crit": "fatal", "panic": "fatal", "emerg": "fatal", "alert": "fatal",
}
_NAMES = "|".join(sorted(LEVELS, key=len, reverse=True))
# logger.warn(  LOG.info(  klog.ErrorS(  log.WithError(err).Error(  logger.LogError(  tracing::error!(  warn!(
CALL = re.compile(r"(?:(?:\b[\w.]*(?:log|logger|logging|logrus|klog|glog|tracing|slog|zap|sugar|console|LOG)\b(?:\(\))?(?:\.With\w*\([^()]*(?:\([^()]*\)[^()]*)*\)|\.at\w+\(\))*(?:\.|::|->))(?:Log)?(" + _NAMES + r")(?:f|ln|w|S|cf|c|_once|Context|Ctx|\w{0,3})?!?\s*\(|\b(?:tracing::)?(error|warn|info|debug|trace)!\s*\()",re.I)
# macros and functions of C programs, and what their words mean if it is something else
C_STYLE: list[tuple[re.Pattern[str], dict[str, str] | None]] = [
 (re.compile(r"\bngx_log_error(?:_core)?\s*\(\s*NGX_LOG_(EMERG|ALERT|CRIT|ERR|WARN|NOTICE|INFO|DEBUG)"),None),
 (re.compile(r"\bngx_conf_log_error\s*\(\s*NGX_LOG_(EMERG|ALERT|CRIT|ERR|WARN|NOTICE)"),None),
 (re.compile(r"\b(?:ap|APR)_log_\w*error\s*\(\s*APLOG_MARK\s*,\s*APLOG_(EMERG|ALERT|CRIT|ERR|WARNING|NOTICE|INFO|DEBUG|TRACE)\w*"),None),
 (re.compile(r"\bereport\s*\(\s*(ERROR|FATAL|PANIC|WARNING|NOTICE|LOG|INFO|DEBUG)\d?"),{"log":"info"}),(re.compile(r"\belog\s*\(\s*(ERROR|FATAL|PANIC|WARNING|NOTICE|LOG|INFO|DEBUG)\d?"),{"log":"info"}),
 (re.compile(r"\bserverLog\s*\(\s*LL_(WARNING|NOTICE|VERBOSE|DEBUG)"),{"warning":"warn"}),
 (re.compile(r"\bROCKS_LOG_(DEBUG|INFO|WARN|ERROR|FATAL)\s*\("),None),(re.compile(r"\bLOG_(TRACE|DEBUG|INFO|WARNING|ERROR|FATAL)\s*\("),None),
 (re.compile(r"\bENVOY_(?:CONN_|STREAM_)?LOG(?:_MISC)?\s*\(\s*(trace|debug|info|warn|error|critical)"),None),
 (re.compile(r"\bLOG\s*\(\s*(INFO|WARNING|ERROR|FATAL|DFATAL)\s*\)()"),None),
 (re.compile(r"\b(error|fatal|logit|verbose|debug|debug2|debug3)(?:_f|_fr|_r)?\s*\((?=\s*\")"),{"logit":"info","debug2":"debug","debug3":"debug"}),
 (re.compile(r"\b(?:v?syslog|syslog_r|log|logit)\s*\(\s*(?:LOG_\w+\s*\|\s*)?LOG_(EMERG|ALERT|CRIT|ERR|WARNING|NOTICE|INFO|DEBUG)"),None),
 (re.compile(r"\bRTE_LOG\w*\s*\(\s*(EMERG|ALERT|CRIT|ERR|WARNING|NOTICE|INFO|DEBUG)"),None),
 (re.compile(r"\bSPDK_(ERR|WARN|NOTICE|DEBUG|INFO)LOG\s*\("),None),
 (re.compile(r"\baprint_(error|normal|verbose|naive|debug)(?:_dev|_ifnet)?\s*\("),{"normal":"info","naive":"info"}),
 (re.compile(r"\b(err|warn)x?c?\s*\((?=\s*(?:\d|EX\w*|\"))"),None),
 (re.compile(r"\b(panic|fatal)x?\s*\((?=\s*\")"),None),
 (re.compile(r"\b(?:TSError|Error|Fatal|Warning|Note|Status)\s*\((?=\s*\")()"),None)]

STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'|`([^`]*)`')
EXC = re.compile(r"\b(?:throw\s+(?:new\s+)?[\w:.]*(?:Exception|Error)\w*|raise\s+[\w.]*(?:Error|Exception|Failure|Timeout|Unavailable)\w*|errors\.(?:New|Errorf|Wrapf?)|fmt\.Errorf|[Pp]anic!?|bail!|anyhow!)\s*\(")
ENDINGS = {".java", ".scala", ".go", ".py", ".c", ".cc", ".cpp", ".h", ".rs", ".ts", ".js", ".cs", ".rb", ".php"}
SKIP = re.compile(r"/(?:tests?|testing|examples?|samples?|demos?|docs?|vendor|node_modules|third[_-]?party|contrib|benchmarks?|fixtures|static|dist|webui|ee)/|_test\.|test_|\.min\.|[Tt]ests?\.\w+$",re.I)
# fmt: on
OTHER_LICENCE = re.compile(
    r"GNU (?:Lesser |Library )?General Public|Common Development and Distribution"
    r"|SPDX-License-Identifier:\s*(?:L?GPL|AGPL|EPL|MPL|CDDL)[^\n]{0,20}$",
    re.MULTILINE,
)


def between_brackets(text: str, at: int, limit: int = 900) -> str:
    depth, i, n, quote = 1, at, min(len(text), at + limit), None
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in '"`' or (c == "'" and i + 2 < n and text[i + 2] != "'"):
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                return text[at:i]
        i += 1
    return text[at : min(i, at + 200)]


def message(inner: str, ending: str) -> str:
    """The quoted text of a call; {} for what is filled in between."""
    out: list[str] = []
    last = 0
    for m in STR.finditer(inner):
        between = inner[last : m.start()]
        if out and re.search(r"[A-Za-z_]", re.sub(r"\b[fru]\b", "", between)):
            out.append(" {} ")
        out.append(next(g for g in m.groups() if g is not None))
        last = m.end()
        if ending == ".go" and "," in inner[last : last + 3]:
            break  # what follows are names of fields
    return "".join(out)


def places(text: str, ending: str) -> list[tuple[str | None, int, bool]]:
    """(level, where the brackets begin, is it LOG(ERROR) << ...)"""
    out: list[tuple[str | None, int, bool]] = [
        (LEVELS.get((m[1] or m[2]).lower()), m.end(), False) for m in CALL.finditer(text)
    ]
    if ending in (".c", ".cc", ".cpp", ".h"):
        for pattern, own in C_STYLE:
            for m in pattern.finditer(text):
                word = (m[1] or "").lower()
                level = (own or {}).get(word) or LEVELS.get("fatal" if word == "dfatal" else word)
                out.append((level, m.end(), pattern.pattern.startswith(r"\bLOG\s")))
    return out + [("exception", m.end(), False) for m in EXC.finditer(text)]


def messages_of(folder: str) -> list[tuple[str, str, int]]:
    got: Counter = Counter()
    for at, _dirs, files in os.walk(folder):
        for name in files:
            path, ending = f"{at}/{name}", os.path.splitext(name)[1]
            if ending not in ENDINGS or SKIP.search(path) or os.path.islink(path):
                continue
            if os.path.getsize(path) > 1_500_000:
                continue
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            if OTHER_LICENCE.search(text[:6000]):
                continue
            for level, begin, stream in places(text, ending):
                if not level:
                    continue
                inner = text[begin : text.find(";", begin, begin + 900)] if stream else between_brackets(text, begin)  # fmt: skip
                said = re.sub(r"\\[nrt]", " ", message(inner, ending))
                said = re.sub(r"\s+", " ", said).strip()
                if len(re.findall(r"[A-Za-z]{3,}", said)) >= 2 and len(said) < 600:
                    got[(level, said)] += 1
    return [(level, said, n) for (level, said), n in sorted(got.items())]


def clone(program: str, folder: Path) -> Path:
    to = folder / program.replace("/", "_")
    if not to.is_dir():
        url = f"https://github.com/{program}"
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", "--no-tags", url, str(to)], check=True
        )
    return to


def one(job: tuple[str, Path]) -> tuple[str, list[tuple[str, str, int]]]:
    program, folder = job
    return program, messages_of(str(clone(program, folder)))


def main() -> None:
    folder = Path(sys.argv[2] if len(sys.argv) > 2 else "wording-src")
    folder.mkdir(parents=True, exist_ok=True)
    listed = (Path(__file__).with_suffix(".txt")).read_text(encoding="utf-8").splitlines()
    programs = [x.split()[0] for x in listed if x and x[0] != "#"]
    with Pool(2) as pool, open(sys.argv[1], "w", encoding="utf-8") as out:
        for program, rows in pool.imap(one, [(p, folder) for p in programs]):
            for level, said, n in rows:
                out.write(json.dumps([program.replace("/", "_"), level, said, n]) + "\n")
            print(f"{program}: {len(rows):,}", flush=True)


if __name__ == "__main__":
    main()
