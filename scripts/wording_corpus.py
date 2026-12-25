"""Log messages of open-source programs, with the level that their developers gave them.

    python scripts/wording_corpus.py messages.jsonl                # the programs of wording_corpus.txt
    python scripts/wording_corpus.py messages.jsonl candidates.txt # others: owner/name, one per row

Reads the source code of each program from GitHub without storing it, at the commit that the list
names, and writes one line for each message: [program, level, message, how often, failure]. The
failure is the name of the exception that is thrown with this message, or that was caught where it
is logged: "SocketTimeoutException", "" if there is none. It can be
stopped and started again. Next to it, ``messages.jsonl.programs`` says for each program: commit,
licence, how many messages, or why it was left out.

Only programs whose own licence file allows it are used (Apache, MIT, BSD, ISC, PostgreSQL, zlib,
public domain); single files under another licence in them are left out.
``scripts/train_default_model.py`` learns from it. Needs: pip install google-re2
"""

from __future__ import annotations

import json
import os
import re
import sys
import tarfile
import time
import urllib.request
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

import re2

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
 (re.compile(r"\b(?:[A-Za-z]\w{0,20}_)?(?:log|LOG)_?(fatal|error|warning|warn|info|debug|trace|crit|critical|FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE|CRIT|CRITICAL)[fF]?\s*\((?=\s*\")"),None),
 (re.compile(r"\b(?:TSError|Error|Fatal|Warning|Note|Status)\s*\((?=\s*\")()"),None)]

STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'|`([^`]*)`')
EXC = re.compile(r"\b(?:throw\s+(?:new\s+)?[\w:.]*(?:Exception|Error)\w*|raise\s+[\w.]*(?:Error|Exception|Failure|Timeout|Unavailable)\w*|errors\.(?:New|Errorf|Wrapf?)|fmt\.Errorf|[Pp]anic!?|bail!|anyhow!)\s*\(")
ENDINGS = {".java", ".scala", ".go", ".py", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".ts", ".js", ".mjs", ".cs", ".rb", ".php", ".kt", ".groovy", ".ex", ".exs", ".erl", ".clj", ".lua", ".pl", ".pm", ".swift", ".m", ".dart", ".fs", ".vb"}
SKIP = re.compile(r"/(?:tests?|testing|spec|specs|__tests__|mocks?|tutorials?|examples?|samples?|demos?|docs?|vendor|node_modules|third[_-]?party|contrib|benchmarks?|fixtures|static|dist|webui|ee)/|_test\.|test_|\.min\.|[Tt]ests?\.\w+$",re.I)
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


# The first look is by RE2, which is a hundred times faster on this and can't look ahead.
_AHEAD = re.compile(r"\(\?=(\\s\*(?:\(\?:[^()]*\)|\\\"))\)")
_WORD = re2.compile(rb"(?i)(?:" + _NAMES.encode() + rb")\w{0,10}!?\s{0,20}\(")
_THROWN = re2.compile(EXC.pattern.encode())
_IN_C = re2.compile(b"|".join(b"(?:" + _AHEAD.sub(r"\1", c[0].pattern).encode() + b")" for c in C_STYLE))  # fmt: skip


# "catch (IOException | SQLException e) {", "except (OSError, ValueError) as e:", "rescue Errno::ENOENT => e"
_CAUGHT = re.compile(
    r"\bcatch\s*\(\s*(?:final\s+|const\s+)?([\w.:|\s]{3,160}?)[&*\s]+\w+\s*\)|\bexcept\s*\(?\s*([\w.,\s]{3,160}?)\)?\s*(?:as\s+\w+\s*)?:|\brescue\s+([\w:,\s]{3,120}?)\s*(?:=>|$)|\bcase\s+\w+\s*:\s*([\w.]{3,80}?(?:Exception|Error))\s*=>",
    re.MULTILINE,
)
_CLASS = re.compile(r"(?:throw\s+(?:new\s+)?|raise\s+)([\w:.]+)")


def caught_before(text: str, at: int) -> str:
    """The exception whose handler this call is in, "" if that is not clear."""
    before = text[max(0, at - 500) : at]
    found = None
    for found in _CAUGHT.finditer(before):
        pass
    if found is None:
        return ""
    rest = before[found.end() :]
    if (
        rest.count("}") > rest.count("{")
        or "\n\n\n" in rest
        or re.search(r"\n(?:def|class|func) ", rest)
    ):
        return ""  # the handler has ended
    names = re.split(r"[|,]", next(g for g in found.groups() if g))
    return re.split(r"[.:]+", names[0].strip())[-1]


def places(text: str, data: bytes, ending: str) -> list[tuple[str | None, int, bool]]:
    """(level, where the brackets begin, is it LOG(ERROR) << ...). One character of ``text`` is one
    byte of ``data``."""
    out: list[tuple[str | None, int, bool]] = []
    last = 0
    for word in _WORD.finditer(data):
        if word.start() < last:
            continue
        begin = max(0, text.rfind("\n", 0, word.start()) + 1, word.start() - 200)
        for m in CALL.finditer(text, begin, word.end()):
            out.append((LEVELS.get((m[1] or m[2]).lower()), m.end(), False))
            last = m.end()
    if ending in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m"):
        for at in _IN_C.finditer(data):
            for pattern, own in C_STYLE:
                if m := pattern.match(text, at.start()):
                    word = (m[1] or "").lower()
                    level = (own or {}).get(word) or LEVELS.get(
                        "fatal" if word == "dfatal" else word
                    )
                    out.append((level, m.end(), pattern.pattern.startswith(r"\bLOG\s")))
                    break
    return out + [("exception", m.end(), False) for m in _THROWN.finditer(data)]


def messages_in(name: str, data: bytes, got: Counter) -> None:
    """Counts the messages of one source file."""
    text, ending = data.decode("latin-1"), os.path.splitext(name)[1]
    if OTHER_LICENCE.search(text[:6000]):
        return
    for level, begin, stream in places(text, data, ending):
        if not level:
            continue
        inner = text[begin : text.find(";", begin, begin + 900)] if stream else between_brackets(text, begin)  # fmt: skip
        said = re.sub(r"\\[nrt]", " ", message(inner, ending))
        said = re.sub(r"\s+", " ", said.encode("latin-1").decode("utf-8", "replace")).strip()
        if len(re.findall(r"[A-Za-z]{3,}", said)) >= 2 and len(said) < 600:
            if level == "exception":
                named = _CLASS.findall(text, max(0, begin - 160), begin)
                cause = re.split(r"[.:]+", named[-1])[-1] if named else ""
            else:
                cause = caught_before(text, begin)
            got[(level, said, cause)] += 1


LICENCES = [
    ("Apache-2.0", r"Apache License\W+Version 2\.0|apache\.org/licenses/LICENSE-2\.0"),
    ("MIT", r"Permission is hereby granted, free of charge, to any person"),
    ("BSD", r"Redistributions? (?:and use )?(?:in source and binary|of source code)"),
    ("ISC", r"Permission to use, copy, modify, and(?:/or)? distribute this software"),
    ("PostgreSQL", r"PostgreSQL License|Permission to use, copy, modify, and distribute this software and its documentation"),
    ("Zlib", r"This software is provided 'as-is', without any express or implied"),
    ("Unlicense", r"This is free and unencumbered software released into the public domain"),
    ("CC0-1.0", r"CC0 1\.0 Universal"),
]  # fmt: skip
NOT_THESE = re.compile(
    r"GNU (?:AFFERO |LESSER |LIBRARY )?GENERAL PUBLIC LICENSE|Mozilla Public License|Eclipse Public License"
    r"|Server Side Public License|Business Source License|Elastic License|Commons Clause|Functional Source License"
    r"|PolyForm|Sustainable Use License|European Union Public",
    re.IGNORECASE,
)
_LICENCE_FILE = re.compile(
    r"^[^/]+/(?:LICEN[SC]E|COPYING|COPYRIGHT|UNLICENSE)[^/]*$", re.IGNORECASE
)
MOST_BYTES = 700_000_000  # of source code in one program


def licence_of(texts: dict[str, str]) -> str:
    """The licence of the program itself, "" if it is none of the ones above."""
    if not texts:
        return ""
    names = {n: next((k for k, rule in LICENCES if re.search(rule, re.sub(r"\s+", " ", t))), "") for n, t in texts.items()}  # fmt: skip
    if any(NOT_THESE.search(t[:3_000]) for t in texts.values()):
        return ""
    return next((k for k in names.values() if k), "")


def read(program: str, commit: str = "HEAD") -> tuple[str, str, Counter]:
    """(commit, licence or why not, messages) of a program on GitHub."""
    got: Counter = Counter()
    texts: dict[str, str] = {}
    url = f"https://codeload.github.com/{program}/tar.gz/{commit}"
    with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310
        with tarfile.open(fileobj=answer, mode="r|gz") as tar:
            size = 0
            for item in tar:
                commit = tar.pax_headers.get("comment", commit)
                if not item.isfile():
                    continue
                source = os.path.splitext(item.name)[1] in ENDINGS and item.size <= 1_500_000
                source = source and not SKIP.search("/" + item.name.partition("/")[2])
                licence = _LICENCE_FILE.match(item.name) and item.size < 300_000
                if not (source or licence):
                    continue
                fh = tar.extractfile(item)
                data = fh.read() if fh else b""
                if licence:
                    texts[item.name] = data.decode("utf-8", "replace")
                elif (size := size + len(data)) < MOST_BYTES:
                    messages_in(item.name, data, got)
    found = licence_of(texts)
    return commit, found or "no licence that allows it", got if found else Counter()


def one(job: tuple[str, str]) -> tuple[str, str, str, Counter]:
    program, commit = job
    try:
        return program, *read(program, commit)
    except Exception as exc:  # noqa: BLE001 — gone, renamed, or the line broke
        return program, commit, f"{type(exc).__name__}: {exc}"[:120], Counter()


def main() -> None:
    target = Path(sys.argv[1])
    listed = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).with_suffix(".txt")
    rows = [x.split() for x in listed.read_text(encoding="utf-8").splitlines() if x and x[0] != "#"]
    about = target.with_name(target.name + ".programs")
    done = set()
    if about.exists():
        done = {x.split("\t")[0].lower() for x in about.read_text(encoding="utf-8").splitlines()}
    jobs = [(r[0], r[2] if len(r) > 2 else "HEAD") for r in rows if r[0].lower() not in done]
    with Pool(int(os.environ.get("JOBS", "3")), maxtasksperchild=20) as pool:
        with (
            open(target, "a", encoding="utf-8") as out,
            open(about, "a", encoding="utf-8") as notes,
        ):
            open_ = [(job, pool.apply_async(one, (job,))) for job in jobs]
            until = time.monotonic() + 900
            while open_:
                ready = next((x for x in open_ if x[1].ready()), None)
                if ready is None and time.monotonic() < until:
                    time.sleep(0.2)
                    continue
                if ready is None:  # nothing came for a quarter of an hour: these hang
                    print(f"given up: {len(open_)}", flush=True)
                    pool.terminate()
                    return
                until = time.monotonic() + 900
                open_.remove(ready)
                program, commit, licence, got = ready[1].get()
                for (level, said, cause), n in sorted(got.items()):
                    out.write(json.dumps([program, level, said, n, cause]) + "\n")
                notes.write(f"{program}\t{commit}\t{licence}\t{len(got)}\n")
                out.flush()
                notes.flush()
                print(f"{program}: {licence}, {len(got):,}", flush=True)


if __name__ == "__main__":
    main()
