"""Reads the stack trace of an error: which line of whose code is responsible.

A trace of sixty lines says one thing: this file, this line. To find it, three things have to be
known, and they differ from language to language: how a frame is written, whether the newest frame
comes first or last, and which frames are the person's own code and which belong to a library.
Of errors that were caused by others ("Caused by:") the innermost one counts.

Python, Java, Kotlin, Scala, JavaScript, TypeScript, Go, C#, Ruby, PHP, Rust, C, C++, Elixir, Dart,
Swift, Perl and Lua.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

MOST_LINES, MOST_CHARS = 400, 60_000

_F = r"(?P<file>[^\s\"'():;,<>\[\]]{1,300}?\.\w{1,6})"  # a file name without spaces
_L = r"(?P<line>\d{1,7})"
# Tried in this order; the first that fits a line says its language.
_FRAMES: list[tuple[str, re.Pattern[str]]] = [
    ("python", re.compile(rf'^\s*File "(?P<file>[^"\n]{{1,400}})", line {_L}(?:, in (?P<func>[^\n]{{1,200}}))?')),
    ("csharp", re.compile(rf"^\s*at (?P<func>[\w.<>`$+\[\], ]{{1,300}}\([^)\n]{{0,400}}\)) in (?P<file>[^\n]{{1,300}}?):line {_L}")),
    ("java", re.compile(rf"^\s*at (?:[\w.@-]{{1,80}}//?)?(?P<func>[\w$.<>/-]{{1,300}})\((?P<file>[\w$-]{{1,120}}\.(?:java|kt|kts|scala|groovy|clj)|SourceFile):{_L}\)")),
    ("java", re.compile(r"^\s*at (?:[\w.@-]{1,80}//?)?(?P<func>[\w$.<>/-]{1,300})\((?P<file>Native Method|Unknown Source|[\w$-]{1,120}\.(?:java|kt|scala))\)(?P<line>)")),
    ("javascript", re.compile(rf"^\s*at (?:async )?(?:(?P<func>[^\s()][^()\n]{{0,200}}?) )?\(?(?:file://)?(?P<file>(?:[A-Za-z]:)?[^\s()\n]{{1,300}}?\.[cm]?[jt]sx?|node:[\w/]{{1,80}}|webpack[^\s()\n]{{1,300}}?):{_L}:\d{{1,6}}\)?")),
    ("javascript", re.compile(rf"^(?P<func>[\w$./<>-]{{0,120}})@(?P<file>(?:https?|file|webpack[\w-]{{0,20}})://[^\s\n]{{1,300}}?):{_L}:\d{{1,6}}$")),
    ("go", re.compile(rf"^\s+(?P<file>(?:[A-Za-z]:)?[^\s:]{{1,300}}\.go):{_L}(?: \+0x[\da-f]{{1,16}})?$(?P<func>)")),
    ("elixir", re.compile(rf"^\s*\([\w ]{{1,60}}(?:[\d.]{{1,20}})?\) (?P<file>[\w./-]{{1,200}}\.(?:exs?|erl)):{_L}: (?P<func>[^\n]{{1,200}})")),
    ("dart", re.compile(rf"^#\d{{1,4}}\s{{1,10}}(?P<func>[^\n(]{{1,200}}?)\s\((?P<file>(?:package|dart|file):[^\s)]{{1,300}}?):{_L}(?::\d{{1,6}})?\)")),
    ("php", re.compile(rf"^(?:PHP\s{{1,5}})?#?\s{{0,4}}\d{{1,4}}\.?\s{{1,4}}(?P<file>[^\s():]{{1,300}}\.\w{{2,6}})\({_L}\): (?P<func>[^\n]{{1,200}})")),
    ("cpp", re.compile(rf"^\s*#\d{{1,4}}\s{{1,10}}(?:0x[\da-f]{{1,16}} )?(?:in )?(?P<func>[^\n]{{1,300}}?) (?:at )?(?P<file>[^\s()]{{1,300}}\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|m|mm|S|inc)):{_L}(?::\d{{1,6}})?")),
    ("rust", re.compile(rf"^\s*at (?P<file>[^\s:]{{1,300}}\.rs):{_L}(?::\d{{1,6}})?$(?P<func>)")),
    ("ruby", re.compile(rf"^\s*(?:from |\d{{1,4}}: from )?(?P<file>[^\s:]{{1,300}}\.(?:rb|erb|rake|ru)|[^\s:]{{0,300}}/bin/[\w-]{{1,60}}):{_L}:in [`'](?P<func>[^'\n]{{1,200}})'")),
    ("lua", re.compile(rf"^\s*(?P<file>[^\s:]{{1,300}}\.lua):{_L}: in (?P<func>[^\n]{{1,200}})")),
    ("perl", re.compile(rf"^\s*(?P<func>[\w:]{{1,120}}\([^\n]{{0,200}}\)) called at (?P<file>[^\n]{{1,300}}?) line {_L}")),
]  # fmt: skip
# One line that names its own place: "panicked at src/main.rs:10:5", "in /srv/a.php on line 12".
_HERE: list[tuple[str, re.Pattern[str]]] = [
    ("rust", re.compile(rf"panicked at (?:'[^\n]{{1,300}}?', )?{_F}:{_L}:\d{{1,6}}")),
    ("php", re.compile(rf" in (?P<file>[^\s:]{{1,300}}\.\w{{2,6}})(?: on line |:){_L}\s*$")),
    ("swift", re.compile(rf"^(?:[\w/.-]{{1,200}}/)?(?P<file>[\w.-]{{1,120}}\.swift):{_L}: (?:Fatal|Precondition|Assertion)")),
    ("cpp", re.compile(rf"(?:^|: )(?P<file>[^\s:]{{1,300}}\.(?:c|cc|cpp|cxx|h|hpp)):{_L}: (?P<func>[^\n:]{{1,300}}): Assertion [`']")),
    ("ruby", re.compile(rf"^(?P<file>[^\s:]{{1,300}}\.(?:rb|erb|rake)):{_L}:in [`'](?P<func>[^'\n]{{1,200}})': ")),
    ("lua", re.compile(rf"(?:^|\s)(?P<file>[^\s:]{{1,300}}\.lua):{_L}: ")),
    ("perl", re.compile(rf" at (?P<file>[^\n]{{1,300}}?\.(?:pl|pm|t|cgi)) line {_L}\.?")),
]  # fmt: skip
_GO_CALL = re.compile(r"^(?P<func>[\w./*()\[\]-]{1,300})\((?:0x|\{|\.\.\.|\)|[\w, .]{0,200}\))[^\n]{0,300}$")  # fmt: skip
_RUST_CALL = re.compile(r"^\s*\d{1,4}:\s{1,20}(?:0x[\da-f]{1,16} - )?(?P<func>[^\n]{1,300})$")

_ERROR = re.compile(
    r"^\s*(?:(?P<cause>Caused by|Suppressed): |\[?(?:ERROR|FATAL|error|fatal)\]?:? {1,4})?(?:Uncaught |Unhandled (?:[Ee]xception|rejection)[:.] {1,4}|Unhandled exception\. |Exception in thread \"[^\"\n]{0,120}\" |(?:PHP )?Fatal error: {1,4}Uncaught |---> |\*\* \()?"
    r"(?P<error>(?:[A-Za-z_$][\w$]{0,120}(?:\.|::|\\)){0,12}(?:[A-Z][\w$]{0,120})?(?:Error|Exception|Failure|Fault|Interrupt|Exit|Warning|Timeout|Panic))\)?"
    r"(?: \((?:0x)?[\dA-Fa-f]{1,12}\)| \[?\(?[A-Z][A-Z_\d]{2,40}\)?\]?)?(?:(?::(?!:)|(?<=\))) ?(?P<text>[^\n]{0,1000}))?$"
)
_GO_PANIC = re.compile(r"^(?:panic|fatal error): (?P<text>[^\n]{1,1000})$")
_RUST_PANIC = re.compile(r"^thread '[^'\n]{0,120}' (?:\(\d{1,10}\) )?panicked at (?:'(?P<text>[^\n]{1,500})', )?")  # fmt: skip
_ENOENT = re.compile(r"(?P<error>Errno::[A-Z]\w{1,30})(?:: (?P<text>[^\n]{0,500}))?")
_SIGNAL = re.compile(r"terminated with signal (?P<error>SIG\w{2,8}), (?P<text>[^\n]{1,100})|AddressSanitizer: (?P<asan>[\w-]{1,60})(?P<rest>[^\n]{0,80})|^(?P<fault>Segmentation fault|Bus error|Aborted|Illegal instruction)\b")  # fmt: skip
_DART = re.compile(r"Unhandled Exception: (?P<text>[^\n]{1,500})")
_PHP_AT = re.compile(r" in (?P<file>[^\s:]{1,300}\.\w{2,6}):(?P<line>\d{1,7})$")
_RUBY_LAST = re.compile(r": (?P<text>[^\n]{1,500}?) \((?P<error>[A-Z][\w:]{1,120})\)\s*$")

# Libraries, by where a file lies and by the name of a class.
_LIBRARY_FILE = re.compile(
    r"site-packages|dist-packages|node_modules|/usr/lib(?:64)?/|/usr/local/lib/|/lib/python\d|<frozen|^<|^node:|/go/pkg/mod/|/usr/local/go/|/golang/|/go/src/(?:runtime|net|internal|sync|syscall)/|/vendor/"
    r"|/gems/|/rubygems/|/lib/ruby/|/rustc/|\.cargo/registry|/library/(?:std|core|alloc)/|/\.pub-cache/|^dart:|^package:flutter/|/deps/|/usr/include/|/sysdeps/|/nptl/|/csu/|libc-start|^webpack/|/perl5?/|[/\\]_work[/\\]|^/_/src/|\.\./sysdeps",
    re.IGNORECASE,
)
_LIBRARY_CLASS = re.compile(
    r"^(?:javax?|jdk|sun|com\.sun|jakarta|kotlinx?|scala|akka|groovy|clojure|android|androidx|dalvik|org\.(?:springframework|apache|hibernate|eclipse|jboss|junit|slf4j|postgresql|mybatis|quartz|codehaus|glassfish|thymeleaf|redisson|elasticsearch|mongodb|aspectj)|io\.(?:netty|undertow|vertx|grpc|micronaut|quarkus|lettuce|micrometer|reactivex|ktor|sentry|opentelemetry)|reactor"
    r"|com\.(?:google|fasterxml|zaxxer|mysql|mongodb|netflix|amazonaws|microsoft|oracle|alibaba\.druid|rabbitmq|squareup|intellij|esotericsoftware|codahale)|ch\.qos|redis\.clients|okhttp3|retrofit2|feign|net\.(?:bytebuddy|sf)|System|Microsoft|Npgsql|MySql|Newtonsoft|Polly|Serilog|StackExchange|MediatR|AutoMapper|Dapper|Grpc|NHibernate|Hangfire)(?:[.$]|$)"
)
_ELIXIR = re.compile(
    r"^(?:Phoenix|Plug|Ecto|Enum|Kernel|Map|GenServer|Supervisor|Task|Bandit|Cowboy|Jason|:\w+)\b"
)
_PLATFORM = dict.fromkeys(("java", "javax", "jdk", "sun", "com.sun"), "Java") | dict.fromkeys(("System", "Microsoft"), ".NET") | {"kotlin": "Kotlin", "scala": "Scala"}  # fmt: skip
_THROWERS = re.compile(r"\bruntime\.(?:gopanic|panic\w*|sigpanic|goexit|main)\b|\b(?:std|core|alloc)::|rust_begin_unwind|__rust_\w+|\b__(?:libc_start\w*|assert_fail\w*|GI_\w+)|^(?:raise|abort|_start|testing\.tRunner)\b")  # fmt: skip


@dataclass(slots=True)
class Frame:
    file: str
    line: int | None = None
    func: str = ""
    own: bool = True  # the person's code, not that of a library
    code: str = ""  # the line itself, if the trace or this computer has it
    library: str = ""

    @property
    def name(self) -> str:
        return re.split(r"[/\\]", self.file)[-1]

    @property
    def where(self) -> str:
        return self.file + (f":{self.line}" if self.line is not None else "")


@dataclass(slots=True)
class Stack:
    language: str
    error: str = ""  # of the innermost cause: "ConnectException"
    message: str = ""
    frames: list[Frame] = field(default_factory=list)  # of that cause, the newest first
    outer: list[tuple[str, str]] = field(default_factory=list)  # what it led to, the last one first

    @property
    def place(self) -> Frame | None:
        """The line of the person's code that is responsible, else the newest one there is."""
        return next((f for f in self.frames if f.own and f.line is not None), None) or next(iter(self.frames), None)  # fmt: skip

    @property
    def callers(self) -> list[Frame]:
        own = [f for f in self.frames if f.own and f.line is not None]
        return own[1:]

    @property
    def raised_in(self) -> str:
        """The library that noticed it, if it was not the person's own code."""
        first = self.frames[0] if self.frames else None
        return "" if first is None or first.own else first.library

    def as_dict(self) -> dict[str, Any]:
        place = self.place
        return {
            "language": self.language, "error": self.error, "message": self.message,
            "file": place.file if place else "", "line": place.line if place else None,
            "function": place.func if place else "", "code": place.code if place else "",
            "own_code": bool(place and place.own), "raised_in": self.raised_in,
            "led_to": [f"{e}: {m}" if m else e for e, m in self.outer],
            "frames": [{"file": f.file, "line": f.line, "function": f.func, "own": f.own} for f in self.frames[:30]],
        }  # fmt: skip


def library_of(file: str, func: str) -> str:
    """ "flask", "org.springframework", "express"."""
    path = file.replace("\\", "/")
    if m := re.search(r"(?:site-packages|dist-packages|node_modules|vendor|gems|deps)/(@[\w.-]+/[\w.-]+|[\w.-]+)", path):  # fmt: skip
        return re.sub(r"-\d[\w.]*$", "", m[1])
    if m := re.search(r"/pkg/mod/([\w.-]+/[\w.-]+/[\w.-]+)", path):
        return m[1].split("@")[0]
    if m := _LIBRARY_CLASS.match(func):
        name = m[0].rstrip(".$")
        return _PLATFORM.get(name, name)
    if path.startswith("node:"):
        return "Node.js"
    return ""


def _own(language: str, file: str, func: str) -> bool:
    if _LIBRARY_FILE.search(file.replace("\\", "/")):
        return False
    if language in ("java", "csharp"):
        return not _LIBRARY_CLASS.match(func) and file not in ("Native Method", "Unknown Source")
    if language == "elixir" and _ELIXIR.match(func):
        return False
    if language in ("go", "rust", "cpp"):
        return not _THROWERS.search(func)
    return not (language == "php" and file == "{main}")


def _short(func: str, language: str) -> str:
    func = func.strip()
    if language in ("java", "csharp"):
        bare = func.partition("(")[0]
        parts = re.split(r"[.]", bare)
        return ".".join(parts[-2:]) if len(parts) > 1 else bare
    if language == "go":
        return re.sub(r"^.*/", "", func.partition("(0x")[0]).removesuffix("(...)")
    return re.sub(r"^(?:block (?:\(\d+ levels\) )?in )", "", func)


@dataclass(slots=True)
class _Part:
    error: str = ""
    message: str = ""
    frames: list[Frame] = field(default_factory=list)


def _error_of(line: str) -> tuple[str, str] | None:
    if m := _SIGNAL.search(line):
        return (m["error"] or m["asan"] or m["fault"]), (m["text"] or m["rest"] or "").strip()
    for rule, name in ((_ERROR, ""), (_GO_PANIC, "panic"), (_RUST_PANIC, "panic"), (_ENOENT, ""), (_RUBY_LAST, ""), (_DART, "Exception")):  # fmt: skip
        m = rule.search(line)
        if m is not None:
            groups = m.groupdict()
            error = groups.get("error") or name
            return re.split(r"[.\\]", error)[-1] if "::" not in error else error, (groups.get("text") or "").strip()  # fmt: skip
    return None


def _frame(line: str) -> tuple[str, Frame] | None:
    if len(line) > 1_500:
        return None
    for language, rule in _FRAMES:
        m = rule.match(line)
        if m is not None:
            func = (m["func"] or "").strip()
            number = m["line"]
            file = m["file"].strip()
            own = _own(language, file, func)
            library = "" if own else library_of(file, func)
            return language, Frame(file, int(number) if number else None, _short(func, language), own, "", library)  # fmt: skip
    return None


def _useful(line: str) -> bool:
    """A quick look: can this line be a frame at all?"""
    return any(c.isdigit() for c in line) or "Native Method" in line or "Unknown Source" in line


@lru_cache(maxsize=2_048)
def parse(text: str) -> Stack | None:
    """The trace in this text, None if there is none."""
    if "\n" not in text and not _maybe_here(text):
        return None
    parts, language, called, at = [_Part()], "", "", 0
    lines = text[:MOST_CHARS].splitlines()[:MOST_LINES]
    newest_last = False
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        found = _frame(line) if _useful(line) else None
        here = parts[at]
        if "End of inner exception" in line:  # C#: what follows are the frames of the outer one
            at = max(0, at - 1)
            continue
        if found is not None:
            language, frame = language or found[0], found[1]
            if found[0] in ("go", "rust") and called:
                frame.func, frame.own = _short(called, found[0]), frame.own and _own(found[0], frame.file, called)  # fmt: skip
            called = ""
            if found[0] == "python":
                newest_last = True
                after = lines[i + 1] if i + 1 < len(lines) else ""
                if after[:4] == "    " and not after.lstrip().startswith('File "'):
                    frame.code = after.strip()
            if found[0] == "ruby" and (said := _RUBY_LAST.search(line)):
                here.error, here.message = said["error"], said["text"]
            here.frames.append(frame)
            continue
        if m := _GO_CALL.match(line) or _RUST_CALL.match(line):
            called = m["func"]
            continue
        said_ = _error_of(line)
        if said_ is None:
            if here.error == "panic" and not here.message and not here.frames:
                here.message = line.strip()[:500]  # Rust says it in the next line
            continue
        # Python writes the error after its frames, all others before them. "During handling of
        # the above exception" and "Caused by" begin another part.
        if (m := _PHP_AT.search(said_[1])) is not None:
            here.frames.append(Frame(m["file"], int(m["line"]), "", _own("php", m["file"], "")))
            here.error, here.message, language = said_[0], said_[1][: m.start()], "php"
            continue
        if newest_last and here.frames and not here.error:
            here.error, here.message = said_
            parts.append(_Part())
            at = len(parts) - 1
        elif here.frames or here.error:
            if (
                here.error
                and not here.frames
                and not line.lstrip().startswith(("Caused by", "--->"))
            ):
                here.error, here.message = said_  # "ERROR Payment failed: X" and then "X: ..."
            else:
                parts.append(_Part(*said_))
                at = len(parts) - 1
        else:
            here.error, here.message = said_
    parts = [p for p in parts if p.frames or p.error]
    if not any(p.frames for p in parts):
        return _here(text, parts)
    if newest_last:
        for p in parts:
            p.frames.reverse()
        order = parts  # the first one happened first
    else:
        order = parts[::-1]  # the last "Caused by" happened first
    with_frames = [p for p in order if p.frames]
    root = next((p for p in with_frames if any(f.own for f in p.frames)), with_frames[0])
    first = order[0]
    error, message = (first.error, first.message) if first.error else (root.error, root.message)
    outer = [(p.error, p.message) for p in reversed(order) if p.error and (p.error, p.message) != (error, message)]  # fmt: skip
    return Stack(language, error, message, root.frames, outer)


def _maybe_here(text: str) -> bool:
    return len(text) < 4_000 and bool(re.search(r"\.\w{1,6}[:(]\d| line \d", text))


def _here(text: str, parts: list[_Part]) -> Stack | None:
    """An error in one line that names its place itself."""
    for line in text.splitlines()[:20]:
        for language, rule in _HERE if len(line) < 3_000 else ():
            if m := rule.search(line):
                func = (m.groupdict().get("func") or "").strip()
                frame = Frame(m["file"], int(m["line"]), _short(func, language), _own(language, m["file"], func))  # fmt: skip
                part = parts[0] if parts else _Part()
                if language == "cpp":
                    part = _Part(
                        "Assertion failed",
                        line[m.end() :].rstrip(". ").removesuffix("failed").strip("`' "),
                    )
                elif language in ("perl", "lua", "swift") and not part.message:
                    part.message = (line[: m.start()] or line[m.end() :]).strip(": ")
                return Stack(language, part.error, part.message, [frame])
    return None


# -- the code itself ------------------------------------------------------------- #

_NOT_THERE = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".tox", "vendor"}  # fmt: skip
MOST_FILES = 20_000


@lru_cache(maxsize=4)
def _files_under(folder: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    n = 0
    for root, folders, files in os.walk(folder):
        folders[:] = [f for f in folders if f not in _NOT_THERE and not f.startswith(".")]
        for name in files:
            out.setdefault(name, []).append(os.path.join(root, name))
            n += 1
        if n > MOST_FILES:
            break
    return out


def _on_disk(frame: Frame, folder: str) -> Path | None:
    path = frame.file.replace("\\", "/")
    # Only from the folder of the project: a log can name any file, also one that is a secret.
    if os.path.isabs(frame.file) and os.path.isfile(frame.file):
        real = Path(frame.file).resolve()
        if real.is_relative_to(Path(folder).resolve()):
            return real
    alike = _files_under(folder).get(path.split("/")[-1], [])
    if not alike:
        return None
    parts = path.split("/")

    def common(found: str) -> int:
        there = found.replace("\\", "/").split("/")
        n = 0
        while n < min(len(parts), len(there)) and parts[-1 - n] == there[-1 - n]:
            n += 1
        return n

    best = sorted(alike, key=common, reverse=True)
    if len(best) > 1 and common(best[0]) == common(best[1]):
        return None  # two files with this name: better none than the wrong one
    return Path(best[0])


def lines_around(frame: Frame, folder: str = ".", around: int = 0) -> Iterator[tuple[int, str]]:
    """The line of the frame, and some around it, if the code is on this computer."""
    if frame.line is None:
        return
    path = _on_disk(frame, os.path.abspath(folder))
    try:
        if path is None or path.stat().st_size > 5_000_000:
            return
        code = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    if frame.line > len(code):
        return
    for n in range(max(1, frame.line - around), min(len(code), frame.line + around) + 1):
        yield n, code[n - 1]
