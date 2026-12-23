"""Compare the output of one run of a command with its earlier runs.

Two questions are answered here: which lines are new, and is this the same
failure as that one? Both work on a normalised form of each line in which the
parts that differ between any two runs (paths, numbers, addresses, colours) are
masked, while names stay: ``No module named 'foo'`` and ``No module named
'bar'`` are different problems.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Iterable, Sequence

_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_PATH = re.compile(r"(?:[A-Za-z]:)?(?:[\\/][\w.@+~-]+)+[\\/]([\w.@+~-]+)")
_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b|\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b")
# Not inside a word: TS2322, E0308, test2 and py3 are names.
_NUMBER = re.compile(r"(?<![A-Za-z\d])\d+(?:[.:,]\d+)*")

_NAMED_ERROR = re.compile(r"\b[A-Z]\w*(?:Error|Exception|Interrupt)\b(?=:|$|\()")
_FAILURE = re.compile(
    r"\b\w*(?:Error|Exception)\b\s*[:(]|\berror(?:\[\w+\]|\s+[A-Z]+\d+)?\s*:|\bERR!|\bfatal\b:|"
    r"\bpanic(?:ked)?\b|\bcannot find\b|\bnot found\b|\bundefined\b|\bno such file\b|"
    r"\bpermission denied\b|\bunresolved\b|^\s*(?:-+ )?FAIL(?:ED)?\b|^\s*●|\bassertion\b.*\bfail",
    re.IGNORECASE,
)
# Said by almost any failing run, so they do not identify one.
_SAYS_NOTHING = frozenset(
    "fail failed passed ok error errors warning warnings skipped test tests suite suites total in s ms".split()
)
_GENERIC = re.compile(
    r"^\W*(?:error: )?(?:command|recipe|process|script|build|test run)\b.*\b(?:failed|exited|code)\b|"
    r"^npm err! (?:code|errno|a complete log)|^\W*interrupted: <n> error|^exit status|"
    r"^\W*error: could not compile|^\W*traceback"
)


def _generic(line: str) -> bool:
    words = re.findall(r"\w+", line.replace("<n>", " "))
    return all(w in _SAYS_NOTHING for w in words) or _GENERIC.search(line) is not None


def strip_ansi(line: str) -> str:
    return _ANSI.sub("", line)


def normalise(line: str) -> str:
    """The same message gives the same text, whatever its paths and numbers."""
    s = strip_ansi(line).rsplit("\r", 1)[-1].strip()
    s = re.sub(r"^E\s{2,}", "", s)  # pytest's error marker
    s = _PATH.sub(r"\1", s)
    s = _HEX.sub("<hex>", s)
    s = _NUMBER.sub("<n>", s)
    return re.sub(r"\s+", " ", s).lower()


def line_key(line: str) -> str:
    """Short hash of the normalised line, so stored runs hold no output text."""
    return hashlib.blake2b(normalise(line).encode("utf-8", "replace"), digest_size=6).hexdigest()


def new_lines(lines: Iterable[str], known: Collection[str]) -> list[str]:
    """Lines whose key is not in ``known``, first occurrence only, in order."""
    out, seen = [], set()
    for line in lines:
        if not strip_ansi(line).strip():
            continue
        key = line_key(line)
        if key not in known and key not in seen:
            seen.add(key)
            out.append(line)
    return out


def without_warnings(lines: Iterable[str]) -> list[str]:
    """Drop pytest's warnings section: its tracebacks are not why the run failed."""
    out, inside = [], False
    for line in lines:
        title = re.match(r"^=+ (.+?) =+$", strip_ansi(line).strip())
        if title:
            inside = title[1].startswith("warnings summary")
        if not inside:
            out.append(line)
    return out


_TEST = re.compile(r"^(?:FAILED|ERROR) (\S+\.py(?:::.*?)?)(?: - (.*))?$")


def failed_tests(lines: Iterable[str]) -> list[str]:
    """Ids of the tests that pytest lists as failed."""
    found = (_TEST.match(strip_ansi(x).strip()) for x in lines)
    return list(dict.fromkeys(m[1] for m in found if m))


def failure_lines(lines: Iterable[str], known: Collection[str] = ()) -> list[str]:
    """The lines that say what went wrong, without generic ones."""
    out, seen = [], set()
    in_block = False
    for line in without_warnings(lines):
        text = strip_ansi(line).rsplit("\r", 1)[-1]
        # pytest marks what went wrong with "E"; the first line of each block says it.
        marked = bool(re.match(r"^E\s{3,}\S", text))
        starts_block, in_block = marked and not in_block, marked
        if not (starts_block or _FAILURE.search(text) or _NAMED_ERROR.search(text)):
            continue
        norm = normalise(line)
        if _generic(norm) or len(re.findall(r"[a-z]", norm)) < 4 or norm in seen:
            continue
        # Source lines quoted by a traceback, such as "raise ValueError(...)".
        if not marked and re.match(
            r"^(?:<n>|\W)*(?:raise|except|assert|throw|catch|return|if)\b", norm
        ):
            continue
        if known and line_key(line) in known:
            continue
        seen.add(norm)
        out.append(text.strip())
    return out


def signature(lines: Sequence[str], known: Collection[str] = ()) -> list[str]:
    """What identifies a failure: its normalised messages, at most 40."""
    found = [normalise(x)[:300] for x in failure_lines(lines, known)]
    if not found:  # an unfamiliar tool: use the last new lines
        found = [normalise(x)[:300] for x in new_lines(lines, known)[-5:]]
    return list(dict.fromkeys(found))[-40:]


# "test_x failed" without a reason: the same test can fail for another reason.
_NO_REASON = re.compile(r"^(?:-+ )?fail(?:ed)?\b(?!.* - \S)|^●|\bassertionerror$")


def same_failure(a: Collection[str], b: Collection[str]) -> bool:
    """True when two signatures share a message that says what went wrong.

    Only when neither says more than which test failed is the test name enough.
    """
    if not a and not b:
        return True
    reasons_a = {x for x in a if not _NO_REASON.search(x)}
    reasons_b = {x for x in b if not _NO_REASON.search(x)}
    if reasons_a and reasons_b:
        return bool(reasons_a & reasons_b)
    return bool(set(a) & set(b))


def headline(lines: Sequence[str], known: Collection[str] = ()) -> str:
    """The single most telling line of a failure."""
    found = failure_lines(lines, known) or failure_lines(lines)
    # "KeyError: 'db'" says more than "test_db.py:5: AssertionError".
    told = [x for x in found if re.search(r"(?:Error|Exception)\b\S*:\s*\S", x)]
    named = [re.sub(r"^E\s{2,}", "", x) for x in told if not _TEST.match(x)]
    tests = [m for x in found if (m := _TEST.match(x))]
    if tests:
        reason = tests[0][2] or (named[0] if len(tests) == 1 and named else "")
        more = f" (and {len(tests) - 1} more)" if len(tests) > 1 else ""
        return (f"{tests[0][1]}{more}" + (f": {reason}" if reason else ""))[:240]
    pick = (named or told or found or [strip_ansi(x) for x in lines if x.strip()] or [""])[-1]
    return re.sub(r"^E\s{2,}", "", pick).strip()[:240]
