"""Regular expressions that people type or other programs send: only ones that end in time.

A pattern such as ``(a+)+b`` needs years for a line of forty letters. It is refused before it
is used, because one search must not stop a server.
"""

from __future__ import annotations

import re
import sys
import warnings
from typing import Any

if sys.version_info >= (3, 11):
    from re import _parser as _sre  # type: ignore[attr-defined]
else:
    import sre_parse as _sre

LONGEST = 1_000


def _starts(items: Any) -> set[object] | None:
    """What the first letter can be; None if that is hard to say."""
    for op, value in items:
        name = str(op)
        if name == "LITERAL":
            return {value}
        if name == "SUBPATTERN":
            return _starts(value[-1])
        if name != "AT":
            return None
    return None


def _walk(items: Any, inside: bool) -> bool:
    """True when a repeated part repeats again inside, or can be read in several ways."""
    for op, value in items:
        name = str(op)
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            _least, most, body = value
            many = most > 20
            if (many and inside) or _walk(body, inside or many):
                return True
        elif name == "SUBPATTERN":
            if _walk(value[-1], inside):
                return True
        elif name == "BRANCH":
            if inside:
                firsts = [_starts(b) for b in value[1]]
                if any(f is None for f in firsts) or len(set().union(*firsts)) < len(firsts):  # type: ignore[arg-type]
                    return True
            if any(_walk(b, inside) for b in value[1]):
                return True
        elif name in ("ASSERT", "ASSERT_NOT"):
            if _walk(value[1], inside):
                return True
        elif name == "ATOMIC_GROUP" and _walk(value, inside):
            return True
    return False


def compile_text(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """The same for text."""
    compile_safe(pattern, flags)
    return re.compile(pattern, flags)


def compile_safe(pattern: str, flags: int = 0) -> re.Pattern[bytes]:
    """For lines as bytes. Raises ValueError with a reason that can be shown."""
    if len(pattern) > LONGEST:
        raise ValueError(f"a regular expression can have {LONGEST:,} characters at most")
    try:
        with warnings.catch_warnings():  # about signs that may mean something else one day
            warnings.simplefilter("ignore")
            parsed = _sre.parse(pattern.encode())  # type: ignore[arg-type]
            compiled = re.compile(pattern.encode(), flags)
        if _walk(parsed, False):
            raise ValueError(f"/{pattern}/ repeats something that repeats itself, which can take forever")  # fmt: skip
        return compiled
    except (re.error, RecursionError, OverflowError) as exc:
        raise ValueError(f"/{pattern}/ is not a regular expression: {exc}") from None
