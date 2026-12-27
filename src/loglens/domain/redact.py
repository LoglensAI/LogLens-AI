"""Redact secrets and obvious PII from text before it leaves the machine.

LogLens runs locally, but two features send log content off-box: the LLM
root-cause analysis and alert messages. Log lines routinely contain
credentials, tokens and personal data. This module masks the high-risk,
high-confidence patterns (keys, tokens, passwords, emails, card numbers)
before that content is transmitted.

It is deliberately conservative: it targets things that are clearly secrets,
and leaves operational data like IP addresses and hostnames intact so
root-cause analysis stays useful. Redaction is best-effort defense in depth,
not a guarantee — callers should still avoid sending sensitive logs off-box.
"""

from __future__ import annotations

import re
from collections.abc import Callable


def _card(m: re.Match) -> str:
    digits = [int(c) for c in m[0] if c.isdigit()]
    odd = sum(digits[-1::-2])
    even = sum(d * 2 - 9 * (d > 4) for d in digits[-2::-2])
    return "<card>" if (odd + even) % 10 == 0 and len(set(digits)) > 1 else m[0]


def _iban(m: re.Match) -> str:
    """The check digits of a bank account number are right for one in 97 other texts."""
    text = m[0].replace(" ", "")
    if not 15 <= len(text) <= 34:
        return m[0]
    number = "".join(str(int(c, 36)) for c in text[4:] + text[:4])
    return "<iban>" if int(number) % 97 == 1 else m[0]


_SECRET_NAME = (
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth(?!or)|credential"
    r"|cookie|session[_-]?(?:id|ref(?:erence)?)|\bsid\b|\bpin\b|\bcvv\b|\bcvc\b|\bssn\b|\biban\b"
)


# Explicit fields are parsed as assignments, not as single whitespace-delimited words.
# The match is bounded; the value scanner consumes the complete value, even if a log
# truncates a quote, or the secret is longer than the ordinary display limit.
_FIELD = re.compile(r"(?i)(?<![\w.-])(?P<quote>\\?[\"']|)(?P<key>[\w.-]{1,80})(?P=quote)(?![\w.-])")
_SECRET_FIELD = re.compile(
    r"(?i)(?:^|[_.-])(?:passwords?|passwd|passphrases?|pwd|secrets?|tokens?|api[_-]?keys?|"
    r"access[_-]?keys?|private[_-]?keys?|auth|authorization|credentials?|cookies?|"
    r"session[_-]?(?:id|ref(?:erence)?)|sid|pin|cvv|cvc|ssn|iban)$"
)
_STATUS = re.compile(
    r"(?i)(?:fail(?:ed|ure)?|succeeded|success|passed|denied|refused|rejected|required|"
    r"invalid|missing|expired|error|none|null|true|false|unknown|disabled|enabled)$"
)
_TOKEN_COUNT = re.compile(r"(?i)\d{1,12} (?:left|remaining|available)$")
_KEY = re.compile(r"[\w.-]{1,80}(?![\w.-])")
_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}


def _spaces(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t":
        i += 1
    return i


def _unquoted_end(text: str, at: int) -> int:
    """Scan each whitespace run once. Failed lookaheads must not backtrack into it."""
    i = at
    while i < len(text):
        c = text[i]
        if c in "\r\n;,|}]":
            return i
        if c in " \t":
            start = i
            i = _spaces(text, i)
            key = _KEY.match(text, i)
            if key:
                after = _spaces(text, key.end())
                if after < len(text) and text[after] in ":=":
                    return start
        else:
            i += 1
    return i


def _header_end(text: str, at: int) -> int:
    """An unquoted HTTP header can contain many comma/semicolon-separated
    credentials and obsolete folded continuations. Mask the entire value."""
    i = at
    while i < len(text):
        if text[i] in "\r\n":
            following = i + (2 if text.startswith("\r\n", i) else 1)
            if following >= len(text) or text[following] not in " \t":
                return i
            i = following
        else:
            i += 1
    return i


def is_secret_field(key: str) -> bool:
    """Whether a structured key explicitly names sensitive data."""
    return bool(_SECRET_FIELD.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)))


def _value_end(text: str, at: int, quote: str) -> tuple[int, bool]:
    i = at
    while i < len(text):
        if text.startswith(quote, i):
            return i, True
        if text[i] == "\\":
            i += 2
        else:
            i += 1
    return len(text), False


def _container_end(text: str, at: int) -> int:
    # Skip a complete secret-valued object or array; never disclose a suffix of
    # a truncated or malformed structured credential.
    stack = []
    i = at
    while i < len(text):
        c = text[i]
        if c in ('"', "'"):
            end, closed = _value_end(text, i + 1, c)
            if not closed:
                return len(text)
            i = end + 1
            continue
        if c in "{[":
            stack.append("}" if c == "{" else "]")
        elif c in "}]":
            if not stack or stack.pop() != c:
                return len(text)
            if not stack:
                return i + 1
        i += 1
    return len(text)


def _assignments(text: str) -> str:
    out: list[str] = []
    at = 0
    while m := _FIELD.search(text, at):
        separator = _spaces(text, m.end())
        if separator == len(text) or text[separator] not in ":=":
            out.append(text[at : m.end()])
            at = m.end()
            continue
        end_key = _spaces(text, separator + 1)
        out.append(text[at:end_key])
        at = end_key
        header = m["key"].lower() in _HEADERS
        if (not is_secret_field(m["key"]) and not header) or at == len(text):
            continue
        if header and not m["quote"]:
            at = _header_end(text, at)
            out.append("<redacted>")
            continue
        quote = text[at : at + 2] if text[at : at + 2] in (r"\"", r"\'") else text[at : at + 1]
        if quote in ('"', "'", r"\"", r"\'"):
            end, closed = _value_end(text, at + len(quote), quote)
            out.append(quote + "<redacted>" + (quote if closed else ""))
            at = end + (len(quote) if closed else 0)
            continue
        if text[at] in "{[":
            at = _container_end(text, at)
            out.append('"<redacted>"')
            continue
        end = _unquoted_end(text, at)
        value = text[at:end].rstrip()
        # Structured null/bool and an unquoted diagnostic status aren't credentials.
        # Explicit passwords are never exempt for English words.
        password = re.search(r"(?i)(?:password|passwd|passphrase|pwd)$", m["key"])
        if (
            not value
            or (value == "<redacted>" or (m["quote"] and value in ("null", "true", "false")))
            or (not password and _STATUS.fullmatch(value))
            or (not m["quote"] and m["key"].lower() == "tokens" and _TOKEN_COUNT.fullmatch(value))
        ):
            out.append(text[at:end])
        else:
            out.append("<redacted>" + text[at + len(value) : end])
        at = end
    out.append(text[at:])
    return "".join(out)


# Each pattern maps a match to a stable placeholder. Order matters: more
# specific patterns (assignments, auth headers) run before generic ones. A pattern looks once at each
# run of letters, so a hostile line of a megabyte takes no longer than any other megabyte.
_PATTERNS: list[tuple[re.Pattern, str | Callable[[re.Match], str]]] = [
    # -----BEGIN PRIVATE KEY----- ... (also when the log cut it off)
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S
        ),
        "<private-key>",
    ),
    # postgres://user:password@host
    (
        re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s:/@]{0,100}):[^\s/@]{1,200}@"),
        r"\1:<redacted>@",
    ),
    # {"client_secret": "abc"}, {'pwd': 'x'}: also inside of a text, where the quotes are escaped
    (
        re.compile(
            rf"(?i)(\\?[\"'])(?=[\w.-]{{0,60}}?(?:{_SECRET_NAME}))([\w.-]{{1,80}})\1\s{{0,3}}:\s{{0,3}}"
            r"(?:(\\?[\"'])(?:(?!\3)(?:\\.|.)){1,4000}(?:\3|$)|\d{3,})"
        ),
        r"\1\2\1:\1<redacted>\1",
    ),
    (
        re.compile(
            r"(?i)\b(sess(?:ion)?(?:[_-]?id)?|sid|jsessionid|phpsessid|connect\.sid|[cx]srf[\w-]{0,20})=(?=[^\s;,&]{0,100}\d)[\w%.+/:-]{16,400}"
        ),
        r"\1=<redacted>",
    ),
    (
        re.compile(
            r"(?i)\b(session[ _-]reference)[ \t]{1,8}(?!(?:validated|recovered|requested|generated|unavailable|required|invalid|missing|expired)\b)"
            r"[a-z0-9._~+/%=-]{8,}"
        ),
        r"\1 <redacted>",
    ),
    # password=abc, however short it is
    (
        re.compile(
            r"(?i)\b((?:[\w.-]{0,40}[_.-])?(?:password|passwd|passphrase|pwd))=(?!<redacted>)(['\"]?)[^\s'\";,&]{1,200}\2"
        ),
        r"\1=<redacted>",
    ),
    # key/secret/password/token assignments: foo_token = "abc123", api-key: xyz
    (
        re.compile(
            r"(?i)(?<![a-z0-9_.-])(?!(?:tokens)[ \t]{0,8}[:=][ \t]{0,8}\d{1,12} (?:left|remaining|available)\b)(?=[a-z0-9_.-]{0,80}?(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?key|auth(?!or)|credential))([a-z0-9_.-]{1,80})[ \t]{0,8}[:=][ \t]{0,8}"
            r"(?!['\"]?(?:fail(?:ed|ure)?|succe\w{2,5}|passed|denied|refused|rejected|required|invalid|missing|expired|error|none|null|true|false|unknown|disabled|enabled)\b)"
            r"(['\"]?)([^\s'\";,]{4,})\2"
        ),
        r"\1=<redacted>",
    ),
    # Authorization: Bearer <token>  /  Basic <token>
    (re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}"), r"\1 <redacted>"),
    # JWTs: three base64url segments separated by dots
    (
        re.compile(
            r"(?<![a-zA-Z0-9_-])(?=[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,})"
            r"([a-zA-Z0-9_-]*?)\beyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\b"
        ),
        r"\1<jwt>",
    ),
    # AWS access key IDs
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"), "<aws-key>"),
    # Slack / GitHub / generic prefixed tokens (xoxb-, ghp_, sk-, etc.)
    (
        re.compile(
            r"\b(?:xox[baprs]-|gh[pousr]_|github_pat_|glpat-|npm_|pypi-|hf_|sk-|[sr]k_live_|whsec_|AIza|ya29\.|SG\.)[A-Za-z0-9_-]{10,}"
        ),
        "<token>",
    ),
    # Emails
    (
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "<email>",
    ),
    # Card numbers: 13-16 digits whose check digit is right. Without that check, every
    # timestamp in milliseconds was hidden as a card.
    (re.compile(r"\b\d(?:[ -]?\d){12,15}\b"), _card),
    # Bank accounts and US social security numbers
    (re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), _iban),
    (re.compile(r"(?<![\w.-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])"), "<ssn>"),
    # Long opaque hex/base64 blobs (>= 32 chars) — likely keys/hashes/secrets
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "<hex>"),
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "<b64>"),
]


def redact(text: str) -> str:
    """Return ``text`` with likely secrets and PII masked. Never raises."""
    if not text:
        return text
    out = _assignments(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out
