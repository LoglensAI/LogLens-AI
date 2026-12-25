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
    # key/secret/password/token assignments: foo_token = "abc123", api-key: xyz
    (
        re.compile(
            r"(?i)(?<![a-z0-9_.-])(?=[a-z0-9_.-]*?(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?key|auth|credential))([a-z0-9_.-]+)\s*[:=]\s*"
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
    # Long opaque hex/base64 blobs (>= 32 chars) — likely keys/hashes/secrets
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "<hex>"),
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "<b64>"),
]


def redact(text: str) -> str:
    """Return ``text`` with likely secrets and PII masked. Never raises."""
    if not text:
        return text
    out = text
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out
