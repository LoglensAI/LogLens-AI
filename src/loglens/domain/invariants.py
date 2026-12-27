"""Bounded, value-aware incident evidence, independent of log severity.

An explicit producer contract compares values from the same operation/window.
Only exact comparisons or explicitly supplied tolerance are used. Natural
language evidence is deliberately narrower because a report can legitimately
lag an in-flight transaction. No inference about absent telemetry is made here.
"""

from __future__ import annotations

import re
from decimal import Decimal
from functools import lru_cache

_MAX_TEXT = 4096
# Bounded numeric grammar: no floats, exponents, NaN, units or thousands separators.
_NUMBER = r"-?[0-9]{1,18}(?:\.[0-9]{1,9})?"
_FIELD = re.compile(
    r'(?<![\w.])["\']?(invariant|expected|observed|actual|tolerance|pending|attempts|completed_delta)["\']?'
    r'\s{0,4}[:=]\s{0,4}["\']?([a-z_]{1,30}|' + _NUMBER + r')["\']?(?![\w.%/+:-]|,\d)',
    re.IGNORECASE,
)
_FIELD_NAME = re.compile(
    r'(?<![\w.])["\']?(invariant|expected|observed|actual|tolerance|pending|attempts|completed_delta)["\']?\s{0,4}[:=]',
    re.IGNORECASE,
)
_DECLARED = re.compile(r'(?<![\w.])["\']?invariant["\']?\s{0,4}[:=]', re.IGNORECASE)

# Natural-language comparisons require a terminal/reconciliation context and
# independent evidence of what is being compared. Do not treat arbitrary
# expected/actual values, capacity targets or asynchronous lag as violations.
_EXPECTED_VALUE = re.compile(
    r"\b(?:expected|authoritative|source|on disk|stored|committed|primary)\b"
    r"(?:[ _-]+(?:balance|amount|count|total|rows?|records?|entries|value|credits?|quantity|units?|items?|transactions?)){0,3}"
    r"(?:[ ]{1,3}(?:is|was|has|contains|shows|reported|reports|equals?))?[ :=]{1,5}("
    + _NUMBER
    + r")(?![\w.,%])",
    re.IGNORECASE,
)
_OBSERVED_VALUE = re.compile(
    r"\b(?:actual|observed|reported|report|destination|replica|target|persisted|exported)\b"
    r"(?:[ _-]+(?:balance|amount|count|total|rows?|records?|entries|value|credits?|quantity|units?|items?|transactions?)){0,3}"
    r"(?:[ ]{1,3}(?:is|was|has|contains|shows|reported|reports|equals?))?[ :=]{1,5}("
    + _NUMBER
    + r")(?![\w.,%])",
    re.IGNORECASE,
)
_TERMINAL = re.compile(
    r"\b(?:reconcil(?:e|ed|iation|ing)|end[- ]of[- ]day|settlement|integrity check|verification|"
    r"final (?:report|count|total|balance|snapshot)|audit|completed (?:export|migration|transfer)|"
    r"(?:export|migration|transfer) (?:complete|finished|closed))\b",
    re.IGNORECASE,
)
_OBJECT = re.compile(
    r"\b(?:balance|amount|count|total|rows?|records?|entries|credits?|quantity|units?|items?|"
    r"transactions?|payments?|ledger|inventory|files?|objects?|messages?|events?)\b",
    re.IGNORECASE,
)
_LOSS = re.compile(
    r"\b(?:disappeared|missing|lost|mismatch|unequal|does not (?:match|reconcile)|"
    r"do not (?:match|reconcile)|inconsistent|shortfall|unaccounted|different|discrepancy)\b",
    re.IGNORECASE,
)
_PROVISIONAL = re.compile(
    r"\b(?:in flight|in progress|not yet|temporar(?:y|ily)|still (?:syncing|loading|processing|copying)|"
    r"expected lag|within (?:the )?tolerance|within budget|pending (?:settlement|replication|sync)|"
    r"partial (?:report|snapshot)|different (?:windows|periods|currencies|units)|sampled)\b",
    re.IGNORECASE,
)
_WORK = re.compile(
    r"\b(?:items?|jobs?|tasks?|work|messages?|events?|batches?|records?|invoices?|requests?|transactions?|deliveries)\b",
    re.IGNORECASE,
)
_LOOP = re.compile(
    r"\b(?:re[- ]?queu\w*|return\w*|retri\w*|retry\w*|loop\w*|cycl\w*|reprocess\w*|redeliver\w*|back to (?:the )?(?:head|start))\b",
    re.IGNORECASE,
)
_PERSISTENT = re.compile(
    r"\b(?:repeatedly|continually|continuously|indefinitely|always|every (?:attempt|cycle|retry|time)|each (?:attempt|cycle|retry|time)|again and again|without end|never (?:advances?|completes?|finishes?))\b",
    re.IGNORECASE,
)
_NO_PROGRESS = re.compile(
    r"\b(?:no|zero) (?:[\w-]{1,24} ){0,3}(?:progress|completions?|completion|finished|completed|advancement|successful (?:tasks?|jobs?|deliveries|transactions?))\b"
    r"|\b(?:completed|completion|success|processed|finished|acknowledged|delivered|progress)(?:[ _-](?:count(?:er)?|delta|rate|total|items?|jobs?|tasks?))?"
    r"(?: (?:is|are|remains?|stays?|was|has been|still|always)){0,3}[ :=]{1,4}(?:0(?![.\d])|zero|unchanged|flat|not advancing)\b"
    r"|\b(?:no|none of the) (?:jobs?|tasks?|items?|messages?|requests?|transactions?) (?:ever )?(?:complete|finish|succeed|advance)\b",
    re.IGNORECASE,
)
_RECOVERY = re.compile(
    r"\b(?:successfully (?:reconciled|recovered|completed|processed)|"
    r"(?:counts?|balances?|totals?|values?) (?:now )?(?:match|equal)|"
    r"(?:queue|processing|delivery|progress) (?:has )?(?:resumed|recovered)|"
    r"no (?:data |records? |transactions? )?(?:loss|lost|mismatch)|"
    r"(?:test|simulation|dry run|fixture) (?:passed|verified|only)|"
    r"(?:not|never) (?:stuck|looping|requeued|lost|missing))\b",
    re.IGNORECASE,
)
_CONTRAST = re.compile(r"\b(?:but|however|yet|now)\b", re.IGNORECASE)


def candidate(text: str | bytes) -> bool:
    """Cheap necessary conditions; ordinary high-cardinality events stay cheap.

    Also accepts raw bytes at pre-parse form grouping boundaries. Message
    content, not the raw envelope, makes the actual decision.
    """
    if isinstance(text, bytes):
        low = text[: _MAX_TEXT * 2].lower()
        return (
            b"invariant" in low
            or (
                (
                    b"expected" in low
                    or b"source" in low
                    or b"on disk" in low
                    or b"stored" in low
                    or b"authoritative" in low
                    or b"committed" in low
                    or b"primary" in low
                )
                and (
                    b"actual" in low
                    or b"observed" in low
                    or b"report" in low
                    or b"destination" in low
                    or b"replica" in low
                    or b"target" in low
                    or b"persisted" in low
                    or b"exported" in low
                )
            )
            or (
                (
                    b"zero" in low
                    or b"0" in low
                    or b"no " in low
                    or b"none" in low
                    or b"unchanged" in low
                    or b"flat" in low
                    or b"not advancing" in low
                )
                and (
                    b"requeu" in low
                    or b"re-queu" in low
                    or b"return" in low
                    or b"retri" in low
                    or b"retry" in low
                    or b"loop" in low
                    or b"cycl" in low
                    or b"reprocess" in low
                    or b"redeliver" in low
                    or b"back to" in low
                )
            )
        )
    lowered = text[:_MAX_TEXT].lower()
    return (
        "invariant" in lowered
        or (
            (
                "expected" in lowered
                or "source" in lowered
                or "on disk" in lowered
                or "stored" in lowered
                or "authoritative" in lowered
                or "committed" in lowered
                or "primary" in lowered
            )
            and (
                "actual" in lowered
                or "observed" in lowered
                or "report" in lowered
                or "destination" in lowered
                or "replica" in lowered
                or "target" in lowered
                or "persisted" in lowered
                or "exported" in lowered
            )
        )
        or (
            (
                "zero" in lowered
                or "0" in lowered
                or "no " in lowered
                or "none" in lowered
                or "unchanged" in lowered
                or "flat" in lowered
                or "not advancing" in lowered
            )
            and (
                "requeu" in lowered
                or "re-queu" in lowered
                or "return" in lowered
                or "retri" in lowered
                or "retry" in lowered
                or "loop" in lowered
                or "cycl" in lowered
                or "reprocess" in lowered
                or "redeliver" in lowered
                or "back to" in lowered
            )
        )
    )


def _declared(text: str) -> str:
    names = [m[1].lower() for m in _FIELD_NAME.finditer(text)]
    fields: dict[str, str] = {}
    for match in _FIELD.finditer(text):
        key, value = match[1].lower(), match[2].lower()
        if key in fields:
            return ""  # duplicate fields are ambiguous, not authoritative
        fields[key] = value
    if len(names) != len(fields) or set(names) != fields.keys():
        return ""

    def number(key: str) -> Decimal | None:
        value = fields.get(key, "")
        return Decimal(value) if re.fullmatch(_NUMBER, value) else None

    kind = fields.get("invariant")
    if kind == "conservation":
        expected, observed = number("expected"), number("observed")
        if "observed" in fields and "actual" in fields:
            return ""
        if "observed" not in fields:
            observed = number("actual")
        tolerance = number("tolerance") if "tolerance" in fields else Decimal(0)
        if (
            expected is not None
            and observed is not None
            and tolerance is not None
            and tolerance >= 0
            and abs(expected - observed) > tolerance
        ):
            return "reconciliation invariant violated"
    elif kind == "progress":
        pending, attempts, completed = (
            number("pending"),
            number("attempts"),
            number("completed_delta"),
        )
        if pending is not None and attempts is not None and completed is not None:
            if (
                pending >= 1
                and attempts >= 3
                and pending == pending.to_integral_value()
                and attempts == attempts.to_integral_value()
                and completed == 0
            ):
                return "work progress invariant violated"
    return ""


@lru_cache(maxsize=8192)
def _evidence(text: str) -> str:
    # Explicit contract is an assertive, same-scope measurement. Producers
    # must only emit this event at reconciliation / progress observation time.
    if _DECLARED.search(text):
        return _declared(text)
    # A final recovery claim after a contradiction is not an active incident.
    if _RECOVERY.search(text) or _PROVISIONAL.search(text):
        tail = _CONTRAST.split(text)[-1]
        if tail == text or _RECOVERY.search(tail) or _PROVISIONAL.search(tail):
            return ""
        # For reconciliation "but" joins the expected and actual values; keep
        # both unless there is an earlier recovery or provisional claim.
        text = tail
    if _TERMINAL.search(text) and _OBJECT.search(text) and _LOSS.search(text):
        before, after = _EXPECTED_VALUE.search(text), _OBSERVED_VALUE.search(text)
        if before is not None and after is not None and Decimal(before[1]) != Decimal(after[1]):
            return "reconciliation invariant violated"
    if (
        _WORK.search(text)
        and _LOOP.search(text)
        and _PERSISTENT.search(text)
        and _NO_PROGRESS.search(text)
    ):
        return "work progress invariant violated"
    return ""


def invariant_issue(message: str) -> str:
    """Return independent evidence of a violated operational invariant, or empty."""
    text = message[:_MAX_TEXT]
    return _evidence(text) if candidate(text) else ""


def qualified_template(template: str, message: str) -> str:
    """Never let a violating observation share a bucket with a healthy one."""
    issue = invariant_issue(message)
    return f"{template} [invariant: {issue}]" if issue else template
