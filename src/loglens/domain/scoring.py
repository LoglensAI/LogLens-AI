from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from loglens.domain.severity import HARD_FLAG_SEVERITY, SEVERITY_BASE, get_severity

CHRONIC_DAMP = 0.45
GLOBAL_RARE_BONUS = 0.18
OUTLIER_Z_EXEMPT = 4.0
OUTLIER_DIST_FLOOR = 0.08

SOFTCAP_START = 0.80
SOFTCAP_TAU = 0.60

HISTORY_HEAD = 0.25
HISTORY_MIN_COUNT = 5
HISTORY_MIN_SPAN = 0.40
HISTORY_MAX_DAMP = 0.45

THRESHOLDS: dict[str, float] = {"low": 0.80, "normal": 0.70, "high": 0.60}
DEFAULT_THRESHOLD = 0.70


def threshold_for(sensitivity: str) -> float:
    return THRESHOLDS.get(sensitivity, DEFAULT_THRESHOLD)


def volume_confidence(n: int, k: float) -> float:
    if k <= 0:
        return 1.0
    return n / (n + k)


def soft_cap(raw: float) -> float:
    if raw <= SOFTCAP_START:
        return max(0.0, raw)
    return SOFTCAP_START + (1.0 - SOFTCAP_START) * (
        1.0 - math.exp(-(raw - SOFTCAP_START) / SOFTCAP_TAU)
    )


CATASTROPHE_PATTERNS = [
    r"kernel panic",
    r"\bpanic\b",
    r"segfault",
    r"sigsegv",
    r"data loss",
    r"catastroph",
    r"\bcorrupt\w*",
    r"split[- ]brain",
    r"power failure",
    r"cascading failure",
    r"unrecoverable",
    r"security breach",
    r"\bhalted\b",
    r"double fault",
    r"filesystem read-?only",
]
# Matched against lowercase text: much faster than IGNORECASE on every line.
_CATASTROPHE_RE = re.compile("|".join(CATASTROPHE_PATTERNS))

FAILURE_PATTERNS = [
    r"fail(?:ed|ures?|ing|s)?\b",
    r"error",
    r"exception",
    r"timed?[ _-]?out",
    r"exhaust(?:ed|ion)",
    r"declin(?:ed|e)\b",
    r"denied",
    r"refus(?:ed|al)",
    r"reject(?:ed|ion)",
    r"crash(?:ed|ing)?",
    r"abort(?:ed|ing)?",
    r"out[ _-]?of[ _-]?memory",
    r"\boom\b",
    r"unreachable",
    r"unavailable",
    r"dead[ -]?lock",
    r"\bcannot\b",
    r"\bcan't\b",
    r"\bcouldn't\b",
    r"could not",
    r"unable to",
    r"no space left",
    r"enospc",
    r"\bexpired\b",
    r"\bnot expected\b",
    r"\blost\b",
    r"too many",
    r"(?<!shutting )(?<!shut )(?<!slow )(?<!count )(?<!going )\bdown\b|\bshutting down (?:due|because)\b|\bnot properly shut down\b",
    r"not[ -]responding",
]
_FAILURE_RE = re.compile("|".join(FAILURE_PATTERNS))


# These do not go away by themselves. Seen ten thousand times, they are ten thousand times a problem
# and not "usual".
_NEEDS_A_HAND_RE = re.compile(
    r"\bread-?only file ?system\b|\bno space left\b|\b(?:disk|disc|filesystem|volume|partition|quota) (?:is |was )?(?:full|exceeded)\b"
    r"|\bout of (?:memory|disk|inodes|swap|descriptors|\w+ (?:space|memory|entries|descriptors|handles|buffers|inodes))\b"
    r"|\btoo many open files\b|\binput/output error\b|\bi/o error\b|\bmedium error\b|\buncorrectable\b"
    r"|\bcatastroph\w*|\bunrecoverable\b|\bdata loss\b|\bkernel panic\b|\baborted journal\b|\bjournal has aborted\b|\bdisk failure\b|\bbad sectors?\b"
)
_MAYBE_A_HAND = ("only", "space", "full", "exceeded", "out of", "too many", "error", "uncorr", "journal", "failure", "sector", "catas", "unrec", "loss", "panic")  # fmt: skip


def needs_a_hand(message: str) -> bool:
    text = message.lower()
    return any(w in text for w in _MAYBE_A_HAND) and bool(_NEEDS_A_HAND_RE.search(text)) and not is_settled(text) and not tells_of_none(text)  # fmt: skip


# Explicit loss of a service capability is actionable even on an INFO line.
# Keep the verbs and objects constrained; a planned job ending or stale cache refresh
# is not in itself an outage.
# A capability loss can be described without "error". Match a concrete
# operational claim, or two independent pieces of evidence, not a single
# word like "paused", "read-only", "stale" or "fallback".
_DEGRADED = re.compile(
    r"\b(?:stopped|ceased|no longer) (?:accept(?:ing|s)?|process(?:ing|es)?|serv(?:ing|es)?|handl(?:ing|es)?) "
    r"(?:new )?(?:writes?|requests?|transactions?|traffic|connections?)\b"
    r"|\b(?:writes?|transactions?|requests?|commits?) (?:are |were |remain )?(?:blocked|suspended|halted|disabled) "
    r"(?:indefinitely|until manually|by (?:storage|the database|the primary))\b",
    re.IGNORECASE,
)
_EVIDENCE = tuple(
    tuple(re.compile(term, re.IGNORECASE) for term in group)
    for group in (
        (
            r"\b(?:consumer|worker|processor|subscriber|reader|processing|consumption)\b",
            r"\b(?:paused|suspended|halted|stalled|not advancing|stopped consuming)\b",
            r"\b(?:queue|backlog|pending|unprocessed|buffered)\b",
            r"\b(?:ris(?:es|ing)|growing|increas(?:es|ing)|accumulat(?:es|ing)|mounting|piling up)\b",
        ),
        (
            r"\b(?:read[- ]only|write[- ]protected|writes? disabled|writes? disallowed)\b",
            r"\b(?:updates?|writes?|changes?|mutations?|commits?|transactions?)\b",
            r"\b(?:discard(?:ed|ing|s)|drop(?:ped|ping|s)|reject(?:ed|ing|s)|not (?:applied|persisted|committed)|lost)\b",
        ),
        (
            r"\b(?:replicat\w*|replicas?|followers?|mirror\w*|sync(?:hronization)?)\b",
            r"\b(?:frozen|stalled|stopped|halted|not advancing|no longer progressing|not catching up)\b",
            r"\b(?:stale|outdated|yesterday|old (?:data|values|versions)|behind the primary|not current)\b",
        ),
        (
            r"\b(?:fallback|secondary path|degraded routing|failover path)\b",
            r"\b(?:all|every|entire|100%)",
            r"\b(?:calls?|requests?|operations?|transactions?|traffic)\b",
            r"\b(?:indefinitely|permanently|without end|until manual intervention|no return to primary)\b",
        ),
    )
)
_EXPECTED = re.compile(
    r"\b(?:planned|scheduled|graceful) (?:shutdown|maintenance|drain)|"
    r"\b(?:never|not) (?:stopped|ceased|paused|stalled|frozen|discarded|blocked)|"
    r"\b(?:no|zero) (?:backlog|queue growth|discarded updates|dropped writes)\b",
    re.IGNORECASE,
)
_RECOVERED = re.compile(r"\b(?:resumed|restored|recovered|back to normal)\b", re.IGNORECASE)
_CONTRAST = re.compile(r"\b(?:but|however|yet)\b", re.IGNORECASE)


def operation_degraded(message: str) -> bool:
    text = message[:2000]
    # "recovered, but writes are still suspended" is not a recovery.
    # Contrast clauses may also negate an earlier claim ("... but recovered").
    clauses = _CONTRAST.split(text)
    for clause in reversed(clauses):
        if _EXPECTED.search(clause) or tells_of_none(clause):
            return False
        if _RECOVERED.search(clause) and is_settled(clause):
            return False
        if _DEGRADED.search(clause) or any(
            all(term.search(clause) for term in group) for group in _EVIDENCE
        ):
            return True
    return False


def has_catastrophe(message: str) -> bool:
    return bool(_CATASTROPHE_RE.search(message.lower()))


# One of these is in everything that _FAILURE_RE finds. Looking for them is much quicker, and long
# messages (a whole JSON document in a line) are common.
_MAYBE_A_FAILURE = (
    "fail", "out", "exhaust", "couldn't", "declin", "denied", "refus", "reject", "crash", "abort", "oom",
    "unreachable", "unavailable", "dead", "can", "could not", "unable to", "space", "enospc", "expired", "lost", "not expected",
    "too many", "down", "responding",
)  # fmt: skip


def has_failure(message: str) -> bool:
    text = message.lower()
    if "error" in text or "exception" in text:
        return True
    return any(w in text for w in _MAYBE_A_FAILURE) and bool(_FAILURE_RE.search(text))


_NONE_RE = re.compile(
    r"\b(?:0|no|zero|without|free of)\s+(?:\w+\s+)?(?:errors?|failures?|failed|failing|exceptions?|problems?)\b"
    r"|\b(?:errors?|failures?|failed|exceptions?)[\w.]{0,40}[\"']?\s?[:=]\s?[\"']?(?:0\b(?![.:]\d)|none\b|null\b|false\b)"
)


def tells_of_none(message: str) -> bool:
    """ "12 passed, 0 failed", "errors=0", "finished without errors": all is well."""
    text = message.lower()
    return bool(_NONE_RE.search(text)) and not _FAILURE_RE.search(_NONE_RE.sub(" ", text))


_SETTLED_RE = re.compile(
    r"\b(?:corrected|recovered|resolved|restored|repaired|reconnected|succeeded)\b"
    # "cache expired, refreshing": that is what a cache is for.
    r"|\b(?:cache|token|certificate|session|lease|entry|entries|snapshot)\b.{0,40}\b(?:expired|stale|outdated)\W{1,3}(?:refreshing|reloading|renewing|rebuilding|fetching)\b"
)
_NOT_SETTLED_RE = re.compile(r"\b(?:not|never|cannot|un\w*able|partially)\b|n't\b")


def is_settled(message: str) -> bool:
    """Says itself that it is over: "3 errors detected and corrected", "connection restored"."""
    text = message.lower()
    return bool(_SETTLED_RE.search(text)) and not _NOT_SETTLED_RE.search(text)


_AGAIN_RE = re.compile(r"\bre-?try(?:ing)?\b|\btry(?:ing)? again\b|\bwill (?:be )?retr\w+")
_GAVE_UP_RE = re.compile(
    r"\bg[ia]v(?:e|ing) up\b|\baborting\b|\b(?:retry|retries|attempts?|limit)\b.{0,20}\b(?:exhausted|exceeded)\b|\bmax(?:imum)?\b.{0,20}\b(?:retries|attempts)\b"
    r"|\b(?:out of|no more|after \d+) (?:retries|attempts)\b|\bretry (?:limit|failed)\b|\bdo(?:es)? not retry\b"
)


def tries_again(message: str) -> bool:
    """ "call failed, trying again": often the next try works, and nobody needs to know."""
    text = message.lower()
    return bool(_AGAIN_RE.search(text)) and not _GAVE_UP_RE.search(text)


_COUNTS_RE = re.compile(
    r"\bpreviously skipped \S{1,20} similar messages?\b|\blast message repeated \S{1,20} times?\b"
    r"|\bsuppressed \S{1,20} (?:similar )?(?:messages?|callbacks?|lines?)\b|\b\S{1,20} (?:messages?|callbacks?|lines?) suppressed\b"
    r"|\brepeated \S{1,20} times?\W*$"
)


def only_counts(message: str) -> bool:
    """Says how often another line came, and not what happened: "last message repeated 3 times"."""
    text = message.lower()
    return any(w in text for w in ("repeated", "suppressed", "skipped")) and bool(_COUNTS_RE.search(text))  # fmt: skip


@dataclass(frozen=True)
class Reason:
    code: str
    text: str
    weight: float = 0.0

    def __str__(self) -> str:
        return self.text


REASON_CODES = (
    "hard_flag",
    "severity",
    "routine_history",
    "unclustered",
    "rare",
    "semantic_outlier",
    "rare_template",
    "chronic",
    "global_rare",
    "burst",
    "flood",
    "recurring",
    "catastrophe",
    "failure",
    "novel",
    "surge",
    "needs_a_hand",
)


@dataclass
class Signals:
    level: str
    message: str = ""

    template_count: int = 1
    level_total: int = 1
    file_total: int = 1

    has_clusters: bool = False  # True when DBSCAN clustering was run (classic/deep)
    cluster_label: int = 0  # -1 == unclustered noise point
    cluster_size: float = 0.0
    rare_min: int = 3
    rare_pct: float = 0.01
    safe_rarity_damp: float = 1.0

    is_outlier: bool = False
    outlier_z: float = 0.0
    outlier_dist: float = 0.0

    burst: bool = False
    burst_factor: float = 3.0
    burst_window: float = 2.0

    is_flood: bool = False
    is_recurring: bool = False
    is_global_rare: bool = False
    group_span: float = 0.0

    is_novel: bool = False
    is_surge: bool = False

    chronic: bool = False
    history_routine: float = 0.0
    group_span_ok: bool = False

    confidence: float = 1.0
    needs_a_hand: bool = False

    @property
    def severity(self) -> int:
        return get_severity(self.level)


@dataclass
class ScoreResult:
    score: float
    reasons: list[Reason] = field(default_factory=list)

    @property
    def reason_texts(self) -> list[str]:
        return [r.text for r in self.reasons]

    @property
    def reason_codes(self) -> list[str]:
        return [r.code for r in self.reasons]


def score(sig: Signals) -> ScoreResult:
    sev = sig.severity
    level = sig.level.upper()
    reasons: list[Reason] = []

    base = SEVERITY_BASE.get(sev, 0.15)
    if sev <= HARD_FLAG_SEVERITY:
        total = base
        reasons.append(Reason("hard_flag", f"{level} level — always flagged", base))
    else:
        if sig.chronic:
            base *= CHRONIC_DAMP
        if (
            3 <= sev <= 4
            and sig.template_count >= HISTORY_MIN_COUNT
            and sig.group_span >= HISTORY_MIN_SPAN
        ):
            routine = min(
                1.0, max(0.0, (sig.history_routine - HISTORY_HEAD) / (1.0 - HISTORY_HEAD))
            )
            if routine > 0:
                base *= 1.0 - HISTORY_MAX_DAMP * routine
                reasons.append(
                    Reason(
                        "routine_history",
                        f"routine by own history ({sig.history_routine:.0%} of occurrences "
                        "in leading window)",
                        0.0,
                    )
                )
        total = base
        if base > 0:
            reasons.append(Reason("severity", f"severity {level}", base))

    dyn_threshold = max(sig.rare_min, int(sig.level_total * sig.rare_pct))
    rarity = 0.0
    if sig.has_clusters:
        if sig.cluster_label == -1:
            rarity = 0.75
            reasons.append(Reason("unclustered", "unclustered (semantic noise point)", 0.0))
        elif sig.cluster_size <= dyn_threshold:
            rarity = 0.45 + 0.30 * (1.0 - sig.cluster_size / (dyn_threshold + 1.0))
            reasons.append(
                Reason(
                    "rare",
                    f"rare pattern ({int(sig.cluster_size)} of {sig.level_total} {level} entries)",
                    0.0,
                )
            )
    elif sig.template_count <= dyn_threshold:
        rarity = 0.45 + 0.30 * (1.0 - sig.template_count / (dyn_threshold + 1.0))
        reasons.append(
            Reason(
                "rare",
                f"rare pattern ({sig.template_count} of {sig.level_total} {level} entries)",
                0.0,
            )
        )

    if sig.is_outlier:
        z = sig.outlier_z
        rarity = max(rarity, min(0.35 + 0.10 * max(0.0, z - 2.0), 0.75))
        reasons.append(
            Reason("semantic_outlier", f"semantic outlier within {level} level (z={z:.1f})", 0.0)
        )

    if sig.template_count <= max(2, int(0.005 * sig.level_total)):
        rarity = max(rarity, 0.40)
        if not any(r.code in ("rare", "unclustered") for r in reasons):
            reasons.append(
                Reason("rare_template", f"template seen only {sig.template_count}x", 0.0)
            )

    extreme_outlier = (
        sig.is_outlier
        and sig.outlier_z >= OUTLIER_Z_EXEMPT
        and sig.outlier_dist > OUTLIER_DIST_FLOOR
    )
    if sev >= 5 and not extreme_outlier:
        rarity *= sig.safe_rarity_damp
    # Unusual words alone don't make a problem of a harmless line that says it is over. Its
    # rate, its numbers and its session still can.
    if sev >= 5 and rarity and is_settled(sig.message):
        rarity = 0.0
    if sig.chronic:
        rarity *= CHRONIC_DAMP
        if not any(r.code == "chronic" for r in reasons):
            reasons.append(
                Reason(
                    "chronic",
                    f"chronic pattern ({sig.template_count}x) — damped as routine noise",
                    0.0,
                )
            )
    rarity *= sig.confidence
    if rarity > 0:
        for idx, r in enumerate(reasons):
            if r.code in ("rare", "unclustered", "semantic_outlier", "rare_template"):
                reasons[idx] = Reason(r.code, r.text, round(rarity, 4))
                break
    total += rarity

    if sig.is_global_rare and sev <= 4 and not sig.chronic:
        w = GLOBAL_RARE_BONUS * sig.confidence
        total += w
        reasons.append(
            Reason(
                "global_rare",
                f"globally rare ({sig.template_count / sig.file_total:.2%} of file)",
                round(w, 4),
            )
        )

    if sig.burst:
        total += 0.50
        reasons.append(
            Reason(
                "burst",
                f"rate burst (> {sig.burst_factor:g}x baseline in {sig.burst_window:g}s window)",
                0.50,
            )
        )

    if sig.is_flood:
        w = 0.35 + 0.25 * min(1.0, sig.template_count / sig.file_total)
        total += w
        reasons.append(
            Reason(
                "flood",
                f"flood: pattern is {sig.template_count / sig.file_total:.0%} of the whole file",
                round(w, 4),
            )
        )

    if sig.is_recurring and not sig.chronic:
        conc = (sig.template_count / (sig.template_count + 8.0)) * (1.0 - sig.group_span)
        w = 0.02 + 0.25 * conc
        total += w
        reasons.append(
            Reason(
                "recurring",
                f"recurring {level} pattern ({sig.template_count}x, concentration {conc:.2f})",
                round(w, 4),
            )
        )

    if sev <= 4 and not sig.chronic and has_catastrophe(sig.message):
        total += 0.20
        reasons.append(Reason("catastrophe", "catastrophic keyword", 0.20))
    if sev <= 4 and not sig.chronic and has_failure(sig.message):
        total += 0.22
        reasons.append(Reason("failure", "failure keyword in severe entry", 0.22))

    if sig.is_novel and sev <= 4:
        total += 0.35
        reasons.append(Reason("novel", "never seen in baseline", 0.35))
    elif sig.is_surge and sev <= 4:
        total += 0.30
        reasons.append(Reason("surge", "frequency surge vs baseline (>10x)", 0.30))

    if sig.needs_a_hand and sev <= 4 and total < 0.75:
        reasons.append(Reason("needs_a_hand", "does not go away by itself", round(0.75 - total, 4)))
        total = 0.75

    return ScoreResult(soft_cap(total), reasons)
