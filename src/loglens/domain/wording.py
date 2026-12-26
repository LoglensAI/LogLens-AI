"""The detector's reasons in words that anybody understands, the important ones first."""

from __future__ import annotations

import re
from collections.abc import Iterable

# (pattern, what to say, rank): lower ranks are more telling. "" leaves the reason out: the
# level, the number of lines and "it looks like a failure" are on the screen already.
_SAY: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(p, re.IGNORECASE), say, rank)
    for p, say, rank in (
        (r"^anomalous session (\S+): only ([\d.]+%) of sessions have the step .*$", r"only in \2 of the requests, such as \1", 3),
        (r"^anomalous session (\S+): (.*)$", r"\1: \2", 0),
        (r"^rate burst: this message fired (\d+)\S* in one minute vs usually ~?([\d.]+).*$", r"\1 in one minute, usually \2", 0),
        (r"^rate burst \(.*$", "comes in bursts", 2),
        (r"^parameter anomaly: value (\S+) vs typical (\S+) .*$", r"the value \1 is unusual here, normal is about \2", 0),
        (r"^([\d,]+) times more often than usual.*$", r"\g<0>", 0),
        (r"^new kind of (error|failure)$", r"new: this \1 did not come before", 1),
        (r"^back after (\d+) h without it$", r"back after \1 hours without it", 1),
        (r"^it came together with .*$", r"\g<0>", 1),
        (r"^it goes on$", "still going on", 1),
        (r"^([\d,]+) lines of it since the last alert$", r"\1 more since the last alert", 2),
        (r"^([\d,]+) more times since the last alert$", r"\1 more since the last alert", 2),
        (r"^(slower|stopped|attack): (.*)$", r"\2", 0),
        (r"^template seen only (\d+)x$", "", 9),
        (r"^safety floor.*$|always flagged$", "", 9),
        (r"^rare pattern .*$", "", 9),
        (r"^globally rare .*$", "", 9),
        (r"^never seen in baseline$|^never in baseline.*$", "", 9),
        (r"^seen in a burst with.*$", r"\g<0>", 4),
        (r"^incident: co-occurs with 1 other .*$", "at the same time as another problem", 2),
        (r"^incident: co-occurs with ([2-5]) other .*$", r"at the same time as \1 other problems", 2),
        (r"^incident: co-occurs with .*$", "", 9),  # with everything: that says nothing
        (r"^flood: pattern is (\d+%) of.*$", r"\1 of all lines here", 1),
        (r"^routine by own history.*$|^chronic pattern.*$", "comes all the time in this log", 3),
        (r"^catastrophic keyword$", "the whole program or machine is affected", 2),
        (r"^of a kind that the model never saw$", "your model does not know this kind of line yet", 0),
        (r"^trained model: (.*)$", r"your model is \1 sure", 0),
        (r"^(?:severity|level) \w+$|^\w+ severity\b.*$", "", 9),
        (r"^recurring \w+ pattern.*$|^unclustered.*$|^semantic outlier.*$|^semantically rare.*$", "", 9),
        (r"^.*\(R=[\d.]+.*$|^failure keyword.*$|^routineness.*$|^no signals$|^.*confidence.*", "", 9),
    )
]  # fmt: skip


def plain(reasons: Iterable[str], limit: int = 2) -> list[str]:
    """At most ``limit`` reasons worth reading; none when there is nothing to add."""
    out: list[tuple[int, str]] = []
    for reason in reasons:
        reason = reason.strip()
        for pattern, say, rank in _SAY:
            if pattern.search(reason):
                if say:
                    said = pattern.sub(say, reason)
                    said = said.replace("only 1 times", "only once")
                    if said not in (x for _r, x in out):
                        out.append((rank, said))
                break
        else:
            if reason:
                out.append((5, reason))
    out.sort(key=lambda x: x[0])
    return [t for _rank, t in out][:limit]
