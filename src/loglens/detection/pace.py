"""How often does something come? To know when it has stopped, also if it never came often.

A fixed rule ("no line for five minutes") is wrong twice: too late for a busy service, and always
wrong for a quiet one. Here the silence is compared with the silences that this service had
itself. What comes at a fixed interval, such as an hourly job, is missed as soon as it is late.
"""

from __future__ import annotations

from typing import Any

APART = 1.0  # seconds; lines of the same moment are one sign of life
ENOUGH = 60  # silences, before the next one can be judged
LEAST = 300.0  # seconds; a shorter silence is never told
TIMES = 9.0  # at least so many usual silences in one
REGULAR, STEPS = 0.08, 6  # share of the interval that it may be off, and how many must fit
LONG = 3 * 3_600.0  # an interval of hours, such as that of a nightly job, is known sooner ...
EXACT, DAYS = 0.03, 2  # ... because it is kept exactly


class Pace:
    __slots__ = ("n", "mean", "worst", "off", "last", "steps")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0  # of the last thirty silences or so
        self.worst = 1.0  # the longest silence so far, as a multiple of what was usual then
        self.off = 1.0  # how far they are from one fixed interval, as a share of it
        self.steps = 0  # how many in a row were at that interval
        self.last = 0.0

    def come(self, now: float) -> None:
        gap, self.last = now - self.last, now
        if not self.n:
            self.n = 1
            return
        if gap < APART:
            return
        if self.n > 20:
            self.worst = max(1.0 + 0.999 * (self.worst - 1.0), gap / max(self.mean, 1e-9))
        if (
            self.n > 1
            and abs(gap - self.mean) <= (EXACT if self.mean >= LONG else REGULAR) * self.mean
        ):
            self.steps += 1
        else:
            if self.regular and self.mean >= LONG:  # not on Sundays, for example
                self.worst = max(self.worst, gap / self.mean)
                return
            self.steps = 0
        share = max(1 / self.n, 0.03)
        if self.n > 1:
            self.off += share * (abs(gap - self.mean) / max(self.mean, 1e-9) - self.off)
        self.mean += share * (gap - self.mean)
        self.n += 1

    @property
    def regular(self) -> bool:
        return self.steps >= (DAYS if self.mean >= LONG else STEPS) and self.off < 0.5 and self.mean >= 60  # fmt: skip

    def limit(self) -> float | None:
        """After so many seconds of silence it has stopped. None: not known yet."""
        if self.regular and self.mean >= LONG:
            return self.mean * max(1.1, 1.1 * self.worst)
        if self.regular:
            return max(LEAST, 1.5 * self.mean) if self.mean < 1_200 else 1.25 * self.mean
        if self.n < ENOUGH:
            return None
        return max(LEAST, self.mean * max(TIMES, 1.8 * self.worst))

    def as_list(self) -> list[float]:
        return [self.n, round(self.mean, 3), round(self.worst, 3), round(self.off, 4), self.steps]

    @classmethod
    def of(cls, row: Any, last: float) -> Pace:
        out = cls()
        if isinstance(row, list) and len(row) == 5 and all(isinstance(x, (int, float)) for x in row):  # fmt: skip
            out.n, out.steps = int(row[0]), int(row[4])
            out.mean, out.worst, out.off = float(row[1]), float(row[2]), float(row[3])
            out.last = last
        return out
