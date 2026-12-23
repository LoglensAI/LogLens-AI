"""Jobs that look after themselves.

A job is a TOML file with steps. LogLens runs them in order of their needs, as many at
once as allowed, and decides after a failure what makes sense:

* a passing fault (network, rate limit, a service that is just starting) is tried again,
  waiting longer each time,
* a fault with an approved repair in the file gets that repair once, then one more try,
* a real error stops the job at once, because trying again would only repeat it.

Finished steps are remembered. ``--resume`` goes on where the job stopped.
"""

from __future__ import annotations

import hashlib
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from loglens.application import audit
from loglens.application.run_memory import _load, _save, run_state_dir
from loglens.application.settings import SettingsError, parse_duration, tomllib
from loglens.detection.rundiff import headline, same_failure, signature

PASSING = re.compile(
    r"connection (?:reset|refused|timed out|aborted|closed)|ECONN(?:RESET|REFUSED|ABORTED)|ETIMEDOUT|"
    r"EAI_AGAIN|temporary failure in name resolution|could not resolve host|network is unreachable|"
    r"TLS handshake timeout|i/o timeout|read timed out|timeout awaiting|deadline exceeded|"
    r"\b(?:HTTP|status|error|code|returned)\W{0,12}(?:408|425|429|502|503|504)\b|too many requests|"
    r"rate limit|service unavailable|bad gateway|gateway time-?out|temporarily unavailable|"
    r"try again later|could not get lock|resource temporarily|deadlock (?:found|detected)|"
    r"error:? toomanyrequests|incomplete read|unexpected EOF|remote end hung up",
    re.IGNORECASE,
)
_STEP_KEYS = {"name", "run", "needs", "retries", "timeout", "repair", "retry-on", "env", "dir",
              "always", "allow-failure", "wait"}  # fmt: skip


@dataclass(frozen=True)
class Repair:
    match: str
    run: str


@dataclass(frozen=True)
class Step:
    name: str
    run: str
    needs: tuple[str, ...] = ()
    retries: int = 3
    timeout: float = 0.0
    repairs: tuple[Repair, ...] = ()
    retry_on: str = ""
    env: tuple[tuple[str, str], ...] = ()
    dir: str = ""
    always: bool = False  # clean-up: runs even when something failed
    allow_failure: bool = False
    wait: float = 2.0  # seconds before the first new try

    @property
    def key(self) -> str:
        return hashlib.sha256(repr((self.run, self.env, self.dir)).encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Job:
    name: str
    path: Path
    steps: tuple[Step, ...]
    parallel: int = 4


@dataclass
class Done:
    step: Step
    status: str  # "done" | "failed" | "skipped" | "earlier" | "stopped"
    code: int = 0
    seconds: float = 0.0
    tries: int = 0
    reason: str = ""  # why it stopped trying
    error: str = ""
    repaired: str = ""
    log: str = ""


@dataclass
class Report:
    job: Job
    results: dict[str, Done] = field(default_factory=dict)
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return all(
            d.status in ("done", "earlier") or d.step.allow_failure for d in self.results.values()
        )


def load_job(path: str | os.PathLike[str]) -> Job:
    file = Path(path)
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SettingsError(f"{path}: {exc.strerror}") from None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SettingsError(f"{path}: {exc}") from None
    rows = data.get("step", [])
    if not isinstance(rows, list) or not rows:
        raise SettingsError(f"{path}: a job needs at least one [[step]]")
    steps = tuple(_step(path, i, row) for i, row in enumerate(rows, 1))
    names = [s.name for s in steps]
    if len(set(names)) != len(names):
        raise SettingsError(f"{path}: two steps have the same name")
    for step in steps:
        if missing := set(step.needs) - set(names):
            raise SettingsError(
                f"{path}: step '{step.name}' needs unknown {', '.join(sorted(missing))}"
            )
    _check_order(path, steps)
    parallel = data.get("parallel", 4)
    if not isinstance(parallel, int) or parallel < 1:
        raise SettingsError(f"{path}: parallel must be 1 or more")
    return Job(str(data.get("name", file.stem)), file.resolve(), steps, parallel)


def _step(path: Any, number: int, row: Any) -> Step:
    where = f"{path}: step {number}"
    if not isinstance(row, dict) or not isinstance(row.get("run"), str) or not row["run"].strip():
        raise SettingsError(f'{where} needs run = "a command"')
    if extra := set(row) - _STEP_KEYS:
        raise SettingsError(f"{where} does not know {', '.join(sorted(extra))}")
    name = str(row.get("name", f"step-{number}"))
    needs = row.get("needs", [])
    needs = [needs] if isinstance(needs, str) else needs
    repairs = []
    for entry in row.get("repair", []):
        if not isinstance(entry, dict) or set(entry) != {"match", "run"}:
            raise SettingsError(f'{where} ({name}): repair = [{{match="...", run="..."}}]')
        _pattern(entry["match"], where)
        repairs.append(Repair(entry["match"], entry["run"]))
    retries = row.get("retries", 3)
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 0:
        raise SettingsError(f"{where} ({name}): retries must be 0 or more")
    if row.get("retry-on"):
        _pattern(row["retry-on"], where)
    return Step(
        name, row["run"], tuple(needs), retries,
        parse_duration(row.get("timeout", 0), where), tuple(repairs), str(row.get("retry-on", "")),
        tuple(sorted((str(k), str(v)) for k, v in row.get("env", {}).items())),
        str(row.get("dir", "")), bool(row.get("always", False)),
        bool(row.get("allow-failure", False)), parse_duration(row.get("wait", 2), where),
    )  # fmt: skip


def _pattern(text: str, where: str) -> None:
    try:
        re.compile(text)
    except re.error as exc:
        raise SettingsError(f"{where}: '{text}' is not a valid pattern: {exc}") from None


def _check_order(path: Any, steps: tuple[Step, ...]) -> None:
    done: set[str] = set()
    left = list(steps)
    while left:
        ready = [s for s in left if set(s.needs) <= done]
        if not ready:
            raise SettingsError(
                f"{path}: these steps wait for each other: {', '.join(s.name for s in left)}"
            )
        done |= {s.name for s in ready}
        left = [s for s in left if s not in ready]


class Runner:
    def __init__(self, job: Job, *, say: Callable[[str, Step, str], None] = lambda *_: None):
        self.job, self.say = job, say
        digest = hashlib.sha256(str(job.path).encode()).hexdigest()[:10]
        safe = re.sub(r"[^\w-]+", "_", job.name)[:40]
        self.dir = run_state_dir() / "jobs" / f"{safe}-{digest}"
        self.state_path = self.dir / "state.json"
        self.stop = threading.Event()
        self._running: set[subprocess.Popen] = set()
        self._lock = threading.Lock()

    def run(self, resume: bool = False) -> Report:
        self.dir.mkdir(parents=True, exist_ok=True)
        state = _load(self.state_path, {}) if resume else {}
        finished: dict[str, str] = state.get("finished", {})
        report = Report(self.job)
        started = time.monotonic()
        audit.record("job started", self.job.name, "resumed" if finished else "from the start")
        waiting = list(self.job.steps)
        futures: dict[Future[Done], Step] = {}
        broken = False
        with ThreadPoolExecutor(self.job.parallel) as pool:
            try:
                while waiting or futures:
                    for step in list(waiting):
                        results = [report.results.get(n) for n in step.needs]
                        if any(r is None for r in results):
                            continue
                        waiting.remove(step)
                        blocked = any(
                            r and r.status not in ("done", "earlier") and not r.step.allow_failure
                            for r in results
                        )
                        # A step whose needs ran again must run again too.
                        fresh = any(r and r.status == "done" for r in results)
                        if (blocked or broken) and not step.always:
                            report.results[step.name] = Done(
                                step, "skipped", reason="an earlier step failed"
                            )
                        elif not fresh and finished.get(step.name) == step.key and not step.always:
                            report.results[step.name] = Done(step, "earlier")
                            self.say("earlier", step, "")
                        else:
                            futures[pool.submit(self._attempts, step)] = step
                        break
                    else:
                        if not futures:
                            break
                        ready, _ = wait(futures, return_when=FIRST_COMPLETED)
                        for future in ready:
                            step = futures.pop(future)
                            done = future.result()
                            report.results[step.name] = done
                            if done.status == "done":
                                finished[step.name] = step.key
                            else:
                                finished.pop(step.name, None)
                                broken = broken or not step.allow_failure
                            _save(self.state_path, {"finished": finished, "when": time.time()})
            except KeyboardInterrupt:
                self.cancel()
                raise
        report.seconds = time.monotonic() - started
        if report.ok:
            _save(self.state_path, {"finished": {}, "when": time.time()})
        audit.record("job ended", self.job.name, "ok" if report.ok else "failed",
                     steps={n: d.status for n, d in report.results.items()})  # fmt: skip
        return report

    def cancel(self) -> None:
        self.stop.set()
        with self._lock:
            for proc in list(self._running):
                _end(proc)

    def _attempts(self, step: Step) -> Done:
        out = Done(step, "failed")
        begun = time.monotonic()
        last_sig: list[str] = []
        repaired: set[Repair] = set()
        pause = step.wait
        failures = 0
        while not self.stop.is_set():
            out.tries += 1
            self.say("start", step, "" if out.tries == 1 else f"try {out.tries}")
            code, lines = self._once(step, step.run, out.tries)
            out.code, out.seconds = code, time.monotonic() - begun
            if code == 0:
                out.status = "done"
                out.reason = ""
                self.say(
                    "done",
                    step,
                    f"{out.seconds:.1f}s" + (f", try {out.tries}" if out.tries > 1 else ""),
                )
                return out
            text = "\n".join(lines[-400:])
            sig = signature(lines)
            out.error = "it took too long and was stopped" if code == 124 else headline(lines)
            failures += 1
            repair = next(
                (
                    r
                    for r in step.repairs
                    if r not in repaired and re.search(r.match, text, re.IGNORECASE)
                ),
                None,
            )
            if repair:
                repaired.add(repair)
                self.say("repair", step, repair.run)
                fixed, _ = self._once(step, repair.run, out.tries, "repair")
                audit.record(
                    "job repair",
                    f"{self.job.name}/{step.name}",
                    f"exit {fixed}",
                    command=repair.run,
                )
                if fixed == 0:
                    out.repaired = repair.run
                    last_sig = []
                    continue
                out.reason = "the approved repair failed too"
                break
            if code == 124:
                out.reason = "it did not finish in time; raise its timeout if it needs longer"
                break
            passing = bool(
                PASSING.search(text) or (step.retry_on and re.search(step.retry_on, text))
            )
            if not passing:
                again = bool(last_sig) and same_failure(last_sig, sig)
                out.reason = (
                    "the same error came back, so trying again would not help"
                    if again
                    else "this is a real error, not a passing one"
                )
                break
            if failures > step.retries:
                out.reason = f"still not working after {out.tries} tries"
                break
            last_sig = sig
            self.say("retry", step, f"{out.error} (again in {pause:.0f}s)")
            if self.stop.wait(pause * random.uniform(0.8, 1.2)):  # not all at the same moment
                break
            pause = min(pause * 2, 300)
        if self.stop.is_set():
            out.status = "stopped"
        self.say("failed", step, out.reason)
        return out

    def _once(
        self, step: Step, command: str, number: int, kind: str = "run"
    ) -> tuple[int, list[str]]:
        name = re.sub(r"[^\w-]+", "_", step.name)
        log = self.dir / f"{name}.{kind}.log"
        env = {**os.environ, **dict(step.env), "LOGLENS_TRY": str(number)}
        cwd = self.job.path.parent / step.dir
        kwargs: dict[str, Any] = {"start_new_session": True} if os.name == "posix" else {}
        with open(log, "wb") as fh:
            os.chmod(log, 0o600)
            try:
                proc = subprocess.Popen(
                    command, shell=True, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=fh,
                    stderr=subprocess.STDOUT, **kwargs,
                )  # fmt: skip
            except OSError as exc:
                return 127, [str(exc)]
            with self._lock:
                self._running.add(proc)
            try:
                code = proc.wait(step.timeout or None)
            except subprocess.TimeoutExpired:
                _end(proc)
                code = 124
            finally:
                with self._lock:
                    self._running.discard(proc)
        with open(log, "rb") as fh:
            fh.seek(max(0, os.path.getsize(log) - 2_000_000))
            return code, fh.read().decode("utf-8", "replace").splitlines()

    def log_of(self, step: Step) -> Path:
        return self.dir / f"{re.sub(r'[^A-Za-z0-9_-]+', '_', step.name)}.run.log"


def _end(proc: subprocess.Popen) -> None:
    """Ask the whole process group to stop, then make it."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False
        )
        return
    for name, patience in ((signal.SIGTERM, 5.0), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(proc.pid, name)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(patience)
        except subprocess.TimeoutExpired:
            continue


EXAMPLE = """\
name = "nightly"
parallel = 2

[[step]]
name = "download"
run = "curl -fsS -o data.csv https://example.com/data.csv"
timeout = "5m"

[[step]]
name = "import"
run = "python import.py data.csv"
needs = ["download"]
# A repair you approve: runs once when the output matches, then the step is tried again.
repair = [{ match = "No space left on device", run = "rm -rf ./cache" }]

[[step]]
name = "clean up"
run = "rm -f data.csv"
needs = ["import"]
always = true
"""

__all__ = ["EXAMPLE", "Done", "Job", "Report", "Runner", "Step", "load_job"]
