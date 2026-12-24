"""``loglens replay --dap``: a debugger that also goes backwards, for every editor that speaks the
Debug Adapter Protocol (VS Code, Cursor, Neovim, JetBrains, Zed, Emacs).

It runs the program once at its own speed and records it. Then you stand at the error and walk
through the finished run: a line back, back to the last breakpoint, to the line that gave a
variable its value. Nothing runs a second time, so also an error that comes once in a hundred
runs can be looked at in peace. A recording can be saved and opened on another computer.

Speaks over standard input and output. Nothing leaves the computer.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

from loglens.application.replay import (
    LINE,
    RAISED,
    Recording,
    RecordingError,
    newest,
    same_file,
    text_of,
)

Json = dict[str, Any]
STOP_WAIT = 10.0  # seconds a program has to write its recording after it was told to stop

HELP = (
    "This run is over and recorded: walk through it in any direction.\n"
    "  a name                 its value here, for example: cart.items\n"
    "  a comparison           for example: total > 100\n"
    "  history NAME           every value that a variable had\n"
)


class Refused(Exception):
    """A request that cannot be done, with a sentence for the person."""


class Adapter:
    def __init__(self, source: IO[bytes], sink: IO[bytes]):
        self.source, self.sink = source, sink
        self._write, self._seq = threading.Lock(), 0
        self.recording: Recording | None = None
        self.step, self.ended = 0, False
        self.lines: dict[str, list[Json]] = {}  # file -> breakpoints
        self.data: list[tuple[int, str]] = []  # frame, variable
        self.on_error = True
        self.how: Json = {}
        self.folder = tempfile.TemporaryDirectory(
            prefix="loglens-replay-", ignore_cleanup_errors=True
        )
        self.program: subprocess.Popen[bytes] | None = None
        self.configured = threading.Event()
        self.handles: dict[int, Callable[[], list[Json]]] = {}
        self.which = -1  # of several errors, the one we stand at
        self.gone = False

    # -- messages --

    def send(self, message: Json) -> None:
        with self._write:
            if self.gone:
                return
            self._seq += 1
            body = json.dumps({"seq": self._seq, **message}, default=str).encode()
            try:
                self.sink.write(b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
                self.sink.flush()
            except (OSError, ValueError):  # the editor is gone
                self.gone = True

    def event(self, what: str, /, **body: Any) -> None:
        self.send({"type": "event", "event": what, "body": body})

    def later(self, work: Callable[[], None]) -> Callable[[], None]:
        """In a thread of its own, after the answer. If it fails, the session ends with a word."""

        def run() -> None:
            try:
                work()
            except Exception as exc:  # noqa: BLE001
                self.say(f"{type(exc).__name__}: {exc}\n", "important")
                self.event("terminated")

        return lambda: threading.Thread(target=run, daemon=True).start()

    def say(self, text: str, kind: str = "console") -> None:
        self.event("output", category=kind, output=text)

    def _read(self) -> Json | None:
        size = -1
        while True:
            line = self.source.readline(1_000)
            if not line:
                return None
            if line in (b"\r\n", b"\n"):
                if size >= 0:
                    break
                continue
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                try:
                    size = int(value)
                except ValueError:
                    return None
                if not 0 <= size <= 64 << 20:
                    return None
        body = self.source.read(size)
        return None if len(body) < size else json.loads(body)

    def serve(self) -> int:
        try:
            while not self.gone:
                try:
                    message = self._read()
                except (ValueError, RecursionError):
                    continue
                if message is None:
                    break
                if not isinstance(message, dict) or message.get("type") != "request":
                    continue
                if not self._answer(message):
                    break
        finally:
            self._kill()
            with self._write:
                self.gone = True
            self.folder.cleanup()
        return 0

    def _answer(self, message: Json) -> bool:
        name = str(message.get("command"))
        arguments = message.get("arguments")
        reply: Json = {"type": "response", "request_seq": message.get("seq", 0), "command": name}
        after: Callable[[], None] | None = None
        try:
            method = _REQUESTS.get(name)
            if method is None:
                raise Refused(f"LogLens does not know {name}.")
            got = method(self, arguments if isinstance(arguments, dict) else {})
            body, after = got if isinstance(got, tuple) else (got, None)
            reply |= {"success": True, "body": body or {}}
        except (Refused, RecordingError, OSError) as exc:
            reply |= {"success": False, "message": str(exc),
                      "body": {"error": {"id": 1, "format": str(exc).replace("{", "(").replace("}", ")"), "showUser": name in ("launch", "attach")}}}  # fmt: skip
        except Exception as exc:  # noqa: BLE001 — one odd request must not end the session
            if os.environ.get("LOGLENS_DEBUG"):
                raise
            reply |= {"success": False, "message": f"{type(exc).__name__}: {exc}"}
        self.send(reply)
        if after is not None:
            after()
        return name != "disconnect"

    # -- start and end --

    def initialize(self, _a: Json) -> Any:
        yes = (
            "supportsConfigurationDoneRequest", "supportsStepBack", "supportsConditionalBreakpoints",
            "supportsHitConditionalBreakpoints", "supportsLogPoints", "supportsEvaluateForHovers",
            "supportsDataBreakpoints", "supportsExceptionInfoRequest", "supportsTerminateRequest",
            "supportsGotoTargetsRequest", "supportTerminateDebuggee",
        )  # fmt: skip
        filters = [
            {"filter": "errors", "label": "Errors", "default": True,
             "description": "Stop where an error ended the program, failed a test or was logged."}
        ]  # fmt: skip
        body = {**dict.fromkeys(yes, True), "exceptionBreakpointFilters": filters}
        return body, lambda: self.event("initialized")

    def launch(self, a: Json) -> Any:
        command = a.get("command")
        if isinstance(command, str) and command.strip():
            argv = shlex.split(command, posix=os.name != "nt")
        elif isinstance(command, list) and command:
            argv = [str(c) for c in command]
        elif a.get("program"):
            args = a.get("args") or []
            args = shlex.split(args) if isinstance(args, str) else [str(x) for x in args]
            argv = [str(a.get("python") or sys.executable), str(a["program"]), *args]
        else:
            raise Refused('Say what to run: "program": "app.py" or "command": "pytest -q".')
        folder = str(a.get("cwd") or os.getcwd())
        if not os.path.isdir(folder):
            raise Refused(f"The folder {folder} does not exist.")
        self.how = {**a, "argv": argv, "cwd": folder}
        return None, self.later(self._record)

    def attach(self, a: Json) -> Any:
        self.recording = Recording.load(str(a.get("recording") or ""))
        self.how = a
        return None, self.later(self._open)

    def configuration_done(self, _a: Json) -> None:
        self.configured.set()

    def _record(self) -> None:
        from loglens.infrastructure.git_info import root
        from loglens.interface.debug_cmd import debug_env

        self.configured.wait(20)
        for old in Path(self.folder.name).iterdir():
            old.unlink()
        folder = self.how["cwd"]
        found = os.path.join(self.folder.name, "found.jsonl")
        env = debug_env(found, root(folder) or folder, self.folder.name)
        env |= {str(k): str(v) for k, v in (self.how.get("env") or {}).items() if v is not None}
        env |= {
            "PYTHONUNBUFFERED": "1",
            "LOGLENS_RECORD_STEPS": str(int(self.how.get("maxSteps") or 100_000)),
        }
        argv = [shutil.which(self.how["argv"][0], path=env.get("PATH")) or self.how["argv"][0],
                *self.how["argv"][1:]]  # fmt: skip
        self.say(f"Recording {' '.join(self.how['argv'])}\n")
        self.event("process", name=" ".join(self.how["argv"]), startMethod="launch")
        self.event("thread", reason="started", threadId=1)
        try:
            self.program = subprocess.Popen(
                argv, cwd=folder, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )  # fmt: skip
        except OSError as exc:
            self.say(f"{argv[0]}: {exc.strerror or exc}\n", "important")
            self.event("terminated")
            return
        readers = [
            threading.Thread(target=self._pass_on, args=(pipe, kind), daemon=True)
            for pipe, kind in ((self.program.stdout, "stdout"), (self.program.stderr, "stderr"))
        ]
        for r in readers:
            r.start()
        code = self.program.wait()
        for r in readers:
            r.join(2)
        if self.gone or self.ended:
            return
        self.recording = newest(self.folder.name)
        if self.recording is None or not len(self.recording):
            self.say(
                f"The program ended with {code}, and no line of a Python file in {folder} ran, so "
                "there is nothing to walk through. For other languages: loglens debug.\n",
                "important",
            )
            self.event("exited", exitCode=code)
            self.event("terminated")
            return
        self._open()

    def _pass_on(self, pipe: IO[bytes] | None, kind: str) -> None:
        assert pipe is not None
        import codecs

        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while data := pipe.read1(1 << 16):  # type: ignore[attr-defined]
            self.say(decoder.decode(data), kind)

    def _open(self) -> None:
        self.configured.wait(20)
        r = self._run()
        if keep := self.how.get("save"):
            self._save(str(keep))
        if r.dropped:
            self.say(f"The run was long: its last {len(r):,} steps are here ({r.dropped:,} before them are not).\n")  # fmt: skip
        at = r.error() if self.on_error else None
        self.which = len(r.found) - 1
        if at is not None:
            self.step = at
            self._explain()
            self._stopped("exception")
            return
        self.step = -1
        first = self._next_break(1)
        if first is not None:
            self._go(first, "breakpoint")
            return
        self.step = r.last()
        self.say("No error. This is the last line that ran; step back or set a breakpoint.\n")
        self._stopped("step", "The end of the run")

    def _explain(self) -> None:
        r, found = self._run(), self._run().found[self.which][1]
        lines = [f"\n{found.get('error', 'An error')}"]
        if found.get("why"):
            lines.append(found["why"])
        for step in found.get("steps") or []:
            place = step["place"]
            lines.append(f"  {os.path.basename(place['file'])}:{place['line']}  {step['what']}")
        if r.cause(self.which) is not None:
            lines.append("Go to the line that caused it: the button ⚑, or type cause")
        self.say("\n".join(lines) + "\n\n" + HELP)

    def _save(self, target: str) -> None:
        from loglens import _vault

        path = self._run().path
        assert path is not None
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        _vault.write_private(target, path.read_bytes())
        self.say(f"The recording is in {target}.\n")

    def _kill(self) -> None:
        self.ended = True
        if self.program is not None and self.program.poll() is None:
            self.program.kill()
            try:
                self.program.wait(3)  # Windows cannot delete files that it still has open
            except subprocess.TimeoutExpired:
                pass

    def terminate(self, _a: Json) -> Any:
        self._kill()
        return None, lambda: self.event("terminated")

    def disconnect(self, _a: Json) -> None:
        self._kill()

    def pause(self, _a: Json) -> None:
        """A server does not end by itself. Stop it, and look at what it did."""
        if self.recording is not None or self.program is None:
            return
        Path(self.folder.name, "stop").touch()
        self.say("Stopping the program to look at what it did…\n")

        def wait() -> None:
            end = time.monotonic() + STOP_WAIT
            while time.monotonic() < end and not any(Path(self.folder.name).glob("*.json")):
                time.sleep(0.1)
            if self.program is not None and self.program.poll() is None:
                self.program.terminate()
                try:
                    self.program.wait(3)
                except subprocess.TimeoutExpired:
                    self.program.kill()

        threading.Thread(target=wait, daemon=True).start()

    # -- breakpoints --

    def set_breakpoints(self, a: Json) -> Json:
        path = same_file(str((a.get("source") or {}).get("path") or ""))
        wanted = [b for b in a.get("breakpoints") or [] if isinstance(b.get("line"), int)]
        self.lines[path] = wanted
        return {"breakpoints": [{"verified": True, "line": b["line"]} for b in wanted]}

    def set_exceptions(self, a: Json) -> None:
        self.on_error = "errors" in (a.get("filters") or [])

    def data_info(self, a: Json) -> Json:
        name, ref = str(a.get("name") or ""), int(a.get("variablesReference") or 0)
        frame = ref // 10 if ref % 10 == 1 else int(a.get("frameId") or 0)
        if not frame or name not in self._run().variables(frame, self.step):
            return {"dataId": None, "description": "Only variables of a function can be followed."}
        return {"dataId": f"{frame}:{name}", "description": name, "accessTypes": ["write"], "canPersist": False}  # fmt: skip

    def set_data(self, a: Json) -> Json:
        self.data = []
        for b in a.get("breakpoints") or []:
            frame, _, name = str(b.get("dataId")).partition(":")
            if frame.isdigit():
                self.data.append((int(frame), name))
        return {"breakpoints": [{"verified": True} for _ in self.data]}

    def _hit(self, step: int) -> str:
        """Why to stop at this step, or an empty text."""
        r = self._run()
        event = r.events[step]
        if any(event[0] == f and n in (event[3] or {}) for f, n in self.data):
            return "data breakpoint"
        if event[2] != LINE:
            return ""
        for b in self.lines.get(same_file(r.file(step)), []):
            if b["line"] != event[1]:
                continue
            try:
                if b.get("condition") and text_of(r.evaluate(b["condition"], event[0], step)) in (
                    "False",
                    "None",
                    "0",
                    "''",
                    "empty list",
                    "empty dict",
                ):
                    continue
            except RecordingError as exc:
                self.say(f"Condition {b['condition']!r}: {exc}\n", "stderr")
            if b.get("hitCondition"):
                nth = re.sub(r"\D", "", str(b["hitCondition"]))
                if nth and r.visits(step)[0] != int(nth):
                    continue
            if b.get("logMessage"):
                self.say(self._filled(b["logMessage"], event[0], step) + "\n")
                continue
            return "breakpoint"
        return ""

    def _filled(self, text: str, frame: int, step: int) -> str:
        def value(m: re.Match[str]) -> str:
            try:
                return text_of(self._run().evaluate(m[1], frame, step))
            except RecordingError as exc:
                return f"<{exc}>"

        return re.sub(r"\{([^{}]+)\}", value, text)

    def _next_break(self, way: int, before: int | None = None) -> int | None:
        r = self._run()
        errors = {}
        if self.on_error:
            errors = {at: i for i in range(len(r.found)) if (at := r.error(i)) is not None}
        why = ""

        def fits(step: int) -> bool:
            nonlocal why
            if before is not None and step >= before:
                return True
            why = "exception" if step in errors else self._hit(step)
            return bool(why)

        found = r.find(self.step, way, fits)
        if not why:
            found = None
        if found is not None and found in errors:
            self.which = errors[found]
        self._why = why
        return found

    # -- walking --

    def _run(self) -> Recording:
        if self.recording is None:
            raise Refused("The program is still running. Press pause to look at what it did.")
        return self.recording

    def _stopped(self, reason: str, text: str = "") -> None:
        self.handles.clear()
        r = self._run()
        threads = list(r._of_thread)
        extra: Json = {"text": text, "description": text} if text else {}
        if reason == "exception":
            error = str(r.found[self.which][1].get("error", ""))
            extra = {"text": error, "description": "Error"}
        self.event("stopped", reason=reason, threadId=threads.index(r.thread(self.step)) + 1,
                   allThreadsStopped=True, **extra)  # fmt: skip
        self.event("loglens/at", **self._where())

    def _where(self) -> Json:
        r = self._run()
        n, m = r.visits(self.step)
        event = r.events[self.step]
        return {
            "step": self.step, "steps": len(r), "file": r.file(self.step), "line": event[1],
            "function": r.frames[event[0]][1], "visit": n, "visits": m,
            "error": event[4] if event[2] == RAISED else "", "cause": r.cause(self.which),
            "causeAt": (r.found[self.which][1].get("cause") if r.found else None),
            "errors": [{"step": at, "error": f.get("error", "")} for i, (_, f) in enumerate(r.found) if (at := r.error(i)) is not None],
            "changed": {k: text_of(v) for k, v in (event[3] or {}).items() if v is not None},
        }  # fmt: skip

    def _go(self, step: int | None, reason: str = "step", way: int = 1) -> None:
        if step is None:
            r = self._run()
            end = r.last() if way > 0 else (r.find(-1, 1, lambda _i: True) or 0)
            if self.step == end:
                self._stopped("step", "The end of the run" if way > 0 else "The beginning of the recording")  # fmt: skip
                return
            self.step = end
            self._stopped("step", "The end of the run" if way > 0 else "The beginning of the recording")  # fmt: skip
            return
        self.step = step
        if reason == "goto":  # not asked for with one of the buttons, so the editor has to be told
            self.event("continued", threadId=1, allThreadsContinued=True)
        self._stopped(reason)

    def _walk(self, find: Callable[[Recording], int | None], way: int) -> Any:
        r = self._run()
        return None, lambda: self._go(find(r), way=way)

    def _skip(self, find: Callable[[Recording, int], int | None]) -> Any:
        """Over or out of functions, but not past an error or a breakpoint inside them."""
        r = self._run()

        def go() -> None:
            target = find(r, self.step)
            stop = self._next_break(1, target)
            if stop is not None and (target is None or stop < target):
                self._go(stop, self._why)
            else:
                self._go(target)

        return None, go

    def next(self, _a: Json) -> Any:
        return self._skip(Recording.over)

    def step_in(self, _a: Json) -> Any:
        return self._walk(lambda r: r.into(self.step), 1)

    def step_out(self, _a: Json) -> Any:
        return self._skip(Recording.out)

    def step_back(self, _a: Json) -> Any:
        return self._walk(lambda r: r.into(self.step, -1), -1)

    def _until(self, way: int) -> Any:
        self._run()

        def go() -> None:
            found = self._next_break(way)
            self._go(found, self._why or "step", way)

        return {"allThreadsContinued": True}, go

    def resume(self, _a: Json) -> Any:
        return self._until(1)

    def reverse(self, _a: Json) -> Any:
        return self._until(-1)

    def goto_targets(self, a: Json) -> Json:
        r, line = self._run(), int(a.get("line") or 0)
        path = same_file(str((a.get("source") or {}).get("path") or ""))

        def here(i: int) -> bool:
            return r.events[i][1] == line and same_file(r.file(i)) == path

        out = []
        for label, step in (("last time before", r.find(self.step, -1, here)), ("next time", r.find(self.step, 1, here))):  # fmt: skip
            if step is not None:
                out.append({"id": step + 1, "label": f"Line {line}, the {label}", "line": line})
        if not out:
            raise Refused(f"Line {line} did not run.")
        return {"targets": out}

    def goto(self, a: Json) -> Any:
        r, step = self._run(), int(a.get("targetId") or 0) - 1
        if not 0 <= step < len(r):
            raise Refused("There is no such step.")
        if not r.is_stop(step):
            step = next(s for s in (r.find(step, 1, lambda _i: True), r.last()) if s is not None)
        return None, lambda: self._go(step, "goto")

    # -- what is there --

    def threads(self, _a: Json) -> Json:
        if self.recording is None:
            return {"threads": [{"id": 1, "name": "running, being recorded"}]}
        return {"threads": [{"id": i + 1, "name": n} for i, n in enumerate(self.recording._of_thread)]}  # fmt: skip

    def stack(self, a: Json) -> Json:
        r = self._run()
        names = list(r._of_thread)
        wanted = names[min(max(int(a.get("threadId") or 1), 1), len(names)) - 1]
        step: int | None = self.step
        if r.thread(self.step) != wanted:
            step = r.find(self.step, -1, lambda i: r.thread(i) == wanted)
        if step is None:
            return {"stackFrames": [], "totalFrames": 0}
        frames = [
            {"id": number, "name": name, "line": line, "column": 1,
             "source": {"name": os.path.basename(file), "path": file}}
            for number, name, file, line in r.stack(step)
        ]  # fmt: skip
        start = int(a.get("startFrame") or 0)
        count = int(a.get("levels") or 0) or len(frames)
        return {"stackFrames": frames[start : start + count], "totalFrames": len(frames)}

    def scopes(self, a: Json) -> Json:
        frame, r = int(a.get("frameId") or 0), self._run()
        if frame not in r.frames:
            raise Refused("There is no such function here.")
        out = [{"name": "Variables", "presentationHint": "locals", "variablesReference": frame * 10 + 1, "expensive": False}]  # fmt: skip
        event = r.events[self.step]
        if event[0] == frame and event[3]:
            out.insert(0, {"name": "Just changed", "variablesReference": frame * 10 + 2, "expensive": False})  # fmt: skip
        if r.found and self.step == r.error(self.which) and event[0] == frame:
            out.append({"name": "Where the wrong value comes from", "variablesReference": 3, "expensive": False})  # fmt: skip
        return {"scopes": out}

    def _shown(self, name: str, value: Any, frame: int = 0) -> Json:
        out = {"name": name, "value": text_of(value), "variablesReference": 0}
        if frame and re.fullmatch(r"\w+", name):
            out["evaluateName"] = name
        if not isinstance(value, str) and value[1]:
            ref = 10 * (len(self.handles) + 1) + 9  # ends with 9: something inside a value
            self.handles[ref] = lambda: [self._shown(k, v) for k, v in value[1]]
            out["variablesReference"] = ref
            out["indexedVariables" if value[1][0][0] == "0" else "namedVariables"] = len(value[1])
        return out

    def variables(self, a: Json) -> Json:
        ref, r = int(a.get("variablesReference") or 0), self._run()
        if ref in self.handles:
            return {"variables": self.handles[ref]()}
        frame, kind = divmod(ref, 10)
        if ref == 3:
            steps = r.found[self.which][1].get("steps") or [] if r.found else []
            return {
                "variables": [
                    {"name": f"{i + 1}. {os.path.basename(s['place']['file'])}:{s['place']['line']}",
                     "value": s["what"], "variablesReference": 0}
                    for i, s in enumerate(steps)
                ]
            }  # fmt: skip
        if kind == 2:
            before = r.variables(frame, self.step - 1)
            return {
                "variables": [
                    self._shown(k, v) | ({"value": f"{text_of(before[k])} → {text_of(v)}"} if k in before else {})
                    for k, v in (r.events[self.step][3] or {}).items()
                    if v is not None
                ]
            }  # fmt: skip
        return {"variables": [self._shown(k, v, frame) for k, v in r.variables(frame, self.step).items()]}  # fmt: skip

    def evaluate(self, a: Json) -> Any:
        r, text = self._run(), str(a.get("expression") or "").strip()
        frame = int(a.get("frameId") or 0) or r.events[self.step][0]
        if a.get("context") == "repl":
            if text in ("help", "?"):
                return {"result": HELP, "variablesReference": 0}
            if text == "cause":
                return {"result": "", "variablesReference": 0}, lambda: self._to_cause()
            if m := re.fullmatch(r"history\s+(\w+)", text):
                rows = [f"  line {line}: {text_of(v)}" for _, line, v in r.history(frame, m[1])]
                return {"result": "\n".join(rows[-200:]) or f"{m[1]} has no history here.", "variablesReference": 0}  # fmt: skip
        shown = self._shown(text, r.evaluate(text, frame, self.step))
        return {"result": shown["value"], "variablesReference": shown["variablesReference"]}

    def exception(self, _a: Json) -> Json:
        r = self._run()
        if not r.found:
            raise Refused("There is no error here.")
        found = r.found[self.which][1]
        details = [found.get("why") or ""]
        details += [f"{os.path.basename(s['place']['file'])}:{s['place']['line']}  {s['what']}" for s in found.get("steps") or []]  # fmt: skip
        return {
            "exceptionId": found.get("kind") or "Error", "breakMode": "always",
            "description": str(found.get("message") or found.get("error") or ""),
            "details": {"stackTrace": "\n".join(d for d in details if d)},
        }  # fmt: skip

    # -- more than the protocol has, for the editor's own views --

    def where(self, _a: Json) -> Json:
        return self._where()

    def _to_cause(self) -> None:
        step = self._run().cause(self.which)
        if step is None:
            self.say("The line of the error is all there is to say; no other line caused it.\n")
        else:
            self._go(step, "goto")

    def cause(self, _a: Json) -> Any:
        self._run()
        return None, self._to_cause

    def history(self, a: Json) -> Json:
        r = self._run()
        frame = int(a.get("frameId") or 0) or r.events[self.step][0]
        rows = r.history(frame, str(a.get("name") or ""))[-2_000:]
        return {"values": [{"step": s, "line": line, "value": text_of(v)} for s, line, v in rows]}

    def overview(self, a: Json) -> Json:
        """The run in a few hundred pieces: how deep in calls, in which function."""
        r = self._run()
        pieces = min(max(int(a.get("pieces") or 240), 10), 2_000)
        size = max(1, len(r) // pieces)
        out = []
        for at in range(0, len(r), size):
            part = r.events[at : at + size]
            top = max(part, key=lambda e: r.depth(e[0]))
            out.append([at, r.depth(top[0]), r.frames[top[0]][1], any(e[2] == RAISED for e in part)])  # fmt: skip
        return {"steps": len(r), "size": size, "pieces": out, **self._where()}

    def save_as(self, a: Json) -> Json:
        self._run()
        self._save(str(a["path"]))
        return {}


_REQUESTS: dict[str, Callable[[Adapter, Json], Any]] = {
    "initialize": Adapter.initialize, "launch": Adapter.launch, "attach": Adapter.attach,
    "configurationDone": Adapter.configuration_done, "terminate": Adapter.terminate,
    "disconnect": Adapter.disconnect, "pause": Adapter.pause,
    "setBreakpoints": Adapter.set_breakpoints, "setExceptionBreakpoints": Adapter.set_exceptions,
    "dataBreakpointInfo": Adapter.data_info, "setDataBreakpoints": Adapter.set_data,
    "threads": Adapter.threads, "stackTrace": Adapter.stack, "scopes": Adapter.scopes,
    "variables": Adapter.variables, "evaluate": Adapter.evaluate, "exceptionInfo": Adapter.exception,
    "continue": Adapter.resume, "reverseContinue": Adapter.reverse, "next": Adapter.next,
    "stepIn": Adapter.step_in, "stepOut": Adapter.step_out, "stepBack": Adapter.step_back,
    "gotoTargets": Adapter.goto_targets, "goto": Adapter.goto,
    "loglens/where": Adapter.where, "loglens/cause": Adapter.cause, "loglens/history": Adapter.history,
    "loglens/overview": Adapter.overview, "loglens/save": Adapter.save_as,
}  # fmt: skip


def main() -> int:
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # a stray print must not get between the messages
    code = Adapter(source, sink).serve()
    # Threads that still read from the program must not meet an interpreter that shuts down:
    # Python ends itself with "could not acquire lock" then.
    os._exit(code)
