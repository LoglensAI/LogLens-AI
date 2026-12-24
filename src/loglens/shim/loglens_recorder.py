"""Records what a program does, line by line, so that it can be looked at afterwards in any
direction: `loglens debug --record` and the debugger in the editor.

Loaded into the program by sitecustomize. It keeps the last LOGLENS_RECORD_STEPS lines that ran in
files of the project, with the variables each line changed, and writes them when the program ends.
It reads values without running code of the program (see `show` in culprit.py) and hides those
whose name looks like a secret. Standard library only.
"""

import atexit
import json
import os
import sys
import threading
from collections import deque
from itertools import islice

LINE, CALL, RETURN, RAISED, PAUSED = 0, 1, 2, 3, 4
_GENERATOR = 0x20 | 0x80 | 0x200  # generators, coroutines, asynchronous generators
_FIXED = frozenset((int, float, complex, bool, str, bytes, type(None)))  # cannot change
_HOLDERS = frozenset((list, dict, tuple, set, frozenset))
_Module = type(sys)
MAX_NAMES = 60  # variables of one function that are looked at
MAX_DEPTH = 400
MAX_INSIDE = 25  # entries of a list or attributes of an object


class Recorder:
    def __init__(self, folder, is_ours, culprit, steps):
        self.folder, self.is_ours, self.culprit = folder, is_ours, culprit
        self.pid = os.getpid()
        self.steps = max(1_000, steps)
        self.events = deque()
        self.dropped = 0
        self.base = {}  # number of a frame -> its variables where the recording begins
        self.frames = {}  # number of a frame -> file, function, frame that called it, thread
        self.live = {}  # id(frame) -> [number, last seen variables]
        self.count = 0
        self.lock = threading.Lock()
        self.files, self.marks, self.done = {}, {}, False
        self.names = {}  # name -> 0: not of interest, 1: shown, 2: secret

    # -- while the program runs --

    def _names(self, frame, seen):
        """The variables that are new or different since the last look."""
        out, now, names = {}, frame.f_locals, self.names
        for name in now if len(now) <= MAX_NAMES else list(now)[:MAX_NAMES]:
            value = now[name]
            kind = type(value)
            old = seen.get(name)
            if kind in _FIXED:
                if old is not None and old[0] is value:
                    continue
                sign = value
            else:
                sign = _sign(value, kind)
                if old is not None and old[0] == sign:
                    continue
            shown = names.get(name)
            if shown is None:
                shown = names[name] = (
                    0 if name[:2] == "__" else 2 if self.culprit()._is_secret(name) else 1
                )
            if shown == 0 or kind is _Module:
                continue
            if callable(value) and frame.f_code.co_name == "<module>":
                continue
            text = "<hidden>" if shown == 2 else describe(self.culprit(), value)
            if old is None or old[1] != text:
                out[name] = text
            seen[name] = (sign, text)
        if len(seen) > len(now) or any(n not in now for n in seen):
            for name in [n for n in seen if n not in now]:
                del seen[name]
                out[name] = None
        return out

    def _add(self, number, line, kind, changed, extra=None):
        self.events.append((number, line, kind, changed, extra))
        if len(self.events) > self.steps:
            old = self.events.popleft()
            self.dropped += 1
            if old[2] == RETURN:
                self.base.pop(old[0], None)
            elif old[3]:
                self.base.setdefault(old[0], {}).update(old[3])

    def _parent(self, frame):
        back, left = frame.f_back, MAX_DEPTH
        while back is not None and left:
            known = self.live.get(id(back))
            if known is not None:
                return known[0]
            back, left = back.f_back, left - 1
        return None

    def trace(self, frame, event, _arg):
        code = frame.f_code
        if self.done or not self.is_ours(code.co_filename):
            return None
        with self.lock:
            again = self.live.get(id(frame))
            if again is None or not code.co_flags & _GENERATOR:
                self.count += 1
                again = [self.count, {}]
                self.live[id(frame)] = again
                number = self.files.setdefault(code.co_filename, len(self.files))
                name = getattr(code, "co_qualname", code.co_name).replace(".<locals>", "")
                self.frames[self.count] = (
                    number, name, self._parent(frame), threading.current_thread().name,
                )  # fmt: skip
                if len(self.frames) > 2 * self.steps:
                    self._forget()
            self._add(again[0], frame.f_lineno, CALL, self._names(frame, again[1]))
        return self.line

    def line(self, frame, event, arg):
        if self.done:
            return None
        with self.lock:
            known = self.live.get(id(frame))
            if known is None:
                return self.line
            number, seen = known
            if event == "line":
                self._add(number, frame.f_lineno, LINE, self._names(frame, seen))
            elif event == "exception":
                kind = arg[0]
                if not issubclass(kind, (StopIteration, StopAsyncIteration, GeneratorExit)):
                    text = self._message(kind, arg[1])
                    self._add(number, frame.f_lineno, RAISED, self._names(frame, seen), text)
            elif event == "return":
                changed = self._names(frame, seen)
                pause = frame.f_code.co_flags & _GENERATOR and arg is not None
                what = describe(self.culprit(), arg)
                self._add(number, frame.f_lineno, PAUSED if pause else RETURN, changed, what)
                if not pause:
                    self.live.pop(id(frame), None)
        return self.line

    def _message(self, kind, value):
        args = getattr(value, "args", ()) if isinstance(value, BaseException) else (value,)
        shown = ", ".join(self.culprit().show(a, 200) for a in args[:3])
        return f"{kind.__name__}: {shown}" if shown else kind.__name__

    def _forget(self):
        used = {e[0] for e in self.events} | {k[0] for k in self.live.values()}
        for number in list(used):  # and whoever called them
            while number in self.frames and self.frames[number][2] is not None:
                number = self.frames[number][2]
                used.add(number)
        self.frames = {n: f for n, f in self.frames.items() if n in used}

    # -- the end --

    def mark(self, found):
        """An error was reported: remember where in the recording that was."""
        self.marks.setdefault(self.dropped + len(self.events), []).append(found)

    def save(self):
        if self.done or os.getpid() != self.pid:  # a copy made by fork
            return
        self.done = True
        sys.settrace(None)
        threading.settrace(None)
        events = list(self.events)
        if not events:
            return
        self._forget()
        data = {
            "version": 1,
            "python": sys.version.split()[0],
            "command": [str(a) for a in getattr(sys, "orig_argv", sys.argv)][:50],
            "folder": os.getcwd(),
            "dropped": self.dropped,
            "files": sorted(self.files, key=lambda f: self.files[f]),
            "frames": self.frames,
            "base": {n: v for n, v in self.base.items() if n in self.frames},
            "found": [[max(0, at - self.dropped), f] for at, fs in self.marks.items() for f in fs],
            "events": events,
        }
        place = os.path.join(self.folder, f"{self.pid}.json")
        fd = os.open(place + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
            json.dump(data, fh, separators=(",", ":"), default=str)
        os.replace(place + ".part", place)


def _sign(value, kind):
    """Different when what is shown of the value is different. Much faster than showing it, and
    it holds on to no object of the program: that would change when the program frees it."""
    if kind is dict:
        inside = value
        parts = value.values()
    elif kind in _HOLDERS:
        inside = parts = value
    else:
        inside = (
            getattr(value, "__dict__", None) if "__getattribute__" not in kind.__dict__ else None
        )
        if type(inside) is not dict:
            return id(value)
        parts = inside.values()
    out = [id(value), len(inside)]
    if len(inside) > MAX_INSIDE:
        parts = islice(parts, MAX_INSIDE)
    for v in parts:
        k = type(v)
        out.append(v if k in _FIXED else (id(v), len(v)) if k in _HOLDERS else id(v))
    return out


def describe(module, value):
    """Without the name of the file that was started, which says nothing."""
    out = _described(module, value)
    if isinstance(out, str):
        return out.replace("__main__.", "")
    return [out[0].replace("__main__.", ""), [[k, v.replace("__main__.", "")] for k, v in out[1]]]


def _described(module, value):
    """A value as text, or [text, [[name, text], ...]] when there is something inside."""
    kind, show, secret = type(value), module.show, module._is_secret
    if kind in _FIXED:
        return show(value, 300)
    if kind in (list, tuple, set, frozenset):
        if not value:
            return show(value)
        first = list(islice(value, MAX_INSIDE))
        return [show(value), [[str(i), show(v, 120, 0)] for i, v in enumerate(first)]]
    if kind is dict:
        if not value:
            return show(value)
        first = list(islice(value.items(), MAX_INSIDE))
        return [
            show(value),
            [[show(k, 60, 1), "<hidden>" if secret(k) else show(v, 120, 0)] for k, v in first],
        ]
    text = show(value)
    if not text.endswith(" object") or "__getattribute__" in kind.__dict__:
        return text
    try:
        own = object.__getattribute__(value, "__dict__")
    except Exception:  # loglens: ok
        return text
    if type(own) is not dict or not own:
        return text
    inside = [
        [k, "<hidden>" if secret(k) else show(v, 120, 0)]
        for k, v in islice(list(own.items()), MAX_INSIDE)
        if isinstance(k, str)
    ]
    short = ", ".join(f"{k}={v if len(v) < 40 else v[:39] + '…'}" for k, v in inside[:4])
    return [f"{kind.__qualname__}({short}{', …' if len(own) > 4 else ''})", inside]


def start(folder, is_ours, culprit):
    try:
        steps = int(os.environ.get("LOGLENS_RECORD_STEPS") or 100_000)
    except ValueError:
        steps = 100_000
    recorder = Recorder(folder, is_ours, culprit, steps)
    atexit.register(recorder.save)

    def wait_for_stop():  # a server never ends by itself: who recorded it says when
        import time

        while not recorder.done:
            if os.path.exists(os.path.join(folder, "stop")):
                with recorder.lock:
                    recorder.save()
            time.sleep(0.2)

    threading.Thread(target=wait_for_stop, name="loglens", daemon=True).start()
    sys.settrace(recorder.trace)
    threading.settrace(recorder.trace)
    return recorder
