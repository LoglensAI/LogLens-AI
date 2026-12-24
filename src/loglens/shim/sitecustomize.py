"""Loaded by Python itself at the start of a program that runs under `loglens debug`.

It writes a diagnosis of every exception that ends the program or a thread, fails a test, or is
logged, to the file named in LOGLENS_DEBUG_OUT. It must never change what the program does, and
never fail. It works in projects that don't have LogLens installed.
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _install(out):
    import json
    import threading
    from collections import deque

    state = {"module": None, "recorder": None}
    history = deque(maxlen=400)

    def culprit():
        if state["module"] is None:
            import importlib.util

            path = os.environ["LOGLENS_DEBUG_CULPRIT"]
            spec = importlib.util.spec_from_file_location("_loglens_culprit", path)
            module = importlib.util.module_from_spec(spec)
            sys.modules["_loglens_culprit"] = module
            spec.loader.exec_module(module)
            state["module"] = module
        return state["module"]

    def report(exc, how):
        if exc is None or isinstance(exc, (KeyboardInterrupt, SystemExit, GeneratorExit)):
            return
        if getattr(exc, "_loglens_seen", False):
            return
        try:  # on the exception itself: holding on to it would keep its frames alive
            exc._loglens_seen = True
        except Exception:  # loglens: ok
            pass
        tracer = sys.gettrace()
        ours = tracer is watch or state["recorder"] is not None
        if ours:
            sys.settrace(None)
        try:
            found = culprit().diagnose(exc).as_dict()
            found["how"] = how
            found["history"] = list(history)[-30:]
            if state["recorder"] is not None:
                state["recorder"].mark(found)
            line = (json.dumps(found, default=str) + "\n").encode("utf-8", "replace")
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
        except Exception:  # never stand in the way of the program
            if os.environ.get("LOGLENS_DEBUG"):
                raise
        finally:
            if ours:
                sys.settrace(tracer)

    # -- the last lines that ran, with what they changed (`loglens debug --steps`) --

    root = os.environ.get("LOGLENS_DEBUG_STEPS", "")
    inside = os.path.join(os.path.normcase(os.path.realpath(root)), "") if root else ""
    ours = {}  # file name -> whether it is code of the project

    def is_ours(file):
        if file not in ours:
            path = os.path.normcase(os.path.realpath(file))
            ours[file] = path.startswith(inside) and culprit().is_own(file)
        return ours[file]

    before = {}

    def changes(frame):
        show, secret = culprit().show, culprit()._is_secret
        now, key = {}, id(frame)
        for name, value in list(frame.f_locals.items())[:40]:
            if not name.startswith("__") and not callable(value):
                now[name] = "<hidden>" if secret(name) else show(value, 60)
        old = before.get(key, {})
        before[key] = now
        return {n: v for n, v in now.items() if old.get(n) != v}

    def watch_lines(frame, event, _arg):
        if event == "line":
            if history and history[-1][3] == id(frame):
                history[-1][4].update(changes(frame))
            history.append([frame.f_code.co_filename, frame.f_lineno, frame.f_code.co_name,
                            id(frame), {}])  # fmt: skip
        elif event == "return":
            before.pop(id(frame), None)
        return watch_lines

    def watch(frame, _event, _arg):
        file = frame.f_code.co_filename
        if is_ours(file):
            before[id(frame)] = {}
            changed = changes(frame)
            history.append([file, frame.f_lineno, frame.f_code.co_name, id(frame), changed])
            return watch_lines
        return None

    # -- the places where exceptions end up --

    old_hook = sys.excepthook

    def excepthook(kind, exc, tb):
        report(exc if exc is not None else kind(), "crash")
        old_hook(kind, exc, tb)

    sys.excepthook = excepthook
    old_thread_hook = threading.excepthook

    def thread_hook(args):
        report(args.exc_value, "crash in a thread")
        old_thread_hook(args)

    threading.excepthook = thread_hook

    def on_logging(logging):
        old_factory = logging.getLogRecordFactory()

        def factory(name, level, fn, lno, msg, args, exc_info, *rest, **kw):
            if exc_info and level >= logging.ERROR:
                info = sys.exc_info() if exc_info is True else exc_info
                report(info if isinstance(info, BaseException) else info[1], "logged")
            return old_factory(name, level, fn, lno, msg, args, exc_info, *rest, **kw)

        logging.setLogRecordFactory(factory)

    import logging

    on_logging(logging)
    sys.modules["_loglens_report"] = report  # for the pytest part
    record = os.environ.get("LOGLENS_RECORD", "")
    if root and record:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_loglens_recorder", os.path.join(_HERE, "loglens_recorder.py")
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        state["recorder"] = module.start(record, is_ours, culprit)
    elif root:
        sys.settrace(watch)
        threading.settrace(watch)


def _next_sitecustomize():
    """Run the sitecustomize that this one hides, if there is one."""
    import importlib.machinery
    import importlib.util

    paths = [p for p in sys.path if os.path.abspath(p or ".") != _HERE]
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", paths)
    if spec is not None and spec.loader is not None:
        module = importlib.util.module_from_spec(spec)
        sys.modules["sitecustomize"] = module
        spec.loader.exec_module(module)


if os.environ.get("LOGLENS_DEBUG_OUT") and sys.version_info >= (3, 10):
    try:
        _install(os.environ["LOGLENS_DEBUG_OUT"])
    except Exception:
        if os.environ.get("LOGLENS_DEBUG"):
            raise
try:
    _next_sitecustomize()
except ImportError:
    pass
