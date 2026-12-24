"""``loglens lsp``: LogLens inside the editor, for every editor that speaks the Language Server
Protocol (VS Code, Cursor, JetBrains, Neovim, Zed, Sublime, Emacs).

It shows, at the line itself:

* errors that your programs really had, from `loglens debug`, `loglens dev` and the SDK: a mark
  where it broke and one where it comes from,
* what `loglens review` finds in the lines that you changed, while you write.

Speaks JSON-RPC over standard input and output. Nothing leaves the computer.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any
from urllib.parse import quote, unquote, urlsplit

from loglens._version import __version__

ERROR, WARNING, INFORMATION, HINT = 1, 2, 3, 4
MAX_AGE = 14 * 86_400  # older errors are not shown in the code any more
SERVER_EVERY = 20.0  # seconds between two looks at the server in LOGLENS_URL


def to_path(uri: str) -> str:
    parts = urlsplit(uri)
    path = unquote(parts.path)
    if parts.netloc and parts.netloc != "localhost":  # \\server\share, \\wsl$\Ubuntu
        return f"//{unquote(parts.netloc)}{path}".replace("/", os.sep)
    if os.name == "nt" or re.match(r"^/[A-Za-z]:", path):
        path = path.lstrip("/").replace("/", os.sep)
    return path


def to_uri(path: str) -> str:
    path = path.replace("\\", "/")
    if path.startswith("//"):
        return "file:" + quote(path)
    return "file://" + quote(path if path.startswith("/") else "/" + path)


class Server:
    def __init__(self, source: IO[bytes], sink: IO[bytes], poll: float = 2.0):
        self.source, self.sink, self.poll = source, sink, poll
        self.root = os.getcwd()
        self.texts: dict[str, str] = {}
        self.shown: dict[str, str] = {}  # uri -> what was sent, to send only changes
        self.runtime: dict[str, list[dict[str, Any]]] = {}  # path -> diagnostics
        self.events: dict[str, dict[str, Any]] = {}
        self._of_server: list[dict[str, Any]] = []
        self._server_at = 0.0
        self._write = threading.Lock()
        self._state = threading.RLock()
        self._wake = threading.Event()
        self._changed: dict[str, float] = {}
        self._stop = False
        self._index: Any = None
        self._index_at = 0.0
        self._packages: set[str] | None = None
        self.stopped_cleanly = False

    # -- the protocol ----------------------------------------------------------

    def _read(self) -> dict[str, Any] | None:
        size = 0
        while True:
            line = self.source.readline(10_000)
            if not line:
                return None
            if line in (b"\r\n", b"\n"):
                break
            name, _, value = line.decode("ascii", "replace").partition(":")
            if name.lower() == "content-length":
                size = int(value) if value.strip().isdigit() else 0
        if not 0 < size <= 50_000_000:
            return {}
        body = self.source.read(size)
        try:
            message = json.loads(body)
        except ValueError:
            return {}
        return message if isinstance(message, dict) else {}

    def send(self, message: dict[str, Any]) -> None:
        body = json.dumps({"jsonrpc": "2.0", **message}, ensure_ascii=False).encode()
        with self._write:
            try:
                self.sink.write(b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
                self.sink.flush()
            except (OSError, ValueError):
                self._stop = True

    def serve(self) -> int:
        worker = threading.Thread(target=self._work, daemon=True, name="loglens-lsp")
        worker.start()
        while not self._stop:
            message = self._read()
            if message is None:
                break
            method, params = message.get("method"), message.get("params") or {}
            if method == "exit":
                break
            if not method:
                continue
            handler = _METHODS.get(method)
            if "id" not in message:
                if handler is not None:
                    self._safely(handler, params)
                continue
            if handler is None:
                self.send(
                    {
                        "id": message["id"],
                        "error": {"code": -32601, "message": f"no method {method}"},
                    }
                )
                continue
            try:
                self.send({"id": message["id"], "result": handler(self, params)})
            except Exception as exc:  # noqa: BLE001 — one bad request must not end the server
                self.send({"id": message["id"], "error": {"code": -32603, "message": str(exc)}})
        self._stop = True
        self._wake.set()
        return 0 if self.stopped_cleanly else 1

    def _safely(self, handler: Any, params: dict[str, Any]) -> None:
        try:
            handler(self, params)
        except Exception as exc:  # noqa: BLE001
            self.log(f"{type(exc).__name__}: {exc}")

    def log(self, text: str) -> None:
        self.send(
            {"method": "window/logMessage", "params": {"type": 3, "message": f"LogLens: {text}"}}
        )

    # -- requests --------------------------------------------------------------

    def initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        folders = params.get("workspaceFolders") or []
        uri = folders[0]["uri"] if folders else params.get("rootUri")
        if uri:
            self.root = to_path(uri)
        from loglens.infrastructure.git_info import root as git_root

        found = git_root(self.root)
        # git resolves links; keep the editor's own spelling when it is the same folder.
        if found and not os.path.samefile(found, self.root):
            self.root = found
        return {
            "serverInfo": {"name": "LogLens", "version": __version__},
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 1, "save": True},
                "hoverProvider": True, "codeActionProvider": {"codeActionKinds": ["quickfix"]},
                "executeCommandProvider": {"commands": ["loglens.markFixed", "loglens.server.refresh"]},
            },
        }  # fmt: skip

    def shutdown(self, _params: Any) -> None:
        self.stopped_cleanly = True

    def did_open(self, params: dict[str, Any]) -> None:
        doc = params["textDocument"]
        with self._state:
            self.texts[doc["uri"]] = doc["text"]
            self._changed[doc["uri"]] = 0.0
        self._wake.set()

    def did_change(self, params: dict[str, Any]) -> None:
        uri = params["textDocument"]["uri"]
        with self._state:
            self.texts[uri] = params["contentChanges"][-1]["text"]
            self._changed[uri] = time.monotonic() + 0.4  # wait until the typing pauses
        self._wake.set()

    def did_save(self, params: dict[str, Any]) -> None:
        with self._state:
            self._changed[params["textDocument"]["uri"]] = 0.0
            self._index = None  # other files may see this one differently now
        self._wake.set()

    def did_close(self, params: dict[str, Any]) -> None:
        uri = params["textDocument"]["uri"]
        with self._state:
            self.texts.pop(uri, None)
            self._changed.pop(uri, None)
        self.publish(uri, [])

    def hover(self, params: dict[str, Any]) -> dict[str, Any] | None:
        path, line = to_path(params["textDocument"]["uri"]), params["position"]["line"]
        with self._state:
            here = [
                d for d in self.runtime.get(_same(path), []) if d["range"]["start"]["line"] == line
            ]
            entries = [
                self.events[d["data"]["event"]] for d in here if d["data"]["event"] in self.events
            ]
        if not entries:
            return None
        return {
            "contents": {
                "kind": "markdown",
                "value": "\n\n---\n\n".join(map(self._story, entries[:3])),
            }
        }

    def _story(self, e: dict[str, Any]) -> str:
        rows = [f"**{_md(e['error'])}**", _md(e.get("why", ""))]
        for s in e.get("steps", []):
            rows.append(
                f"- `{os.path.basename(s['place']['file'])}:{s['place']['line']}` {_md(s['what'])}"
            )
        if e.get("values"):
            rows.append(
                "\n"
                + "  \n".join(
                    f"`{k}` = `{str(v).replace('`', '')}`" for k, v in list(e["values"].items())[:8]
                )
            )
        when = time.strftime("%d %b %H:%M", time.localtime(e.get("last", 0)))
        more = f", release {e['releases'][-1]}" if e.get("releases") else ""
        rows.append(
            f"\n*{_times(e.get('count', 1))}, last {when} in {_md(e.get('app', ''))}{_md(more)}*"
        )
        return "\n".join(r for r in rows if r)

    def code_action(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        for d in params.get("context", {}).get("diagnostics", []):
            data = d.get("data") or {}
            if d.get("source") != "LogLens":
                continue
            if "event" in data:
                arguments = [data["app"], data["event"]]
                out.append({"title": "LogLens: this error is fixed", "kind": "quickfix", "diagnostics": [d],
                            "command": {"title": "Fixed", "command": "loglens.markFixed", "arguments": arguments}})  # fmt: skip
            elif params["textDocument"]["uri"] in self.texts:
                uri, line = params["textDocument"]["uri"], d["range"]["start"]["line"]
                text = self.texts[uri].splitlines()[line]
                mark = (
                    "//"
                    if not uri.endswith((".py", ".rb", ".sh", ".yml", ".yaml", ".toml"))
                    else "#"
                )
                end = {"line": line, "character": _utf16(text)}
                edit = {"range": {"start": end, "end": end}, "newText": f"  {mark} loglens: ok"}
                out.append({"title": f"LogLens: allow this here ({d.get('code')})", "kind": "quickfix", "diagnostics": [d],
                            "edit": {"changes": {uri: [edit]}}})  # fmt: skip
        return out

    def execute(self, params: dict[str, Any]) -> bool:
        if params.get("command") == "loglens.markFixed":
            from loglens.application.events import mark_fixed

            app, fingerprint = params["arguments"]
            mark_fixed(str(app), str(fingerprint))
            self._server_at = 0.0
        self._refresh_runtime()
        return True

    # -- the work --------------------------------------------------------------

    def _work(self) -> None:
        next_look = 0.0
        while not self._stop:
            now = time.monotonic()
            with self._state:
                due = [u for u, t in self._changed.items() if t <= now]
                for uri in due:
                    del self._changed[uri]
                waiting = min(self._changed.values(), default=now + self.poll)
            for uri in due:
                self._check(uri)
            if now >= next_look:
                try:
                    self._refresh_runtime()
                except Exception as exc:  # noqa: BLE001
                    self.log(str(exc))
                next_look = now + self.poll
            self._wake.wait(max(0.02, min(waiting, next_look) - time.monotonic()))
            self._wake.clear()

    def _check(self, uri: str) -> None:
        text = self.texts.get(uri)
        if text is None:
            return
        try:
            self.publish(uri, self._runtime_for(uri) + self._review(to_path(uri), text))
        except Exception as exc:  # noqa: BLE001 — half-written code can be anything
            self.log(f"{type(exc).__name__}: {exc}")

    def _review(self, path: str, text: str) -> list[dict[str, Any]]:
        from loglens.application import review as app_review
        from loglens.detection import review as rules
        from loglens.infrastructure.git_info import git

        try:
            relative = os.path.relpath(path, self.root).replace(os.sep, "/")
        except ValueError:
            return []
        if relative.startswith("..") or git(self.root, "check-ignore", "-q", relative) is not None:
            return []
        lines = text.splitlines()
        old = git(self.root, "show", f"HEAD:{relative}")
        added = _new_lines((old or "").splitlines(), lines)
        if not added:
            return []
        found = list(rules.review_lines(relative, lines, added))
        if relative.endswith(".py"):
            if self._index is None or time.monotonic() - self._index_at > 60:
                tree = app_review.Tree(self.root, "")
                self._index, self._index_at = app_review.Index(tree), time.monotonic()
                self._packages = app_review.packages_of(tree)
            index = self._index
            mine = rules.review_python(
                relative, text, added, index.lookup, self._packages, index.local
            )
            found += [f for f in mine if f.rule != "syntax-error"]  # the editor says so itself
        severity = {rules.HIGH: ERROR, rules.MEDIUM: WARNING, rules.LOW: INFORMATION}
        return [
            _diagnostic(
                lines, f.line, severity[f.severity], f"{f.message} {f.fix}".strip(), f.rule, {}
            )
            for f in found
        ]

    def _runtime_for(self, uri: str) -> list[dict[str, Any]]:
        with self._state:
            return list(self.runtime.get(_same(to_path(uri)), []))

    def _refresh_runtime(self) -> None:
        from loglens.application.events import gather, of_server

        found: dict[str, list[dict[str, Any]]] = {}
        events = {}
        if time.monotonic() >= self._server_at:  # the server is asked less often
            self._server_at = time.monotonic() + SERVER_EVERY
            try:
                self._of_server = of_server()
            except Exception as exc:  # noqa: BLE001 — errors of this computer still show
                self.log(f"The LogLens server does not answer: {exc}")
        for e in gather(self._of_server):
            if time.time() - e.get("last", 0) > MAX_AGE:
                continue
            broke, cause = self._locate(e.get("broke")), self._locate(e.get("cause"))
            if broke is None and cause is None:
                continue
            events[e["fingerprint"]] = e
            data = {"event": e["fingerprint"], "app": e["app"]}
            times = f" ({e['count']} times)" if e.get("count", 1) > 1 else ""
            if broke:
                path, lines, n = broke
                d = _diagnostic(
                    lines,
                    n,
                    ERROR,
                    f"{e['error']}{times}. {e.get('why', '')}".strip(),
                    "runtime error",
                    data,
                )
                if cause:
                    d["relatedInformation"] = [_related(cause, "It comes from here")]
                found.setdefault(_same(path), []).append(d)
            if cause:
                path, lines, n = cause
                what = e["steps"][0]["what"] if e.get("steps") else ""
                d = _diagnostic(
                    lines,
                    n,
                    WARNING,
                    f"This leads to {e['error']}{times}. {what}".strip(),
                    "cause of an error",
                    data,
                )
                if broke:
                    d["relatedInformation"] = [_related(broke, "It breaks here")]
                found.setdefault(_same(path), []).append(d)
        with self._state:
            before, self.runtime, self.events = self.runtime, found, events
            opened = {_same(to_path(u)): u for u in self.texts}
        for path in before.keys() | found.keys():
            if before.get(path) == found.get(path):
                continue
            if path in opened:
                self._check(opened[path])
            else:
                self.publish(to_uri(path), found.get(path, []))

    def _locate(self, place: dict[str, Any] | None) -> tuple[str, list[str], int] | None:
        """The file of this project that an error names, which may have run on another computer,
        and the line, which may have moved since."""
        if not place or not place.get("line"):
            return None
        named = str(place["file"]).replace("\\", "/")
        path = None
        if os.path.isfile(named) and _same(named).startswith(_same(self.root) + os.sep):
            path = named
        else:
            parts = named.split("/")
            for start in range(1, len(parts)):  # /srv/app/shop/cart.py -> shop/cart.py
                candidate = os.path.join(self.root, *parts[start:])
                if ".." not in parts and os.path.isfile(candidate):
                    path = candidate
                    break
        if path is None:
            return None
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        n, code = int(place["line"]), str(place.get("code") or "").strip()
        if code and not (0 < n <= len(lines) and lines[n - 1].strip()[:200] == code):
            same = [i for i, text in enumerate(lines, 1) if text.strip()[:200] == code]
            if not same:
                return None  # the line was changed: it may be fixed
            n = min(same, key=lambda i: abs(i - n))
        return (path, lines, n) if 0 < n <= len(lines) else None

    def publish(self, uri: str, diagnostics: list[dict[str, Any]]) -> None:
        text = json.dumps(diagnostics, sort_keys=True)
        if self.shown.get(uri, "[]") == text:
            return
        self.shown[uri] = text
        self.send(
            {
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": uri, "diagnostics": diagnostics},
            }
        )


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def _same(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _md(text: str) -> str:
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", str(text))


def _utf16(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _diagnostic(
    lines: list[str], line: int, severity: int, message: str, code: str, data: dict
) -> dict[str, Any]:
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    start = _utf16(text[: len(text) - len(text.lstrip())])
    return {
        "range": {"start": {"line": line - 1, "character": start}, "end": {"line": line - 1, "character": _utf16(text.rstrip())}},
        "severity": severity, "source": "LogLens", "code": code, "message": message[:1_000], "data": data,
    }  # fmt: skip


def _related(place: tuple[str, list[str], int], message: str) -> dict[str, Any]:
    path, lines, n = place
    return {
        "location": {"uri": to_uri(path), "range": _diagnostic(lines, n, 1, "", "", {})["range"]},
        "message": message,
    }


def _new_lines(old: list[str], new: list[str]) -> set[int]:
    import difflib

    if not old:
        return set(range(1, len(new) + 1))
    out: set[int] = set()
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=len(old) + len(new) > 4_000)
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            out.update(range(j1 + 1, j2 + 1))
    return out


_METHODS: dict[str, Any] = {
    "initialize": Server.initialize, "initialized": lambda _s, _p: None, "shutdown": Server.shutdown,
    "textDocument/didOpen": Server.did_open, "textDocument/didChange": Server.did_change,
    "textDocument/didSave": Server.did_save, "textDocument/didClose": Server.did_close,
    "textDocument/hover": Server.hover, "textDocument/codeAction": Server.code_action,
    "workspace/executeCommand": Server.execute,
}  # fmt: skip


def main() -> int:
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # a stray print must not get between the messages
    code = Server(source, sink).serve()
    os._exit(code)  # threads may still write; Python cannot shut down around that
