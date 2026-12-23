"""``loglens mcp``: lets AI coding assistants use LogLens.

Speaks the Model Context Protocol over standard input and output, both the stateless
version of 2026-07-28 and the older ones that start with ``initialize``.
"""

from __future__ import annotations

import contextlib
import fnmatch
import io
import json
import os
import shlex
import sys
import threading
from collections.abc import Callable
from typing import Any

import typer

from loglens import __version__
from loglens.interface import ui

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_VERSION = "io.modelcontextprotocol/protocolVersion"
_INSTRUCTIONS = (
    "Run tests and builds with run_command. When one fails, call find_cause before changing "
    "anything: it proves which edit, package or setting broke it, so you don't have to guess. "
    "Before you say that a change works, call prove_changes to see which edits no test checks."
)


def _tool(name: str, title: str, description: str, properties: dict, required: list[str], **hints):
    return {
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required,
                        "additionalProperties": False},
        "annotations": hints,
    }  # fmt: skip


_COMMAND = {"type": "string", "description": "The command as typed in a shell, e.g. 'pytest -q'."}

TOOLS = [
    _tool(
        "run_command", "Run a command",
        "Run a test, build or script. LogLens remembers good runs. On failure you get only the "
        "lines that are new since it last worked, what changed, and a known fix if there is one.",
        {"command": _COMMAND}, ["command"], readOnlyHint=False, destructiveHint=False,
    ),
    _tool(
        "find_cause", "Find what broke it",
        "Prove which change broke a command: a line, a Python package version or a setting. "
        "Runs it repeatedly in private copies; the project is not touched. Use it right after "
        "run_command failed.",
        {"command": _COMMAND}, ["command"], readOnlyHint=True,
    ),
    _tool(
        "undo_cause", "Undo what broke it",
        "Take out only the change that find_cause proved, keep all other work, and check that "
        "it helped. Everything is put back if it did not.",
        {}, [], readOnlyHint=False, destructiveHint=True,
    ),
    _tool(
        "prove_changes", "Check what is tested",
        "List the edits since the last commit that no test checks, and say whether new tests "
        "would fail without the change.",
        {"command": _COMMAND}, ["command"], readOnlyHint=True,
    ),
    _tool(
        "analyze_log", "Analyze a log file",
        "Group the unusual lines of a log file inside the project into incidents.",
        {"path": {"type": "string", "description": "Path inside the project."}}, ["path"],
        readOnlyHint=True,
    ),
]  # fmt: skip


class Refused(Exception):
    """A request the server does not carry out; the text goes back to the assistant."""


def _words(command: str) -> list[str]:
    """Like ``shlex.split``, but on Windows a backslash is a part of a path."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=False)
    lexer.whitespace_split, lexer.commenters = True, ""
    if os.name == "nt":
        lexer.escape = ""
    return list(lexer)


class Server:
    def __init__(self, allow: list[str], allow_any: bool, sealed: bool):
        self.allow, self.allow_any, self.sealed = allow, allow_any, sealed
        self.handlers: dict[str, Callable[[dict], dict]] = {
            "run_command": self.run_command,
            "find_cause": self.find_cause,
            "undo_cause": self.undo_cause,
            "prove_changes": self.prove_changes,
            "analyze_log": self.analyze_log,
        }

    # -- what an assistant may run ------------------------------------------- #

    def check_command(self, args: dict) -> tuple[list[str], bool]:
        command = str(args.get("command", "")).strip()
        if not command:
            raise Refused("No command given.")
        try:
            argv = _words(command)
        except ValueError as exc:
            raise Refused(f"This command cannot be read: {exc}") from None
        chained = any(ch in command for ch in ";|&<>`$\n")
        if not self.allow_any:
            from loglens.application.run_memory import command_text

            known = self._known()
            # Other quotes are the same command, as long as no shell reads it.
            matches = (
                command in known
                or (not chained and command_text(argv) in known)
                or (not chained and any(fnmatch.fnmatch(command, p) for p in self.allow))
            )
            if not matches:
                listed = ", ".join(sorted([*known, *self.allow])[:12]) or "none yet"
                raise Refused(
                    f"'{command}' is not allowed. Allowed: {listed}. The user can allow more: run "
                    "it once with `loglens run`, add it to [check] in .loglens.toml, or start "
                    "`loglens mcp --allow 'pytest*'`."
                )
        return ([command], True) if chained else (argv, False)

    def _known(self) -> set[str]:
        """Commands that the user ran under LogLens here, and those of the project file."""
        from loglens.application.run_memory import RunMemory, _load, command_text
        from loglens.application.settings import load_settings

        found = {c.run for c in load_settings(os.getcwd()).checks}
        for path in RunMemory(os.getcwd()).project.dir.glob("cmd-*.json"):
            record = _load(path, {})
            if record.get("argv") and record.get("by") != "mcp":
                found.add(command_text(record["argv"]))
        return found

    # -- tools ----------------------------------------------------------------- #

    def _quiet(self, *args: str) -> dict:
        """Run one of our own commands and return its JSON output."""
        from typer.testing import CliRunner

        from loglens.interface.cli import app

        result = CliRunner().invoke(app, list(args))
        lines = [x for x in result.stdout.splitlines() if x.startswith("{")]
        if not lines:
            raise Refused(result.output.strip()[-1500:] or "It did not work.")
        return json.loads(lines[-1])

    def run_command(self, args: dict) -> dict:
        argv, _shell = self.check_command(args)
        flags = ["--sealed"] if self.sealed else []
        os.environ["LOGLENS_RUN_BY"] = "mcp"
        data = self._quiet("run", "--json", *flags, "--", *argv)
        data.pop("blame", None)
        if data["status"] == "failed":
            data["next"] = "Call find_cause with the same command."
        return data

    def find_cause(self, args: dict) -> dict:
        argv, _shell = self.check_command(args)
        flags = ["--sealed"] if self.sealed else []
        data = self._quiet("blame", "--yes", "--json", *flags, "--", *argv)
        if data["verdict"] == "found":
            data["next"] = "Fix this change, or call undo_cause to take only this out."
        return data

    def undo_cause(self, _args: dict) -> dict:
        from typer.testing import CliRunner

        from loglens.interface.cli import app

        result = CliRunner().invoke(app, ["undo", "--yes"])
        return {"worked": result.exit_code == 0, "output": result.output.strip()[-3000:]}

    def prove_changes(self, args: dict) -> dict:
        argv, _shell = self.check_command(args)
        flags = ["--sealed"] if self.sealed else []
        return self._quiet("prove", "--yes", "--json", *flags, "--", *argv)

    def analyze_log(self, args: dict) -> dict:
        root = os.path.realpath(os.getcwd())
        path = os.path.realpath(os.path.join(root, str(args.get("path", ""))))
        if not path.startswith(root + os.sep) or not os.path.isfile(path):
            raise Refused("Only files inside the project can be read.")
        from loglens.application.api import analyze
        from loglens.domain.redact import redact

        result = analyze(path)
        families = [
            {"level": g.level, "count": g.count, "message": redact(g.representative.message)[:300]}
            for g in result.groups[:20]
        ]
        return {**result.summary(), "incidents": families}

    # -- protocol ---------------------------------------------------------------- #

    def handle(self, message: dict) -> dict | None:
        """The answer to one message, or None when there is none to give."""
        if "id" not in message:
            return None
        method, params = message.get("method", ""), message.get("params") or {}
        meta = params.get("_meta") or {}
        version = meta.get(_VERSION)
        modern = version is not None or method == "server/discover"
        if modern and version != MODERN:
            return self._error(
                message, -32022, "Unsupported protocol version",
                {"supported": [MODERN, *LEGACY], "requested": str(version)},
            )  # fmt: skip
        info = {"name": "loglens", "title": "LogLens", "version": __version__}
        extra: dict[str, Any] = {"resultType": "complete"} if modern else {}
        if modern:
            extra["_meta"] = {"io.modelcontextprotocol/serverInfo": info}
        cached = {"ttlMs": 3_600_000, "cacheScope": "private"} if modern else {}
        if method == "server/discover":
            result: dict = {"supportedVersions": [MODERN], "capabilities": {"tools": {}},
                            "instructions": _INSTRUCTIONS, **cached}  # fmt: skip
        elif method == "initialize":
            wanted = params.get("protocolVersion")
            result = {"protocolVersion": wanted if wanted in LEGACY else LEGACY[0],
                      "capabilities": {"tools": {}}, "serverInfo": info,
                      "instructions": _INSTRUCTIONS}  # fmt: skip
        elif method == "ping" and not modern:
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS, **cached}
        elif method == "tools/call":
            handler = self.handlers.get(params.get("name", ""))
            if handler is None:
                return self._error(message, -32602, f"Unknown tool: {params.get('name')}")
            result = self._call(handler, params.get("arguments") or {})
        else:
            return self._error(message, -32601, f"Method not found: {method}")
        return {"jsonrpc": "2.0", "id": message["id"], "result": {**result, **extra}}

    def _call(self, handler: Callable[[dict], dict], args: dict) -> dict:
        from loglens.application import audit

        name = next(k for k, v in self.handlers.items() if v == handler)
        failed = False
        try:
            # Nothing but protocol messages may reach the real standard output.
            with contextlib.redirect_stdout(io.StringIO()):
                data = handler(args)
        except Refused as exc:
            data, failed = {"error": str(exc)}, True
        except Exception as exc:  # noqa: BLE001 — one bad call must not end the server
            data, failed = {"error": f"{type(exc).__name__}: {exc}"}, True
        audit.record(
            "mcp", name, "refused" if failed else "ok", command=str(args.get("command", ""))
        )
        text = json.dumps(data, ensure_ascii=False)
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": data,
            "isError": failed,
        }

    @staticmethod
    def _error(message: dict, code: int, text: str, data: dict | None = None) -> dict:
        error: dict = {"code": code, "message": text}
        if data:
            error["data"] = data
        return {"jsonrpc": "2.0", "id": message.get("id"), "error": error}


def serve(server: Server, source, sink) -> None:
    """Answer messages line by line until the client closes the connection."""
    lock = threading.Lock()  # one call at a time: they share the project's folder

    def reply(answer: dict | None) -> None:
        if answer is not None:
            sink.write(json.dumps(answer, ensure_ascii=False) + "\n")
            sink.flush()

    for line in source:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError
        except ValueError:
            reply(Server._error({}, -32700, "Parse error"))
            continue
        with lock:
            reply(server.handle(message))


def mcp(
    allow: list[str] = typer.Option(
        [], "--allow", help="Also allow commands that match this pattern, e.g. 'pytest*'."
    ),
    allow_any: bool = typer.Option(False, "--allow-any", help="Allow every command."),
    sealed: bool = typer.Option(
        False, "--sealed", help="Run them without network, secrets or writes outside (Linux)."
    ),
    show_config: bool = typer.Option(False, "--config", help="Print the settings for your editor."),
) -> None:
    """Give your AI coding assistant proof instead of guesses.

    Starts a server that Claude Code, Cursor, VS Code and other MCP clients can use to run
    your tests, find the exact change that broke them, and check what is really tested.
    An assistant may run only commands you ran with `loglens run`, those in .loglens.toml,
    and those you allow here.
    """
    if show_config:
        flags = [*(f for a in allow for f in ("--allow", a)), *(["--sealed"] if sealed else [])]
        entry = {"command": "loglens", "args": ["mcp", *flags]}
        ui.out.print("For Claude Code:", markup=False)
        ui.out.print(
            f"  claude mcp add loglens -- loglens mcp {shlex.join(flags)}".rstrip(), markup=False
        )
        ui.out.print("\nFor other editors, in their MCP settings:", markup=False)
        print(json.dumps({"mcpServers": {"loglens": entry}}, indent=2))
        return
    sealed = sealed or ui.must_seal()
    if sealed:
        from loglens.infrastructure.seal import available

        problem = available()
        if problem:
            ui.stop(problem)
    source = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
    sink = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n", write_through=True)
    serve(Server(allow, allow_any, sealed), source, sink)


def register(app: typer.Typer) -> None:
    app.command(rich_help_panel=ui.EVERYDAY)(mcp)
