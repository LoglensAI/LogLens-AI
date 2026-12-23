"""Rules for good logging in source code.

A log is only as useful as the lines the code writes. These rules find what makes logs
dangerous (secrets), silent (errors that vanish) or useless (messages that say nothing
or that cannot be grouped). Python is read as a syntax tree; for JavaScript and
TypeScript only the rules that can be read reliably from the text are used.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass

RULES = {
    "secret": "a secret is written to the log",
    "silent": "an error is caught and vanishes",
    "no-trace": "an error is logged without its traceback",
    "not-grouped": "values are glued into the message, so equal messages can't be grouped",
    "says-nothing": "the message does not say what happened",
}
HIGH = {"secret", "silent"}
_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}
_LOGGER = re.compile(r"(?i)^(?:_?log(?:ger|ging)?|.*_log(?:ger)?|.*logger)$")
_SECRET = re.compile(
    r"(?i)^(?:.*_)?(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|refresh_?token|"
    r"token|private_?key|client_secret|credentials?|authorization|cvv|card_?number|ssn)$"
)
_FINE = re.compile(r"(?i)redact|mask|hash|len|bool|type|fingerprint|exists|is_|has_|count|name|id$")
_EMPTY_WORDS = {
    "error", "errors", "failed", "failure", "exception", "here", "test", "ok", "done", "warning",
    "oops", "bad", "wrong", "problem", "debug", "xxx", "todo", "something", "went", "an", "a",
    "occurred", "happened", "unknown", "issue",
}  # fmt: skip
_IGNORE = re.compile(r"(?:#|//)\s*loglens:\s*ok\b")


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    detail: str
    code: str

    @property
    def key(self) -> str:
        """Stays the same when lines above are added or removed."""
        return f"{self.file}|{self.rule}|{re.sub(r'[^A-Za-z0-9]+', ' ', self.code).strip()}"


def check_source(path: str, text: str) -> list[Finding]:
    lines = text.splitlines()
    if path.endswith((".py", ".pyi")):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return []
        raw = _Python(path, lines).run(tree)
    elif path.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")):
        raw = list(_javascript(path, text, lines))
    else:
        return []
    out = []
    for f in raw:
        near = lines[max(0, f.line - 2) : f.line]  # this line or the one above it
        if not any(_IGNORE.search(x) for x in near):
            out.append(f)
    return sorted(set(out), key=lambda f: (f.line, f.rule))


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return str(node.slice.value)
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


class _Python:
    def __init__(self, path: str, lines: list[str]):
        self.path, self.lines = path, lines
        self.found: list[Finding] = []

    def add(self, node: ast.AST, rule: str, detail: str = "") -> None:
        line = getattr(node, "lineno", 1)
        code = self.lines[line - 1].strip() if line <= len(self.lines) else ""
        self.found.append(Finding(self.path, line, rule, detail or RULES[rule], code[:160]))

    def run(self, tree: ast.AST) -> list[Finding]:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and self.is_log(node):
                self.log_call(node)
            elif isinstance(node, ast.ExceptHandler):
                self.handler(node)
        return self.found

    @staticmethod
    def is_log(node: ast.AST) -> bool:
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            return False
        return node.func.attr in _METHODS and bool(_LOGGER.match(_name(node.func.value)))

    def log_call(self, call: ast.Call) -> None:
        assert isinstance(call.func, ast.Attribute)
        args = call.args[1:] if call.func.attr == "log" else call.args
        for arg in [*args, *(k.value for k in call.keywords if k.arg != "exc_info")]:
            secret = self.secret_in(arg)
            if secret:
                self.add(call, "secret", f"'{secret}' is written to the log")
                break
        if not args:
            return
        message = args[0]
        glued = (
            (isinstance(message, ast.JoinedStr)
             and any(isinstance(v, ast.FormattedValue) for v in message.values))
            or (isinstance(message, ast.BinOp) and isinstance(message.op, (ast.Add, ast.Mod))
                and self.has_text(message))
            or (isinstance(message, ast.Call) and _name(message.func) == "format"
                and isinstance(message.func, ast.Attribute)
                and isinstance(message.func.value, ast.Constant))
        )  # fmt: skip
        if glued:
            self.add(call, "not-grouped")
        if isinstance(message, ast.Constant) and isinstance(message.value, str) and len(args) == 1:
            words = re.findall(r"[a-z]+", message.value.lower())
            extra = [k for k in call.keywords if k.arg in ("extra", "exc_info")]
            if not extra and call.func.attr != "exception" and set(words) <= _EMPTY_WORDS:
                self.add(call, "says-nothing", f"'{message.value}' does not say what happened")

    @staticmethod
    def has_text(node: ast.AST) -> bool:
        return any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in ast.walk(node))

    def secret_in(self, node: ast.AST) -> str:
        """The name of a secret whose value ends up in the text."""
        if isinstance(node, ast.JoinedStr):
            parts: list[ast.AST] = [
                v.value for v in node.values if isinstance(v, ast.FormattedValue)
            ]
        elif isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, (ast.Tuple, ast.List)):
            parts = list(node.elts)
        elif isinstance(node, ast.Dict):
            parts = list(node.values)
        elif isinstance(node, ast.Call):
            name = _name(node.func)
            if name in ("str", "repr", "format"):
                parts = [*node.args, *(k.value for k in node.keywords)]
            else:
                return name if _SECRET.match(name) and not _FINE.search(name) else ""
        else:
            name = _name(node)
            return name if _SECRET.match(name) and not _FINE.search(name) else ""
        return next((s for p in parts if (s := self.secret_in(p))), "")

    def handler(self, node: ast.ExceptHandler) -> None:
        inside = [n for stmt in node.body for n in ast.walk(stmt)]
        raises = any(isinstance(n, ast.Raise) for n in inside)
        body = [
            s
            for s in node.body
            if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
        ]
        broad = node.type is None or _name(node.type) in ("Exception", "BaseException")
        if broad and all(isinstance(s, (ast.Pass, ast.Continue)) for s in body):
            if not self.explained(node):
                self.add(node, "silent", "every error is caught here and nobody hears of it")
            return
        if raises or not broad:
            return
        for call in inside:
            if not (isinstance(call, ast.Call) and self.is_log(call)):
                continue
            assert isinstance(call.func, ast.Attribute)
            if call.func.attr in ("error", "critical", "fatal") and not any(
                k.arg == "exc_info" for k in call.keywords
            ):
                self.add(call, "no-trace")

    def explained(self, node: ast.ExceptHandler) -> bool:
        """A comment inside the handler shows that somebody thought about it."""
        end = node.end_lineno or node.lineno
        return any("#" in line for line in self.lines[node.lineno - 1 : end])


_JS_CATCH = re.compile(r"\bcatch\s*(?:\(\s*\w*\s*(?::\s*\w+\s*)?\))?\s*\{\s*\}")
_JS_LOG = re.compile(
    r"\b(?:console|logger|log)\.(?:log|debug|info|warn|error|trace)\s*\(([^;\n]*)\)?"
)
_JS_WORD = re.compile(r"(?<!['\"\w.])(?:\w+\.)*(\w+)(?!['\"\w(:])")


def _javascript(path: str, text: str, lines: list[str]) -> Iterator[Finding]:
    def at(position: int) -> tuple[int, str]:
        line = text.count("\n", 0, position) + 1
        return line, lines[line - 1].strip()[:160]

    for m in _JS_CATCH.finditer(text):
        line, code = at(m.start())
        yield Finding(
            path, line, "silent", "every error is caught here and nobody hears of it", code
        )
    for m in _JS_LOG.finditer(text):
        plain = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", m[1])
        plain = re.sub(r"`([^`]*)`", lambda q: " ".join(re.findall(r"\$\{([^}]*)\}", q[1])), plain)
        for word in _JS_WORD.findall(plain):
            name = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", word)
            if _SECRET.match(name) and not _FINE.search(name):
                line, code = at(m.start())
                yield Finding(path, line, "secret", f"'{word}' is written to the log", code)
                break
