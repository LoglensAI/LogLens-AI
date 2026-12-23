"""What to look at in a change: holes, mistakes, and things AI assistants typically get wrong.

Only lines that the change adds are judged, so old problems of a file do not get in the way.
Python is read as a syntax tree, together with the functions of the whole project, so that a
call of something that does not exist is found without running anything. JavaScript, TypeScript
and others get the checks that work on single lines.

A finding has to be worth the time to read it: rules that are often wrong are not in here.
"""

from __future__ import annotations

import ast
import builtins
import functools
import hashlib
import importlib.util
import re
import symtable
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

HIGH, MEDIUM, LOW = "high", "medium", "low"
OK_MARK = "loglens: ok"


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str = ""


@dataclass
class Signature:
    """What a function of the project can be called with."""

    name: str
    line: int
    args: list[str]
    required: int  # of ``args``, the first ones without a default
    keywords: dict[str, bool]  # keyword-only: name -> required
    star: bool
    star_star: bool
    is_async: bool
    body: str = ""  # hash of the body, for functions long enough to compare
    decorated: bool = False


@dataclass
class ModuleInfo:
    """The parts of a module that others can see."""

    functions: dict[str, Signature] = field(default_factory=dict)
    names: set[str] = field(default_factory=set)
    methods: dict[str, Signature] = field(default_factory=dict)  # "Class.method"
    open_ended: bool = False  # star imports or __getattr__: more names than can be seen
    calls: dict[str, list[int]] = field(default_factory=dict)


Lookup = Callable[[str], "ModuleInfo | None"]


def rule_names() -> dict[str, str]:
    return dict(_RULES)


_RULES = {
    "sql-injection": "A value is pasted into an SQL statement",
    "shell-injection": "A value is pasted into a shell command",
    "code-injection": "Data is run as code",
    "unsafe-load": "Loading this data can run code that is hidden in it",
    "path-traversal": "A file name comes straight from a request",
    "open-request": "An address comes straight from a request",
    "open-redirect": "A redirect target comes straight from a request",
    "html-injection": "Text gets into a page without escaping",
    "no-certificate-check": "The certificate of the other side is not checked",
    "weak-random": "A secret is made with predictable numbers",
    "weak-hash": "A password is hashed with a fast hash",
    "token-not-checked": "The signature of a token is not checked",
    "secret-in-code": "A secret lies in the code",
    "debug-on": "Debug mode is on",
    "unpack-anywhere": "An archive can write outside its folder",
    "workflow-injection": "Text from outside gets into a pipeline script",
    "missing-package": "An import that is neither installed nor declared",
    "missing-name": "A name that does not exist",
    "wrong-arguments": "A call that does not fit the function",
    "missing-await": "An async function is called but never awaited",
    "left-out": "The assistant left a part out",
    "chat-text": "Text of a chat is in the code",
    "made-for-tests": "The code behaves differently under test",
    "swallowed-error": "An error disappears without a trace",
    "test-says-nothing": "A test that can't fail",
    "test-weakened": "A test checks less than before",
    "duplicate-function": "The project has this function already",
    "missing-f": "Curly braces in a text that is not an f-string",
    "shared-default": "A default value that all calls share",
    "no-timeout": "A request that can wait forever",
    "conflict-marker": "A merge conflict is not resolved",
    "syntax-error": "The file can't be read",
}


# --------------------------------------------------------------------------- #
# Any file
# --------------------------------------------------------------------------- #

_SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s*$|(?:\\n|\s)*[A-Za-z0-9+/=]{20})|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{40,}|\bxox[baprs]-[A-Za-z0-9-]{20,}|\bsk_live_[A-Za-z0-9]{16,}"
    r"|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}|\bAIza[A-Za-z0-9_-]{35}\b|\bglpat-[A-Za-z0-9_-]{20}"
    r"|\bnpm_[A-Za-z0-9]{36}\b|\bpypi-[A-Za-z0-9_-]{50,}|\bSG\.[\w-]{20,}\.[\w-]{40,}"
    r"|://[^\s:/@'\"{}$<>]{1,60}:[^\s/@'\"{}$<>*]{6,}@(?!localhost|127\.|example)"
)
_ASSIGNED = re.compile(
    r"(?i)\b(\w*(?:passw(?:or)?d|secret|api_?key|access_?key|auth_?token|private_?key)\w*)[\"']?\s*[:=]\s*"
    r"[\"']([^\"'\s]{8,})[\"']"
)
_NOT_SECRET = re.compile(
    r"(?i)example|changeme|change.me|placeholder|your[-_ ]|xxx|\*\*\*|<.*>|\$\{|\{\{|dummy|fake|test|sample"
    r"|secret|password|passwd|none|null|todo|redacted|env|process\.|^[a-z_.\-/]+$|^/|^https?:"
)
_LEFT_OUT = re.compile(
    r"(?i)(?:#|//|/\*|<!--)\s*(?:\.\.\.|…)?\s*(?:(?:the\s+)?rest of (?:the|your)\s+(?:\w+\s+){0,2}(?:code|file|function|method|class|implementation|logic)"
    r"|(?:\.\.\.|…)\s*(?:existing|remaining|other|previous|same)\s+\w+|existing (?:code|logic|imports) (?:here|remains|unchanged|stays)"
    r"|(?:remaining|other) (?:code|methods|functions|imports) (?:here|unchanged|remain|stay)|(?:your|add) (?:code|logic|implementation) here"
    r"|implement(?:ation)? (?:goes )?here|same as (?:before|above)(?:\s*\.{3})|in a real (?:application|app|implementation|world)|this is a (?:placeholder|stub|mock implementation|simplified version))"
)
_CHAT = re.compile(
    r"^\s*(?:(?:#|//)?\s*(?:Certainly!|Sure!|Sure, here|Of course!|Here(?:'|’)s (?:the|an?) (?:updated|complete|full|revised|corrected|improved)\b|Here is (?:the|an?) (?:updated|complete|full|revised|corrected|improved)\b|As an AI\b|I(?:'|’)ve (?:updated|added|fixed|removed|refactored)\b|Let me know if))"
)
_CONFLICT = re.compile(r"^(?:<{7} |>{7} |={7}$)")
_JS_FILES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
_CODE_FILES = (*_JS_FILES, ".py", ".go", ".rb", ".java", ".kt", ".rs", ".php", ".cs", ".c", ".cc", ".cpp",
               ".h", ".hpp", ".swift", ".scala", ".sh")  # fmt: skip
_JS_RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("html-injection", MEDIUM, re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*(?:\"[^\"]*\"|'[^']*'|`[^`$]*`)?\s*;?\s*$)|dangerouslySetInnerHTML|document\.write\("),
     "Text put into the page like this can bring a script with it.", "Use textContent, or clean it with a library such as DOMPurify."),
    ("code-injection", HIGH, re.compile(r"(?<![\w.])eval\((?!\s*[\"'`][^$]*[\"'`]\s*\))|new Function\("), "This runs a text as code.", "Use JSON.parse, or a table of functions."),
    ("shell-injection", HIGH, re.compile(r"(?<![\w.])(?:exec|execSync)\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"), "A value is pasted into a shell command.", "Use execFile with a list of arguments."),
    ("sql-injection", HIGH, re.compile(r"\.(?:query|execute|raw)\(\s*(?:`\s*(?i:select|insert|update|delete)[^`]*\$\{|[\"']\s*(?i:select|insert|update|delete)[^\"']*[\"']\s*\+)"),
     "A value is pasted into an SQL statement.", "Pass values as parameters."),
    ("no-certificate-check", HIGH, re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\]?\s*=\s*[\"']?0"), "The certificate of the other side is not checked.", "Remove this; give the authority's certificate as `ca` if needed."),
    ("weak-random", HIGH, re.compile(r"(?i)\b\w*(?:token|secret|password|session_?id|nonce|otp)\w*\s*=[^=;]*Math\.random\("), "Math.random() can be predicted.", "Use crypto.randomUUID() or crypto.randomBytes()."),
    ("swallowed-error", MEDIUM, re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}"), "This error disappears without a trace.", "Log it, or say in a comment why it can be ignored."),
    ("test-says-nothing", MEDIUM, re.compile(r"expect\(\s*true\s*\)\.(?:toBe\(\s*true|toBeTruthy|toEqual\(\s*true)"), "This can't fail.", "Check the result of the code."),
]  # fmt: skip


_SAMPLES = re.compile(
    r"(?:^|/)(?:fixtures?|test_?data|examplefiles|snapshots|cassettes|golden)/|(?:^|/)tests?/data/"
)


def is_sample(path: str) -> bool:
    """Files that tests read: they are often wrong on purpose."""
    return bool(_SAMPLES.search(path.replace("\\", "/")))


def is_test(path: str) -> bool:
    name = path.replace("\\", "/")
    return bool(
        re.search(
            r"(?:^|/)(?:tests?|__tests__|spec|testing|fixtures)/|(?:^|/)test_[^/]*$|(?:^|/)conftest\.py$|_test\.\w+$|\.(?:test|spec)\.\w+$",
            name,
        )
    )


def review_lines(path: str, lines: list[str], added: set[int]) -> Iterator[Finding]:
    """Checks of single lines, for every kind of file."""
    code, testing = path.endswith(_CODE_FILES) and not is_sample(path), is_test(path)
    prose = path.endswith(
        (".md", ".rst", ".txt", ".lock", ".svg", ".map", ".min.js")
    ) or path.endswith("-lock.json")
    for n in sorted(added):
        if not 1 <= n <= len(lines):
            continue
        text = lines[n - 1][:2_000]
        if OK_MARK in text:
            continue
        if _CONFLICT.match(text) and not (prose and text.startswith("=")):
            yield Finding("conflict-marker", HIGH, path, n, "A merge conflict is not resolved.")
        found = _SECRETS.search(text)
        if found and "://" in found[0]:  # an address with a password in it
            word = found[0].rsplit(":", 1)[1].rstrip("@")
            if testing or prose or _NOT_SECRET.search(word) or "%" in word:
                found = None
        if found and not re.search(r"(?i)example|xxxx|0{8}|1234567890", found[0]):
            yield Finding("secret-in-code", HIGH, path, n, "A secret lies in the code; it stays in the history for good.",
                          "Take it out, make a new one, and read it from the environment.")  # fmt: skip
        elif not testing and not prose:
            given = _ASSIGNED.search(text)
            if given and not _NOT_SECRET.search(given[2]) and len(set(given[2])) > 5:
                yield Finding("secret-in-code", HIGH, path, n, f"The value of `{given[1]}` lies in the code.",
                              "Read it from the environment, and change it: it is in the history.")  # fmt: skip
        if not code:
            continue
        if _LEFT_OUT.search(text):
            yield Finding("left-out", HIGH if re.search(r"(?i)rest of|existing|remaining", text) else MEDIUM, path, n,
                          f"Something seems to be left out: “{text.strip()[:80]}”", "Check that no code was lost here.")  # fmt: skip
        elif _CHAT.search(text):
            yield Finding(
                "chat-text",
                MEDIUM,
                path,
                n,
                f"This looks like text of a chat: “{text.strip()[:80]}”",
            )
        if path.endswith(_JS_FILES):
            for rule, severity, pattern, message, fix in _JS_RULES:
                if testing and rule not in ("test-says-nothing",):
                    continue
                if pattern.search(text):
                    yield Finding(rule, severity, path, n, message, fix)
    if re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", path.replace("\\", "/")):
        yield from _workflow(path, lines, added)


def _workflow(path: str, lines: list[str], added: set[int]) -> Iterator[Finding]:
    outside = re.compile(
        r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)[\w.]*\.(?:title|body|message|ref|label|name|email)|github\.head_ref|inputs\.)"
    )
    indent = -1
    for n, line in enumerate(lines, 1):
        deep = len(line) - len(line.lstrip())
        if indent >= 0 and line.strip() and deep <= indent:
            indent = -1
        run = re.match(r"\s*(?:- )?run:\s*(.*)", line)
        if run:
            indent = deep if run[1][:1] in "|>" and run[1] else -1
        if n in added and (run or indent >= 0) and outside.search(line):
            yield Finding("workflow-injection", HIGH, path, n, "Text from outside is pasted into this script, so it can add commands.",
                          "Put it into `env:` and use the variable, in quotes.")  # fmt: skip


# --------------------------------------------------------------------------- #
# Python
# --------------------------------------------------------------------------- #

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_REQUEST = re.compile(
    r"(?:^|\.)request\.(?:args|form|json|values|files|cookies|headers|GET|POST|FILES|data|query_params|path_params|get_json|params|body)\b"
)


def _dotted(node: ast.AST | None) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    elif parts:
        parts.append("?")  # a method of some expression
    return ".".join(reversed(parts))


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Signature:
    a = node.args
    names = [x.arg for x in [*a.posonlyargs, *a.args]]
    body = [
        n for n in node.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
    ]
    long = sum(isinstance(n, ast.stmt) for s in body for n in ast.walk(s)) >= 5
    return Signature(
        node.name, node.lineno, names, len(names) - len(a.defaults),
        {k.arg: d is None for k, d in zip(a.kwonlyargs, a.kw_defaults, strict=True)},
        a.vararg is not None, a.kwarg is not None, isinstance(node, ast.AsyncFunctionDef),
        hashlib.sha256("".join(ast.dump(n) for n in body).encode()).hexdigest()[:16] if long else "",
        any(_dotted(d) not in ("staticmethod", "classmethod") for d in node.decorator_list),
    )  # fmt: skip


def _bound(node: ast.AST) -> Iterator[str]:
    """The names that a statement of a module binds."""
    if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
        yield node.name
        return
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            yield n.id
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for alias in n.names:
                yield alias.asname or alias.name.split(".")[0]
        elif isinstance(n, (*_FUNCTIONS, ast.ClassDef)):
            yield n.name
        elif isinstance(n, ast.ExceptHandler) and n.name:
            yield n.name
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            yield n.name


def module_info(source: str) -> ModuleInfo | None:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = ModuleInfo()
    for node in tree.body:
        out.names.update(_bound(node))
        if isinstance(node, _FUNCTIONS):
            out.functions[node.name] = _signature(node)
        elif isinstance(node, ast.ClassDef):
            for inner in node.body:
                if isinstance(inner, _FUNCTIONS):
                    out.methods[f"{node.name}.{inner.name}"] = _signature(inner)
    for n in ast.walk(tree):
        if isinstance(n, ast.Global):
            out.names.update(n.names)
        elif isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
            out.open_ended = True
        elif isinstance(n, ast.Call):
            name = _dotted(n.func).split(".")[-1]
            if name:
                out.calls.setdefault(name, []).append(n.lineno)
    out.open_ended |= "__getattr__" in out.names
    return out


class _Python:
    def __init__(
        self, path: str, source: str, added: set[int], lookup: Lookup, packages: set[str] | None,
        local: Callable[[str], bool],
    ):  # fmt: skip
        self.path, self.added, self.lookup, self.packages, self.local = (
            path,
            added,
            lookup,
            packages,
            local,
        )
        self.lines = source.splitlines()
        self.source = source
        self.tree = ast.parse(source)
        self.testing = is_test(path)
        self.found: list[Finding] = []
        self.parents: dict[ast.AST, ast.AST] = {
            c: n for n in ast.walk(self.tree) for c in ast.iter_child_nodes(n)
        }
        self.imports: dict[str, tuple[str, str]] = {}  # name here -> (module, name there or "")
        for n in ast.walk(self.tree):
            found: list[tuple[str, tuple[str, str]]] = []
            if isinstance(n, ast.Import):
                for a in n.names:
                    top = a.name.split(".")[0]
                    found.append((a.asname or top, (a.name if a.asname else top, "")))
            elif isinstance(n, ast.ImportFrom):
                module = self._absolute(n)
                found = [(a.asname or a.name, (module, a.name)) for a in n.names]
            for name, where in found:
                if self.imports.setdefault(name, where) != where:
                    self.imports[name] = ("?", name)  # it means different things in this file

    def _absolute(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        parts = self.path.replace("\\", "/").removesuffix(".py").split("/")
        base = parts[: len(parts) - node.level]
        return ".".join([*base, *([node.module] if node.module else [])])

    def add(self, rule: str, severity: str, node: ast.AST, message: str, fix: str = "") -> None:
        first, last = node.lineno, getattr(node, "end_lineno", None) or node.lineno  # type: ignore[attr-defined]
        lines = [n for n in range(first, last + 1) if n in self.added]
        if rule in ("missing-name", "missing-package") and "noqa" in self.lines[first - 1]:
            return
        if not lines or OK_MARK in self.lines[first - 1] or OK_MARK in self.lines[last - 1]:
            return
        self.found.append(
            Finding(rule, severity, self.path, first if first in lines else lines[0], message, fix)
        )

    def run(self) -> list[Finding]:
        for scope in [self.tree, *(n for n in ast.walk(self.tree) if isinstance(n, _FUNCTIONS))]:
            self._scope(scope)
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Try):
                self._try(node)
            elif isinstance(node, _FUNCTIONS):
                self._function(node)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                self._import(node)
            elif isinstance(node, (ast.If, ast.IfExp)):
                self._condition(node)
        self._names()
        self._library_names()
        return self.found

    # -- where data goes -------------------------------------------------------

    def _own(self, scope: ast.AST) -> list[ast.AST]:
        out, todo = [], list(ast.iter_child_nodes(scope))
        while todo:
            n = todo.pop()
            out.append(n)
            if not isinstance(n, _FUNCTIONS):
                todo.extend(ast.iter_child_nodes(n))
        return sorted(out, key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))

    def _scope(self, scope: ast.AST) -> None:
        nodes = self._own(scope)
        outside: set[str] = set()  # names that hold something a stranger sent
        texts: dict[str, ast.AST] = {}  # name -> the pasted-together text it holds
        for _round in range(2):
            for n in nodes:
                if (
                    isinstance(n, ast.Assign)
                    and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name)
                ):
                    name = n.targets[0].id
                    if self._from_outside(n.value, outside):
                        outside.add(name)
                    if self._pasted(n.value):
                        texts[name] = n.value
        for n in nodes:
            if isinstance(n, ast.Call):
                self._call(n, outside, texts)
            elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
                self._await(n.value)

    def _from_outside(self, node: ast.AST, names: set[str]) -> bool:
        if isinstance(node, ast.Call) and _dotted(node.func) in (
            "int", "float", "bool", "len", "secure_filename", "werkzeug.utils.secure_filename", "shlex.quote",
            "quote", "html.escape", "escape", "uuid.UUID", "UUID", "os.path.basename", "url_for",
        ):  # fmt: skip
            return False
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id in names:
                return True
            if isinstance(n, ast.Attribute) and _REQUEST.search(_dotted(n)):
                return True
            if (
                isinstance(n, ast.Call)
                and _dotted(n.func) == "input"
                and "input" not in self.imports
            ):
                return True
        return False

    def _pasted(self, node: ast.AST) -> bool:
        """A text made from pieces that are not all fixed."""
        if isinstance(node, ast.JoinedStr):
            return any(
                isinstance(v, ast.FormattedValue)
                and not isinstance(v.value, ast.Constant)
                and not self._constant(v.value)
                for v in node.values
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            text = any(
                isinstance(n, (ast.JoinedStr,))
                or isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                for n in ast.walk(node)
            )
            names = [
                n
                for n in ast.walk(node)
                if isinstance(n, (ast.Name, ast.Call)) and not self._constant(n)
            ]
            return text and bool(names)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        ):
            return isinstance(node.func.value, ast.Constant) and bool(node.args or node.keywords)
        return False

    @staticmethod
    def _constant(node: ast.AST) -> bool:
        return isinstance(node, ast.Name) and node.id.isupper()  # TABLE, PREFIX, ...

    def _call(self, n: ast.Call, outside: set[str], texts: dict[str, ast.AST]) -> None:
        name = _dotted(n.func)
        last = name.split(".")[-1]
        where = self.imports.get(name.split(".")[0], ("", ""))
        full = (
            ".".join(x for x in (where[0], where[1], *name.split(".")[1:]) if x)
            if where[0]
            else name
        )
        first = n.args[0] if n.args else None
        keywords = {k.arg: k.value for k in n.keywords if k.arg}

        def says(key: str, value: object) -> bool:
            given = keywords.get(key)
            return isinstance(given, ast.Constant) and given.value is value

        pasted = first is not None and (
            self._pasted(first) or isinstance(first, ast.Name) and first.id in texts
        )
        strange = first is not None and self._from_outside(first, outside)
        text = texts.get(first.id) if isinstance(first, ast.Name) else first
        self._arguments(n, name)
        if self.testing:
            return

        if (
            last
            in (
                "execute",
                "executemany",
                "executescript",
                "raw",
                "text",
                "read_sql",
                "read_sql_query",
            )
            and pasted
            and text is not None
        ):
            said = " ".join(
                c.value
                for c in ast.walk(text)
                if isinstance(c, ast.Constant) and isinstance(c.value, str)
            )
            if re.search(
                r"(?i)\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from|drop\s+table|where|values\s*\()",
                said,
                re.DOTALL,
            ):
                self.add("sql-injection", HIGH, n, "A value is pasted into this SQL statement; whoever controls it can run their own.",
                         "Give values as parameters: execute(\"... WHERE id = ?\", (id,)).")  # fmt: skip
        shell = says("shell", True) and full.startswith("subprocess.")
        if (
            shell
            or full
            in (
                "os.system",
                "os.popen",
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
                "asyncio.create_subprocess_shell",
            )
        ) and (pasted or strange):
            self.add("shell-injection", HIGH if strange or pasted else MEDIUM, n, "A value is pasted into a shell command; `; rm -rf /` in it would run.",
                     "Use a list of arguments without shell=True.")  # fmt: skip
        if (
            full in ("eval", "exec")
            and first is not None
            and not isinstance(first, ast.Constant)
            and name in ("eval", "exec")
            and (strange or not (isinstance(first, ast.Call) and _dotted(first.func) == "compile"))
        ):
            self.add(
                "code-injection",
                HIGH if strange else MEDIUM,
                n,
                f"{name}() runs whatever the text says.",
                "Use ast.literal_eval or json.loads for data.",
            )
        if full in (
            "pickle.load",
            "pickle.loads",
            "cPickle.loads",
            "dill.load",
            "dill.loads",
            "marshal.loads",
            "shelve.open",
            "jsonpickle.decode",
            "pandas.read_pickle",
        ):
            self.add(
                "unsafe-load",
                HIGH if strange else MEDIUM,
                n,
                f"{full}() runs code that is hidden in the data.",
                "Use JSON for data that can come from elsewhere.",
            )
        if (
            full in ("yaml.load", "yaml.load_all")
            and len(n.args) < 2
            and "Loader" not in keywords
            or full in ("yaml.unsafe_load", "yaml.full_load")
        ):
            self.add(
                "unsafe-load",
                HIGH,
                n,
                f"{full}() can run code that is hidden in the file.",
                "Use yaml.safe_load.",
            )
        if full == "torch.load" and says("weights_only", False):
            self.add(
                "unsafe-load",
                HIGH,
                n,
                "Loading with weights_only=False runs code from the file.",
                "Leave it out.",
            )
        if (
            last == "extractall" and "filter" not in keywords and "tarfile" in self.source
        ) and "zipfile" not in full:
            self.add(
                "unpack-anywhere",
                MEDIUM,
                n,
                "An archive with names like ../../x writes outside the folder.",
                'Use extractall(path, filter="data").',
            )
        if (
            full
            in (
                "open",
                "send_file",
                "flask.send_file",
                "pathlib.Path",
                "os.remove",
                "os.unlink",
                "shutil.rmtree",
            )
            and strange
        ):
            self.add("path-traversal", HIGH, n, "The file name comes from the request; ../../etc/passwd works too.",
                     "Resolve the path and check that it is still inside the folder you mean.")  # fmt: skip
        web = full.startswith(("requests.", "httpx.", "urllib.request.", "aiohttp.")) and last in (
            "get", "post", "put", "patch", "delete", "head", "request", "stream", "urlopen",
        )  # fmt: skip
        if web and strange:
            self.add(
                "open-request",
                HIGH,
                n,
                "The address comes from the request; it can point into your own network.",
                "Only allow hosts from a list.",
            )
        inside = isinstance(first, ast.JoinedStr) and re.match(r"f?['\"]/(?!/)", ast.unparse(first))
        if (
            last in ("redirect", "RedirectResponse", "HttpResponseRedirect")
            and strange
            and not inside
        ):
            self.add(
                "open-redirect",
                MEDIUM,
                n,
                "The target comes from the request; a link to your site can lead anywhere.",
                "Only allow paths of your own site.",
            )
        if last == "render_template_string" and (pasted or strange):
            self.add(
                "code-injection",
                HIGH,
                n,
                "A value is pasted into a template; {{ ... }} in it is run.",
                "Pass values as template variables.",
            )
        if last in ("mark_safe", "Markup") and (pasted or strange):
            self.add(
                "html-injection",
                HIGH,
                n,
                "A value is pasted into HTML that is marked as safe.",
                "Use format_html, or Markup(...).format(value).",
            )
        if (
            says("verify", False) and (web or "session" in name.lower() or "client" in name.lower())
        ) or full == "ssl._create_unverified_context":
            self.add(
                "no-certificate-check",
                HIGH,
                n,
                "The certificate is not checked, so anyone in between can read and change this.",
                'Remove it; give your own authority with verify="ca.pem".',
            )
        if (
            web
            and last in ("get", "post", "put", "patch", "delete", "head", "request")
            and full.startswith("requests.")
            and "timeout" not in keywords
            and None not in [k.arg for k in n.keywords]
        ):
            self.add(
                "no-timeout",
                LOW,
                n,
                "Without a timeout this waits forever when the other side hangs.",
                "Add timeout=10.",
            )
        if last == "decode" and ("jwt" in full.lower() or "jose" in full.lower()):
            options = ast.dump(keywords["options"]) if "options" in keywords else ""
            if says("verify", False) or re.search(
                r"verify_signature'\)[^)]*\)?, .*?value=False|'verify_signature'.*?False", options
            ):
                self.add(
                    "token-not-checked",
                    HIGH,
                    n,
                    "Anyone can make a token that this accepts.",
                    "Check the signature.",
                )
        if last == "run" and says("debug", True) and ("app" in name.lower()):
            self.add(
                "debug-on",
                HIGH,
                n,
                "Debug mode lets visitors run code on the server.",
                "Take it from the environment, off by default.",
            )
        if full.startswith("random.") and last in (
            "choice",
            "choices",
            "randint",
            "random",
            "randrange",
            "sample",
            "getrandbits",
        ):
            target = self._assigned_to(n)
            if re.search(
                r"(?i)token|secret|passw|otp|nonce|session_?id|api_?key|salt|reset_code|verification",
                target,
            ):
                self.add(
                    "weak-random",
                    HIGH,
                    n,
                    f"`{target}` is made with numbers that can be predicted.",
                    "Use the secrets module.",
                )
        if full in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256") and first is not None:
            about = " ".join(
                x.id if isinstance(x, ast.Name) else x.attr
                for x in ast.walk(first)
                if isinstance(x, (ast.Name, ast.Attribute))
            )
            if re.search(r"(?i)passw|pwd", about):
                self.add(
                    "weak-hash",
                    HIGH,
                    n,
                    "This hash is so fast that a stolen password list is cracked in hours.",
                    "Use argon2, bcrypt or hashlib.scrypt.",
                )

    def _assigned_to(self, node: ast.AST) -> str:
        at: ast.AST | None = node
        while at is not None and not isinstance(at, ast.stmt):
            if isinstance(at, ast.keyword) and at.arg:
                return at.arg
            at = self.parents.get(at)
        if isinstance(at, ast.Assign):
            return _dotted(at.targets[0])
        if isinstance(at, ast.Return):
            while at is not None and not isinstance(at, _FUNCTIONS):
                at = self.parents.get(at)
            return at.name if isinstance(at, _FUNCTIONS) else ""
        return ""

    # -- calls that can't work -------------------------------------------------

    def _target(self, name: str) -> tuple[Signature, str] | None:
        """The project's function that a dotted name means, if there can be no doubt."""
        head, _, rest = name.partition(".")
        if head in self.imports:
            module, there = self.imports[head]
            wanted = ".".join(x for x in (there, rest) if x)
            info = self.lookup(module)
            if info is None and there:
                info, wanted = self.lookup(f"{module}.{there}"), rest
            if info is None or not wanted or "." in wanted:
                return None
            found = info.functions.get(wanted)
            return (found, module) if found and list(info.names).count(wanted) == 1 else None
        if rest:
            return None
        me = self.here
        return (
            (me.functions[head], "")
            if me and head in me.functions and self._bound_once(head)
            else None
        )

    @property
    def here(self) -> ModuleInfo | None:
        if not hasattr(self, "_here"):
            self._here = module_info(self.source)
        return self._here

    def _bound_once(self, name: str) -> bool:
        """Whether a name means the same function everywhere in this file."""
        return self._times[name] == 1

    @functools.cached_property
    def _times(self) -> Counter[str]:
        out: Counter[str] = Counter()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.arg):
                out[n.arg] += 2  # it hides the function
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                out[n.id] += 2
            elif isinstance(n, (*_FUNCTIONS, ast.ClassDef)):
                out[n.name] += 1
        for name in self.imports:
            out[name] += 1
        return out

    def _arguments(self, n: ast.Call, name: str) -> None:
        if not name or "()" in name:
            return
        target = self._target(name)
        if target is None or target[0].decorated:
            return
        problem = misfit(n, target[0])
        if problem:
            place = f" ({target[1]})" if target[1] else f" (line {target[0].line})"
            self.add("wrong-arguments", HIGH, n, f"{name}(){place} {problem}.")

    def _await(self, n: ast.Call) -> None:
        target = self._target(_dotted(n.func))
        if target and target[0].is_async and not target[0].decorated:
            self.add(
                "missing-await",
                HIGH,
                n,
                f"{_dotted(n.func)}() is async; without await it never runs.",
                "Put await in front of it.",
            )

    # -- imports and names -----------------------------------------------------

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        at: ast.AST | None = node
        while at is not None:  # optional, only for the type checker, or made by a test
            if isinstance(at, (ast.Try, ast.If)) or self.testing and isinstance(at, _FUNCTIONS):
                return
            at = self.parents.get(at)
        if isinstance(node, ast.ImportFrom):
            module = self._absolute(node)
            info = self.lookup(module)
            if info is not None and not info.open_ended:
                for a in node.names:
                    if (
                        a.name != "*"
                        and a.name not in info.names
                        and self.lookup(f"{module}.{a.name}") is None
                    ):
                        self.add(
                            "missing-name",
                            HIGH,
                            node,
                            f"{module} has no {a.name!r}.{_near(a.name, info.names)}",
                        )
                return
            if node.level:
                return
            wanted = [module]
        else:
            wanted = [a.name for a in node.names]
        for module in wanted:
            top = module.split(".")[0]
            if (
                not top
                or top in sys.stdlib_module_names
                or self.local(top)
                or self.packages is None
                or _normal(top) in self.packages
            ):
                continue
            self.add("missing-package", HIGH if not self.testing else MEDIUM, node, f"{top!r} is neither installed nor declared by the project.",
                     "Check that the package really exists and is the one you mean: assistants invent names, and attackers register them.")  # fmt: skip

    def _names(self) -> None:
        if any(
            isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
            for n in ast.walk(self.tree)
        ):
            return
        here = self.here
        if here is None:
            return
        inner = {
            t.id
            for n in ast.walk(self.tree)
            if isinstance(n, ast.comprehension)
            for t in ast.walk(n.target)
            if isinstance(t, ast.Name)
        }  # Python 3.12 counts these as names of the module
        known = (
            here.names
            | inner
            | set(dir(builtins))
            | {
                "__file__",
                "__name__",
                "__doc__",
                "__path__",
                "__spec__",
                "__package__",
                "__annotations__",
                "__class__",
                "__builtins__",
                "WindowsError",
                "reveal_type",
            }
        )
        try:
            table = symtable.symtable(self.source, self.path, "exec")
        except (SyntaxError, ValueError, RecursionError):
            return
        missing: set[str] = set()
        todo = [table]
        while todo:
            t = todo.pop()
            todo.extend(t.get_children())
            for s in t.get_symbols():
                if (
                    s.is_referenced()
                    and s.get_name() not in known
                    and (
                        # (a function named "top" is taken for a module by Python itself)
                        s.is_global()
                        and not s.is_assigned()
                        and not s.is_parameter()
                        or t.get_type() == "module"
                        and not s.is_assigned()
                        and not s.is_imported()
                    )
                ):
                    missing.add(s.get_name())
        if not missing:
            return
        for n in ast.walk(self.tree):
            if (
                isinstance(n, ast.Name)
                and n.id in missing
                and isinstance(n.ctx, ast.Load)
                and not self._annotation(n)
            ):
                self.add("missing-name", HIGH, n, f"There is no {n.id!r}.{_near(n.id, known)}")
                missing.discard(n.id)

    def _optional(self, node: ast.AST) -> bool:
        """Inside an `if` or `try`: it may be there on another system or version."""
        at = self.parents.get(node)
        while at is not None:
            if isinstance(at, (ast.If, ast.Try, ast.IfExp)):
                return True
            at = self.parents.get(at)
        return "type: ignore" in self.lines[node.lineno - 1]  # type: ignore[attr-defined]

    def _library_names(self) -> None:
        """Functions of the standard library that do not exist."""
        for n in ast.walk(self.tree):
            if (
                isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name)
                and isinstance(n.ctx, ast.Load)
                and n.lineno in self.added
            ):
                module, there = self.imports.get(n.value.id, ("", ""))
                if (
                    module in _SAFE_MODULES
                    and not there
                    and not hasattr(_load_safe(module), n.attr)
                    and self._times[n.value.id] <= 1
                    and not self._optional(n)
                    and not _is_submodule(module, n.attr)
                ):
                    self.add(
                        "missing-name",
                        HIGH,
                        n,
                        f"The module {module} has no {n.attr!r}.{_near(n.attr, dir(_load_safe(module)))}",
                    )

    def _annotation(self, node: ast.AST) -> bool:
        """Annotations may name things that only the type checker knows."""
        if "from __future__ import annotations" not in self.source:
            return False
        child: ast.AST = node
        at = self.parents.get(node)
        while at is not None:
            if (
                isinstance(at, ast.arg)
                or isinstance(at, ast.AnnAssign)
                and at.annotation is child
                or isinstance(at, _FUNCTIONS)
                and at.returns is child
            ):
                return True
            child, at = at, self.parents.get(at)
        return False

    # -- the rest --------------------------------------------------------------

    def _try(self, node: ast.Try) -> None:
        for h in node.handlers:
            kind = (_dotted(h.type) or "several") if h.type is not None else ""
            quiet = all(
                isinstance(s, (ast.Pass, ast.Continue))
                or isinstance(s, ast.Expr)
                and isinstance(s.value, ast.Constant)
                for s in h.body
            )
            explained = any(
                "#" in self.lines[n - 1]
                for n in range(
                    h.lineno, min(len(self.lines), (h.body[-1].end_lineno or h.lineno)) + 1
                )
            )
            if (
                quiet
                and kind in ("", "Exception", "BaseException")
                and not explained
                and not self.testing
            ):
                self.add(
                    "swallowed-error",
                    MEDIUM,
                    h,
                    "Every error in here disappears without a trace.",
                    "Catch the one you expect, or log it.",
                )

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for default in [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)) and self._changed_inside(
                node, default
            ):
                self.add(
                    "shared-default",
                    MEDIUM,
                    default,
                    "All calls share this default, and the function changes it.",
                    "Use None, and make a new one inside.",
                )
        if self.testing and node.name.startswith("test"):
            self._test(node)
        arguments = {
            a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        }
        for n in self._own(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                arguments.add(n.id)
        for n in self._own(node):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and "{" in n.value:
                self._braces(n, arguments)

    def _changed_inside(self, node: ast.AST, default: ast.AST) -> bool:
        args = node.args  # type: ignore[attr-defined]
        plain = [*args.posonlyargs, *args.args]
        pairs = dict(
            zip(
                [id(d) for d in args.defaults],
                plain[len(plain) - len(args.defaults) :],
                strict=True,
            )
        )
        pairs.update(
            {
                id(d): a
                for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True)
                if d is not None
            }
        )
        name = pairs[id(default)].arg
        for n in ast.walk(node):
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and _dotted(n.func.value) == name
                and n.func.attr
                in (
                    "append",
                    "add",
                    "update",
                    "extend",
                    "insert",
                    "setdefault",
                    "pop",
                    "remove",
                    "clear",
                )
            ):
                return True
            if (
                isinstance(n, ast.Subscript)
                and isinstance(n.ctx, ast.Store)
                and _dotted(n.value) == name
            ):
                return True
        return False

    def _braces(self, n: ast.Constant, names: set[str]) -> None:
        used = re.findall(
            r"(?<!\{)\{([a-zA-Z_]\w*)(?:\.\w+|\[[^\]]*\])?(?::[^{}]*)?\}(?!\})", str(n.value)
        )
        if not used or not all(u in names for u in used):
            return
        at = self.parents.get(n)
        if isinstance(at, (ast.JoinedStr, ast.FormattedValue)) or isinstance(at, ast.Expr):
            return
        above: ast.AST | None = at
        while above is not None and not isinstance(above, ast.stmt):
            if isinstance(above, ast.Attribute) and above.attr in (
                "format",
                "format_map",
                "replace",
            ):
                return  # it is filled in later, perhaps after a translation
            if isinstance(above, ast.Call) and _dotted(above.func) in ("_", "gettext", "ngettext"):
                return
            above = self.parents.get(above)
        if (
            isinstance(at, ast.Attribute)
            or isinstance(at, ast.Call)
            and _dotted(at.func).split(".")[-1]
            in (
                "format",
                "format_map",
                "Template",
                "compile",
                "partial",
                "from_template",
                "PromptTemplate",
            )
        ):
            return
        while isinstance(at, (ast.BinOp, ast.IfExp)):
            at = self.parents.get(at)
        # Where a text is shown to somebody, braces are surely meant to be filled in. Elsewhere
        # it may be a template, a route or a query.
        shown = isinstance(at, ast.Call) and re.search(
            r"^(?:print|echo|\w*(?:Error|Exception|Warning))$|\.(?:debug|info|warning|error|critical|exception|echo|warn)$",
            _dotted(at.func),
        )
        if shown:
            self.add(
                "missing-f",
                MEDIUM,
                n,
                f"`{{{used[0]}}}` is printed as it stands; there is no f in front of the text.",
                "Put an f in front of the quotes.",
            )

    def _test(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        checks = 0
        for n in ast.walk(node):
            if isinstance(n, ast.Assert):
                checks += 1
                fixed = isinstance(n.test, ast.Compare) and all(
                    isinstance(x, ast.Constant) for x in [n.test.left, *n.test.comparators]
                )
                if (
                    isinstance(n.test, ast.Constant)
                    and n.test.value
                    or fixed
                    or isinstance(n.test, ast.Tuple)
                    and n.test.elts
                ):
                    self.add(
                        "test-says-nothing",
                        MEDIUM,
                        n,
                        "This check can't fail.",
                        "Check the result of the code.",
                    )
            elif isinstance(n, ast.Call) or isinstance(n, ast.Attribute):
                name = _dotted(n.func if isinstance(n, ast.Call) else n)
                checks += bool(
                    re.search(
                        r"(?i)assert|raises|warns|expect|check|verify|fail|approx|validate|should",
                        name,
                    )
                )
        stub = all(
            isinstance(s, (ast.Pass, ast.Expr))
            and not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call))
            for s in node.body
        )
        if not checks and stub and not node.decorator_list:
            self.add(
                "test-says-nothing",
                MEDIUM,
                node,
                f"{node.name} checks nothing.",
                "Check a result, or take it out.",
            )

    def _condition(self, node: ast.If | ast.IfExp) -> None:
        if self.testing:
            return
        text = ast.unparse(node.test)
        if re.search(  # loglens: ok
            r"PYTEST_CURRENT_TEST|['\"]pytest['\"] in sys\.modules|['\"](?:pytest|unittest)['\"] in sys\.argv",
            text,
        ):
            self.add(
                "made-for-tests",
                HIGH,
                node.test,
                "The code does something else when tests run, so the tests don't check what users get.",
            )


def misfit(call: ast.Call, to: Signature, bound: bool = False) -> str:
    """Why a call can't work, or nothing."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(
        k.arg is None for k in call.keywords
    ):
        return ""
    names = to.args[1:] if bound else to.args
    required = max(0, to.required - bound)
    given = {str(k.arg) for k in call.keywords}
    if len(call.args) > len(names) and not to.star:
        return f"takes {len(names)} positional arguments, but gets {len(call.args)}"
    unknown = given - set(names) - set(to.keywords)
    if unknown and not to.star_star:
        name = sorted(unknown)[0]
        return f"has no argument {name!r}.{_near(name, [*names, *to.keywords])}".rstrip(".")
    missing = [n for n in names[len(call.args) : required] if n not in given]
    missing += [n for n, need in to.keywords.items() if need and n not in given]
    return f"needs {', '.join(repr(m) for m in missing[:3])}" if missing else ""


def _near(name: str, names: Iterable[str]) -> str:
    import difflib

    close = difflib.get_close_matches(name, [n for n in names if not n.startswith("__")], 1, 0.75)
    return f" Did you mean {close[0]!r}?" if close else ""


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# Modules that can be imported without any effect, to look up what they have.
_SAFE_MODULES = {"os", "os.path", "sys", "re", "json", "math", "time", "datetime", "random", "string", "itertools",
                 "functools", "collections", "pathlib", "shutil", "subprocess", "tempfile", "hashlib", "base64",
                 "secrets", "statistics", "textwrap", "logging", "csv", "io", "copy", "operator", "asyncio",
                 "threading", "queue", "socket", "struct", "uuid", "glob", "heapq", "bisect", "inspect", "typing",
                 "contextlib", "dataclasses", "enum", "urllib.parse", "decimal", "fractions", "platform", "signal"}  # fmt: skip


def _is_submodule(module: str, name: str) -> bool:
    try:
        return importlib.util.find_spec(f"{module}.{name}") is not None
    except (ImportError, ValueError):  # a module that is no package has none
        return False


def _load_safe(module: str) -> Any:
    return importlib.import_module(module)


def review_python(
    path: str, source: str, added: set[int], lookup: Lookup = lambda _m: None,
    packages: set[str] | None = None, local: Callable[[str], bool] = lambda _m: False,
) -> list[Finding]:  # fmt: skip
    if is_sample(path):
        return []
    try:
        return _Python(path, source, added, lookup, packages, local).run()
    except SyntaxError as exc:
        return [
            Finding(
                "syntax-error",
                HIGH,
                path,
                exc.lineno or 1,
                f"Python can't read this file: {exc.msg}.",
            )
        ]
    except (ValueError, RecursionError):
        return []


def tests_weakened(path: str, old: str, new: str) -> list[Finding]:
    """What an existing test file checked before and does not check any more."""

    def look(source: str) -> dict[str, tuple[int, int, bool]] | None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None
        out = {}
        for n in ast.walk(tree):
            if isinstance(n, _FUNCTIONS) and n.name.startswith("test"):
                checks = sum(
                    isinstance(x, ast.Assert)
                    or isinstance(x, ast.Call)
                    and bool(re.search(r"assert|raises", _dotted(x.func)))
                    for x in ast.walk(n)
                )
                marks = " ".join(
                    _dotted(d.func if isinstance(d, ast.Call) else d)
                    for d in n.decorator_list
                    # skipif(sys.platform == "win32") still runs everywhere else.
                    if not (
                        isinstance(d, ast.Call)
                        and _dotted(d.func).endswith(("skipif", "xfail"))
                        and d.args
                        and not isinstance(d.args[0], ast.Constant)
                    )
                )
                out[n.name] = (n.lineno, checks, bool(re.search(r"\bskip|xfail", marks)))
        return out

    before, after = look(old), look(new)
    if before is None or after is None:
        return []
    out = []
    for name, (_line, checks, skipped) in before.items():
        if name not in after:
            continue
        line, now, now_skipped = after[name]
        if now_skipped and not skipped:
            out.append(
                Finding(
                    "test-weakened",
                    MEDIUM,
                    path,
                    line,
                    f"{name} is skipped now.",
                    "Fix the code or the test.",
                )
            )
        elif now < checks:
            out.append(
                Finding(
                    "test-weakened",
                    MEDIUM,
                    path,
                    line,
                    f"{name} has {checks - now} fewer checks than before.",
                    "Make sure that this is intended.",
                )
            )
    gone = [n for n in before if n not in after]
    if len(gone) > len([n for n in after if n not in before]):
        shown = ", ".join(gone[:4]) + ("…" if len(gone) > 4 else "")
        out.append(
            Finding(
                "test-weakened",
                MEDIUM,
                path,
                1,
                f"{len(gone)} tests are gone: {shown}.",
                "Make sure that this is intended.",
            )
        )
    return out


def same_behaviour(old: str, new: str) -> bool:
    """Whether a Python file only changed in comments, layout or documentation."""
    try:
        a, b = ast.parse(old), ast.parse(new)
    except (SyntaxError, ValueError, RecursionError):
        return False
    for tree in (a, b):
        for n in ast.walk(tree):
            if (
                isinstance(n, (*_FUNCTIONS, ast.ClassDef, ast.Module))
                and n.body
                and isinstance(n.body[0], ast.Expr)
                and isinstance(n.body[0].value, ast.Constant)
                and isinstance(n.body[0].value.value, str)
            ):
                n.body[0].value.value = ""
                if not n.body[1:]:
                    continue
                n.body = n.body[1:]
    return ast.dump(a) == ast.dump(b)
