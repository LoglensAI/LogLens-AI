"""LogLens and OpenObserve on the same computer, with the same lines, over the same HTTP call.

    python scripts/compare_openobserve.py ./openobserve bgl=bgl.log hdfs=hdfs.log

The first argument is the program from https://github.com/openobserve/openobserve/releases.
Each gets the same JSON in batches of 5,000 lines at OpenObserve's own address
(/api/default/NAME/_json). Then both have time to finish their work in the background, and are
asked the same questions. Both run with their standard settings, except that OpenObserve moves
its data into its files after seconds and not minutes, so that they can be measured.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

STEP = 5_000
USER, PASSWORD = "root@example.com", "Complexpass#123"  # of a server that lives for a minute


def size(folder: Path) -> int:
    return sum(p.stat().st_size for p in folder.rglob("*") if p.is_file())


def family(pid: int) -> list[int]:
    kids = [k for f in Path(f"/proc/{pid}/task").glob("*/children") for k in f.read_text().split()]
    return [pid, *(p for k in kids for p in family(int(k)))]


def memory(pid: int) -> float:
    pages = sum(int(Path(f"/proc/{p}/statm").read_text().split()[1]) for p in family(pid))
    return pages * os.sysconf("SC_PAGE_SIZE") / 1e6


def cpu(pid: int) -> float:
    ticks = 0
    for p in family(pid):
        f = Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()
        ticks += int(f[11]) + int(f[12])
    return ticks / os.sysconf("SC_CLK_TCK")


class Server:
    name, port = "", 0
    headers: dict[str, str] = {"Content-Type": "application/json"}

    def __init__(self, command: list[str], folder: Path, env: dict[str, str]):
        self.folder = folder
        began = time.time()
        with open(folder / "out.txt", "w") as out:
            self.p = subprocess.Popen(command, env={**os.environ, **env}, cwd=folder, stdout=out, stderr=out)  # fmt: skip
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/healthz", timeout=2)
                break
            except OSError:
                if self.p.poll() is not None or time.time() - began > 60:
                    sys.exit((folder / "out.txt").read_text()[-2_000:])
                time.sleep(0.05)
        self.started = time.time() - began

    def ask(self, path: str, data: bytes | None = None) -> Any:
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data, self.headers)
        with urllib.request.urlopen(request, timeout=300) as answer:
            return json.loads(answer.read())

    def settle(self) -> None:
        """Wait until nothing is done in the background any more."""
        quiet, last = 0, cpu(self.p.pid)
        while quiet < 8:
            time.sleep(1)
            now = cpu(self.p.pid)
            quiet, last = quiet + 1 if now - last < 0.05 else 0, now

    def find(self, name: str, word: str) -> int:
        raise NotImplementedError

    def count(self, name: str, word: str) -> int:
        raise NotImplementedError

    def disk(self) -> int:
        raise NotImplementedError


class OpenObserve(Server):
    name, port = "OpenObserve", 5080
    headers = {
        **Server.headers,
        "Authorization": "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode(),
    }

    def __init__(self, program: Path, folder: Path):
        super().__init__([str(program)], folder, {
            "ZO_ROOT_USER_EMAIL": USER, "ZO_ROOT_USER_PASSWORD": PASSWORD, "ZO_DATA_DIR": str(folder / "data"),
            "ZO_TELEMETRY": "false", "RUST_LOG": "warn", "ZO_PAYLOAD_LIMIT": "209715200", "ZO_JSON_LIMIT": "209715200",
            "ZO_MAX_FILE_RETENTION_TIME": "10", "ZO_FILE_PUSH_INTERVAL": "5", "ZO_COMPACT_INTERVAL": "10",
        })  # fmt: skip

    def settle(self) -> None:
        time.sleep(60)
        super().settle()

    def _sql(self, sql: str) -> Any:
        hour = 3_600 * 10**6
        now = int(time.time() * 1e6)
        query = {"sql": sql, "start_time": now - hour, "end_time": now + hour, "from": 0, "size": 100}  # fmt: skip
        return self.ask("/api/default/_search?type=logs", json.dumps({"query": query, "use_cache": False}).encode())  # fmt: skip

    def find(self, name: str, word: str) -> int:
        return len(self._sql(f"select * from \"{name}\" where str_match_ignore_case(log,'{word}') order by _timestamp desc limit 100")["hits"])  # fmt: skip

    def count(self, name: str, word: str) -> int:
        return self._sql(f"select count(*) as n from \"{name}\" where str_match_ignore_case(log,'{word}')")["hits"][0]["n"]  # fmt: skip

    def disk(self) -> int:
        return size(self.folder / "data/stream")


class LogLens(Server):
    name, port = "LogLens", 9466

    def __init__(self, folder: Path):
        program = [sys.executable, "-m", "loglens.interface.cli", "serve", "--port", str(self.port)]
        super().__init__(program, folder, {"LOGLENS_STATE_DIR": str(folder), "LOGLENS_DAEMON": "0"})

    def find(self, name: str, word: str) -> int:
        return len(self.ask(f"/v1/search?app={name}&limit=100&q={quote(json.dumps(word))}")["lines"])  # fmt: skip

    def count(self, name: str, word: str) -> int:
        return self.ask(f"/v1/count?app={name}&q={quote(json.dumps(word))}")["count"]

    def disk(self) -> int:
        return size(self.folder / "logs")


def measure(server: Server, logs: dict[str, list[str]], words: dict[str, list[str]]) -> dict[str, Any]:  # fmt: skip
    out: dict[str, Any] = {"started": server.started, "idle": memory(server.p.pid)}
    total, spent = 0, 0.0
    for name, lines in logs.items():
        now = int(time.time() * 1e6)
        parts = [
            json.dumps([{"_timestamp": now - (len(lines) - i - j) * 1000, "log": line}
                        for j, line in enumerate(lines[i : i + STEP])]).encode()
            for i in range(0, len(lines), STEP)
        ]  # fmt: skip
        began = time.time()
        for body in parts:
            server.ask(f"/api/default/{name}/_json", body)
        spent += time.time() - began
        total += len(lines)
    out["rate"] = total / spent
    server.settle()
    out["cpu"] = cpu(server.p.pid)
    out["disk"], out["memory"] = server.disk(), memory(server.p.pid)
    times, answers = [], []
    for name, wanted in words.items():
        for word in wanted:
            for ask in (server.find, server.count):
                took = []
                for _ in range(5):
                    began = time.time()
                    n = ask(name, word)
                    took.append(time.time() - began)
                times.append(sorted(took)[2])
                answers.append(n)
    out["search"], out["slowest"], out["answers"] = sorted(times)[len(times) // 2], max(times), answers  # fmt: skip
    server.p.terminate()
    server.p.wait(60)
    return out


def some_words(lines: list[str]) -> list[str]:
    """A frequent, a middling, and a rare word of these lines, the same for both."""
    known = Counter(w for x in lines for w in set(re.findall(r"[A-Za-z_][\w-]{4,30}", x)))
    ranked = [w for w, _n in sorted(known.items(), key=lambda kv: (-kv[1], kv[0]))]
    return [ranked[0], ranked[len(ranked) // 20], ranked[-1]]


def main() -> None:
    program, *given = sys.argv[1:]
    logs = {}
    for text in given:
        name, _, path = text.partition("=")
        logs[name] = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    words = {name: some_words(lines) for name, lines in logs.items()}
    results = {}
    for make in (lambda d: OpenObserve(Path(program).resolve(), d), LogLens):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            server = make(Path(folder))
            results[server.name] = measure(server, logs, words)
    a, b = results["OpenObserve"], results["LogLens"]
    raw = sum(len(x.encode()) + 1 for lines in logs.values() for x in lines)
    print(f"{sum(map(len, logs.values())):,} lines, {raw / 1e6:.1f} MB, {os.cpu_count()} cores")
    print(f"\n|  | {' | '.join(results)} |\n|---|---:|---:|")
    for title, key, form in (
        ("Lines taken in per second", "rate", "{:,.0f}"),
        ("On disk", "disk", "{:,.0f} bytes"),
        ("Search, median", "search", "{:.3f} s"),
        ("Search, slowest", "slowest", "{:.3f} s"),
        ("Memory after start", "idle", "{:,.0f} MB"),
        ("Memory after all lines", "memory", "{:,.0f} MB"),
        ("Processor time for everything", "cpu", "{:.1f} s"),
        ("Ready after", "started", "{:.1f} s"),
    ):
        print(f"| {title} | {form.format(a[key])} | {form.format(b[key])} |")
    print(f"\nThe same answers: {a['answers'] == b['answers']}")
    if a["answers"] != b["answers"]:
        print(a["answers"], b["answers"])


if __name__ == "__main__":
    main()
