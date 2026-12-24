"""Records the demo of the extension: real answers of LogLens about the small shop next to this file.

    python editors/vscode/demo/record.py

Needs git, pytest and Docker with the images shop/db:1, shop/cache:1 and shop/mail:1: any three
that write a line now and then, the last one needing more than 64 MB. Writes ../media/demo.json.
Nothing in that file is written by hand, except that times start at zero and folders are left out.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MISTAKE = ('"cup"', '"cuo"')
MAIL = """\
import smtplib

PASSWORD = "7-sunflowers-in-2026"


def send(address, text):
    try:
        with smtplib.SMTP("mail.example.com") as server:
            server.login("shop", PASSWORD)
            server.sendmail("shop@example.com", address, text)
    except Exception:
        pass
"""
GOOD, BAD = 14, 16  # seconds before and after the mistake
SITE = "http://localhost:8155/"


def main() -> None:
    work = Path(tempfile.mkdtemp()) / "shop"
    shutil.copytree(HERE / "shop", work, ignore=shutil.ignore_patterns("__pycache__"))
    env = {**os.environ, "HOME": str(work.parent), "LOGLENS_STATE_DIR": str(work.parent / "state"), "NO_COLOR": "1",
           "LOGLENS_DAEMON": "0", "PYTHONDONTWRITEBYTECODE": "1"}  # fmt: skip
    loglens = shutil.which("loglens") or "loglens"
    prices = work / "prices.py"
    right = prices.read_text()

    def run(*command: str) -> str:
        return subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False).stdout  # fmt: skip

    def answer(*command: str) -> dict | list:
        text = run(loglens, *command)
        return json.loads(text[text.rfind("\n{") + 1 if "\n{" in text else text.index(text.lstrip()[0]) :])  # fmt: skip

    (work / ".gitignore").write_text("__pycache__/\n.pytest_cache/\nlogs/\n")
    (work / "logs").mkdir()
    log = work / "logs" / "worker.log"
    log.write_text("2026-01-01 10:00:00 INFO worker started\n")
    for command in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "The shop"]):
        run("git", "-c", "user.name=Demo", "-c", "user.email=demo@example.com", *command)
    tests = ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    run(loglens, "run", *tests)

    names = ("db", "cache", "mail")
    run("docker", "rm", "-f", *(f"shop-{n}" for n in names))
    run("docker", "run", "-d", "--name", "shop-db", "-m", "256m", "-p", "127.0.0.1:5432:5432", "shop/db:1", "db", "96")  # fmt: skip
    run("docker", "run", "-d", "--name", "shop-cache", "-m", "64m", "shop/cache:1", "cache", "38")

    # Live: all is well, then somebody saves a mistake.
    live = subprocess.Popen([loglens, "live", "--json", "--url", SITE, "--", "python web.py"], cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)  # fmt: skip
    events: list[dict] = []
    reader = threading.Thread(target=lambda: events.extend(json.loads(x) for x in live.stdout), daemon=True)  # fmt: skip
    reader.start()
    time.sleep(4)
    begin = time.time()
    broken = 0.0
    for i in range((GOOD + BAD) * 4):
        for path in ("item/tea", "cart") if i % 4 == 0 else ("item/cup", "") if i % 3 else ("",):
            try:
                urllib.request.urlopen(SITE + path, timeout=3).read()
            except urllib.error.HTTPError as exc:
                exc.close()
        if i % 4 == 0:
            with log.open("a") as fh:
                fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} INFO letter {i // 4 + 1} sent\n")
        if i == (GOOD - 4) * 4:
            run("docker", "run", "-d", "--name", "shop-mail", "-m", "64m", "--memory-swap", "64m", "shop/mail:1", "mail", "8")  # fmt: skip
        if i == GOOD * 4:
            prices.write_text(right.replace(*MISTAKE))
            broken = time.time()
            live.stdin.write(json.dumps({"do": "saved", "file": str(prices)}) + "\n")
            live.stdin.flush()
        time.sleep(0.2)

    # How much it takes, with the shop as it should be.
    prices.write_text(right)
    time.sleep(1)
    loads = {}
    for name, more in (("users", ["--users", "20", "--for", "8s"]), ("limit", ["--find-limit", "--most", "100", "--for", "1s"])):  # fmt: skip
        loads[name] = [json.loads(x) for x in run(loglens, "load", SITE, "--json", *more).splitlines()]  # fmt: skip
    live.stdin.close()
    live.wait(20)
    reader.join(5)
    run("docker", "rm", "-f", *(f"shop-{n}" for n in names))

    # What the other tools say about the mistake, among other changes of the same afternoon.
    prices.write_text(right.replace(*MISTAKE))
    (work / "mail.py").write_text(MAIL)
    order = work / "order.py"
    order.write_text(order.read_text().replace('"costs"', '"comes to"'))
    run(loglens, "run", *tests)
    shutil.rmtree(work.parent / "state" / "events", ignore_errors=True)
    recording = work.parent / "run.json"
    run(loglens, "debug", "--record", str(recording), sys.executable, "order.py")
    errors = answer("errors", "--json")
    results = {
        "blame": answer("blame", "--yes", "--json", *tests),
        "review": answer("review", "--json"),
        "ship": answer("ship", "check", "--json"),
    }
    run("git", "checkout", "-q", ".")
    (work / "mail.py").unlink()
    prices.write_text(
        right.replace('"pot": 12', '"pot": 13').replace(".get(name)", ".get(name, 0)")
    )
    with (work / "test_prices.py").open("a") as fh:
        fh.write(
            '\n\ndef test_something_we_do_not_sell():\n    assert total(["tea", "hat"]) == 3\n'
        )
    results["tests"] = answer("prove", "--yes", "--json", *tests)

    kept = []
    for e in events:
        if e.get("time", 0) < begin or e["type"] in ("hello", "program") or e.get("time", 0) > broken + BAD:  # fmt: skip
            continue
        e["at"] = round(e.pop("time") - begin, 2)
        if e["type"] == "error":
            e["found"] = {k: e["found"].get(k) for k in ("error", "why", "cause", "broke", "fingerprint")}  # fmt: skip
        if e["type"] == "lines":
            e["lines"] = e["lines"][-6:]
        kept.append(e)
    data = {
        "command": "python web.py", "broken": round(broken - begin, 2), "live": kept, "errors": errors,
        "results": results, "load": loads, "run": steps(recording), "files": {**{p.name: p.read_text() for p in sorted((HERE / "shop").glob("*.py"))}, "mail.py": MAIL},
    }  # fmt: skip
    data["mistake"] = list(MISTAKE)
    text = json.dumps(data, separators=(",", ":")).replace(str(work) + "/", "").replace(str(work), "shop")  # fmt: skip
    assert str(work.parent) not in text and os.path.expanduser("~") + "/" not in text
    (HERE.parent / "media" / "demo.json").write_text(text)
    print(f"{len(text):,} bytes, {len(kept)} events, {len(data['run']['steps'])} steps")


def steps(recording: Path) -> dict:
    """The run, small enough to be walked through without the command."""
    from loglens.application.replay import LINE, RAISED, Recording, text_of

    run = Recording.load(recording)
    out, back = [], {}
    for i, (frame, line, kind, changed, extra) in enumerate(run.events):
        if kind not in (LINE, RAISED):
            continue
        back[i] = len(out)
        out.append({
            "file": os.path.basename(run.file(i)), "line": line, "function": run.frames[frame][1], "depth": run.depth(frame),
            "values": {k: text_of(v) for k, v in run.variables(frame, i).items()},
            "changed": [k for k, v in (changed or {}).items() if v is not None], "error": extra if kind == RAISED else "",
            "stack": [[name, os.path.basename(file), at] for _, name, file, at in run.stack(i)],
        })  # fmt: skip
    found = run.found[-1][1]
    return {"steps": out, "error": back[run.error()], "cause": back[run.cause()], "said": found["error"], "why": found["why"],
            "way": [{"file": os.path.basename(s["place"]["file"]), "line": s["place"]["line"], "what": s["what"]} for s in found["steps"]]}  # fmt: skip


if __name__ == "__main__":
    main()
