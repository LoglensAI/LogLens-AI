"""What a company that tried LogLens found missing: each of these was silent or wrong before."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from loglens.application import teaching
from loglens.application.live import LiveDetector
from loglens.application.stream import StreamWatch
from loglens.detection import joined
from loglens.detection.overall import Overall
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.run import RunConfig, run
from loglens.domain.redact import redact
from loglens.interface.cli import app

STYLES = {
    "level": "2026-12-26 10:{m:02d}:{s:02d} INFO request {i} handled",
    "json": '{{"time":"2026-12-26T10:{m:02d}:{s:02d}Z","level":"info","msg":"request {i} handled"}}',
    "plain": "request {i} handled",
    "uvicorn": 'INFO:     127.0.0.1:{i} - "GET /a HTTP/1.1" 200 OK',
}
CRASHES = {
    "python": 'Traceback (most recent call last):\n  File "/app/shop.py", line 5, in <module>\n    f({})\n  File "/app/shop.py", line 4, in f\n    return d["a"]\nKeyError: \'a\'',
    "node": "/app/index.js:12\n    return order.items.length\n                 ^\n\nTypeError: Cannot read properties of undefined (reading 'items')\n    at total (/app/index.js:12:18)",
    "java": 'Exception in thread "main" java.lang.IllegalStateException: no database\n\tat com.acme.App.start(App.java:22)',
    "go": "panic: runtime error: index out of range [3] with length 3\n\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:9 +0x1d",
    "killed": "Killed",
}


@pytest.fixture(autouse=True)
def own_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")


def lines(style: str, n: int = 300) -> list[str]:
    return [STYLES[style].format(i=i, m=i // 60, s=i % 60) for i in range(n)]


def analyze(*args: str):
    return CliRunner().invoke(app, ["analyze", *map(str, args)])


@pytest.mark.parametrize("crash", CRASHES)
@pytest.mark.parametrize("style", STYLES)
def test_a_crash_that_nothing_announces(tmp_path, style, crash):
    log = tmp_path / "app.log"
    log.write_text("\n".join([*lines(style), CRASHES[crash]]) + "\n")
    for mode in ([], ["--turbo"], ["--parallel"]):
        done = analyze(log, "--no-learn", "--fail-on", "error", *mode)
        assert done.exit_code == 2 and "Nothing unusual" not in done.output, (mode, done.output)
    if crash == "python":
        assert "/app/shop.py, line 4" in analyze(log, "--no-learn").output
    live = LiveDetector(taught=None)
    found = [a for x in log.read_text().splitlines() for a in live.feed(x)] + live.flush()
    assert len(found) == 1 and found[0].level in ("ERROR", "CRITICAL"), found


def test_a_trace_that_the_program_announced_stays_with_its_line(tmp_path):
    log = tmp_path / "app.log"
    said = "2026-12-26 10:02:00 INFO retry worked after this exception:"
    log.write_text("\n".join([*lines("level", 100), said, CRASHES["python"], *lines("level", 100)]))
    out = analyze(log, "--no-learn").output
    assert "ERROR" not in out


def test_watch_tells_that_the_program_died():
    def watch(code: str):
        return subprocess.run([sys.executable, "-m", "loglens", "watch", f'"{sys.executable}" -c "{code}"', "--quiet"], capture_output=True, text=True, timeout=60)  # fmt: skip

    if sys.platform == "win32":
        pytest.skip("the shell of Windows quotes in another way")
    died = watch("print('up'); raise SystemExit(3)")
    assert died.returncode == 1 and "ended with exit code 3" in died.stdout, died.stdout
    crashed = watch("print('up'); {}['a']")
    assert crashed.returncode == 1 and "KeyError" in crashed.stdout
    fine = watch("print('up')")
    assert fine.returncode == 0 and "nothing unusual" in fine.stdout


SPRING = "2026-12-24T{h:02d}:{m:02d}:{s:02d}.123+01:00  INFO 1 --- [shop] [nio-8080-exec-{n}] c.a.billing.InvoiceService               : Invoice {i} created"
NGINX = '10.0.0.{n} - - [24/Dec/2026:{h:02d}:{m:02d}:{s:02d} +0000] "GET /api/orders/{i} HTTP/1.1" {c} 812 "-" "okhttp/4.9" 0.0{n:02d}'


def _day(n: int, bad: range) -> list[tuple[str, str]]:
    out = []
    for i in range(n):
        at = {"h": i // 360, "m": i // 6 % 60, "s": i % 6 * 10, "n": i % 9 + 1, "i": 10_000 + i}
        out += [
            ("billing-1", SPRING.format(**{**at, "h": at["h"] + 1})),  # +01:00, same UTC instant
            ("gateway-1", NGINX.format(**at, c=502 if i in bad else 200)),
        ]
    return out


@pytest.mark.parametrize("front", ["{:<10}| ", "[pod/{}-7d9f/app] ", ""])
def test_the_logs_of_several_programs_in_one(tmp_path, front):
    """`docker compose logs`, `kubectl logs --prefix`, and just mixed."""
    log = tmp_path / "all.log"
    log.write_text("".join(f"{front.format(who)}{x}\n" for who, x in _day(1_500, range(700, 760))))
    done = analyze(log, "--no-learn", "--fail-on", "error")
    assert "502" in done.output and "60 times" in done.output and done.exit_code == 2, done.output
    assert "gateway" in done.output or not front.startswith("{")
    assert "--- [" not in done.output


def test_a_trace_among_the_lines_of_other_programs():
    text = [f"db-1   | 2026-12-24 10:00:{i:02d}.000 UTC [7] LOG:  checkpoint {i}" for i in range(8)]
    trace = [f"web-1  | {x}" for x in CRASHES["python"].splitlines()]
    text = [text[0], "web-1  | GET / 200", *(x for pair in zip(trace, text[1:]) for x in pair)]
    live = LiveDetector(taught=None)
    found = [a for x in text for a in live.feed(x)] + live.flush()
    assert [(a.service, a.message.split(" | ")[0]) for a in found] == [("web", "KeyError: 'a'")]
    assert "shop.py" in found[0].raw


def test_what_is_no_name_of_a_program():
    for line in (
        "2026-12-24 10:00:00 | INFO     | shop:pay:7 - ok", "INFO | ok", "a | b | c",
        "20171223-22:15:29:606|Step|3|x", "| x | y |",
    ):  # fmt: skip
        assert not joined.certain(line), line
    assert not joined.of_several(["id | name | age", "1 | bob | 7", "2 | eve | 9", "3 | x | 1"] * 3)
    assert joined.of_several(["web  | up", "db   | ready"] * 5)
    assert joined.program("shop-web-2") == "shop-web" and joined.program("pod/a-1/app") == "app"


def test_spring_boot_lines():
    old = "2026-12-24 10:00:01.123 ERROR 4242 --- [           main] o.s.b.w.e.tomcat.TomcatStarter           : Error starting: no bean"
    for line in (SPRING.format(h=1, m=2, s=3, n=4, i=5), old):
        e = parse_line(line, *sniff_format([line])[::2])
        assert e is not None and e.service in ("InvoiceService", "TomcatStarter"), e
        assert "---" not in e.message and e.timestamp.startswith("2026-12-24")


def test_turbo_gives_no_green_mark_to_an_outage(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("".join(f"{x}\n" for who, x in _day(3_000, range(900, 1_000)) if who == "gateway-1"))  # fmt: skip
    out = analyze(log, "--turbo").output
    assert "Nothing" not in out and "502" in out and "short time" in out
    piped = CliRunner().invoke(app, ["analyze", "-", "--turbo"], input=log.read_text()).output
    assert piped == out


# -- what no single line shows ------------------------------------------------------- #


def _company_day() -> list[str]:
    """A day: requests that are slow for half an hour, a job that stops, a password attack."""
    out = []
    for minute in range(24 * 60):
        h, m = divmod(minute, 60)
        for k in range(3):
            took = (0.6 if 900 <= minute < 930 else 0.05) + 0.01 * ((minute * 7 + k * 3) % 9)
            out.append(f'10.0.0.{k + 1} - - [24/Dec/2026:{h:02d}:{m:02d}:{k * 9:02d} +0000] "GET /api/item/{minute * 3 + k} HTTP/1.1" 200 12 "-" "x" {took:.3f}')  # fmt: skip
        if minute % 2 == 0 and minute < 1_030:
            out.append(f"2026-12-24 {h:02d}:{m:02d}:40.000 INFO labels printed {minute % 7} labels")
        if minute in (1_200, 1_201):
            out += [f'203.0.113.7 - - [24/Dec/2026:{h:02d}:{m:02d}:{s:02d} +0000] "POST /login HTTP/1.1" 401 5 "-" "x" 0.050' for s in range(30, 58)]  # fmt: skip
    return out


def test_slower_stopped_and_attacked(tmp_path):
    log = tmp_path / "day.log"
    log.write_text("\n".join(_company_day()) + "\n")
    for mode in ([], ["--parallel"]):
        out = " ".join(analyze(log, "--no-learn", *mode).output.split())
        assert "requests took" in out and "from 15:00 to 15:30" in out, out
        assert "did not come any more" in out and "one every 2 min" in out.replace("120.0 s", "2 min"), out  # fmt: skip
        assert "56 refused logins from one address, 203.0.113.7" in out, out


def test_the_parts_of_a_log_give_what_the_whole_gives():
    from loglens.detection.detector import times_of
    from loglens.detection.fastparse import FastParser

    day = _company_day()
    fmt, _sure, layout = sniff_format(day[:500])
    entries = FastParser(fmt, layout).parse_all(day)
    whole = Overall().read(entries, times_of(entries)).findings()
    parts = Overall()
    for i in range(0, len(entries), 777):
        some = entries[i : i + 777]
        parts.add(Overall().read(some, times_of(some)))
    assert [e.message for e in parts.findings()] == [e.message for e in whole] and len(whole) == 3


def test_an_ordinary_day_shows_none_of_these():
    day = [x for x in _company_day() if '" 401 ' not in x]
    day = [x.replace("0.6", "0.0") for x in day if "labels" not in x]
    found = run([e for x in day if (e := parse_line(x, "NGINX")) is not None], RunConfig())
    assert found.facts == []


def test_the_same_live():
    now = [0.0]
    watch, found = StreamWatch(clock=lambda: now[0], app="gateway", taught=None), []
    for line in _company_day():
        if "labels" in line:
            continue
        clock = line.split(":", 1)[1][:8].split(":")
        now[0] = max(now[0], sum(int(x) * f for x, f in zip(clock, (3_600, 60, 1))))
        found += watch.feed(line.encode())
    said = [a.message for a in found]
    assert any("requests take much longer" in x for x in said), said
    assert any("refused logins within a minute from 203.0.113.7" in x for x in said), said
    assert len(said) <= 3, said


# -- teaching ------------------------------------------------------------------------ #


def test_a_part_of_a_message_can_be_taught():
    done = CliRunner().invoke(app, ["teach", "sync finished", "--problem"])
    assert done.exit_code == 0 and "Every message with" in done.output
    known = teaching.load()
    assert known.says("stock sync finished: <num> of <num> items") is True
    assert known.says("stock resync finishedly") is None
    assert CliRunner().invoke(app, ["teach", "sync", "--problem"]).exit_code != 0
    CliRunner().invoke(app, ["teach", "disk quota", "--fine"])
    assert teaching.load().says("disk quota of <num> reached") is False


def test_the_server_tells_what_was_taught(tmp_path):
    from loglens.application.collector import Collector
    from loglens.infrastructure.metrics_store import MetricsStore

    teaching.answer("stock sync finished", True, part=True)
    told = []
    server = Collector(MetricsStore(tmp_path / "m.db"), on_anomaly=lambda app, a: told.append(a))
    said = [f"reserved {i} items" for i in range(50)] + ["stock sync finished: 0 of 4210 items"]
    server.keep("stock", [json.dumps({"level": "info", "msg": x}).encode() for x in said], [0.0] * 51)  # fmt: skip
    server.look(*server._waiting.get(1), None)
    assert [a.message[:19] for a in told] == ["stock sync finished"]
    assert server.board.rows()[0]["title"].startswith("stock sync finished")


# -- pipelines ----------------------------------------------------------------------- #


def test_a_big_log_is_not_let_through(tmp_path, monkeypatch):
    """Above 500,000 lines another way was taken, and it knew neither --fail-on nor --html."""
    log, page = tmp_path / "big.log", tmp_path / "r.html"
    log.write_text("\n".join([*lines("level", 3_000), "2026-12-26 11:00:00 ERROR db disk is full"]))
    more = ["--max-exact-lines", "1000", "--no-learn", "--fail-on", "error"]
    done = analyze(log, *more, "--html", page)
    assert done.exit_code == 2 and "disk is full" in page.read_text(), done.output
    done = analyze(log, *more, "--json")
    assert done.exit_code == 2 and json.loads(done.output)["schema"] == "loglens.v1"


def test_errors_that_are_usual_stop_a_pipeline_too(tmp_path):
    log = tmp_path / "build.log"
    log.write_text("\n".join(x for i, x in enumerate(lines("level", 600)) for x in ([x, x.split(" INFO")[0] + " ERROR app item was refused"] if i % 4 == 0 else [x])))  # fmt: skip
    done = analyze(log, "--no-learn", "--fail-on", "error")
    assert done.exit_code == 2 and "✓" not in done.output
    CliRunner().invoke(app, ["teach", "item was refused", "--fine"])
    assert analyze(log, "--no-learn", "--fail-on", "error").exit_code in (0, 2)


# -- the page to share ---------------------------------------------------------------- #


def test_the_page_says_what_the_terminal_says(tmp_path):
    log, page = tmp_path / "app.log", tmp_path / "r.html"
    bad = ["2026-12-26 10:03:00 ERROR shop <script>alert(1)</script> payment failed"] * 3
    log.write_text("\n".join([*lines("level"), *bad, CRASHES["python"]]) + "\n")
    out = analyze(log, "--no-learn", "--html", page).output
    text = page.read_text(encoding="utf-8")
    title = out.strip().splitlines()[0].split(",")[0]
    assert f"<h1>{title}" in text and "<script" not in text and "anomal" not in text.lower()
    assert "10:00" in text  # the clock of the log, wherever this computer is


@pytest.mark.parametrize(
    ("text", "gone"),
    [
        ('{"pwd":"topsecret99","client_secret":"zzz-9988"}', "topsecret99 zzz-9988"),
        (r'msg="{\"password\":\"abc\",\"n\":1}"', "abc"),
        ("cookie: session=8f7e6d5c; theme=dark", "8f7e6d5c dark"),
        ("iban DE89370400440532013000 and GB82 WEST 1234 5698 7654 32", "0440532013000 WEST"),
        ("ssn 078-05-1120", "078-05-1120"), ("pwd=ab x", "=ab"),
    ],
)  # fmt: skip
def test_more_kinds_of_secrets_are_masked(text, gone):
    for part in gone.split():
        assert part not in redact(text)


def test_what_only_looks_like_a_secret_stays():
    for text in ("authentication: failed", "tokens: 15 left", '"author":"bob"', "session opened for root", "order DE12345678901234567890", '{"password":null}', "call 555-12-3456-7"):  # fmt: skip
        assert redact(text) == text


def test_the_version_as_everybody_asks_for_it():
    done = subprocess.run([sys.executable, "-m", "loglens", "--version"], capture_output=True, text=True, timeout=60)  # fmt: skip
    assert done.returncode == 0 and "version" in done.stdout


@pytest.mark.parametrize(
    "host", ["169.254.169.254", "2852039166", "0xa9fea9fe", "[::ffff:169.254.169.254]", "metadata.google.internal.", "[fd00:ec2::254]"]
)  # fmt: skip
def test_the_address_where_a_cloud_gives_out_keys_is_never_opened(host):
    from loglens import _net
    from loglens.infrastructure.alerts import validate_webhook_url

    with pytest.raises(ValueError, match="gives out keys"):
        _net.urlopen(f"http://{host}/latest/meta-data", timeout=1)
    with pytest.raises(ValueError):
        validate_webhook_url(f"http://{host}/latest")
    assert not _net.gives_out_keys("logs.example.com") and not _net.gives_out_keys("10.0.0.5")
