"""What only shows over days, and formats of programs that say little: a nightly job that stops, a
warning that is new, a slow half hour in a whole week, Ruby and .NET."""

import json
import math
import random
from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

from loglens.application.stream import StreamWatch
from loglens.detection.overall import Overall
from loglens.detection.parser import parse_line, sniff_format
from loglens.domain.scoring import tries_again
from loglens.interface.cli import app

DAY = 86_400
BEGIN = datetime(2026, 11, 2, tzinfo=timezone.utc)


def at(seconds):
    return (BEGIN + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


@pytest.fixture
def live(monkeypatch, tmp_path):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path))
    now = [0.0]
    watch = StreamWatch(clock=lambda: now[0], app="shop", taught=None)

    def run(rows, until=0.0):
        told = []
        for when, line in rows:
            while now[0] + 30 < when:
                now[0] += 30
                told += [(now[0], a) for a in watch.idle()]
            now[0] = float(when)
            told += [(now[0], a) for a in watch.feed(line.encode())]
        while now[0] < until:
            now[0] += 30
            told += [(now[0], a) for a in watch.idle()]
        return told

    return run


def analyze(tmp_path, monkeypatch, rows, *more):
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "a.log"
    path.write_text("\n".join(line for _t, line in sorted(rows, key=lambda r: r[0])) + "\n", encoding="utf-8")  # fmt: skip
    return CliRunner().invoke(app, ["analyze", str(path), "--no-learn", *more]).output


def nightly(days, last, step=600):
    rows = [(t, f"{at(t)} INFO shop.health checks ok") for t in range(0, days * DAY, step)]
    for d in range(last):
        t = d * DAY + 2 * 3600 + 5
        rows += [(t, f"{at(t)} INFO shop.backup backup started"), (t + 840, f"{at(t + 840)} INFO shop.backup backup finished, 11.{d} GB")]  # fmt: skip
    return sorted(rows)


def test_a_nightly_job_that_does_not_run(live, tmp_path, monkeypatch):
    rows = nightly(6, 4)
    told = [(t, a) for t, a in live(rows) if "backup" in a.message]
    assert len(told) == 1, "started and finished are one job"
    when, a = told[0]
    assert 4 * DAY + 2 * 3600 < when < 4 * DAY + 6 * 3600
    assert a.reasons[0].startswith("stopped: usually one every 24 hours")
    out = analyze(tmp_path, monkeypatch, rows)
    assert "did not come any more" in out and "usually one every 24 hours" in out
    assert out.count("did not come any more") == 1


def test_a_job_of_working_days(live):
    rows = [(t, f"{at(t)} INFO shop.health checks ok") for t in range(0, 21 * DAY, 1200)]
    for d in range(21):
        if d % 7 < 5:
            rows.append((d * DAY + 7200, f"{at(d * DAY + 7200)} INFO shop.report report sent"))
    told = [t for t, a in live(sorted(rows)) if "report sent" in a.message]
    assert len(told) <= 1, "after the first weekend it is known that it rests then"


def test_a_warning_that_nobody_saw_before(live, tmp_path, monkeypatch):
    rows = [(t, f"{at(t)} INFO shop.orders order {t} saved") for t in range(0, DAY, 20)]
    rows += [(t, f"{at(t)} WARN shop.price no price for season, using the default for {t}") for t in range(100, DAY, 1800)]  # fmt: skip
    begin = DAY // 2
    rows += [(begin + i * 20, f'{at(begin + i * 20)} WARN shop.queue queue "invoices" holds {1000 + i * 90} messages, limit is 1000') for i in range(40)]  # fmt: skip
    rows.sort()
    told = live(rows)
    assert [a.message.split()[0] for _t, a in told] == ["queue"]
    assert told[0][0] - begin < 300 and told[0][1].reasons[0].startswith("new: this warning")
    out = analyze(tmp_path, monkeypatch, rows)
    assert 'queue "invoices"' in out and "did not come before" in out and "no price" not in out


def test_a_call_that_is_tried_again(live):
    rows = [(t, f"{at(t)} INFO shop.orders order {t} saved") for t in range(0, 7200, 5)]
    line = "WARN shop.maps call to maps failed, trying again: context deadline exceeded"
    once = [(t, f"{at(t)} {line}") for t in (1801, 5401)]
    assert live(sorted(rows + once)) == []
    begin = 10_000
    often = [(begin + 5 * i, f"{at(begin + 5 * i)} {line}") for i in range(10)]
    told = [(t, a) for t, a in live(often) if "maps" in a.message]
    assert len(told) == 1 and told[0][0] - begin <= 15 and "3 times" in told[0][1].reasons[0]


def test_what_tries_again():
    for yes in ("failed, retrying in 5s", "will retry", "timed out; trying again", "retry 1 of 3"):
        assert tries_again(yes), yes
    for no in ("giving up after 5 retries", "retries exhausted", "max retries exceeded", "failed"):
        assert not tries_again(no), no


def test_one_wrong_password_is_no_failure(live):
    line = "WARN shop.login Login failed for anna from 10.0.0.7: wrong password"
    rows = [(t, f"{at(t)} INFO shop.orders order {t} saved") for t in range(0, 3600, 5)]
    assert live(sorted(rows + [(1201, f"{at(1201)} {line}")])) == []


RUBY = """E, [2026-11-08T13:00:02.214090 #7]  ERROR -- : NoMethodError: undefined method `strftime' for nil:NilClass
/srv/mailer/app/views/invoice.rb:41:in `due_date'
/srv/mailer/app/jobs/invoice_job.rb:12:in `perform'
/usr/local/bundle/gems/sidekiq-7.2.0/lib/sidekiq/processor.rb:202:in `execute_job'"""
DOTNET = """fail: Microsoft.AspNetCore.Server.Kestrel[0]
      An unhandled exception was thrown by the application.
      System.NullReferenceException: Object reference not set to an instance of an object.
         at Stay.Auth.SessionStore.Renew(Session s) in /src/Auth/SessionStore.cs:line 64
         at Stay.Auth.LoginController.Post(LoginForm form) in /src/Auth/LoginController.cs:line 31"""


def ruby(t):
    return f"I, [{at(t).replace(' ', 'T')}.004096 #7]   INFO -- : Sent confirmation {t} (72.4ms)"


def test_ruby_live(live):
    rows = [(t, ruby(t)) for t in range(0, 4000, 10)] + [(4001, RUBY)]
    told = live(rows)
    assert len(told) == 1, [a.message for _t, a in told]
    a = told[0][1]
    assert a.message.startswith("NoMethodError") and "invoice.rb:41" in " ".join(a.details)


def test_dotnet_live(live):
    rows = [(t, f"info: Stay.Auth.LoginService[0]\n      User u{t} signed in") for t in range(0, 4000, 10)]  # fmt: skip
    told = live([*rows, (4001, DOTNET)])
    assert len(told) == 1, [a.message for _t, a in told]
    a = told[0][1]
    assert (a.level, a.service, a.message) == ("ERROR", "Kestrel", "An unhandled exception was thrown by the application.")  # fmt: skip
    assert "SessionStore.cs:64" in " ".join(a.details)


def test_the_two_formats_in_files(tmp_path, monkeypatch):
    rows = [(t, ruby(t)) for t in range(0, 4000, 10)] + [(4001, RUBY)]
    out = analyze(tmp_path, monkeypatch, rows)
    assert "invoice.rb, line 41, in due_date" in out and "1 problem" in out
    rows = [(t, f"info: Stay.Auth.LoginService[0]\n      User u{t} signed in") for t in range(0, 4000, 10)]  # fmt: skip
    rows.append((4001, DOTNET))
    (tmp_path / "a.log").write_text("\n".join(x for _t, x in rows), encoding="utf-8")
    out = CliRunner().invoke(app, ["analyze", str(tmp_path / "a.log"), "--no-learn"]).output
    assert "An unhandled exception" in out and "SessionStore.cs, line 64" in out and "1 problem" in out  # fmt: skip


@pytest.mark.parametrize(
    "line, want",
    [
        (RUBY.split("\n")[0], ("RUBY", "ERROR", "unknown", "NoMethodError: undefined")),
        ("2026-11-02 01:03:08 warn: Stay.Auth.LoginService[0] Login failed for u7", ("DOTNET", "WARN", "LoginService", "Login failed for u7")),
        ("2026-11-02T00:37:34.165Z  INFO stock::rooms: room reserved left=2", ("TRACING", "INFO", "stock::rooms", "room reserved")),
    ],
)  # fmt: skip
def test_formats(line, want):
    fmt, _sure, layout = sniff_format([line])
    e = parse_line(line, fmt, layout)
    assert (fmt, e.level, e.service) == want[:3] and e.message.startswith(want[3])


def test_a_format_that_is_clear_only_later(live):
    """The first line says too little; what was counted under it must not look new later."""
    rows = [(0, "=== shop 1.4 ===")] + [(t, ruby(t)) for t in range(10, 6000, 10)]
    assert live(rows) == []


def week(slow=(), silent=()):
    r = random.Random(4)
    rows, t = [], 0.0
    while t < 5 * DAY:
        t += r.expovariate(0.02 + 0.08 * math.exp(-((((t % DAY) / 3600) - 13) ** 2) / 20))
        if silent and silent[0] <= t < silent[1]:
            continue
        ms = 40 * r.lognormvariate(0, 0.3) * (20 if slow and slow[0] <= t < slow[1] else 1)
        rows.append((t, json.dumps({"time": at(t).replace(" ", "T") + "Z", "level": "info", "msg": "request done", "took_ms": round(ms, 1)})))  # fmt: skip
    return rows


def test_a_slow_half_hour_in_a_week(tmp_path, monkeypatch):
    begin = 3 * DAY + 13 * 3600
    out = analyze(tmp_path, monkeypatch, week(slow=(begin, begin + 1800)))
    assert "times as long" in out and "05 Nov 13:0" in out
    assert "Nothing unusual" in analyze(tmp_path, monkeypatch, week())


def test_silence_in_the_middle_of_a_week(tmp_path, monkeypatch):
    begin = 3 * DAY + 11 * 3600
    out = analyze(tmp_path, monkeypatch, week(silent=(begin, begin + 3 * 3600)))
    assert "No line from 05 Nov 1" in out and "on other days about" in out
    page = tmp_path / "p.html"
    analyze(tmp_path, monkeypatch, week(silent=(begin, begin + 3 * 3600)), "--html", str(page))
    assert "No line from" in page.read_text(encoding="utf-8")


def test_parts_of_a_log_add_up():
    import numpy as np

    rows = [e for _t, x in nightly(6, 4) if (e := parse_line(x, *sniff_format([x])[::2])) is not None]  # fmt: skip
    times = np.array([t for t, _x in nightly(6, 4)], dtype=float) + BEGIN.timestamp()
    whole = [f.message for f in Overall().read(rows, times).findings()]
    parts = Overall().read(rows[:300], times[:300])
    parts.add(Overall().read(rows[300:], times[300:]))
    assert whole and [f.message for f in parts.findings()] == whole


def test_turbo_sees_an_outage_beside_single_errors(tmp_path, monkeypatch):
    line = '10.0.0.1 - - [02/Nov/2026:%02d:%02d:%02d +0000] "POST /login HTTP/1.1" %d 512'
    rows = []
    for t in range(0, DAY, 10):
        status = 502 if t in (3000, 80_000) else 500 if 50_000 < t < 51_000 else 200
        rows.append((t, line % (t // 3600, t // 60 % 60, t % 60, status)))
    out = analyze(tmp_path, monkeypatch, rows, "--turbo")
    assert "POST /login 500" in out and "short time" in out


def test_requests_of_one_line_are_no_sessions(tmp_path, monkeypatch):
    rows = [(t, json.dumps({"time": at(t), "level": "info", "msg": f"request done (status {502 if t == 7000 else 200})", "request_id": f"{t:016x}"})) for t in range(0, 10_000, 5)]  # fmt: skip
    assert "STEPS" not in analyze(tmp_path, monkeypatch, rows, "--turbo")


PM2 = "0|store-ap | {} +00:00: {}"


def test_the_prefix_of_pm2():
    lines = [PM2.format(at(t), f"order {t} accepted") for t in range(40)]
    lines.append(PM2.format(at(41), "Error: getaddrinfo ENOTFOUND payments.internal"))
    fmt, _sure, layout = sniff_format(lines)
    first, last = (parse_line(x, fmt, layout) for x in (lines[0], lines[-1]))
    assert (first.service, first.level, first.message) == ("store-ap", "INFO", "order 0 accepted")
    assert (last.level, last.message) == ("ERROR", "getaddrinfo ENOTFOUND payments.internal")
    assert first.timestamp.startswith("2026-11-02 00:00:00")


def test_a_program_that_starts_again_and_again(live, tmp_path, monkeypatch):
    rows = [(t, f"{at(t)} INFO shop.orders order {t} saved") for t in range(0, DAY, 20)]
    rows += [(t, f"{at(t)} INFO shop.main starting shop 4.2.0") for t in (3601, 40_001)]  # deploys
    assert live(sorted(rows)) == []
    loop = [(DAY + 25 * i, f"{at(DAY + 25 * i)} INFO shop.main starting shop 4.2.0") for i in range(20)]  # fmt: skip
    told = live(loop)
    assert told and told[0][0] - DAY <= 125 and "starts again and again" in told[0][1].reasons[0]
    out = analyze(tmp_path, monkeypatch, rows + loop)
    assert "starts again and again" in out and "1 problem" in out
    assert "Nothing unusual" in analyze(tmp_path, monkeypatch, rows)


def test_what_starts():
    from loglens.detection.shifts import is_start

    for yes in ("starting billing 4.2.0", "Server started on port 80", "Started App in 6.2 seconds", "listening on :8080", "worker is ready"):  # fmt: skip
        assert is_start(yes), yes
    for no in ("starting job 7", "Started GET /a for 10.0.0.1", "order started", "restart needed", "starting sync of rates"):  # fmt: skip
        assert not is_start(no), no


def access(t, path, status):
    return f'10.0.0.{t % 200} - - [{BEGIN + timedelta(seconds=t):%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} 512'


def test_an_address_that_is_gone(live, tmp_path, monkeypatch):
    rows = []
    for t in range(0, 7200, 10):
        rows.append((t, access(t, "/static/main.9f3.js", 404 if t >= 5400 else 200)))
        rows.append((t + 1, access(t, f"/item/{t}", 404 if t % 70 == 0 else 200)))
        rows.append((t + 2, access(t, f"/{t}.php", 404)))  # somebody tries addresses
    told = live(rows)
    assert [a.message for _t, a in told] == ["GET /static/main.9f3.js 404"]
    assert told[0][0] - 5400 < 120 and told[0][1].reasons[0].startswith("gone")
    out = analyze(tmp_path, monkeypatch, rows)
    assert "GET /static/main.9f3.js is not found any more" in out and "1 problem" in out


def day_and_night(days, few=()):
    r = random.Random(5)
    rows, t = [], 0.0
    while t < days * DAY:
        hour = (t % DAY) / 3600
        t += r.expovariate(0.12 + 0.5 * math.exp(-(((hour - 13) / 4) ** 2)))
        if not (few and few[0] <= t < few[1]) or r.random() < 0.15:
            rows.append((t, f"{at(t)} INFO shop.orders order {int(t)} saved"))
    return rows


def test_far_fewer_lines(live, tmp_path, monkeypatch):
    begin = DAY + 14 * 3600
    rows = day_and_night(2, few=(begin, begin + 5400))
    told = [(t, a) for t, a in live(rows) if "fewer" in a.reasons[0]]
    assert len(told) == 1 and begin < told[0][0] < begin + 2700
    out = analyze(tmp_path, monkeypatch, rows)
    assert "Far fewer lines from 03 Nov 14:00" in out


def test_the_night_is_not_far_fewer(live, tmp_path, monkeypatch):
    rows = day_and_night(3)
    assert live(rows) == []
    assert "Nothing unusual" in analyze(tmp_path, monkeypatch, rows)


def test_out_of_memory_in_small_letters():
    from loglens.domain.failures import explain

    assert explain("", "out of memory: heap limit reached, exiting").kind == "memory"
