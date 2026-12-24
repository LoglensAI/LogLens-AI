"""`loglens why`, `guard`, `wrapped` and `verdict`."""

import json
import time

import pytest
from typer.testing import CliRunner

from loglens.application import machine
from loglens.infrastructure import machine_log
from loglens.interface import card, machine_cmd
from loglens.interface.cli import app


@pytest.fixture(autouse=True)
def own_state(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("COLUMNS", "200")


def loglens(*args):
    return CliRunner().invoke(app, list(args))


@pytest.fixture
def service_log(tmp_path):
    base, rows = 1_790_000_000, []
    for i in range(0, 4 * 86400, 120):
        rows.append((base + i, f"INFO api: GET /orders/{i} 200 in {i % 90} ms"))
    for day in (0.7, 1.6, 2.5, 3.6):
        at = base + day * 86400
        rows.append((at - 1500, f"WARN pool: connections in use {int(90 + day)}/100"))
        rows.append((at, f"FATAL api: out of connections after {int(day * 9)} s"))
    text = "\n".join(
        time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + " " + m for t, m in sorted(rows)
    )
    path = tmp_path / "app.log"
    path.write_text(text + "\n")
    return path


def test_why_on_a_log_file(service_log):
    result = loglens("why", str(service_log), "--json")
    data = json.loads(result.stdout)
    assert data["crashes"] == 4
    (sign,) = data["signs"]
    assert sign["source"] == "pool"
    assert sign["seconds_before"] == 1500
    assert (sign["before_crashes"], sign["of_crashes"], sign["strong"]) == (4, 4, True)
    text = loglens("why", str(service_log)).output
    assert "First sign: 25 min before" in text
    assert "not yet proof" in text


def test_why_with_a_named_failure(service_log):
    result = loglens("why", str(service_log), "--event", "connections in use", "--list")
    assert len(result.stdout.strip().splitlines()) == 4


def test_why_reports_problems_plainly(tmp_path):
    assert loglens("why", "missing.log").exit_code == 1
    (tmp_path / "x.log").write_text("no dates here\n")
    assert "date and time" in loglens("why", "x.log").output
    assert loglens("why", "x.log", "--event", "(").exit_code == 2
    assert loglens("why", "--event", "x").exit_code == 2


@pytest.mark.parametrize("command", ["why", "guard", "wrapped", "verdict"])
def test_demos_run(command):
    result = loglens(command, "--demo")
    assert result.exit_code == 0, result.output


def test_guard_check_and_once(service_log):
    result = loglens("guard", str(service_log), "--check")
    assert "Watching for 1 sign" in result.output
    assert "2 of 2 later crashes" in result.output
    assert loglens("guard", str(service_log), "--once").exit_code == 0


def test_guard_does_not_guess(tmp_path, service_log):
    lines = [x for x in service_log.read_text().splitlines() if "WARN" not in x]
    service_log.write_text("\n".join(lines) + "\n")
    result = loglens("guard", str(service_log))
    assert result.exit_code == 3
    assert "would be a guess" in " ".join(result.output.split())


def test_guard_warns_once_on_a_growing_file(service_log, monkeypatch):
    source = machine.log_file(str(service_log))
    warned, waits = [], []

    class Enough(Exception):
        pass

    def pause(_seconds):
        waits.append(1)
        if len(waits) == 1:
            with open(service_log, "a") as fh:
                fh.write("2026-12-22 10:00:00 INFO api: GET /orders/1 200 in 3 ms\n")
                fh.write("2026-12-22 10:00:01 WARN pool: connections in use 97/100\n")
                fh.write("2026-12-22 10:00:02 WARN pool: connections in use 98/100\n")
        if len(waits) > 3:
            raise Enough

    monkeypatch.setattr(machine_cmd.time, "sleep", pause)
    monkeypatch.setattr(machine_cmd, "_warn", lambda _s, sign, **_k: warned.append(sign.source))
    with pytest.raises(Enough):
        machine_cmd._watch(source, source.history.warnings(), str(service_log), 5, None)
    assert warned == ["pool"]


def test_follow_file_survives_rotation(tmp_path):
    path = tmp_path / "a.log"
    path.write_text("2026-12-22 10:00:00 INFO a: old\n" * 5)
    follow = machine.follow_file(str(path))
    assert next(follow) is None
    path.write_text("2026-12-22 10:00:01 INFO a: new\n")
    assert next(e for e in follow if e is not None).text == "new"
    follow.close()


def test_wrapped_card_is_safe_and_complete(tmp_path):
    result = loglens("wrapped", "--demo", "-o", "card.html")
    assert "crashes survived" in result.output
    page = (tmp_path / "card.html").read_text(encoding="utf-8")
    assert "http" not in page.replace("http://www.w3.org/2000/svg", "")
    year = machine.YearCard(2026, 30, 3, ("<script>alert(1)</script>", 3), title="x & y")
    drawn = card.svg(year)
    assert "<script>" not in drawn
    assert "x &amp; y" in drawn


def test_wrapped_can_hide_names():
    source = machine.demo_source()
    assert machine.year_card(source, {}, names=True).noisiest[0] == "Wi-Fi"
    hidden = machine.year_card(source, {}, names=False)
    assert hidden.noisiest[0] == "One service"
    assert hidden.top_crasher[0] == "One app"


def test_runs_are_counted_for_wrapped(tmp_path):
    import sys

    loglens("run", sys.executable, "-c", "raise SystemExit(1)")
    loglens("run", sys.executable, "-c", "pass")
    stats = json.loads((tmp_path / "state" / "run" / "stats.json").read_text())
    ((_year, year),) = stats.items()
    assert (year["runs"], year["failed"]) == (2, 1)


def test_windows_events():
    text = "\n".join(
        [
            "1000.5\tdisk\t153\tSystem\t\\Device\\Harddisk0 | 5",
            "9000.0\tMicrosoft-Windows-Kernel-Power\t41\tSystem\tcode=0 button=133677 sleep=0",
            "9001.0\tBTHUSB\t17\tSystem\tx",
            "9500.0\tApplication Error\t1000\tApplication\tC:\\x\\chrome.exe | 1.2",
            "garbage",
        ]
    )
    records = machine_log.parse_windows(text)
    crashes = [(r.time, r.crash) for r in records if r.crash]
    # The power loss is dated by the last event before it, not by the next start.
    assert crashes == [
        (1006.5, "the power button was held until it switched off"),
        (9500.0, "chrome.exe crashed"),
    ]


def test_linux_journal():
    def row(t, source, message):
        return json.dumps(
            {
                "__REALTIME_TIMESTAMP": str(t * 10**6),
                "SYSLOG_IDENTIFIER": source,
                "MESSAGE": message,
            }
        )

    records = machine_log.parse_journal(
        "\n".join(
            [
                row(3, "systemd-coredump", "Process 88 (code) of user 1000 dumped core.\nmore"),
                row(1, "kernel", "firefox[12]: segfault at 0 ip 0"),
                row(2, "kernel", "Out of memory: Killed process 5 (java) total-vm:1kB"),
                row(4, "app", list(b"bytes \xff here")),
                row(4, "app", list(b"bytes \xff here")),
                "not json",
            ]
        )
    )
    assert [r.crash for r in records] == [
        "firefox crashed",
        "java was killed: out of memory",
        "code crashed",
        "",
    ]
    assert records[-1].text == "bytes \ufffd here"


def test_unreadable_computer_log(monkeypatch):
    empty = machine_log.MachineLog("Linux", problem="The system journal is empty.")
    monkeypatch.setattr(machine, "read_machine_log", lambda *_a, **_k: empty)
    result = loglens("why")
    assert result.exit_code == 1
    assert "journal is empty" in result.output


@pytest.mark.parametrize(
    ("facts", "expected"),
    [
        ({"log_days": 90, "ram_gb": 16}, "KEEP IT"),
        ({"log_days": 1, "ram_gb": 16}, "NOT ENOUGH DATA"),
        ({"log_days": 90, "ram_gb": 16, "battery": {"health": 40}}, "FIX, DON'T REPLACE"),
        (
            {"log_days": 90, "disks": [{"name": "d", "type": "SSD", "health": "Unhealthy"}]},
            "FIX ONE PART",
        ),
    ],
)
def test_verdict(facts, expected):
    from loglens.detection.verdict import judge

    assert judge(facts)[0] == expected


def test_verdict_json(monkeypatch):
    from loglens.infrastructure import machine_health

    monkeypatch.setattr(machine_health, "collect", lambda: {"log_days": 90, "ram_gb": 16})
    data = json.loads(loglens("verdict", "--json").stdout)
    assert data["verdict"] == "KEEP IT"


@pytest.mark.parametrize(
    ("values", "how"),
    [
        ("code=0 button=0 sleep=0", "power"),
        ("code= button= sleep=", "power"),
        ("code=159 button=0 sleep=4", "bluescreen"),
        ("code=0 button=133677416088903180 sleep=6", "button"),
        ("code=0 button=0 sleep=4", "sleep"),
    ],
)
def test_how_windows_stopped(values, how):
    assert machine_log.how_it_stopped(values) == how


def test_logs_of_different_length_are_compared_over_the_same_days():
    record = machine_log.Record
    rows = [record(float(t), "a", "1", "", "", "Application") for t in range(0, 100, 10)]
    rows += [record(float(t), "s", "2", "", "", "System") for t in range(55, 100, 10)]
    kept = machine_log.shared_span(sorted(rows, key=lambda r: r.time))
    assert min(r.time for r in kept) == 55


def test_well_known_harmless_message_is_never_a_sign():
    record = machine_log.Record
    rows = [record(float(t), "Microsoft-Windows-DistributedCOM", "10016", "") for t in range(9)]
    assert machine.from_records("x", rows).history.events == []


def test_errors_of_virtual_and_usb_disks_do_not_blame_the_drive():
    from loglens.detection.verdict import judge
    from loglens.infrastructure.machine_health import _split_disk_errors

    def facts(disk):
        rows = [f"2026-12-{d:02d}|153|\\Device\\Harddisk{disk}\\DR{d}|7" for d in range(1, 21)]
        d = {
            "log_days": 68, "ram_gb": 32, "events": {}, "disk_rows": rows,
            "disks": [{"name": "WD", "type": "SSD", "health": "Healthy"}],
            "drives": ["0|SCSI|WD PC SN740", "1|USB|SanDisk", "2|SCSI|Microsoft Virtual Disk"],
        }  # fmt: skip
        _split_disk_errors(d)
        return d

    for disk in (1, 2, 5):  # 5 is no longer attached
        name, _head, findings, _good, _unknown = judge(facts(disk))
        assert name == "KEEP IT"
        assert "not built in" in findings[0][0]
        assert f"disk number {disk}" in findings[0][1]
    name, _head, findings, _good, _unknown = judge(facts(0))
    assert name == "BACK UP, THEN CHECK THE DRIVE"
    assert "slow requests" in findings[0][1]


def test_stops_are_explained_by_how_they_happen():
    from loglens.detection.verdict import judge

    facts = {"log_days": 68, "ram_gb": 32, "events": {"unclean": {"n": 50}}}
    for how, words in (("button", "power button"), ("sleep", "asleep"), ("power", "noticing why")):
        findings = judge({**facts, "stops": {how: 45, "bluescreen": 5}})[2]
        assert words in findings[0][0]
        assert "5 with a blue screen" in findings[0][1]
    assert "battery may run empty" in judge({**facts, "stops": {"sleep": 45}})[2][0][2]
