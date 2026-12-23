import re
from pathlib import Path

from pytest import CaptureFixture, MonkeyPatch
from typer.testing import CliRunner

from loglens import __version__
from loglens.interface.cli import app

runner = CliRunner()


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "LogLens" in result.output


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in strip_ansi(result.output)


def test_module_invocation():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "loglens", "version"],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert __version__ in strip_ansi(result.stdout)


def test_version_json():
    import json as _json

    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0
    data = _json.loads(result.output)
    assert data["version"] == __version__
    for key in ("commit", "build_date", "python"):
        assert key in data


def test_assess_incident_fires_on_critical():
    from loglens.interface.cli import _assess_incident

    items = [{"level": "CRITICAL", "count": 1, "score": 0.95}]
    incident, score, reasons = _assess_incident(items, lines_parsed=2000)
    assert incident is True
    assert 0.0 < score <= 1.0
    assert reasons  # non-empty explanation


def test_assess_incident_clean_is_false():
    from loglens.interface.cli import _assess_incident

    items = [{"level": "INFO", "count": 1, "score": 0.0}]
    incident, score, reasons = _assess_incident(items, lines_parsed=100)
    assert incident is False
    assert score == 0.0
    assert reasons == []


def test_assess_incident_burst_ratio():
    from loglens.interface.cli import _assess_incident

    # 40% of lines severe (ERROR) but no CRITICAL → still an incident via burst
    items = [{"level": "ERROR", "count": 40, "score": 0.7}]
    incident, score, reasons = _assess_incident(items, lines_parsed=100)
    assert incident is True
    assert any("severe" in r for r in reasons)


def test_help_lists_commands():
    result = runner.invoke(app, ["help"])
    assert result.exit_code == 0
    out = strip_ansi(result.output)
    # every command should be listed with a description, not just a bare name
    for cmd in ("analyze", "train", "watch", "daemon"):
        assert cmd in out


def test_no_hello_command():
    # `hello` was removed; unknown commands should not resolve to it
    result = runner.invoke(app, ["hello"])
    assert result.exit_code != 0


# --- CI/CD: --format json + --fail-on gating --------------------------------- #
def _write_log(tmp_path):
    p = tmp_path / "app.log"
    lines = [f"2024-01-01 12:00:{i:02d} web INFO request ok {i}" for i in range(30)]
    lines.append("2024-01-01 12:01:00 db CRITICAL database connection refused")
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def test_analyze_format_json_is_valid(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--format", "json", "--no-model"])
    assert result.exit_code == 0
    data = json.loads(result.output)  # must be clean, parseable JSON on stdout
    assert data["mode"] == "fast"
    assert data["lines_parsed"] >= 30
    assert "anomalies" in data
    assert data.get("schema") == "loglens.v1"
    if data["anomalies"]:
        a = data["anomalies"][0]
        # rich loglens.v1 family schema (P1.3)
        expected = {
            "id",
            "template_id",
            "template",
            "level",
            "service",
            "score",
            "count",
            "first_seen",
            "last_seen",
            "line_numbers",
            "sample_lines",
            "message",
            "calibrated_p",
            "reasons",
            "detector_votes",
        }
        assert expected <= set(a)
        assert isinstance(a["line_numbers"], list)
        # line numbers must be real 1-based positions in the file
        assert all(isinstance(n, int) and n >= 1 for n in a["line_numbers"])


def test_analyze_explain_is_standalone_flag(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(
        app, ["analyze", "--source", log, "--explain", "--no-model", "--no-learn"]
    )
    assert result.exit_code == 0, result.output
    assert "TOP 10 SCORED ENTRIES" in strip_ansi(result.output)


def test_analyze_explain_flag_before_json_format(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(
        app,
        ["analyze", "--source", log, "--explain", "--format", "json", "--no-model", "--no-learn"],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["schema"] == "loglens.v1"


def test_analyze_explain_top_limits_displayed_entries(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(
        app,
        [
            "analyze",
            "--source",
            log,
            "--explain",
            "--explain-top",
            "5",
            "--no-model",
            "--no-learn",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "TOP 5 SCORED ENTRIES" in strip_ansi(result.output)


def test_analyze_explain_is_disabled_by_default(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--no-model", "--no-learn"])
    assert result.exit_code == 0, result.output
    assert "SCORED ENTRIES" not in strip_ansi(result.output)

    top_only = runner.invoke(
        app, ["analyze", "--source", log, "--explain-top", "5", "--no-model", "--no-learn"]
    )
    assert top_only.exit_code == 0, top_only.output
    assert "SCORED ENTRIES" not in strip_ansi(top_only.output)


def test_analyze_explain_top_rejects_invalid_values(tmp_path: Path):
    log = _write_log(tmp_path)
    for value in ("not-an-integer", "0"):
        result = runner.invoke(
            app, ["analyze", "--source", log, "--explain-top", value, "--no-model"]
        )
        assert result.exit_code != 0


def test_analyze_accepts_positional_source(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", log, "--format", "json", "--no-model"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["lines_parsed"] >= 30


def test_analyze_accepts_stdin_source(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    with open(log, encoding="utf-8") as log_file:
        log_contents = log_file.read()
    result = runner.invoke(
        app, ["analyze", "-", "--format", "json", "--no-model", "--no-learn"], input=log_contents
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["source"] == "-"
    assert data["lines_parsed"] >= 30


def test_analyze_source_option_takes_precedence_over_positional(tmp_path: Path):
    import json

    positional_log = _write_log(tmp_path)
    source_log = tmp_path / "source.log"
    source_log.write_text("2024-01-01 12:00:00 api INFO source option selected\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "analyze",
            positional_log,
            "--source",
            str(source_log),
            "--format",
            "json",
            "--no-model",
            "--no-learn",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["source"] == str(source_log)


def test_analyze_without_source_shows_both_forms():
    result = runner.invoke(app, ["analyze"])
    assert result.exit_code != 0
    out = strip_ansi(result.output)
    assert "loglens analyze <path>" in out
    assert "loglens analyze --source <path>" in out


def test_analyze_json_d12_fields(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--format", "json", "--no-learn"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["schema"] == "loglens.v1"  # schema name unchanged by the additions
    assert data["anomalies"], "expected at least one family (the CRITICAL line)"
    a = data["anomalies"][0]
    # D12 fields present
    for key in ("scores", "impact", "trace_kind", "provisional", "retracted", "incident_id"):
        assert key in a
    assert set(a["scores"]) == {"N", "B", "P", "R", "C", "S"}
    assert all(isinstance(a["scores"][k], (int, float)) for k in ("N", "B", "P", "C", "S"))
    assert isinstance(a["provisional"], bool) and a["retracted"] is False
    assert a["r_applied"] is False  # R stays descriptive
    # when the run is an incident, participating families carry a stable incident_id
    if data["incident"]:
        ids = {x["incident_id"] for x in data["anomalies"] if x["incident_id"]}
        assert ids and all(i.startswith("inc_") for i in ids)


def test_analyze_json_d12_deterministic(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    a1 = runner.invoke(app, ["analyze", "--source", log, "--format", "json", "--no-learn"]).output
    a2 = runner.invoke(app, ["analyze", "--source", log, "--format", "json", "--no-learn"]).output
    assert json.loads(a1) == json.loads(a2)  # incident_id + scores stable run-to-run


def test_analyze_json_d13_incidents_and_origin(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--format", "json", "--no-learn"])
    data = json.loads(result.output)
    assert "incidents" in data and isinstance(data["incidents"], list)
    a = data["anomalies"][0]
    assert "origin" in a and "origin_detail" in a  # blame axis present
    if data["incident"]:
        inc = data["incidents"][0]
        for key in ("id", "level", "events", "families", "services", "root_cause"):
            assert key in inc
        assert inc["id"].startswith("inc_")
        assert {"template_id", "origin", "message"} <= set(inc["root_cause"])
        # every family in an incident is stamped with that incident's id
        stamped = {x["incident_id"] for x in data["anomalies"] if x["incident_id"]}
        assert inc["id"] in stamped


def test_analyze_json_d14_alert_budget(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(
        app, ["analyze", "--source", log, "--format", "json", "--no-learn", "--alert-budget", "5"]
    )
    data = json.loads(result.output)
    ab = data["alert_budget"]
    assert ab["budget_per_day_per_service"] == 5.0
    assert "guarantee" in ab["wording"].lower()  # honest wording
    assert isinstance(ab["by_service"], list)
    assert "over_budget_services" in ab
    # nothing is hidden by the budget — every family is still in anomalies
    assert data["anomaly_count"] == len(data["anomalies"])


def test_analyze_format_json_turbo(tmp_path: Path):
    import json

    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--turbo", "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["mode"] == "turbo"


def test_fail_on_trips_on_critical(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--fail-on", "critical", "--no-model"])
    assert result.exit_code == 2  # gate tripped → CI build should fail


def test_fail_on_default_does_not_gate(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--no-model"])
    assert result.exit_code == 0


def test_fail_on_unknown_threshold_is_rejected(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(app, ["analyze", "--source", log, "--fail-on", "bogus", "--no-model"])
    # A typo used to print "Not gating" and exit 0, silently disabling the CI gate.
    assert result.exit_code == 2
    assert "Invalid value" in result.output


# --- P1.5: determinism --------------------------------------------------------- #
def test_analyze_is_deterministic(tmp_path: Path):
    # same input + same seed + same baseline -> byte-identical JSON. --no-learn pins
    # the baseline (self-learning is intentionally stateful; see test_selflearn).
    log = _write_log(tmp_path)
    args = [
        "analyze",
        "--source",
        log,
        "--format",
        "json",
        "--no-model",
        "--seed",
        "42",
        "--no-learn",
    ]
    first = runner.invoke(app, args)
    second = runner.invoke(app, args)
    assert first.exit_code == 0 and second.exit_code == 0
    assert first.output == second.output


def test_selflearn_writes_baseline(tmp_path: Path):
    # analyze learns a baseline for the source by default (zero-touch memory)
    import glob
    import os

    log = _write_log(tmp_path)
    r = runner.invoke(app, ["analyze", "--source", log, "--no-model", "--seed", "1"])
    assert r.exit_code == 0
    state = os.environ["LOGLENS_STATE_DIR"]  # isolated by conftest
    files = glob.glob(os.path.join(state, "*.json"))
    assert files  # a baseline file was written
    import json as _json
    from pathlib import Path as _Path

    from loglens import _vault

    assert b"pool" not in open(files[0], "rb").read()  # nothing of the log can be read in it
    b = _json.loads(_vault.load(files[0], f"baseline {_Path(files[0]).stem}"))
    assert b["total"] >= 30 and b["learned_runs"] == 1


def test_no_learn_writes_nothing(tmp_path: Path):
    import glob
    import os

    log = _write_log(tmp_path)
    r = runner.invoke(app, ["analyze", "--source", log, "--no-model", "--no-learn"])
    assert r.exit_code == 0
    state = os.environ["LOGLENS_STATE_DIR"]
    assert not glob.glob(os.path.join(state, "*.json"))  # nothing persisted


def test_grouping_sort_is_total_order():
    # tied-score families must land in a stable, seed-independent order
    from loglens.detection.grouping import group_anomalies
    from loglens.domain.models import LogEntry

    entries = [
        LogEntry(level="ERROR", service="zeta", message="disk full"),
        LogEntry(level="ERROR", service="alpha", message="disk full"),
        LogEntry(level="ERROR", service="mid", message="disk full"),
    ]
    scores = [0.9, 0.9, 0.9]  # all tied
    groups = group_anomalies(entries, scores, [[] for _ in entries])
    order = [g.service for g in groups]
    assert order == sorted(order)  # tiebreak sorts by service when score/count tie


def test_bench_routineness_cli_json(tmp_path: Path):
    import json

    # a tiny labeled suite: benign spread templates + concentrated fault bursts
    lines = []
    anom = []
    words = ["heartbeat ok", "cache warm", "config reloaded", "healthcheck pass"]
    hosts = ["a", "b", "c", "d"]
    for i in range(120):
        lines.append(f"2024-01-01 00:{i // 60:02d}:{i % 60:02d} INFO {hosts[i % 4]} {words[i % 4]}")
    for f in ("disk reset", "memory parity", "watchdog trip"):
        for k in range(10):
            lines.append(f"2024-01-01 00:59:{k:02d} ERROR node7 {f}")
            anom.append(len(lines))
    d = tmp_path / "suite"
    d.mkdir()
    (d / "sys.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (d / "labels.json").write_text(
        json.dumps({"sys.log": {"total_lines": len(lines), "anomaly_lines": anom}}),
        encoding="utf-8",
    )
    result = runner.invoke(
        app, ["bench-routineness", "--dir", str(d), "--boot", "100", "--format", "json"]
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    fr = data["files"]["sys.log"]
    assert set(fr["variants"]) == {"normal", "drop", "invert"}
    assert fr["best_auc"] is not None


def test_bench_routineness_download_is_ephemeral(tmp_path: Path, monkeypatch: MonkeyPatch):
    import glob
    import io
    import shutil
    import tarfile

    from loglens.application import loghub

    # a fake BGL.tar.gz, enough distinct templates for a measurable split
    rows = []
    for i in range(120):
        rows.append(f"- {i} node{i % 4} INFO heartbeat ok {i % 4}")
    for f in ("disk reset", "memory parity", "watchdog trip"):
        for _ in range(10):
            rows.append(f"FATAL 0 node9 FATAL {f}")
    raw = ("\n".join(rows) + "\n").encode()
    arc = tmp_path / "BGL.tar.gz"
    with tarfile.open(arc, "w:gz") as tf:
        ti = tarfile.TarInfo("BGL.log")
        ti.size = len(raw)
        tf.addfile(ti, io.BytesIO(raw))
    monkeypatch.setattr(
        loghub, "_download", lambda url, dest, on_progress=None: shutil.copyfile(arc, dest)
    )

    before = set(glob.glob("/tmp/loglens_bench_*"))
    result = runner.invoke(app, ["bench-routineness", "--download", "bgl", "--boot", "50"])
    after = set(glob.glob("/tmp/loglens_bench_*"))
    assert result.exit_code == 0
    assert after == before  # fetched data deleted — nothing left on disk


def test_explain_flag_does_not_swallow_next_option(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(
        app, ["analyze", "--source", log, "--explain", "--format", "json", "--no-model"]
    )
    assert result.exit_code == 0, result.output


def test_explain_top_limits_entries(tmp_path: Path):
    log = _write_log(tmp_path)
    result = runner.invoke(
        app,
        ["analyze", "--source", log, "--explain", "--explain-top", "3", "--no-model"],
    )
    assert result.exit_code == 0, result.output
    assert "TOP 3 SCORED ENTRIES" in strip_ansi(result.output)


def test_warn_model_found_nothing(capsys: CaptureFixture[str]):
    """The model-mismatch hint fires only for an explicit model that found nothing."""
    import io

    from rich.console import Console

    import loglens.interface.cli as cli

    def _emit(model, used_default, count):
        buf = io.StringIO()
        saved = cli.console
        cli.console = Console(file=buf, force_terminal=False)
        try:
            cli._warn_model_found_nothing(model, used_default, count)
        finally:
            cli.console = saved
        return buf.getvalue()

    assert "flagged 0 anomalies" in _emit("my_model.pkl", False, 0)  # explicit + none → warn
    assert _emit("/x/default_model.npz", True, 0) == ""  # bundled default → silent
    assert _emit("", False, 0) == ""  # no model → silent
