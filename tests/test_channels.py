"""Alerts: what each service is sent, what never leaves this computer, and when it is too much."""

import hashlib
import hmac
import io
import json
import urllib.error

import pytest

from loglens.domain.models import Anomaly
from loglens.infrastructure import alerts

PROBLEM = Anomaly(
    level="ERROR", score=0.9, service="db", message="<!channel> login of token=ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz failed",
    reasons=["new kind of error", "severity ERROR"],
)  # fmt: skip
SETTINGS = {
    "SLACK_WEBHOOK": "https://hooks.slack.com/services/x", "TEAMS_WEBHOOK": "https://a.logic.azure.com/x",
    "DISCORD_WEBHOOK": "https://discord.com/api/webhooks/x", "GOOGLE_CHAT_WEBHOOK": "https://chat.googleapis.com/x",
    "TELEGRAM_TOKEN": "1:a", "TELEGRAM_CHAT": "7", "PAGERDUTY_KEY": "p", "OPSGENIE_KEY": "o",
    "WEBHOOK_URL": "https://ops.example/hook", "WEBHOOK_SECRET": "s3cret",
}  # fmt: skip


@pytest.fixture
def sent(monkeypatch):
    got = []

    def urlopen(request, timeout):
        got.append(request)
        return io.BytesIO(b"ok")

    monkeypatch.setattr("loglens._net.urlopen", urlopen)
    monkeypatch.setattr(alerts.time, "sleep", lambda s: None)
    for k in SETTINGS:
        monkeypatch.delenv(f"LOGLENS_{k}", raising=False)
    return got


def test_every_channel_gets_the_problem_without_secrets(sent, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k, v in SETTINGS.items():
        monkeypatch.setenv(f"LOGLENS_{k}", v)
    channels = alerts.alerters_from_env()
    assert len(channels) == 8
    assert alerts.AlertDispatcher(channels).dispatch(PROBLEM, None, "shop")
    assert len(sent) == 8
    for request in sent:
        text = request.data.decode()
        assert "ghp_0123" not in text and "login of" in text and "shop" in text, request.full_url
    by_host = {r.host: r for r in sent}
    assert "<!channel>" not in by_host["hooks.slack.com"].data.decode()
    assert "did not come before" in json.loads(by_host["hooks.slack.com"].data)["text"]
    teams = json.loads(by_host["a.logic.azure.com"].data)
    assert teams["attachments"][0]["content"]["type"] == "AdaptiveCard"
    own = by_host["ops.example"]
    mark = hmac.new(b"s3cret", own.data, hashlib.sha256).hexdigest()
    assert own.get_header("X-loglens-signature") == f"sha256={mark}"


def test_a_channel_that_fails_does_not_stop_the_others(sent, monkeypatch):
    class Broken:
        name = "broken"

        def send(self, *_):
            raise OSError("no")

    d = alerts.AlertDispatcher([Broken(), alerts.SlackAlerter("https://hooks.slack.com/x")])
    assert d.dispatch(PROBLEM) and d.errors == 1 and len(sent) == 1


@pytest.mark.parametrize(("code", "tries"), [(503, 3), (429, 3), (404, 1)])
def test_tries_again_only_when_that_can_help(monkeypatch, code, tries):
    calls = []

    def urlopen(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(request.full_url, code, "x", {}, None)

    monkeypatch.setattr("loglens._net.urlopen", urlopen)
    monkeypatch.setattr(alerts.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError):
        alerts._post_json("https://a.example", {}, 1)
    assert len(calls) == tries


def test_the_same_problem_is_told_once_and_never_too_many(sent):
    d = alerts.AlertDispatcher([alerts.SlackAlerter("https://hooks.slack.com/x")], max_per_hour=5)
    told = [d.dispatch(Anomaly("ERROR", 1.0, f"job {i} failed", "w")) for i in range(5)]
    assert told == [True, False, False, False, False]
    words = "alpha beta gamma delta epsilon zeta eta theta".split()
    assert sum(d.dispatch(Anomaly("ERROR", 1.0, w, "w")) for w in words) == 4


def test_mail_checks_the_certificate_and_keeps_its_headers(monkeypatch):
    seen = {}

    class Smtp:
        def __init__(self, *a, **k): ...
        def __enter__(self):
            return self

        def __exit__(self, *a): ...
        def starttls(self, context):
            seen["checked"] = context.check_hostname

        def login(self, *a): ...
        def sendmail(self, sender, to, text):
            seen["text"] = text

    monkeypatch.setattr(alerts.smtplib, "SMTP", Smtp)
    mail = alerts.EmailAlerter("smtp.example", 587, "me@x", "pw", ["you@x"])
    mail.send("shop", Anomaly("ERROR", 1.0, "bad\nBcc: all@x", "w"))
    assert seen["checked"] and "\nBcc:" not in seen["text"].split("\n\n")[0]


@pytest.mark.parametrize("url", ["ftp://x/y", "http://169.254.169.254/x", "https://", "file:///etc/passwd"])  # fmt: skip
def test_addresses_that_are_no_channel(url):
    with pytest.raises(ValueError):
        alerts.SlackAlerter(url)
