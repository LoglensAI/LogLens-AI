from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import replace
from email.mime.text import MIMEText
from pathlib import Path
from typing import Protocol, runtime_checkable
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, hmac

from loglens import _net, _policy
from loglens.domain.models import Anomaly
from loglens.domain.redact import redact
from loglens.domain.severity import CARD_COLOR_DEFAULT, CARD_COLORS, EMOJI, EMOJI_DEFAULT
from loglens.domain.wording import plain

logger = logging.getLogger("loglens.infrastructure.alerts")


OVER = "OK again: "  # what a message begins with when a rule of the person fits no more


@runtime_checkable
class Alerter(Protocol):
    name: str

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None: ...


def _post_json(
    url: str, payload: dict, timeout: int, headers: dict[str, str] | None = None, secret: str = ""
) -> None:  # fmt: skip
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", **(headers or {})}
    if secret:
        # A webhook signing key authenticates the exact HTTP body; it is
        # never a password verifier or an unkeyed hash of the credential.
        signer = hmac.HMAC(secret.encode("utf-8"), hashes.SHA256())
        signer.update(body)
        mark = signer.finalize().hex()
        headers["X-LogLens-Signature"] = f"sha256={mark}"
    req = urllib.request.Request(url, data=body, headers=headers)
    for wait in (1.0, 3.0, 0.0):  # a chat service that hiccups must not cost an alert
        try:
            with _net.urlopen(req, timeout=timeout) as answer:
                answer.read(10_000)
            return
        except urllib.error.HTTPError as exc:
            if not wait or (exc.code != 429 and exc.code < 500):
                raise
        except urllib.error.URLError:
            if not wait:
                raise
        time.sleep(wait)


def validate_webhook_url(url: str) -> str:
    """Validate a webhook URL and return it, guarding against SSRF.

    Rejects non-http(s) schemes and cloud metadata / link-local endpoints
    outright. Private/loopback hosts are allowed (self-hosted Slack/Mattermost
    are common) but logged, so a misconfiguration is at least visible.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Webhook URL must use http(s), got '{parsed.scheme or 'no scheme'}'")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Webhook URL has no host")
    if _net.gives_out_keys(host):
        raise ValueError(f"Refusing to post alerts to metadata endpoint '{host}'")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_link_local:
            raise ValueError(f"Refusing to post alerts to link-local address '{host}'")
        if ip.is_private or ip.is_loopback:
            logger.warning(
                "webhook host %s is private/loopback; allowed but verify it is intended", host
            )
    return url


# A .env comes with the project, which may be one you just downloaded. It may hold settings,
# but not make LogLens (or the programs it starts) run something or drop its guard.
_NOT_FROM_DOTENV = re.compile(
    r"(?:LD_|DYLD_|PYTHON|GIT_|LOGLENS_(?:POLICY|KEY_COMMAND|ALLOW_|AUDIT|STATE_DIR)|"
    r"(?:https?|all|no)_proxy$|PATH$|HOME$|SHELL$|NODE_OPTIONS$|BASH_ENV$|SSL_CERT|REQUESTS_CA)",
    re.IGNORECASE,
)


def load_dotenv(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip().strip("'\"")
        if k and k not in os.environ and not _NOT_FROM_DOTENV.match(k):
            os.environ[k] = v


def _fmt_text(app: str, a: Anomaly, rca_line: str | None) -> str:
    emoji = EMOJI.get(a.level.upper(), EMOJI_DEFAULT)
    svc = f" · {a.service}" if a.service not in ("", "unknown") else ""
    svc = "" if a.service == app else svc
    lines = [f"{emoji} [{app}] {a.level}{svc}", a.message]
    why = plain(a.reasons)
    if why:
        lines.append(f"Why: {'; '.join(why)}")
    lines += a.details
    if rca_line:
        lines.append(f"Likely cause: {rca_line}")
    if a.timestamp:
        lines.append(f"at {a.timestamp}")
    return "\n".join(lines)


class SlackAlerter:
    name = "slack"

    def __init__(self, webhook_url: str, timeout: int = 10):
        self.url = validate_webhook_url(webhook_url)
        self.timeout = timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        # Slack and Google Chat read <!channel> as a call to everybody, also out of a log line.
        text = _fmt_text(app, a, rca_line)
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        _post_json(self.url, {"text": text}, self.timeout)


class TeamsAlerter:
    name = "teams"

    def __init__(self, webhook_url: str, timeout: int = 10):
        self.url = validate_webhook_url(webhook_url)
        self.timeout = timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        facts = [{"name": "Level", "value": a.level}]
        if plain(a.reasons):
            facts.append({"name": "Why", "value": "; ".join(plain(a.reasons))})
        if a.service not in ("", "unknown"):
            facts.append({"name": "Service", "value": a.service})
        if a.timestamp:
            facts.append({"name": "When", "value": a.timestamp})
        facts += [
            {"name": k, "value": v} for d in a.details for k, _s, v in [d.partition(": ")] if v
        ]
        if rca_line:
            facts.append({"name": "Likely cause", "value": rca_line})
        if "webhook.office.com" not in self.url:  # made with Workflows, as all new ones are
            body: list[dict] = [
                {"type": "TextBlock", "text": f"LogLens: {app}", "weight": "bolder", "size": "medium"},
                {"type": "TextBlock", "text": a.message[:2_000], "wrap": True},
                {"type": "FactSet", "facts": [{"title": f["name"], "value": f["value"]} for f in facts]},
            ]  # fmt: skip
            content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}  # fmt: skip
            attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "content": content}  # fmt: skip
            _post_json(self.url, {"type": "message", "attachments": [attachment]}, self.timeout)
            return
        card = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": CARD_COLORS.get(a.level.upper(), CARD_COLOR_DEFAULT),
            "summary": f"[{app}] {a.level}: {a.message[:80]}",
            "sections": [
                {
                    "activityTitle": f"🚨 LogLens alert — {app}",
                    "activitySubtitle": a.message,
                    "facts": facts,
                }
            ],
        }
        _post_json(self.url, card, self.timeout)


class DiscordAlerter:
    name = "discord"

    def __init__(self, webhook_url: str, timeout: int = 10):
        self.url, self.timeout = validate_webhook_url(webhook_url), timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        # No pings, whatever a log line says.
        text = _fmt_text(app, a, rca_line)[:1900]
        _post_json(self.url, {"content": text, "allowed_mentions": {"parse": []}}, self.timeout)


class GoogleChatAlerter(SlackAlerter):
    name = "google-chat"


class TelegramAlerter:
    name = "telegram"

    def __init__(self, token: str, chat: str, timeout: int = 10):
        self.url = f"https://api.telegram.org/bot{token}/sendMessage"
        self.chat, self.timeout = chat, timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        text = _fmt_text(app, a, rca_line)[:4000]
        _post_json(self.url, {"chat_id": self.chat, "text": text}, self.timeout)


def _same(app: str, a: Anomaly) -> str:
    """One mark for a problem, from the first alert to the message that it is over."""
    about = replace(a, message=a.message.removeprefix(OVER).removesuffix(" (it goes on)"))
    if about.message != a.message or "a rule of yours" in a.reasons:
        about.level = "RULE"
    return hashlib.sha256(f"{app}|{AlertDispatcher._key(about)}".encode()).hexdigest()[:40]


class PagerDutyAlerter:
    """Events API v2. The same problem updates its incident instead of opening another."""

    name = "pagerduty"

    def __init__(self, routing_key: str, timeout: int = 10):
        self.key, self.timeout = routing_key, timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        severity = {"FATAL": "critical", "CRITICAL": "critical", "ERROR": "error"}
        event = {
            "routing_key": self.key, "event_action": "resolve" if a.message.startswith(OVER) else "trigger",
            "dedup_key": _same(app, a),
            "payload": {
                "summary": f"[{app}] {a.message}"[:1000], "source": app,
                "severity": severity.get(a.level.upper(), "warning"),
                "custom_details": {"why": rca_line or "; ".join(a.reasons), "score": a.score, "details": a.details},
            },
        }  # fmt: skip
        _post_json("https://events.pagerduty.com/v2/enqueue", event, self.timeout)


class OpsgenieAlerter:
    name = "opsgenie"

    def __init__(self, api_key: str, url: str = "https://api.opsgenie.com", timeout: int = 10):
        self.key, self.timeout = api_key, timeout
        self.url = validate_webhook_url(url.rstrip("/") + "/v2/alerts")

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        priority = {"FATAL": "P1", "CRITICAL": "P1", "ERROR": "P2", "WARN": "P3", "WARNING": "P3"}
        alert = {
            "message": f"[{app}] {a.message}"[:130], "description": _fmt_text(app, a, rca_line),
            "alias": _same(app, a),
            "source": "LogLens", "entity": app, "priority": priority.get(a.level.upper(), "P4"),
        }  # fmt: skip
        _post_json(self.url, alert, self.timeout, {"Authorization": f"GenieKey {self.key}"})


class WebhookAlerter:
    """Plain JSON to an address of your own. With a secret, ``X-LogLens-Signature`` is the
    HMAC-SHA256 of the body, so the receiver can tell that it came from you."""

    name = "webhook"

    def __init__(self, url: str, secret: str = "", timeout: int = 10):
        self.url, self.secret, self.timeout = validate_webhook_url(url), secret, timeout

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        payload = {
            "app": app, "level": a.level, "message": a.message, "service": a.service,
            "score": round(a.score, 3), "reasons": list(a.reasons), "details": list(a.details), "cause": rca_line,
            "time": a.timestamp or None, "sent": time.time(),
        }  # fmt: skip
        if a.delivery_id:
            payload["delivery_id"] = a.delivery_id
        _post_json(self.url, payload, self.timeout, secret=self.secret)


class EmailAlerter:
    name = "email"

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        to: list[str],
        sender: str = "",
        use_tls: bool = True,
        timeout: int = 15,
    ):
        self.host, self.port = host, port
        self.user, self.password = user, password
        self.to = to
        self.sender = sender or user
        self.use_tls = use_tls
        self.timeout = timeout
        if not use_tls and password:
            logger.warning(
                "EmailAlerter configured without TLS (use_tls=False); SMTP "
                "credentials will be sent in cleartext."
            )

    def send(self, app: str, a: Anomaly, rca_line: str | None = None) -> None:
        msg = MIMEText(_fmt_text(app, a, rca_line))
        msg["Subject"] = " ".join(f"[LogLens] {app}: {a.level} — {a.message[:70]}".split())
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.to)
        _policy.check_url(f"smtp://{self.host}")
        with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as s:
            if self.use_tls:
                s.starttls(
                    context=ssl.create_default_context()
                )  # without it, any certificate is taken
            if self.user:
                s.login(self.user, self.password)
            s.sendmail(self.sender, self.to, msg.as_string())


def alerters_from_env(dotenv: str = ".env") -> list:
    load_dotenv(dotenv)
    out: list = []
    slack = os.getenv("LOGLENS_SLACK_WEBHOOK", "").strip()
    if slack:
        out.append(SlackAlerter(slack))
    teams = os.getenv("LOGLENS_TEAMS_WEBHOOK", "").strip()
    if teams:
        out.append(TeamsAlerter(teams))
    get = lambda name: os.getenv(f"LOGLENS_{name}", "").strip()  # noqa: E731
    if get("DISCORD_WEBHOOK"):
        out.append(DiscordAlerter(get("DISCORD_WEBHOOK")))
    if get("GOOGLE_CHAT_WEBHOOK"):
        out.append(GoogleChatAlerter(get("GOOGLE_CHAT_WEBHOOK")))
    if get("TELEGRAM_TOKEN") and get("TELEGRAM_CHAT"):
        out.append(TelegramAlerter(get("TELEGRAM_TOKEN"), get("TELEGRAM_CHAT")))
    if get("PAGERDUTY_KEY"):
        out.append(PagerDutyAlerter(get("PAGERDUTY_KEY")))
    if get("OPSGENIE_KEY"):
        out.append(OpsgenieAlerter(get("OPSGENIE_KEY"), get("OPSGENIE_URL") or "https://api.opsgenie.com"))  # fmt: skip
    if get("WEBHOOK_URL"):
        out.append(WebhookAlerter(get("WEBHOOK_URL"), get("WEBHOOK_SECRET")))
    host = os.getenv("LOGLENS_EMAIL_SMTP_HOST", "").strip()
    to = [t.strip() for t in os.getenv("LOGLENS_EMAIL_TO", "").split(",") if t.strip()]
    if host and to:
        out.append(
            EmailAlerter(
                host=host,
                port=int(os.getenv("LOGLENS_EMAIL_SMTP_PORT", "587")),
                user=os.getenv("LOGLENS_EMAIL_USER", ""),
                password=os.getenv("LOGLENS_EMAIL_PASSWORD", ""),
                to=to,
                sender=os.getenv("LOGLENS_EMAIL_FROM", ""),
            )
        )
    return out


def channel(where: str) -> Alerter:
    """A channel from one text: the address of a webhook, ``telegram:TOKEN:CHAT``,
    ``pagerduty:KEY`` or ``opsgenie:KEY``."""
    kind, _, rest = where.strip().partition(":")
    if kind == "telegram":
        token, _, chat = rest.rpartition(":")  # a token has a colon of its own
        if token and chat:
            return TelegramAlerter(token, chat)
    if kind == "pagerduty" and rest:
        return PagerDutyAlerter(rest)
    if kind == "opsgenie" and rest:
        return OpsgenieAlerter(rest)
    if kind not in ("http", "https"):
        raise ValueError(f"{kind!r} is not a channel. Use the address of a webhook, telegram:TOKEN:CHAT, pagerduty:KEY or opsgenie:KEY.")  # fmt: skip
    host = (urlparse(where).hostname or "").lower()

    def of(*names: str) -> bool:
        return any(host == n or host.endswith("." + n) for n in names)

    if of("slack.com"):
        return SlackAlerter(where)
    if of("discord.com", "discordapp.com"):
        return DiscordAlerter(where)
    if of("chat.googleapis.com"):
        return GoogleChatAlerter(where)
    if of("office.com", "logic.azure.com", "powerplatform.com"):
        return TeamsAlerter(where)
    return WebhookAlerter(where, os.getenv("LOGLENS_WEBHOOK_SECRET", ""))


class AlertDispatcher:
    def __init__(
        self, alerters: list, *, app: str = "app", cooldown: float = 300.0, max_per_hour: int = 30
    ):
        self.alerters = alerters
        self.app = app
        self.cooldown = cooldown
        self.max_per_hour = max_per_hour
        self._last_sent: dict[str, float] = {}
        self._hour_stamps: list[float] = []
        self.sent = 0
        self.suppressed = 0
        self.errors = 0
        # Guards the rate-limit state + counters; dispatch() is called from the
        # monitor's worker thread and (on crash) the main-thread excepthook.
        self._lock = threading.Lock()

    @staticmethod
    def _key(a: Anomaly) -> str:
        import re

        masked = re.sub(r"(?<!\S)\S*\d\S*", "<id>", a.message.lower())
        from loglens.domain.invariants import qualified_template

        return f"{a.level.upper()}|{a.service}|{qualified_template(masked[:120], a.message)}"

    def _allowed(self, a: Anomaly) -> bool:
        now = time.time()
        self._hour_stamps = [t for t in self._hour_stamps if now - t < 3600]
        if len(self._hour_stamps) >= self.max_per_hour:
            return False
        key = self._key(a)
        if now - self._last_sent.get(key, 0.0) < self.cooldown:
            return False
        if len(self._last_sent) > 5_000:  # a program that runs for months must not grow
            self._last_sent = {k: t for k, t in self._last_sent.items() if now - t < self.cooldown}
        self._last_sent[key] = now
        self._hour_stamps.append(now)
        return True

    def dispatch(self, a: Anomaly, rca_line: str | None = None, app: str = "") -> bool:
        with self._lock:
            allowed = bool(self.alerters) and self._allowed(a)
            if not allowed:
                self.suppressed += 1
        if not allowed:
            return False
        # Network I/O happens outside the lock so a slow webhook can't block
        # the rate-limit bookkeeping.
        ok = False
        # secrets stay here
        a = replace(a, message=redact(a.message), service=redact(a.service),
                    timestamp=redact(a.timestamp), reasons=[redact(r) for r in a.reasons],
                    details=[redact(d) for d in a.details])  # fmt: skip
        app = redact(app or self.app)
        rca_line = redact(rca_line) if rca_line else rca_line
        for al in self.alerters:
            try:
                al.send(app or self.app, a, rca_line)
                ok = True
            except Exception as exc:
                # One alerter failing must not stop the others; count and log.
                with self._lock:
                    self.errors += 1
                logger.warning(
                    "alerter %s failed (%s); provider error details omitted",
                    type(al).__name__,
                    type(exc).__name__,
                )
        if ok:
            with self._lock:
                self.sent += 1
        return ok

    def stats(self) -> dict[str, object]:
        return {
            "sent": self.sent,
            "suppressed": self.suppressed,
            "errors": self.errors,
            "channels": [al.name for al in self.alerters],
        }
