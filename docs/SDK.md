[LogLens AI](../README.md) / [Documentation](README.md)

# SDK

Integrate Python application logging, request timing and anomaly detection in FastAPI, Flask, Django and other applications. Keep the SDK in your own environment and configure any external alert destinations explicitly.

## Quick start

```python
import loglens

loglens.init("shop", app=app)     # app: your FastAPI, Flask, Starlette, Quart, WSGI or ASGI application
```

`loglens setup` finds the place in your project and puts the lines in for you. `app=` may be left out.

From then on, without another line of code:

* every logged or uncaught error, with **the line that caused it**, the values, and the whole way
* a crash of the program or of a thread
* number, duration and result of all requests
* unusual log lines
* alerts to Slack, Teams, Discord, PagerDuty and others, if you set them up; the same error alerts once, at most 30 alerts an hour

See the errors with `loglens errors`, in [VS Code](EDITOR.md) or in [Grafana](METRICS.md).

Django: add `"loglens.django"` to the top of `MIDDLEWARE` and call `loglens.init("shop")` in `settings.py`.
Any other server: `app = loglens.asgi(app)` or `app = loglens.wsgi(app)`.

Nothing else has to run: no second terminal, no agent. A log call takes about 14 microseconds (47 for the slowest 1%); the rest happens in a
thread of its own.

## Settings of `init`

| Argument | Variable | Meaning |
|---|---|---|
| `url`, `token` | `LOGLENS_URL`, `LOGLENS_TOKEN` | Your LogLens server, or [two](ENTERPRISE.md#two-servers) with a comma between them. Without them everything stays on this computer. |
| `release` | `LOGLENS_RELEASE` | Version that runs. Default: the commit. |
| `environment` | `LOGLENS_ENVIRONMENT` | Such as `production` |
| `min_alert_level` | | `ERROR` by default |
| `alert_to` | | Where alerts go: the address of a webhook (Slack, Teams, Discord, Google Chat or any other), `telegram:TOKEN:CHAT`, `pagerduty:KEY`, `opsgenie:KEY`, or a list of them |
| `logs=False` | | Don't send the log lines to the server. By default they go there, for `loglens logs`. |
| `cooldown`, `max_per_hour` | | Seconds before the same alert is sent again (300), and the limit of all alerts (30) |
| `rca=False` | | Alerts never ask a language model |
| | `LOGLENS_SLACK_WEBHOOK` and [others](AGENT.md#alerts) | The same as `alert_to`, outside of the code |

## Add details

```python
loglens.context(customer=42, plan="pro")      # is shown with every error of this request

with loglens.step("charge the card", order=7):    # time, errors and a trail
    ...

@loglens.track                                # the same for a function, also async
def import_file(path): ...

loglens.count("orders", currency="EUR")       # metrics
loglens.gauge("queue_length", 12)
loglens.timing("render_seconds", 0.21)

loglens.note("cache was empty")               # one line in the trail of the next error

try:
    ...
except PaymentError as error:
    loglens.capture(error)                    # an error you handle yourself

print(loglens.explain(error).cause)           # the diagnosis, for your own tools
```

Without `init` these do nothing, so a library may use them. `context` and `step` belong to the request or task they are
called in; two requests at the same time don't mix.

## JavaScript

```bash
loglens setup-js > loglens.js        # or load it from your server: https://your-loglens/loglens.js
```

```js
const loglens = require("./loglens.js");
loglens.init({ url: process.env.LOGLENS_URL, token: process.env.LOGLENS_TOKEN, app: "shop-web" });
```

It reports uncaught errors and rejected promises with the line of your code. Everyone who opens a web page can read the
token in it. Give pages the token of `LOGLENS_SEND_TOKEN`, which may send but not read, and start the server with
`--allow-origin https://shop.example.com`.

## Other languages

Everything that speaks OpenTelemetry sends to LogLens without our code: [METRICS.md](METRICS.md).

## Performance and safety

* Errors, log lines and metrics are sent by a thread of their own. If your LogLens server is down, your program does not wait and
  does not fail; what happened in that time is lost.
* An error that repeats is worked out once in a few seconds and counted in between.
* Passwords, tokens, card numbers and addresses with passwords are masked before anything is stored or sent. Values are cut
  at a few hundred characters.
* It works with `fork` (gunicorn, Celery) and with threads and asyncio.

## Logging handler only

```python
import logging
from loglens import LogLensHandler

logging.getLogger().addHandler(LogLensHandler(on_anomaly=lambda a: print("unusual:", a.message)))
```

It works in its own thread. `background=False` looks at each line at once, in the thread that logs.

## Analyzing logs from code

```python
from loglens import LiveDetector

live = LiveDetector(model="shop")          # the model is optional; a new version is taken over by itself
for line in lines:
    for a in live.feed(line):
        print(a.level, a.message, a.reasons)
```

Call `live.idle()` every second or so when nothing comes: a silence and the last line are only seen then.

`loglens.analyze("app.log")`, `LiveDetector` and `LogLensHandler` are described in
[DOCUMENTATION.md](DOCUMENTATION.md#using-loglens-in-python).
