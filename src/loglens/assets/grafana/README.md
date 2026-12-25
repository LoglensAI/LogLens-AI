# LogLens for Grafana

Most log plugins give you a search box. This one opens with an answer: **what is broken, since when,
in which file and line, and what to look at first.**

![What needs you now](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/grafana/src/img/now.png)

## What you get, free

- **Now.** All services on one time axis. You see which one broke first, which is often the cause of
  the others.
- **Problems.** Each problem once, however many lines it wrote. With the failure in plain words, the
  file and line from the stack trace, the way through your code that led to it, and a button that
  copies all of it as a ticket.
- **Logs.** Search by text, level and regular expression, a live view, the fields of JSON lines, and
  what happened around a line.
- **Patterns.** A hundred thousand lines are often forty messages. See each once, with how often it
  comes and since when, and only those that read like a problem if you want.
- **Alert rules.** What is on alarm and with which value. A small form writes new rules for p99,
  error rate, burn rate, processor, disk, certificates and more.
- **A data source** for Explore and dashboards: log lines, counts, patterns, problems, services and
  PromQL. Problems can be shown as marks in every graph.

No labels to plan, no query language to learn first, and no training: LogLens reads the lines as
they come.

Features of the paid version are shown with a lock. They are **in the pipeline**: they can't be used
or bought yet, and the app says so when you open one.

## Install

You need Grafana 11.6 or newer and a LogLens server 1.0 or newer.

**Everything new, with Docker:** `pip install loglensai`, then `loglens grafana`. It writes a
compose file with LogLens, Grafana and this plugin.

**Into a Grafana that you have:**

```bash
loglens grafana --plugin-dir /var/lib/grafana/plugins
```

The plugin is not in Grafana's catalog and not signed by Grafana yet. Allow it in `grafana.ini` and
restart Grafana:

```ini
[plugins]
allow_loading_unsigned_plugins = loglensai-loglens-app,loglensai-loglens-datasource
```

Then turn the LogLens app on under Administration → Plugins, and add a data source of the type
LogLens with the address of the server and its token.

## Good to know

- The token stays in Grafana's server and never reaches the browser.
- Nobody with the role Viewer can mark a problem as solved.
- Grafana's own alerting can't use this data source. Rules run in the LogLens server, so they also
  work when Grafana is down.
- No data leaves your network. The app loads nothing from other places and counts nothing.

## Work on it

```bash
npm ci
npm run dev        # builds again on every change
npm test && npm run typecheck
npm run pack       # puts the built plugin into the Python package
```
