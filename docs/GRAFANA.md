[LogLens AI](../README.md) / [Documentation](README.md)

# LogLens in Grafana

Visualize logs, metrics, grouped incidents and application health with Grafana dashboards. Choose the standard integration or the separate LogLens Grafana app; see [metrics and logs](METRICS.md) for supported interfaces.

Two ways, and both are free:

* **Without a plugin:** metrics, logs and a dashboard in any Grafana, also in Grafana Cloud. `loglens grafana` sets them up.
* **With the LogLens app**, a separate download for Grafana 11.6 and newer. It opens with an answer and not with a search box: what is broken, since when, in which file and
  line, and what to look at first.

![All services on one time axis, with the problems marked](../images/grafana-now.png)

## Install

**Everything new, with Docker:**

```bash
loglens grafana            # writes a folder with LogLens, Grafana, a dashboard and alert rules
cd monitoring
export LOGLENS_TOKEN=$(openssl rand -hex 24) LOGLENS_KEY=$(openssl rand -base64 32)
docker compose up -d       # http://localhost:3000, admin / admin
```

With the app: `loglens grafana --app loglensai-loglens-app-1.0.0.zip`.

**A Grafana that you have:** `loglens grafana --push` or by hand, see [Metrics and logs](METRICS.md). For the app, unzip its file into the plugin folder, usually
`/var/lib/grafana/plugins`. It is not signed by Grafana, so Grafana has to be told that you want it. In `grafana.ini`, then restart:

```ini
[plugins]
allow_loading_unsigned_plugins = loglensai-loglens-app,loglensai-loglens-datasource
```

Turn LogLens on under Administration → Plugins, and add a data source of the type LogLens with the address of the server and its token. Grafana Cloud does not
allow plugins that are not signed; there, use the [Prometheus and Loki data sources](METRICS.md).

## Pages of the app

| | |
|---|---|
| **Now** | Every service as a lane on the same time axis. The one that broke first stands on top: it is often the cause of the others. |
| **Problems** | Each problem once. The failure in plain words, the file and line, the way through your code that led to it, and the log lines. Mark it as solved, or copy it as a ticket. |
| **Logs** | Search, live view, the fields of JSON lines, what happened around a line. **Patterns** shows the same message once, with how often and since when. |
| **Alert rules** | Which rules raise an alarm and with which value, and a form that writes new ones ([ALERTS.md](ALERTS.md)). |
| **In the pipeline** | What the paid version will bring. These features are marked with a lock everywhere. They can't be used or bought yet. |

![One problem with its file and line](../images/grafana-problem.png)

## In Explore and dashboards

The data source shows log lines, their number over time, patterns, problems, services and PromQL. Add it as an **annotation** and problems become marks in every graph.
For a dashboard variable, write nothing for the names of all services, or `label route` for the values of a label.

## Next to Loki

| | LogLens | Loki |
|---|---|---|
| Finds problems by itself | yes, without rules or training | no, you search and write rules |
| File and line of an error | yes, for 15 languages | no |
| Searches | any text of any line, by words, level and regular expression | by labels, then text; LogQL can calculate with values |
| Patterns | yes | yes, in Grafana's Logs Drilldown |
| Labels to plan | none | yes, and too many are a problem |
| Size | one server, 20,000 to 35,000 lines a second from 300 programs in our test, on two cores | many servers, terabytes a day |
| Grafana's own alerting on it | not with this data source; rules run in LogLens | yes |

For terabytes a day, Loki is the right choice, and both can run side by side: Promtail and Alloy can send to both.

## Good to know

* The token stays in Grafana's server and never reaches the browser.
* A viewer can see everything, but not mark problems as solved.
* The app loads nothing from other places and counts nothing.
* **How it was tested:** every page was clicked through in a browser with Grafana's own packages of version 11.6 and 13.2 and a real LogLens server behind it.
