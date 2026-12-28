[LogLens AI](../README.md) / [Documentation](README.md)

# What is new in 1.0

Release notes for the 1.0 codebase: local anomaly detection, incident monitoring, log search, Grafana integration, security and migration from 0.13.1. Check [published releases](https://github.com/LoglensAI/LogLens-AI/releases) and [PyPI](https://pypi.org/project/loglensai/) before installing a particular version.

Compared with 0.13.1, the last version on PyPI.

## Finds more, tells less

* **No training needed.** A model that comes with the package knows what a failure reads like. It learned it from 2.5 million different failure messages in the source code of 4,216 open-source programs.
* **Shows the file and the line.** Stack traces of 15 languages: the line of your code that is responsible, and in plain words what went wrong and what to look at first.
* **Learns from how requests end**, also while it runs: an error that good requests have too gets quiet, and a harmless looking line that only failing requests have is told early.
* **Notices silence.** A job that did not run, a service that stopped: judged by how often it usually speaks.
* **Sees what no single line shows:** requests that got slow for half an hour, somebody who tries passwords, a nightly job that did not run, a program that starts again and again, a page that is suddenly gone, far fewer orders than yesterday at this time.
* **Reads several programs in one text:** `docker compose logs`, `kubectl logs --prefix`.
* **101 log formats of loggers, servers and platforms** are checked with every change: level, time and service.
* **Finds failures that a program calls "information"** or gives no level at all. On 49 real logs of servers, phones, computers and clusters it tells 94% of the kinds of problems; 96% of what it tells are problems.
* **Nothing is kept secret:** failures that come all the time are listed under the problems, with how often they came.
* On the public BGL log F1 went from 0.426 to 0.650 without training, and 200,000 lines take 3 seconds instead of 83. [All numbers](BENCHMARK.md)

## Watches your system

* **`loglens serve` and `loglens agent`**: the logs of files, containers, pods and the journal in one place, encrypted, searchable, with metrics and alerts.
* **[Alert rules in a file](ALERTS.md)**: p99, error rate, error budget, processor, memory, disk, restarts, queues, certificates, addresses from outside, silence, any search and any PromQL.
* **[An app for Grafana](GRAFANA.md)**, as a separate download: which service broke first, each problem once with its file and line, logs, patterns, rules.
* A second server as a backup: both keep everything, and one tells when the other is away ([how](ENTERPRISE.md#two-servers)).
* One crash is one alert: when the same errors come together again, one of them is told and names the others.
* Takes in OpenTelemetry (gRPC and HTTP, on the ports where it sends by itself), Prometheus, Loki's push API, Fluent Bit, Vector, Filebeat and Logstash.

## Helps with the code

* `loglens debug` and `loglens replay` walk from an error back to its cause, also in [VS Code](EDITOR.md) with a separate extension.
* `loglens live` and `loglens load` show what changed after each edit, and how many users an application takes.
* `loglens teach` learns from yes-or-no answers, `loglens train` proves its effect on your log before it is switched on.

## Safer and lighter

* Everything that is stored is encrypted, and no file that LogLens reads can run code.
* 86 MB with everything it needs, instead of 234 MB.

## What you have to know when you come from 0.13

* **The license is another one.** 1.0 is source-available under the PolyForm Shield License: free to use, also at work, but not for a competing product. Versions up to 0.13.1 stay under MIT.
  [In plain words](LICENSING.md)
* Models that were trained with 0.13 are not read any more. Train them again: it takes seconds now.
* The neural model is not part of the installers. Whoever wants `--deep` installs `loglensai[deep]`.
