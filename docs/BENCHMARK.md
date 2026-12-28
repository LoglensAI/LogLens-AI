[LogLens AI](../README.md) / [Documentation](README.md)

# Benchmarks

Evaluate detection precision, recall, F1, latency, throughput and recovery on public logs and controlled incident experiments. Independent tests and development-exposed tests are distinguished below. These results are reproducible measurements, not a universal accuracy or availability guarantee.

How well LogLens finds problems, how fast it is, how it compares, and how far to trust these numbers.

Measured on 2026-12-25 with default settings on two processor cores. "0.13.1" is the package from PyPI, run on the same data and the same
computer. You can repeat it with the commands below.

## Accuracy without training

| Labelled data | Precision | Recall | F1 | with `--turbo` | F1 in 0.13.1 |
|---|---:|---:|---:|---:|---:|
| HDFS, 5,706 blocks (109,432 lines), *not used for development* | 0.832 | 1.000 | **0.908** | 0.908 | |
| HDFS, 5,636 blocks (109,080 lines) | 0.901 | 1.000 | **0.948** | 0.948 | |
| HDFS, 7,940 blocks (104,815 lines) | 0.928 | 0.492 | **0.643** | 0.643 | 0.076 |
| BGL, lines 50,001 to 100,000 of the sample | 0.732 | 1.000 | **0.845** | 0.882 | 0.057 |
| BGL, lines 1 to 50,000 of the sample | 0.858 | 0.999 | **0.923** | 0.923 | 0.670 |
| BGL, public 2,000 lines | 0.481 | 1.000 | **0.650** | 0.721 | 0.426 |
| Thunderbird, 131,704 lines | 0.750 | 0.997 | **0.856** | 0.896 | |
| Thunderbird, 131,704 other lines | 0.433 | 0.999 | **0.604** | 0.796 | |

HDFS and Thunderbird are cut from [Loghub](https://github.com/logpai/loghub)'s full logs. HDFS is counted by block, the others by line.

```bash
python scripts/real_accuracy.py                                   # downloads 55 MB; fails if a result gets worse
loglens benchmark benchmarks/BGL_2k.log --format bgl              # the public 2,000 lines
```

### Limits of these numbers

* **The last change made BGL and Thunderbird a little worse, by up to 0.013.** LogLens now also tells failures that a program calls "information", which found many more problems in the
  [49 formats](#49-log-formats). Those that it tells more here are failures too, but most are not on the operators' lists. The tables further down, about training, were measured before that change.
* **On Thunderbird the default stays behind `--turbo`, on purpose.** Errors that come in a few big waves, such as 800 storage commands that time out, are not on the operators' list. `--turbo`
  calls them routine, the default tells each kind once. Hiding them would raise the number here and would hide a real outage in your log.
* **It finds nearly everything, but it can be noisy.** In the last row more than half of the alarms are wrong. Most of these lines are warnings and errors that the operators of
  Thunderbird did not put on their list. If you see that on your log, `--turbo`, [`loglens teach`](TRAINING.md#without-labels) or training help.
* The rows without a remark were used while the detector was made. The first one was looked at once, at the end, and nothing was changed after it. The last one was unused
  too until its false alarms were looked at to lower them: it had F1 0.450 before. How sure the default model has to be (85%) was set on messages of programs that it never saw, not on these logs. The [shop in Kubernetes](#a-shop-in-kubernetes-with-broken-programs) is the newer test on unseen logs.
* In the HDFS sample of 7,940 blocks, 138 of the 313 bad ones have the same lines as good blocks. Without training, no tool can reach a recall over 0.56 there.
* BGL's labels follow the operators' alert list. Of the 413 false alarms in the first half, 383 are FATAL lines that are not on
  it, such as "Error loading ...: No such file or directory". They count as wrong here. You may want to see them.
* These are three kinds of systems. Your logs are different. `loglens benchmark` and `loglens train` tell you about yours.

## 49 log formats

Real logs of 49 programs: 14 of Loghub (Apache, Hadoop, HPC, Linux, macOS, Windows, Android and others, 2,000 lines each), and 35 that real servers wrote while we used them and broke them on purpose
([`scripts/server_logs`](../scripts/server_logs)): nginx, PostgreSQL, MariaDB, Redis, HAProxy, etcd, NATS, RabbitMQ, Tomcat, BIND, Squid, Samba and more. 32,209 lines with 338 kinds of problems.

| Kinds of problems | Found | Right | F1 | F1 before this round |
|---|---:|---:|---:|---:|
| `loglens analyze` | 94.4% | 95.8% | **0.951** | 0.807 |
| with `--turbo` | 92.9% | 96.9% | **0.949** | 0.820 |

* **Who said what is a problem:** an AI assistant. It read each kind of line, that is the text without numbers, before LogLens was asked. The labels are in [`benchmarks/formats`](../benchmarks/formats):
  look at them, and correct them where you see it another way. Kinds where people would disagree do not count.
* **These numbers are too good for a log that LogLens never saw,** because what was missed here was then used to improve it. While it was made, half of the formats were kept aside: there it found
  81% (72% before). 15 other logs that came later: about 90% (78% before). Expect something between 80% and 90% for a new format.
* Weakest: Exim (0 of 2 kinds), Hadoop (14 of 18).
* "Found" also counts failures that come all the time. LogLens lists those under the problems, with how often they came.

```bash
python scripts/format_accuracy.py            # -v shows every kind that is missed or wrong
```

## A web shop with injected faults

[Nezha](https://github.com/IntelligentDDS/Nezha) holds the logs of a shop with ten services, in which faults were put on purpose, with their times. On 22 August 2022, four hours, 1,672,635 lines of
JSON (471 MB):

* LogLens lists **9 problems**. Each begins in the minute in which a fault was put in: the pages without a product id, the orders that failed, the payment service that could not be reached,
  the card that could not be charged, the ads that did not come.
* It finds 5 of the 6 faults in the code. The sixth leaves no error in the log. The other 18 faults slow down the processor or the network, and the log says nothing about them either.
* On 23 August (2,235,346 lines, not looked at before) it lists 23 problems. 22 are failures, one is a healthy line. It finds 7 of the 8 faults in the code.

### A company with 300 services

`python scripts/enterprise_sim.py messages.jsonl 300 3 11 --fast` makes up a company for three days: 300 services that write real messages of real programs in six formats, with
day and night, routine warnings and errors, rushes and deployments. Then things break. 5.7 million lines:

| | Found | Median wait |
|---|---:|---:|
| New error | **12 of 12** | under a minute |
| Crash loop | **12 of 12** | under a minute |
| Everything takes much longer | **12 of 12** | 2 minutes |
| A known error, far more often | **11 of 12** | under a minute |
| A service stops | **11 of 11** | 6 minutes, 3 since the last change |
| A failure that is only said in INFO lines | **12 of 12** | under a minute |
| Alerts that were not about one of these, after the first half day | **0.16** for each service a day | |

* The version before found 21 of 24 failures in INFO lines, in two such companies.
* While it learns, in the first twelve hours, it tells about three things for each service.
* This is a simulation. The messages are real, the accidents are made up.

**The server under load.** Many programs send to `loglens serve` at once over HTTP, in small packets, on two processor cores that also run the senders. Searches run next to it:

| | Lines a second | Looked at for problems | Answer, median | Search, median | Memory |
|---|---:|---:|---:|---:|---:|
| 300 programs, 9 minutes | 14,800 | all | 30 ms | 0.2 s | 520 MB, not growing |
| 300 programs | 32,800 | all | 25 ms | 0.4 s | 480 MB |
| 3,000 programs | 14,500 | 86%, errors first | 26 ms | 0.3 s | 820 MB after 90 seconds |
| 300 programs, as much as they can | 58,700 | all | 0.8 s | 0.9 s, slowest 3.0 s | 470 MB |
| the same, killed twice with `kill -9` | 43,800 | all | 0.9 s | 1.1 s, slowest 4.2 s | 540 MB |
| two servers that keep the same, both on this machine, as much as they can | 34,600 | all | 1.3 s | 1.3 s, slowest 4.3 s | 470 MB each |

* Nothing that was confirmed was lost or stored twice, in all of them. After `kill -9` it answered again within half a second.
* When more comes than it can look at, senders wait up to a second for their answer, so they slow down by themselves. If that is not enough, it still stores all of it, looks at warnings and errors
  first, and says how many lines it did not look at (`log_lines_not_checked`). Beyond that it answers 429, and the sender tries again.

**Two servers** ([how](ENTERPRISE.md#two-servers)). Eight programs send to both, which run on one machine. Then we kill one of them, and later destroy one with its disk:

| | Lines sent | Missing on A or B | Twice |
|---|---:|---:|---:|
| B killed with `kill -9`, away for 12 seconds | 243,200 | 0 | 0, and 0 to 400 when repeated |
| A lost with its disk, a new and empty one after 40 seconds | 654,400 | 0 | 0, and 400 when repeated |

A line is there twice when its server was killed after it had stored it, but before it could answer: then the sender sends it again.

The programs went on with the other server by themselves. After half a minute the one that was left said that the other is away, and told everything from then on.

## A shop in Kubernetes with broken programs

LogLens as in [`deploy/kubernetes`](../deploy/kubernetes), next to a shop with nginx, two web servers in Python, a worker, PostgreSQL and Redis, under constant load. Then things were broken on
purpose, twice: the first round was used to improve LogLens, the second had other accidents and nothing was changed after it.

| | First round | Second round |
|---|---:|---:|
| Lines | 216,962 | 220,979 |
| Accidents found | 7 of 8 | **8 of 8** |
| First alert after the accident began | 0 to 12 seconds, once 32 | **0 to 12 seconds** |
| Alerts for one accident | 1 to 6 | 1 to 5 |
| Alerts without an accident | 5, while the shop was installed | **0** |

*First round:* database down, faulty release, worker out of memory, Redis down, a lock on a table, wrong password, disk full, Redis full. The one that was not found was the worker: a program that
is killed can't log it. Since then the agent sees that Kubernetes started a container again, and tells it. The 32 seconds are the time that PostgreSQL took to end.
*Second round:* worker killed, Redis hangs, proxy with a wrong port, crash loop, PostgreSQL killed, web servers hang, table gone, too many connections. The server and the agent were restarted in between.

This is a small shop on one node, and not a company with hundreds of services.

```bash
scripts/cluster_check.sh IMAGE        # a short version of this for any test cluster
scripts/image_check.sh IMAGE          # the same for the Docker image alone
```

## Accuracy after training

A model learns from the first 70% of the lines and is tested on the last 30%, as `loglens train` does it.

| | Precision | Recall | F1 | Without training |
|---|---:|---:|---:|---:|
| BGL, 100,000 lines, tested on 30,000 | 1.000 | 1.000 | **1.000** | 0.877 |
| Thunderbird, 131,704 lines, tested on 39,512 | 0.659 | 0.984 | **0.790** | 0.212 |
| Thunderbird, the 131,704 other lines | 0.980 | 1.000 | **0.989** | 0.669 |
| HDFS, 5,706 blocks, not used for development | 0.875 | 1.000 | **0.933** | 0.833 |
| HDFS, 7,940 blocks | 0.974 | 0.628 | **0.764** | 0.734 |
| Full HDFS, trained on 2,000 blocks, tested on 60,000 others * | 0.994 | 0.998 | **0.996** | 0.91 |
| Full HDFS, trained on 20,000 blocks, tested on 60,000 others * | 0.997 | 0.996 | **0.996** | 0.91 |

\* Measured with the version before; the other rows are new.

In the third row, the false alarms on 39,512 later lines went from about 2,300 to 48, and the problems that were missed stayed at one.

In 16 such tests, also with other shares and with a model from one part of a log used on another one, training was never worse than no training. If it is on your log, `loglens train` says so
and does not switch the model on.

A result of 1.000 says that the last 30% of BGL has the same kinds of problems as the part before. A harder test is to learn from the first 30%
only, when many kinds of problems come for the first time after it. A variant of a message that the model learned is judged like that one, and what is really new is left to the
detector without training:

| Learned from the first 30% | Precision | Recall | F1 | Without training |
|---|---:|---:|---:|---:|
| BGL, lines 1 to 50,000, tested on 35,000 | 0.993 | 1.000 | **0.997** | 0.917 |
| BGL, all 100,000 lines, tested on 70,000 | 0.801 | 1.000 | **0.890** | 0.718 |
| Thunderbird, tested on 92,193 | 0.899 | 0.996 | **0.945** | 0.860 |
| Thunderbird, the other lines | 0.586 | 0.998 | **0.738** | 0.690 |

### Learning without labels

A log in ten parts, one after the other; the first one is only for learning, the others are judged. A person answers questions of [`loglens teach`](TRAINING.md#without-labels) after each part, here
with what the labels say.

| F1 | Knows nothing | By itself | 1 answer for each part | 3 answers for each part |
|---|---:|---:|---:|---:|
| Thunderbird | 0.827 | 0.832 | 0.886 | **0.920** |
| Thunderbird, the other lines | 0.648 | 0.669 | 0.808 | **0.905** |
| BGL | 0.873 | 0.873 | 0.918 | **0.936** |

Recall never fell. In the second row, 30 answers took the false alarms from 7,561 lines to 1,457.

### Learning from how requests end

[Without labels](TRAINING.md#it-learns-from-how-requests-end). What is counted here comes from the traces of the same requests: which failed, and which ended well.

**A system that was not used for development**: the web service of [GAIA](https://github.com/CloudWise-OpenSource/GAIA-DataSet), 480,000 lines of July 2021. It learned from the first 70%:

| The newest 30% | Without | With |
|---|---:|---:|
| Failed requests found, of 2,922 | 781 | **2,922** |
| Lines told of requests that ended well | 168 | 168 |

**Train Ticket**, a shop with 40 services ([DeepTraLog](https://github.com/FudanSELab/DeepTraLog)), which was used to make this. It learned from one day (141,047 lines); all other days and
faults are new to it. For the healthy days, what it would know from a status in the log was given:

| | Lines told without | With | Failed requests found |
|---|---:|---:|---:|
| Four healthy days, 766,637 lines | 851 | **47** | 3 of 3 |
| Three faults with failing requests (F03, F05, F06) | 10,699 | 10,699 | 5,009 of 5,009 |
| Two faults that slow the shop down or lose orders, while requests still succeed (F01, F02) | 7,340 | 5,941 | none failed |

On the same days without a status in the log, training changed nothing on the newest part. LogLens said so and left it off.

## Live detection

The same labelled logs, replayed line by line in their own time, as `loglens watch` sees them. *Right* is the share of alerts that are about a problem, *found* the
share of problems that were told. "Before" is the last state without these rules.

| | Alerts | before | Right | before | Found | before |
|---|---:|---:|---:|---:|---:|---:|
| BGL, lines 1 to 50,000 (1.7 days) | **27** | 148 | **48%** | 12% | **91%** | 82% |
| BGL, lines 50,001 to 100,000 | **9** | 192 | **67%** | 6% | **100%** | 100% |
| HDFS, 7,940 blocks | **23** | 11 | **93%** | 100% | **46%**, of those that show it **90%** | 2% |

* **One crash is one alert.** When errors came together before and come together again, the first one is told and names the others. They count as found here, because the alert names them.
* **HDFS:** half of its bad blocks go wrong only after the 26 minutes that are replayed. Until then they look like thousands of good ones, and nothing could tell them apart. Of the others, 90% are told.
* **BGL:** most alerts that count as wrong are real failures that are not on the operators' list, such as `rts internal error`, or a user's program that does not exist. No rule can know that
  they do not matter there, but a person can: with six answers in `loglens teach`, 65% of the alerts in the first half are right instead of 48%, and nothing more is missed.

A made-up web program with day and night, rare errors, a worker and jobs, about 217,000 lines in three days:

| | Now | Before |
|---|---:|---:|
| Alerts in three healthy days | **3** | 497 |
| A new error in one request of five | at once | at once |
| Failures that are only said in INFO lines | after 0.3 minutes | not told |
| The API and its database take three times as long | after 3 minutes | not told |
| A known error, 25 times as often | after 6 minutes | after 1.5 minutes, among 60 other alerts |
| Three retries for each request | after 0.1 minutes | after 1.7 minutes, among 53 |
| A worker stops | after 4.3 minutes | not told |
| Everything stops | after 3 minutes, with `serve` up to 5.5 | not told |

`serve` and `agent` give nearly the same (within two alerts, and one minute). They look at 150,000 to 230,000 lines a second of a stream, `watch` at 17,000.

```bash
python scripts/live_accuracy.py              # and with --serve; fails if a result gets worse
```

What to know about it:

* Most of the alerts in BGL that count as wrong are failures too, such as "Login ... failed: No such file or directory" and "Error loading ...". The labels follow the
  operators' list, and errors of the users are not on it.
* The rules were made with the first half of BGL and HDFS. The second half of BGL was looked at once in between, and one rule (lines of state after a crash) was changed
  after that. The made-up program was written by us, so it shows what kinds of faults are seen, not how your program will do.
* In 138 of the 313 bad HDFS blocks nothing is different, so 56% is the most that can be found without training.

## Speed and size

| | 0.13.1 | Now |
|---|---:|---:|
| `loglens analyze`, 200,000 lines (BGL) | 83 s | 3.0 s |
| the same with `--turbo` | 8.5 s | 1.0 s |
| `analyze()` in Python, 200,000 lines | 31 s | 2.2 s |
| the same with `mode="turbo"` | 30 s | 1.5 s |
| `loglens analyze` for a log of 155 lines | 1.4 s | 0.4 s |
| Packages that `pip install` brings | 234 MB | 86 MB |

Lines of JSON with the ids of requests are longer and take more. The shop's logs above, before the last changes and now:

| | Before | Now |
|---|---:|---:|
| 172,722 lines (105 MB) | 72 s | 9.9 s |
| the same with `--turbo` | 19 s | 5.3 s |
| 1,672,635 lines (471 MB) | 194 s | 79 s |
| the same with `--turbo` | 101 s | 22 s |
| `loglens train`, 1,000,000 lines of BGL | 47 s | 25 s |

A line that is made to be slow does not stop it: one megabyte of digits, brackets, blanks and 39 other things in one line take less than a second each.

A log call through `LogLensHandler` takes 14 microseconds in the middle and 47 for the slowest 1%. It was up to 10 milliseconds.

`loglens bench app.log` measures your computer.

## Comparison with OpenObserve

`scripts/compare_openobserve.py` sends the same JSON over the same HTTP call to both, waits until both are done, and asks the same
questions. 322,098 lines of BGL, HDFS and Mac logs (44.6 MB); the range of three runs.

| | OpenObserve 0.14.7 | LogLens |
|---|---:|---:|
| Lines taken in per second | 180,000 to 221,000 | **302,000 to 384,000** |
| Size on disk | 10.16 MB | **3.12 MB** |
| Search, median | 0.035 s | **0.020 s** |
| Search, slowest | 0.040 to 0.048 s | **0.027 to 0.033 s** |
| Memory after the start | 91 MB | **64 MB** |
| Memory after all lines | 223 to 267 MB | **190 to 198 MB** |
| Ready after | 2.2 s | **0.7 to 0.9 s** |
| Processor time for all of it | **3.5 to 4.1 s** | 8.5 to 9.4 s |

What to know about it:

* 0.14.7 is from May 2025. It is the newest program on their GitHub page; newer ones were not reachable from the test computer.
  Repeat it with the current one before you rely on it.
* LogLens looks at every line for problems while it takes it in. OpenObserve stores it, and finds only what you wrote a rule for.
  That is where the processor time goes.
* OpenObserve runs on many servers and object storage, has users and roles, traces and its own dashboards. LogLens is one server, or two that keep the same
  and shows logs and metrics in Grafana. For terabytes a day, OpenObserve is the right choice.

```bash
python scripts/compare_openobserve.py ./openobserve bgl=bgl.log hdfs=hdfs.log
```

## Load

`loglens serve` on the same two cores that also run the senders, with lines pushed over Loki's API and looked at for problems:

| | Lines a second | Slowest 1% of the answers | Memory |
|---|---:|---:|---:|
| Text, 10 programs, 4 senders, 30 seconds | 253,000 | 51 ms | 226 MB |
| JSON with trace ids, 10 programs, 4 senders, 30 seconds | 79,000 | 58 ms | 305 MB |
| JSON with trace ids, 500 programs, 8 senders, 40 seconds | 70,000 | 99 ms | 480 MB |
| The same with 40 programs, 8 minutes without a pause, more than it can take | 43,000 | 69 ms | 515 to 860 MB, not growing |

When it gets more than it can take, it answers 429 and the sender tries again.

## Reliability

Eight programs sent lines at the same time while the server was killed three times with `kill -9`. Of 10.5 million lines that it had
confirmed, none was missing, none was there twice and none was made up. In a later test it was killed five times in the middle of writing: all 363,200 confirmed lines were there.

## Continuous checks

Every change must keep F1 over 0.64 on the public 2,000 BGL lines and over 0.99 on the logs in `testlogs/`.
