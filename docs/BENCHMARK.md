[LogLens AI](../README.md) / [Documentation](README.md)

# Benchmarks

How well LogLens finds problems, how fast it is, how it compares, and how far to trust these numbers.

Measured on 2026-12-23 with default settings on two processor cores. "0.13.1" is the package from PyPI, run on the same data and the same
computer. You can repeat all of it with the commands below.

## Accuracy without training

| Labelled data | Precision | Recall | F1 | F1 in 0.13.1 |
|---|---:|---:|---:|---:|
| HDFS, 7,940 blocks (104,815 lines) | 0.928 | 0.492 | **0.643** | 0.076 |
| BGL, lines 50,001 to 100,000 of the sample | 0.732 | 1.000 | **0.845** | 0.057 |
| BGL, lines 1 to 50,000 of the sample | 0.824 | 0.998 | **0.903** | 0.670 |
| BGL, public 2,000 lines | 0.493 | 1.000 | **0.661** | 0.426 |
| HDFS, half of the full data (287,530 blocks), looked at once | 0.85 | 1.000 | **0.91** | |

```bash
python scripts/real_accuracy.py                                   # downloads 55 MB; fails if a result gets worse
loglens benchmark benchmarks/BGL_2k.log --format bgl              # the public 2,000 lines
```

### Limits of these numbers

* The first half of BGL was used to develop the detector. The second half was there to check it, but its false alarms were looked
  at twice, and general rules were changed after that (repeated FATAL lines; lines that say "corrected" themselves). It is not unseen
  data any more. The half of the full HDFS data was looked at once, at the end, and nothing was changed after it.
* In the small HDFS sample, 138 of the 313 bad blocks have the same lines as good blocks. Without training, no tool can reach a
  recall over 0.56 there.
* BGL's labels follow the operators' alert list. Of the 495 false alarms in the first half, 382 are FATAL lines that are not on
  it, such as "Error loading ...: No such file or directory". They count as wrong here. You may want to see them.
* These are two kinds of systems. Your logs are different. `loglens benchmark` and `loglens train` tell you about yours.

## Accuracy after training

A model learns from the first 70% of the lines and is tested on the last 30%, as `loglens train` does it.

| | Precision | Recall | F1 | Without training |
|---|---:|---:|---:|---:|
| BGL, 100,000 lines, tested on 30,000 | 1.000 | 1.000 | **1.000** | 0.877 |
| HDFS, 7,940 blocks, tested on the later 30% | 1.000 | 0.455 | **0.625** | |
| Full HDFS, trained on 2,000 blocks, tested on 60,000 others | 0.994 | 0.998 | **0.996** | 0.91 |
| Full HDFS, trained on 20,000 blocks, tested on 60,000 others | 0.997 | 0.996 | **0.996** | 0.91 |

A result of 1.000 says that the last 30% of BGL has the same kinds of problems as the part before. A harder test is to learn from the first 30%
only, when many kinds of problems come for the first time after it. Lines of kinds that the model never saw are left to the detector without
training, so nothing is missed, but some false alarms come back:

| Learned from the first 30% | Precision | Recall | F1 | Without training |
|---|---:|---:|---:|---:|
| BGL, lines 1 to 50,000, tested on 35,000 | 0.993 | 1.000 | **0.996** | 0.902 |
| BGL, all 100,000 lines, tested on 70,000 | 0.794 | 1.000 | **0.885** | 0.718 |

## Live detection

The same labelled logs, replayed line by line in their own time, as `loglens watch` sees them. *Right* is the share of alerts that are about a problem, *found* the
share of problems that were told. "Before" is the last state without these rules.

| | Alerts | before | Right | before | Found | before |
|---|---:|---:|---:|---:|---:|---:|
| BGL, lines 1 to 50,000 (1.7 days) | **25** | 148 | **52%** | 12% | **91%** | 82% |
| BGL, lines 50,001 to 100,000 | **10** | 192 | **60%** | 6% | **100%** | 100% |
| HDFS, 7,940 blocks | **25** | 11 | **87%** | 100% | **47%** | 2% |

A made-up web program with day and night, rare errors, a worker and jobs, about 217,000 lines in three days:

| | Now | Before |
|---|---:|---:|
| Alerts in three healthy days | **6** | 497 |
| A new error in one request of five | at once | at once |
| Failures that are only said in INFO lines | after 0.3 minutes | not told |
| The API and its database take three times as long | after 3 minutes | not told |
| A known error, 25 times as often | after 6 minutes | after 1.5 minutes, among 60 other alerts |
| Three retries for each request | after 0.1 minutes | after 1.7 minutes, among 53 |
| A worker stops | after 6 minutes | not told |
| Everything stops | after 6 minutes | not told |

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
| `loglens analyze`, 200,000 lines (BGL) | 83 s | 6.8 s |
| the same with `--turbo` | 8.5 s | 1.9 s |
| `analyze()` in Python, 200,000 lines | 31 s | 4.8 s |
| the same with `mode="turbo"` | 30 s | 1.3 s |
| `loglens analyze` for a log of 155 lines | 1.4 s | 0.4 s |
| Packages that `pip install` brings | 234 MB | 86 MB |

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
* OpenObserve runs on many servers and object storage, has users and roles, traces and its own dashboards. LogLens is one server
  and shows logs and metrics in Grafana. For terabytes a day, OpenObserve is the right choice.

```bash
python scripts/compare_openobserve.py ./openobserve bgl=bgl.log hdfs=hdfs.log
```

## Reliability

Eight programs sent lines at the same time while the server was killed three times with `kill -9`. Of 10.5 million lines that it had
confirmed, none was missing, none was there twice and none was made up.

## Continuous checks

Every change must keep F1 over 0.64 on the public 2,000 BGL lines and over 0.99 on the logs in `testlogs/`.
