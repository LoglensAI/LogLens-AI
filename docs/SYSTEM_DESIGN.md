[LogLens AI](../README.md) / [Documentation](README.md)

# Architecture

Understand the self-hosted Python detection architecture: parsing, template mining, statistical and learned signals, incident grouping, storage and alerting. See [benchmarks](BENCHMARK.md) for measured accuracy and speed.

One Python package, no server of ours, no compiled code of our own. This page says where things are and why.

## Layers

```
interface        the command line, the SDK, the editor, HTML
   |
application      what LogLens does: agent, server, models, review, blame ...
   |        \
detection   infrastructure      detection: finds problems, pure functions, no files and no network
   |        /                   infrastructure: files, git, alerts, language models, log and metrics store
domain           a log line, levels, scores, masking of secrets
```

An upper layer may use a lower one, never the other way round. `lint-imports` checks it for every change. Four small modules beside the
layers may be used by all: `_vault` (encryption), `_policy` (the rule file), `_net` (every HTTP call goes through it, so that the rules apply),
`_me` (how to start LogLens again).

## From a line to a problem

1. **Read** (`detection/parser.py`). The first lines decide the format. About 20 general ones are known, and `popular.py` holds one row for each of 30 more
   loggers and servers. Of others, `layout.py` learns the order of the fields: where the time, the level,
   the program and the request are. Colours are taken out, and a log that is not in the order of time is judged in it. Lines of a stack trace join the line before them.
   Every way into LogLens reads lines with these functions, so that `train`, `benchmark` and `analyze` see the same.
2. **Forms** (`templates.py`). Numbers, ids, addresses and paths are taken out. A million lines are often a few hundred forms, and nearly
   all work is done once per form.
3. **Signals** (`detector.py` and one file for each): rare for its level; words that differ from all others of the level (`textvec.py`,
   `cluster.py`); more often than usual per minute (`rate.py`); a number out of its range (`parameters.py`); a session that
   takes steps in another way (`sequence.py`); several kinds at the same time (`cooccurrence.py`).
4. **One score** (`domain/scoring.py`) from 0 to 1, with a reason for each part. From 0.70 on a line is unusual.
5. **Less, not more**: registers that a crash prints belong to the crash (`dumps.py`), errors that always come are not news.
6. **Problems** (`application/problems.py`): the same form, forms that differ in a name, and sessions with the same fault become one.
   `domain/wording.py` puts the reasons in plain words, `interface/report.py` shows them.
7. **Where and what** (`stack.py`, `domain/failures.py`): the line of your own code in a stack trace, and the kind of failure from the name of the exception or the words of the message, by exact
   rules that name the values. `application/explained.py` puts both into reports, alerts and the answers of the server.

`--turbo` skips the signals that need the whole log in memory. `--deep` compares meanings with a neural model instead of words.
A model of `loglens train` (`log_model.py`, `boost.py`: word weights, then decision trees) decides instead of the 0.70.

**What is known** (`taught.py`) changes the score at the end: what people said, what is usual (`baseline_store.py`), and how requests ended. `outcome.py` counts for each kind of message
the requests that ended well and that failed; `application/self_training.py` learns from the first part of a log and proves the effect on the rest.

**The default model** (`reads_bad.py`) says how much a message reads like a problem: for lines without a level, and live for INFO lines without any of the known words. It has two tables of
words, one learned from what programs log and one from what they throw, and small decision trees that weigh them.

## Live detection

`detection/judge.py` decides what of a running stream is told. `application/live.py` feeds it line by line (`watch`, the SDK), `application/stream.py` in
batches by form (`serve`, `agent`), so that it does not get slower with time. Every line belongs to a *kind*, its form without names. For each kind the judge knows
how often it comes in a minute, over ten minutes and over hours, when it came last, and how long it takes (`spans.py`). Sessions are kept until they are old
(`live_sessions.py`) and compared by the same rules as in `sequence.py`. How they end teaches the judge which errors do no harm, and which harmless looking lines are the sign of a failure
(`outcome.py`). `pace.py` knows how long a service is usually silent, so that a quiet one that stopped is noticed too. A closer look at the newest lines with the detector above finds odd numbers and asks the trained model.

What a judge knows can be saved and loaded (`normal.py`, stored by `application/usual.py`): that is `--save-as`, `--compare`, and what the agent still knows after a
restart. `models.Follower` looks every ten seconds which version of a model is in use.

`collector.py` is the server, `helper.py` its second process for this work, `followers.py` follows files, containers, pods and the journal and remembers how
far it got. `rules.py` and `watching.py` look at the alert rules every 15 seconds, `board.py` keeps every problem once for Grafana. The SDK (`interface/handler.py`) puts a line into a queue and returns; a thread does the rest.

## Log storage

`infrastructure/log_store.py`. New lines go to a journal, encrypted batch by batch, before the sender gets its answer. When a journal is full, a
helper process at low priority turns it into a block (`log_block.py`): lines of the same form together, the changing parts in columns,
compressed, encrypted. Each part of a block has a small filter of its words, so a search opens only what can fit.
All journals together keep at most 128 MB in memory: with hundreds of programs, the biggest become blocks earlier.

## Design decisions

* **No scikit-learn, SciPy or pandas.** What we need of them is a few hundred lines with NumPy, gives the same numbers, starts in 0.4 seconds
  and takes 150 MB less.
* **No pickle.** Models are plain arrays. Opening one can't run code.
* **No account, no telemetry.** Nothing contacts us.
* **One process, one computer.** That is enough for a team, and there is nothing to operate. It is also the limit.
