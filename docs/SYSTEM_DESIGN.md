[LogLens AI](../README.md) / [Documentation](README.md)

# Architecture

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

1. **Read** (`detection/parser.py`). The first 500 lines decide the format; about 20 are known. Lines of a stack trace join the line before them.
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

`--turbo` skips the signals that need the whole log in memory. `--deep` compares meanings with a neural model instead of words.
A model of `loglens train` (`log_model.py`, `boost.py`: word weights, then decision trees) decides instead of the 0.70.

## Live detection

`application/stream.py` judges lines as they come, by form, so it does not get slower with time. `live.py` looks at the last few
hundred lines more closely. `collector.py` is the server, `followers.py` follows files, containers, pods and the journal and remembers how far it
got. The SDK (`interface/handler.py`) puts a line into a queue and returns; a thread does the rest.

## Log storage

`infrastructure/log_store.py`. New lines go to a journal, encrypted batch by batch, before the sender gets its answer. When a journal is full, a
helper process at low priority turns it into a block (`log_block.py`): lines of the same form together, the changing parts in columns,
compressed, encrypted. Each part of a block has a small filter of its words, so a search opens only what can fit.

## Design decisions

* **No scikit-learn, SciPy or pandas.** What we need of them is a few hundred lines with NumPy, gives the same numbers, starts in 0.4 seconds
  and takes 150 MB less.
* **No pickle.** Models are plain arrays. Opening one can't run code.
* **No account, no telemetry.** Nothing contacts us.
* **One process, one computer.** That is enough for a team, and there is nothing to operate. It is also the limit.
