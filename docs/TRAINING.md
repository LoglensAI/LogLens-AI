[LogLens AI](../README.md) / [Documentation](README.md)

# Learning on your own logs

LogLens finds problems without training, and it gets better on your system in three ways. Everything happens on your computer and needs no GPU.

| | What you do | What it gave in our tests (F1) |
|---|---|---|
| It learns by itself | Nothing | 0.82 to 0.83, 0.56 to 0.57 |
| `loglens teach` | Answer yes or no, 10 to 30 times in all | 0.82 to 0.88, 0.87 to 0.94, 0.56 to 0.83 |
| `loglens train` | Give a file with labels | up to 1.00; see [BENCHMARK.md](BENCHMARK.md#accuracy-after-training) |

## Without labels

### What it learns by itself

`analyze`, `watch`, `serve` and the agent remember what is normal in each log: which kinds of messages there are, how often they come and how fast each step is. A
warning or an error that is there in at least half of the parts of a log, in four parts or more and over twelve hours or more, counts as usual there. It is reported again when
there is suddenly much more of it.

It can't talk itself into silence:

* Messages that are CRITICAL or worse, need somebody's hand (a full disk, a refused login to the database) or read like a failure never become usual by themselves.
* The same log looked at twice teaches nothing. Without times in the log nothing becomes usual.
* That something comes all the time does not mean that it is fine. So this way alone changes little, as the table shows. The big step is your answer.

`--no-learn` neither uses nor changes what was learned.

### Tell it once: `loglens teach`

```
$ loglens teach

1  WARN, api, 214 times
   cache entry 4711 is older than usual, reading it again
   Is this a problem? y / n / s to skip / q to stop
```

It asks about what it reported, the messages behind most lines first. One answer counts for all messages of that kind, and for variants of it, in `analyze`, `watch`, `serve`
and the agent, within a few seconds and without a restart.

```bash
loglens teach "cache entry" --fine         # without questions: a part of a message that was reported
loglens teach "refund" --problem --app pay # always report it, only for this program
loglens teach --list                       # everything it was told
loglens teach --forget 3                   # take the third answer back
```

A message that needs somebody's hand is never taken for a variant of something you called fine. Answers are kept encrypted in `~/.loglens`, with secrets masked.

### The default model

Many logs have no level, and many failures are told in lines marked as information. So LogLens brings a small model (59 KB) that knows what a problem reads like. It learned
from 456,000 log messages in the source code of 124 open-source programs, where developers say with the level what is a problem, and from phrases about machines and containers. On messages
of 20 programs that it never saw, it finds 74% of the problems, where a list of words finds 71%, with 67% instead of 65% right. It is numbers only: no pickle, no code, nothing
to download. `scripts/train_default_model.py` makes it again, and `scripts/wording_corpus.txt` lists the programs and their licenses.

## Train a model in three steps

**1. Say which lines were problems.** Write a small text file next to your log:

```
# problems.txt: line numbers, a text, or a /regular expression/, one per row
120
340-355
asked twice
/payment \d+ (lost|stuck)/
```

**2. Train.**

```
$ loglens train shop.log --problems problems.txt --name shop

shop version 1, learned from 6,176 lines in 1 s
Tested on the last 30%: 1,853 lines, 18 problems, which it had not seen:

  finds       100.0%  of the problems
  is right in 100.0%  of its alarms
  F1           1.000   without training 0.000
```

**3. Use it.**

```bash
loglens analyze new.log --model shop
```

### Use it live

```bash
loglens watch "docker logs -f api" --model shop
loglens agent start --docker --alert --model web=shop      # serve and agent: for all programs, or for one
```

While they run, they take over a new version, or the old one after a rollback, within ten seconds. In Python: `LiveDetector(model="shop")` or
`LogLensHandler(model="shop")`. More: [AGENT.md](AGENT.md#your-trained-models).

For a project, write `model = "shop"` under `[analyze]` in `.loglens.toml` ([PROJECT.md](PROJECT.md)).

If your lines carry the id of a request, a job or a block, and whole sessions are good or bad, mark all their lines. LogLens notices
it and judges sessions by their steps.

Labels inside the log work as well: `--format bgl` (the first word is `-` for normal lines), `jsonl` (`{"label": 1, "line": "..."}`) or `labeled`
(`1<TAB>line`).

## Guarantees

* **The test is honest.** It learns from the first part of the log and is tested on what came later, as in real use. A random split would
  show it nearly the same lines in both parts. For the final model it then learns from everything.
* **A worse model does not take over.** Each training is a new version. If the version in use is better on the same new lines, the new one
  is kept but not used, and LogLens tells you. `--force` uses it anyway.
* **It is not blind for new failures.** A model only knows what it has seen. A variant of a message that it learned is judged like that one. Lines of a kind that is new to
  it are left to the detector that needs no training, and marked as such.
* **You choose what matters more.** `--min-precision 0.95` finds as much as possible while at least 95 of 100 alarms
  are right on the test lines. Then only what the model is sure of is reported, and new kinds of failures are not.
* **It says when it is out of date.** If more than 20% of the lines are of kinds that the model never saw, `analyze`, `watch` and the agent tell you to train again.

"Without training" is what `analyze` would show without the model, on the same lines.

## Versions

```bash
loglens models list                       # all models, how good they were on unseen lines
loglens models show shop                  # what it learned from, how it was tested, its history
loglens models test shop last_week.log --problems p.txt --min-f1 0.9    # exit 1 below that, for pipelines
loglens models rollback shop              # back to the version before
loglens models use shop 2                 # or to a certain one
loglens models export shop shop.model     # a copy for a server or a colleague
loglens models import shop.model
loglens models delete shop 1
```

## Storage and security

In `~/.loglens/trained`, encrypted with AES-256-GCM with your key ([ENTERPRISE.md](ENTERPRISE.md#keys)), readable by you only. A model holds
numbers, and for sessions the forms of the most common lines without their ids and numbers. It holds no code. A changed or damaged file is refused. Each is written in one step, so a
crash leaves no half model, and two trainings at the same time get two versions.

`export` writes the copy encrypted with the same key, so the other computer needs that key. `--plain` writes it unencrypted.

## Limits

One training runs on one computer and in memory: a million lines take 25 seconds and 1.8 GB. There is no neural model to train, no training on many
machines and no web page for labels.
