[LogLens AI](../README.md) / [Documentation](README.md)

# Training on your own logs

LogLens finds problems without training. With a few examples of what a problem is **for you**, it gets much better: from F1 0.91 to 0.996 on
the HDFS logs, with 2,000 labelled blocks. Everything happens on your computer, needs no GPU, and takes seconds to a minute.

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
* **It is not blind for new failures.** A model only knows what it has seen. Lines of a kind that it never saw are left to the detector that needs no
  training, and marked as such.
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

One training runs on one computer and in memory: a million lines take 50 seconds and 2 GB. There is no neural model to train, no training on many
machines and no web page for labels.
