[LogLens AI](../README.md) / [Documentation](README.md)

# Learning on your own logs

Train anomaly detection on representative application logs, test changes against held-out data, and use feedback to reduce false alerts. Baseline learning and model selection are separate from the optional language-model integration.

LogLens finds problems without training, and it gets better on your system in three ways. Everything happens on your computer and needs no GPU.

| | What you do | What it gave in our tests (F1) |
|---|---|---|
| It learns by itself | Nothing | 0.83 to 0.83, 0.65 to 0.67; much more [if requests have an id and a status](#it-learns-from-how-requests-end) |
| `loglens teach` | Press a key, 10 to 30 times in all | 0.83 to 0.92, 0.87 to 0.94, 0.65 to 0.91 |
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

### It learns from how requests end

If the lines of a service carry the id of the request, and one of them says how it ended (`status=500`, `"status": 200`, `completed 201`), the log itself says what matters:

* **A sign of failure**: a message that is there only when requests fail, whatever its level says. It is told.
* **Harmless**: a warning or an error whose requests end well as often as others. It becomes quiet: `Quiet because requests with it end well: 613 lines of 2 kinds`.
* A request that took another way than most and got a good answer is no longer told either.

`analyze` does this by itself. To see what it learns, and to have it proved, ask for it:

```
$ loglens train shop.log

Learned from 525,868 lines in 41 s, without labels
  11,483 requests ended well, 97 failed

Goes with failures
  request orders for refresh time out:org.springframework.web.client.ResourceAcces
    50 of 50 requests with it failed
...
Tested on the newest 30%, which it had not seen:

                                  without    with this training
  failed requests found, of 3            3         3
  false alarms in good requests        154         0   none left
  lines told as problems               188        33   82% fewer

It is switched on for this log. Use it: loglens analyze shop.log
```

If the status is not in the log but in your traces, export them (CSV or JSON lines, with a trace id and a status or an error column):
`loglens train shop.log --endings traces.csv`. It is only switched on if no failed request gets lost and something gets better. Otherwise it says why, and what would help.

What it can't do: a **new** error is told even if the requests still succeed, because that is how many failures begin. A full disk and other things that need somebody's hand never become
quiet. Without an id and a status this way teaches nothing, and a log in which every request fails has nothing to compare with.
`watch`, `serve` and the agent learn the same thing **while they run**, without this command: after enough requests have ended, an error that harmless requests have too is
told less, and a line that only failing requests have is told early, also when its program calls it harmless. [Measured on three systems](BENCHMARK.md#learning-from-how-requests-end).

`--no-learn` neither uses nor changes what was learned.

### Tell it once: `loglens teach`

One key for each answer, and you see at once what it changed:

```
$ loglens teach site.log

11,499 lines of site.log are told as problems. Are they?

1 of 10  ERROR, 781 times
pan_ips: error -- IPS command timeout command timed out expire_time=1143929681:686387000 …
"pan_ips" says 26 other things as well (2,835 lines).
y a problem   n fine here   a all of these are fine   s skip   u undo   q stop
All fine here. 3,583 lines fewer.  ━━━━━━━━━━━━━━━━━╌╌╌╌╌╌╌ 7,916 left
```

At the end LogLens looks at the log again with your answers, so the effect is measured and not promised:

```
Remembered 5 answers.
site.log, looked at again:
  before  ━━━━━━━━━━━━━━━━━━━━━━━━  11,499 lines told, 157 kinds
  now     ━━╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌  1,088 lines told, 125 kinds
```

(The first 60,000 lines of the second Thunderbird part. Whether an answer is right only you can know: LogLens believes you.)

* **The answers that change most come first.** Ten of them are usually enough. Stop when you like and go on another day.
* **One answer counts for many.** For all messages of that kind and for its variants, and with `a` for everything that the same part of the program says. They count in `analyze`,
  `watch`, `serve` and the agent, within a few seconds and without a restart.
* **Without a file** it asks about what was reported lately: after `loglens analyze app.log`, just `loglens teach`.
* **`--web`** asks the same in the browser, with buttons or the same keys. The page is on this computer only. In VS Code: right-click a log file, *Teach What Is Fine in This Log*.
* **Later analyses say what your answers did:** `Quiet because you said it is fine: 10,539 lines of 33 kinds`.

```bash
loglens teach "cache entry" --fine         # without questions: a part of a message that was reported
loglens teach "refund" --problem --app pay # always report it, only for this program
loglens teach --list                       # everything it was told
loglens teach --forget 3                   # take the third answer back
```

A message that needs somebody's hand, such as a full disk, is never taken for a variant or a relative of something you called fine: it stays until you answer for that message itself. Answers are
kept encrypted in `~/.loglens`, with secrets masked.

### The default model

Many logs have no level, and many failures are told in lines marked as information. So LogLens brings a small model (633 KB) that knows what a problem reads like. It
is numbers only: no pickle, no code, nothing to download. It learned from

* **2.5 million different failure messages in the source code of 4,216 open-source programs**: what they log as a warning or an error, and what they throw, which is most of it. Next to them
  800,000 messages that say that all is well. In the source a message has holes ("could not open %s: %s"). Each time the model sees it, they are filled in again, with names or with another
  error, so it learned from **27 million examples of failures**. All of these programs have a license that allows it (Apache-2.0, MIT, BSD, ISC, zlib, Unlicense, CC0). `scripts/wording_corpus.txt` lists each with its license and the commit that was read.
* **the logs of real servers** (nginx, PostgreSQL, RabbitMQ, ZooKeeper and others), started, used and broken on purpose: 60 million lines of 54 servers. Most of these lines repeat: they
  are 4,164 different ones, and the 958 in which the server itself writes a level (29 servers) teach something. What makes the model better is many different messages, not many lines.
* phrases about machines and containers, written by hand.

| Messages of programs that it never saw (60,000) | Right | Found | Found of those without a word such as "failed" |
|---|---:|---:|---:|
| A list of words | 71.4% | 70.3% | 0% |
| The model, 50% sure | 71.3% | 90.0% | 69% |
| The model, 80% sure | 79.5% | 76.8% | 40% |
| The model, 90% sure | 85.8% | 54.7% | 18% |

With the same number of false alarms it finds 32% of the failures without such a word, where the model before found 28%.

**What kind of failure is it?** That is not left to a model. The names of 790,000 thrown exceptions showed which phrases belong to one kind of failure only, and from these about 80 exact rules were
made (`domain/failures.py`). A rule either fits and names the values, or LogLens says nothing.

`scripts/train_default_model.py` makes the model again, the same input gives the same file.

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

shop version 1, learned from 131,704 lines in 12 s
Tested on the last 30%: 39,512 lines, 2,308 problems, which it had not seen:

                    without    with this training
  false alarms        2,344        47   97% fewer
  problems missed         1         1
  F1                  0.663     0.990

It is switched on. Use it: loglens analyze NEW.log --model shop
```

(This is a part of the public Thunderbird log.) If training does not help on your log, LogLens says so and does not switch the model on.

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
* **It has to prove that it helps.** The same later lines are judged without and with the training, and you see both. A model that does worse than LogLens without it is kept, but not switched
  on. The same holds for a new version that does worse than the one in use, on lines that neither has learned from. `--force` uses it anyway.
* **It is not blind for new failures.** A model only knows what it has seen. A variant of a message that it learned is judged like that one. Lines of a kind that is new to
  it are left to the detector that needs no training, and marked as such. So are sessions that are made of other steps than any before. Only when a part of a program gave at least two kinds
  of alarms and all were wrong, another one from there is taken for harmless, unless it says something like "no space left".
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
