[LogLens AI](../README.md) / [Documentation](README.md)

# Debugging: debug, dev, errors

A traceback ends where the program noticed the problem. The mistake is often somewhere else: a function returned
`None` ten calls ago. LogLens follows the wrong value back to the line it came from.

## `loglens debug <command>`

```bash
loglens debug pytest -q
loglens debug python app.py
```

```
TypeError: 'NoneType' object is not subscriptable

The cause       shop.py:14 in load_user
    13     if user is None:
    14         return None
Where it broke  shop.py:22 in greet
    22     return title + user["name"]
How it got there
  shop.py:14  load_user() returns None here when `user is None`
  shop.py:24  user is None here
  shop.py:26  None is given to greet() as user
```

Nothing has to be installed in the project and no code has to be changed. The program runs as always; LogLens only looks
when an error ends the program or a thread, makes a test fail, or is logged.

| Option | What it does |
|---|---|
| `--steps` | Also shows the last lines that ran and what each of them changed. This makes the program slower. |
| `--sealed` | No network, no secrets, no writes outside the project ([SECURITY_MODEL.md](SECURITY_MODEL.md)) |
| `--open` | Opens the line in your editor |
| `--json` | Prints the findings as JSON |

For Python it explains wrong keys, attributes, types, names, indexes, divisions, unpacking, failed comparisons in tests
and more. For JavaScript, Java, Go, Ruby, Rust, C# and PHP it reads the stack trace and shows the line in *your* code
that matters; it does not follow values there.

It uses no AI and sends nothing anywhere. It can be wrong when a value travels through a library, a list or a global
variable. Then it says where the trail ends instead of guessing.

## `loglens dev <command>`

For a dev server or watcher. It runs as always, and under each error two lines say where the wrong value came from. The
same error is explained once in 30 seconds. `--full` shows everything.

```bash
loglens dev flask run --debug
loglens dev npm run dev
```

## `loglens errors`

Every mistake once, with how often and when, from `debug`, `dev` and programs with `loglens.init()`
([SDK.md](SDK.md)).

```bash
loglens errors            # of this project; --all for every program
loglens errors 2          # number 2 in full
loglens errors --fixed 2  # done; it is shown as "came back" if it happens again
```

With `LOGLENS_URL` and `LOGLENS_TOKEN` it reads the errors of your server instead ([METRICS.md](METRICS.md)).

## It worked yesterday

`loglens blame <command>` finds the change that broke it, `loglens undo` takes only that change out:
[BLAME.md](BLAME.md).
