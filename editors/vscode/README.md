# LogLens AI

**The line that caused the error, marked in your code.** Not only the line where it broke.

![An error in VS Code: the line that caused it and the line where it broke](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/editor.png)

A traceback ends where the program noticed the problem. LogLens follows the wrong value back to where it came from and shows the way in
your code. It runs on your computer: no account, no cloud, no AI.

## What it does

* **Errors in the code.** Run `loglens debug pytest -q` or `loglens dev flask run`, or put `loglens.init("shop")` in your program. Each error
  shows up on the line that caused it, with the values.
* **A list of errors**, each mistake once, with how often it happened. Mark it as fixed, and see when it comes back.
* **Which change broke it?** Finds the change after which your tests failed, and takes only that one out.
* **Review my change** finds security holes, mistakes of AI assistants and everyday mistakes before you push.
* **Can this go out?** One answer from git, your checks, the review and open errors.
* **Errors of production** on the same lines, when `LOGLENS_URL` names your LogLens server.

Everything is in the command palette under **LogLens**.

## Setup

The extension needs the LogLens command and offers to install it. By hand:

```
pip install loglensai
```

It looks in the project's virtual environment, then in the PATH. Another place: setting `loglens.path`.

## Good to know

* Values are followed back in Python. For JavaScript, Java, Go, Ruby, Rust, C# and PHP you get the right line of the stack trace.
* The extension sends no usage data.
* It does not run in folders that you do not trust.

[Documentation](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/EDITOR.md) ·
[Report a problem](https://github.com/LoglensAI/LogLens-AI/issues)
