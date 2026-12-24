# LogLens AI

**Step backwards from an error to its cause, and see what your last change did to the running application.**
It runs on your computer: no account, no cloud, no AI, nothing sent anywhere.

![The LogLens window: what is wrong right now, and every tool in the menu](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/window.png)

**New here? Click *Try the demo*.** A small shop runs, somebody saves a mistake, and you find it with every tool. It takes five minutes
and needs no setup: no Python, no project, no account.

Every tool is one click away: in the side bar as a tile, in the window in the menu. The ring is lit when all is well, and red where
something needs you.

![The recorded run: the time line, the cause and every value of a variable](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/replay.png)

## A debugger that goes backwards

Other debuggers stop where you told them to. This one records a Python run once and puts you at the error.

* **Step back**, run back to a breakpoint, or drag through the **time line** of the whole run.
* **⚑** goes to the line that gave the wrong value.
* **Every value a variable had**, with a click to the moment it was set.
* A **server**: press Pause, and walk through what it did.
* **Save the run** and look at it on another computer.

Open a Python file and choose **LogLens: Record and Replay This File**, or click *Record and replay* above a test.

## Live: what did I just break?

![Live: errors begin right after a file was saved](https://raw.githubusercontent.com/LoglensAI/LogLens-AI/main/images/live.png)

Your program, its log files, containers and web addresses on one time line, with the moments when you saved a file. A new problem says
so: *4 s after you saved cart.py*, with the line.

* **Containers**: memory, restarts, health, and why one ended, in one sentence. Restart, stop and read the log from the list.
* **Load check**: how many users does it take, where is the limit, slower than last time?

## Every day

* **Errors in the code**, on the line that caused them, each mistake once in the list.
* **Which change broke it?** Finds the change after which your tests failed, proves it, and takes only that one out.
* **Review my change** finds security holes, mistakes of AI assistants and everyday mistakes before you push.
* **Can this go out?** One answer from git, your checks, the review and open errors.
* **Errors of production** on the same lines, when `LOGLENS_URL` names your LogLens server.

Everything is in the side bar under **LogLens**, in its window, and in the command palette.

## Setup

The extension needs the LogLens command, version 1.0 or newer, and offers to install it. By hand:

```
pip install loglensai
```

It looks in the project's virtual environment, then in the PATH. Another place: setting `loglens.path`.

## Good to know

* The replay debugger is for Python 3.10 and newer. While it records, your code runs slower. For JavaScript, Java, Go, Ruby, Rust, C#
  and PHP you get the right line of the stack trace, and Live.
* A saved run holds the values of your variables. Names such as `password` and `token` are hidden, others are not.
* Every tool is free, also at work. The free extension checks load with up to 100 users for 60 seconds, shows 5 minutes of Live with 5 web
  addresses, and keeps the last 5 recorded runs. The command in the terminal has no such limits.
* *See Premium* lists what the paid version adds to each tool, and what of it is in testing or only planned. It is not for sale yet.
* No usage data is sent. It does not run in folders that you do not trust.

[Documentation](https://github.com/LoglensAI/LogLens-AI/blob/main/docs/EDITOR.md) ·
[Report a problem](https://github.com/LoglensAI/LogLens-AI/issues)
