[LogLens AI](../README.md) / [Documentation](README.md)

# VS Code and other editors

![An error in VS Code: the line that caused it and the line where it broke](../images/editor.png)

## VS Code

Install **LogLens AI** from the marketplace, or a file: `code --install-extension loglens.vsix`. It needs the command:
`pip install loglensai` (1.0 or newer). The extension offers to install it.

### Try it without setting anything up

Click **Try the demo** in the side bar. A small shop runs, somebody saves a mistake, and ten steps show how each tool helps to find it.
The answers were recorded from LogLens itself. Nothing runs on your computer, and nothing of the demo stays behind.

### One window for all tools

![The LogLens window: what is wrong right now, and every tool in the menu](../images/window.png)

Click the LogLens sign in the activity bar. The side bar shows every tool as a tile, and a click opens it in the LogLens window. The ring
has six parts: your program, log files, containers, web addresses, errors, and your change. A part is lit when that is well, and red when
it needs you. The same window opens from the status bar and with **LogLens: Open LogLens**.

### A debugger that goes backwards

![The recorded run in VS Code: the time line, the cause and every value of a variable](../images/replay.png)

Open a Python file and choose **Record and Replay This File**, or click **Record and replay** above a test. The program runs once.
Then you stand at the error, with the way of the wrong value.

* **⚑** goes to the line that caused it. **Step back** goes one line back. **Reverse** runs back to the breakpoint before.
* The **time line** shows the whole run. Drag through it.
* Right-click a variable: **Show Every Value It Had**. Click a value to go to the moment when it was set.
* Breakpoints may have conditions such as `item.name == 'cup'`, a number of times, or a message. "Break when value changes" works in
  both directions.
* A server does not end by itself: press **Pause**, and walk through what it did.
* **Save the run** and open it later, or on another computer with the same files.

For `launch.json`: type `loglens` with `program` or `command`. What is recorded and what is not: [DEBUGGING.md](DEBUGGING.md).

### Live

**Watch My Application** starts your program, or watches what runs already: log files, containers and web addresses on one time line.
Dotted lines are the moments when you saved a file. An error that begins right after one comes as a message with the line.
More: [LIVE.md](LIVE.md).

### Load check

**How Much Load Does It Take?** plays users and shows where it gets slow. Errors that begin in your application during the check are
listed next to the result.

### Errors, review, undo

* Errors of your programs appear on **the line that caused them**, and on the line where they broke. The text shows how the
  wrong value got there.
* The list on the left has every mistake once, with how often it happened. "Fixed" takes it away until it comes back.
* **Review**, **Test check**, **Ship check** and **What broke it** run in the window and show their result there.
* Commands: find the cause of the error in this file, which change broke it, take that change out, go back to a state that worked,
  start the dev server with explanations, can this go out.

Errors come from `loglens debug`, `loglens dev`, `loglens live` and `loglens.init()`. With `LOGLENS_URL` and `LOGLENS_TOKEN` set where
VS Code starts, the errors of production appear on the same lines.

### Free and Premium

Every tool is free, also at work. The extension keeps to these limits:

| | Free extension | In the terminal |
|---|---|---|
| Load check | 100 users, 60 seconds | no limit |
| Live | 5 minutes of history, 5 web addresses | no limit of addresses |
| Replay debugger | runs of 100,000 steps, the last 5 are kept | `LOGLENS_RECORD_STEPS`, as many files as you like |

Each page says what the paid version adds, and whether that is in testing or only planned. Nothing of it is for sale yet.

## Other editors

`loglens lsp` is a language server (standard input and output). Neovim:

```lua
vim.lsp.start({ name = "loglens", cmd = { "loglens", "lsp" }, root_dir = vim.fs.root(0, ".git") })
```

The same debugger in Neovim with nvim-dap:

```lua
local dap = require("dap")
dap.adapters.loglens = { type = "executable", command = "loglens", args = { "replay", "--dap" } }
dap.configurations.python = { { type = "loglens", request = "launch", name = "Replay this file", program = "${file}" } }
```

## For maintainers: the demo

The shop is in `editors/vscode/demo/shop`. `python editors/vscode/demo/record.py` runs LogLens on it and writes `media/demo.json`. Record
it again when the answers of a tool change. It needs Docker, git and pytest; the first lines of the file say what else.

## For maintainers: publishing the extension

```bash
cd editors/vscode && npm ci && npm test
npx vsce package --no-dependencies          # makes loglens-<version>.vsix
npx vsce login LoglensAI                    # once; needs the publisher and a token of Azure DevOps
npx vsce publish --no-dependencies
npx ovsx publish *.vsix -p <token>          # Open VSX, for Cursor, Windsurf and VSCodium
```

The publisher `LoglensAI` has to exist first: https://marketplace.visualstudio.com/manage. The token needs the right
*Marketplace: Manage* for *All accessible organizations*. The version is in `editors/vscode/package.json`. Publish the Python
package first: the extension needs its new commands.
