[LogLens AI](../README.md) / [Documentation](README.md)

# VS Code and other editors

![An error in VS Code: the line that caused it and the line where it broke](../images/editor.png)

## VS Code

Install **LogLens AI** from the marketplace, or a file: `code --install-extension loglens.vsix`. It needs the command:
`pip install loglensai` (1.0 or newer). The extension offers to install it.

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
* **Review My Change** checks what you are about to push ([REVIEW.md](REVIEW.md)).
* Commands: find the cause of the error in this file, which change broke it, take that change out, go back to a state that worked,
  start the dev server with explanations, can this go out.

Errors come from `loglens debug`, `loglens dev`, `loglens live` and `loglens.init()`. With `LOGLENS_URL` and `LOGLENS_TOKEN` set where
VS Code starts, the errors of production appear on the same lines.

Everything in the extension is free. What is planned for the paid plans is listed under **Free Now, and Planned**, and called planned.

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
