[LogLens AI](../README.md) / [Documentation](README.md)

# VS Code and other editors

![An error in VS Code: the line that caused it and the line where it broke](../images/editor.png)

## VS Code

Install **LogLens AI** from the marketplace, or a file: `code --install-extension loglens.vsix`. It needs the command:
`pip install loglensai` (1.0 or newer). The extension offers to install it.

* Errors of your programs appear on **the line that caused them**, and on the line where they broke. The text shows how the
  wrong value got there.
* The list on the left has every mistake once, with how often it happened. "Fixed" takes it away until it comes back.
* **Review My Change** checks what you are about to push ([REVIEW.md](REVIEW.md)).
* Commands: find the cause of the error in this file, which change broke it, take that change out, start the dev server with
  explanations, can this go out.

Errors come from `loglens debug`, `loglens dev` and `loglens.init()`. With `LOGLENS_URL` and `LOGLENS_TOKEN` set where VS Code
starts, the errors of production appear on the same lines.

## Other editors

`loglens lsp` is a language server (standard input and output). Neovim:

```lua
vim.lsp.start({ name = "loglens", cmd = { "loglens", "lsp" }, root_dir = vim.fs.root(0, ".git") })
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
