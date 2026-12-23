"use strict";
// Loads the extension with a stand-in for the editor. The real editor is tried by hand; see
// docs/EDITOR.md.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Module = require("node:module");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "loglens-"));
const registered = {}, terminals = [], contexts = {}, requests = [];
let tree = null, configured = {};
const vscode = {
  workspace: {
    workspaceFolders: [{ uri: { fsPath: root } }], getWorkspaceFolder: () => undefined,
    getConfiguration: () => ({ get: (k) => configured[k], update: async (k, v) => { configured[k] = v; } }),
    onDidChangeConfiguration: () => ({ dispose() {} }),
  },
  window: {
    state: { focused: false }, terminals, activeTextEditor: undefined,
    createStatusBarItem: () => ({ show() {} }), registerTreeDataProvider: (_id, t) => { tree = t; return {}; },
    createTerminal: (o) => { const t = { name: o.name, sent: [], show() {}, sendText(x) { this.sent.push(x); } }; terminals.push(t); return t; },
    showInputBox: async (o) => o.value, showWarningMessage: () => {}, showInformationMessage: async () => undefined,
  },
  commands: { registerCommand: (n, f) => { assert(!registered[n], n); registered[n] = f; return {}; }, executeCommand: async (n, k, v) => { contexts[k] = v; } },
  EventEmitter: class { constructor() { this.event = () => {}; } fire() {} },
  TreeItem: class { constructor(label, state) { this.label = label; this.collapsibleState = state; } },
  ThemeIcon: class { constructor(id) { this.id = id; } },
  TreeItemCollapsibleState: { None: 0, Collapsed: 1 }, StatusBarAlignment: { Left: 1 }, ConfigurationTarget: { Workspace: 2 },
};
const languageclient = {
  TransportKind: { stdio: 0 },
  LanguageClient: class { constructor(_i, _n, how) { this.how = how; } async start() {} async stop() {} async sendRequest(m, p) { requests.push([m, p]); } },
};
const load = Module._load;
Module._load = (name, ...rest) => (name === "vscode" ? vscode : name === "vscode-languageclient/node" ? languageclient : load(name, ...rest));
const extension = require("../extension.js");
const manifest = require("../package.json");

const ERROR = { app: "shop", fingerprint: "f1", error: "TypeError: x", why: "`x` is None.", count: 3, last: 1, came_back: true,
  broke: { file: "/srv/app/shop.py", line: 22 }, cause: { file: "/srv/app/shop.py", line: 14 }, steps: [{ what: "x is None", place: { file: "/srv/app/shop.py", line: 14 } }] };

test("starts, lists errors and runs commands", { skip: process.platform === "win32" }, async () => {
  const bin = path.join(root, ".venv", "bin");
  fs.mkdirSync(bin, { recursive: true });
  fs.writeFileSync(path.join(bin, "loglens"), `#!/bin/sh\necho '${JSON.stringify([ERROR])}'\n`, { mode: 0o755 });
  const context = { subscriptions: [] };
  await extension.activate(context);
  try {
    assert.equal(contexts["loglens.ready"], true);
    for (const c of manifest.contributes.commands) assert(registered[c.command], `${c.command} has no code`);
    const [item] = tree.getChildren();
    const shown = tree.getTreeItem(item);
    assert.equal(shown.description, "shop.py:14  3×  came back");
    assert.equal(tree.getTreeItem(tree.getChildren(item)[0]).description, "shop.py:14");
    await registered["loglens.fixedInList"](item);
    assert.deepEqual(requests[0][1].arguments, ["shop", "f1"]);
    await registered["loglens.blame"]();
    assert.equal(terminals[0].sent[0], `${path.join(bin, "loglens")} blame python -m pytest -q`);
  } finally {
    context.subscriptions.forEach((s) => s.dispose && s.dispose());
  }
});

test("finds the command", () => {
  const c = extension.candidates("/w", { PATH: "/usr/bin:/x", HOME: "/h" }, "linux", "");
  assert.deepEqual(c, ["/w/.venv/bin/loglens", "/w/venv/bin/loglens", "/w/env/bin/loglens", "/usr/bin/loglens", "/x/loglens", "/h/.local/bin/loglens"]);
  assert.equal(extension.candidates("C:\\w", { Path: "C:\\x" }, "win32", "C:\\own.exe")[1], "C:\\w\\.venv\\Scripts\\loglens.exe");
});

test("quotes names for the terminal", () => {
  assert.equal(extension.quote("a.py", "linux"), "a.py");
  assert.equal(extension.quote("my file's; rm -rf x.py", "linux"), "'my file'\\''s; rm -rf x.py'");
  assert.equal(extension.quote("$(x)", "linux"), "'$(x)'");
});

test("finds files of another computer", () => {
  const has = (...names) => (p) => names.includes(p);
  assert.equal(extension.locate("/srv/app/shop/a.py", "/w", has("/w/shop/a.py")), path.join("/w", "shop", "a.py"));
  assert.equal(extension.locate("C:\\app\\a.py", "/w", has("/w/a.py")), path.join("/w", "a.py"));
  assert.equal(extension.locate("/a/../../etc/passwd", "/w", () => false), "");
});

test("knows how to run a file", () => {
  assert.deepEqual(extension.debugFileCommand("/w/test_a.py", "python").slice(1, 3), ["-m", "pytest"]);
  assert.deepEqual(extension.debugFileCommand("/w/a.py", "python"), ["python", "/w/a.py"]);
});
