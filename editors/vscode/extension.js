// LogLens for VS Code. All the thinking is in the `loglens` command; this shows its answers.
"use strict";
const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");
const { Tools } = require("./src/tools");

let client = null;
let command = "";
let errors = null;
let bar = null;

function folder() {
  const open = vscode.window.activeTextEditor;
  const own = open && vscode.workspace.getWorkspaceFolder(open.document.uri);
  const first = (vscode.workspace.workspaceFolders || [])[0];
  const found = own || first;
  return found ? found.uri.fsPath : undefined;
}

/** The places where the command may be, the most specific first. */
function candidates(root, env, platform, configured) {
  const exe = platform === "win32" ? "loglens.exe" : "loglens";
  const bin = platform === "win32" ? "Scripts" : "bin";
  const sep = platform === "win32" ? ";" : ":";
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  const out = configured ? [configured] : [];
  for (const venv of [".venv", "venv", "env"]) if (root) out.push(join(root, venv, bin, exe));
  for (const dir of (env.PATH || env.Path || "").split(sep)) if (dir) out.push(join(dir, exe));
  const home = env.HOME || env.USERPROFILE;
  if (home) out.push(join(home, ".local", "bin", exe)); // pipx, when the editor has a shorter PATH
  return out;
}

function findCommand() {
  const configured = vscode.workspace.getConfiguration("loglens").get("path") || "";
  return candidates(folder(), process.env, process.platform, configured).find((p) => {
    try { return fs.statSync(p).isFile(); } catch { return false; }
  }) || "";
}

function ask(args) {
  return new Promise((resolve, reject) => {
    execFile(command, args, { cwd: folder(), maxBuffer: 50 * 1024 * 1024, timeout: 120000 }, (error, stdout, stderr) => {
      // Exit code 1 is an answer ("there are findings"); a missing answer is an error.
      const start = stdout.search(/[[{]/);
      if (start < 0) return reject(new Error(stderr.trim() || (error && error.message) || "no answer"));
      try { resolve(JSON.parse(stdout.slice(start))); } catch (e) { reject(e); }
    });
  });
}

/** One argument for the shell of the terminal. */
function quote(text, platform) {
  if (/^[\w@%+=:,./-]+$/.test(text)) return text;
  return platform === "win32" ? `"${text.replace(/"/g, '""')}"` : `'${text.replace(/'/g, "'\\''")}'`;
}

function run(args, rest = "") {
  if (!command) return install();
  const terminal = vscode.window.terminals.find((t) => t.name === "LogLens" && t.exitStatus === undefined) ||
    vscode.window.createTerminal({ name: "LogLens", cwd: folder() });
  terminal.show(true);
  const call = process.platform === "win32" && !/^[\w:\\./-]+$/.test(command) ? "& " : "";
  terminal.sendText([call + quote(command, process.platform), ...args.map((a) => quote(a, process.platform)), rest].filter(Boolean).join(" "));
}

async function askCommand(setting, prompt, guess) {
  const settings = vscode.workspace.getConfiguration("loglens");
  const known = settings.get(setting);
  const given = await vscode.window.showInputBox({ prompt, value: known || guess, ignoreFocusOut: true });
  if (given && given !== known) await settings.update(setting, given, vscode.ConfigurationTarget.Workspace);
  return given;
}

function guessTests() {
  const root = folder() || "";
  const has = (name) => fs.existsSync(path.join(root, name));
  if (has("package.json") && !has("pyproject.toml")) return "npm test";
  if (has("go.mod")) return "go test ./...";
  if (has("Cargo.toml")) return "cargo test";
  return "python -m pytest -q";
}

function debugFileCommand(file, language) {
  const name = path.basename(file);
  if (language === "python") return /^(?:test_.*|.*_test\.py)$/.test(name) ? ["python", "-m", "pytest", "-q", file] : ["python", file];
  return ["node", file];
}

class Errors {
  constructor() {
    this.items = [];
    this.changed = new vscode.EventEmitter();
    this.onDidChangeTreeData = this.changed.event;
  }
  async load() {
    if (command) {
      try { this.items = await ask(["errors", "--json"]); } catch { this.items = []; }
    }
    this.changed.fire();
    const n = this.items.length;
    bar.text = n ? `$(bug) ${n}` : "$(pass) LogLens";
    bar.tooltip = n ? `LogLens: ${n} errors that are not fixed` : "LogLens: no known errors";
    bar.show();
  }
  getChildren(item) {
    if (!item) return this.items;
    return (item.steps || []).map((s) => ({ step: s, root: item.root }));
  }
  getTreeItem(item) {
    const node = item.step || {};
    const place = item.step ? node.place : item.cause || item.broke;
    const where = place ? `${path.basename(place.file)}:${place.line}` : "";
    const steps = !item.step && (item.steps || []).length > 0;
    const out = new vscode.TreeItem(item.step ? node.what : item.error,
      steps ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    out.description = item.step ? where : `${where}  ${item.count > 1 ? item.count + "×" : ""}${item.came_back ? "  came back" : ""}`;
    out.tooltip = item.step ? undefined : [item.why, new Date(item.last * 1000).toLocaleString()].filter(Boolean).join("\n");
    out.iconPath = new vscode.ThemeIcon(item.step ? "arrow-small-right" : "error");
    out.contextValue = item.step ? "step" : "error";
    if (place) out.command = { command: "loglens.openError", title: "Go to the line", arguments: [place] };
    return out;
  }
}

/** The file of an error may have run somewhere else: /srv/app/shop/cart.py is shop/cart.py here. */
function locate(file, root, exists) {
  if (exists(file)) return file;
  const parts = file.replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.includes("..") || !root) return "";
  for (let i = 0; i < parts.length; i++) {
    const here = path.join(root, ...parts.slice(i));
    if (exists(here)) return here;
  }
  return "";
}

async function openError(place) {
  const file = locate(place.file, folder(), fs.existsSync);
  if (!file) return vscode.window.showInformationMessage(`${place.file} is not in this folder.`);
  const document = await vscode.workspace.openTextDocument(file);
  const line = Math.max(0, Math.min(document.lineCount - 1, place.line - 1));
  await vscode.window.showTextDocument(document, { selection: document.lineAt(line).range });
}

async function review() {
  if (!command) return install();
  let result;
  try {
    result = await vscode.window.withProgress({ location: vscode.ProgressLocation.Window, title: "LogLens reviews your change" }, () => ask(["review", "--json"]));
  } catch (e) { return vscode.window.showErrorMessage(`LogLens: ${e.message}`); }
  const findings = result.findings.map((f) => ({
    label: `${{ high: "$(error)", medium: "$(warning)", low: "$(info)" }[f.severity]} ${f.message}`,
    description: `${f.file}:${f.line}`, detail: f.fix, place: { file: path.join(folder(), f.file), line: f.line },
  }));
  const first = result.files.filter((f) => !f.skim && f.risk > 0).slice(0, 7).map((f) => ({
    label: `$(file) ${f.path}`, description: f.why.join("; "), place: { file: path.join(folder(), f.path), line: 1 },
  }));
  const kind = vscode.QuickPickItemKind.Separator;
  const chosen = await vscode.window.showQuickPick(
    [{ label: "Findings", kind }, ...(findings.length ? findings : [{ label: "$(pass) Nothing found" }]), { label: "Read first", kind }, ...first],
    { title: `${result.files.length} files changed, ${findings.length} findings`, matchOnDescription: true });
  if (chosen && chosen.place) await openError(chosen.place);
}

async function install() {
  const terminal = vscode.window.createTerminal({ name: "LogLens setup" });
  terminal.show();
  terminal.sendText("pipx install loglensai || python -m pip install --user --upgrade loglensai", false);
  const done = await vscode.window.showInformationMessage("Press Enter in the terminal to install the LogLens command. Click when it is done.", "Done");
  if (done) await start();
}

async function start() {
  if (client) { const old = client; client = null; await old.stop().catch(() => {}); }
  command = findCommand();
  await vscode.commands.executeCommand("setContext", "loglens.ready", Boolean(command));
  if (command && folder()) {
    const { LanguageClient, TransportKind } = require("vscode-languageclient/node");
    const how = { command, args: ["lsp"], transport: TransportKind.stdio, options: { cwd: folder() } };
    client = new LanguageClient("loglens", "LogLens", how, {
      documentSelector: [{ scheme: "file" }],
      middleware: { executeCommand: async (name, args, next) => { const r = await next(name, args); await errors.load(); return r; } },
    });
    client.start().catch((e) => vscode.window.showWarningMessage(`LogLens did not start: ${e.message}. Version 1.0 or newer is needed.`));
  }
  await errors.load();
}

function activate(context) {
  errors = new Errors();
  bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 1);
  bar.command = "loglens.errors.focus";
  const add = (name, action) => context.subscriptions.push(vscode.commands.registerCommand(name, action));
  context.subscriptions.push(bar, vscode.window.registerTreeDataProvider("loglens.errors", errors));
  add("loglens.debugFile", async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    await editor.document.save();
    run(["debug", ...debugFileCommand(editor.document.fileName, editor.document.languageId)]);
  });
  add("loglens.debug", async () => {
    const given = await vscode.window.showInputBox({ prompt: "Command that fails", value: guessTests(), ignoreFocusOut: true });
    if (given) run(["debug"], given);
  });
  add("loglens.dev", async () => {
    const given = await askCommand("devCommand", "How does your dev server start?", "npm run dev");
    if (given) run(["dev"], given);
  });
  add("loglens.blame", async () => {
    const given = await askCommand("testCommand", "Which command fails?", guessTests());
    if (given) run(["blame"], given);
  });
  add("loglens.undo", () => run(["undo"]));
  add("loglens.prove", async () => {
    const given = await askCommand("testCommand", "How do your tests run?", guessTests());
    if (given) run(["prove"], given);
  });
  add("loglens.review", review);
  add("loglens.shipCheck", () => run(["ship", "check"]));
  add("loglens.rewind", () => run(["rewind"]));
  add("loglens.logcheck", () => run(["logcheck", "."]));
  add("loglens.explainLog", async (uri) => {
    const [file] = uri && uri.fsPath ? [uri] : await vscode.window.showOpenDialog({ title: "Which log?", defaultUri: folder() ? vscode.Uri.file(folder()) : undefined }) || [];
    if (file) run(["analyze", file.fsPath]);
  });
  const api = { command: () => command, folder, install, open: openError };
  const live = require("./src/live").register(context, api);
  require("./src/replay").register(context, api);
  require("./src/load").register(context, api, live);
  require("./src/plans").register(context);
  let soon = null;
  live.listeners.add((e) => { if (e.type === "error" && !soon) soon = setTimeout(() => { soon = null; errors.load(); }, 3000); });
  context.subscriptions.push(vscode.window.registerTreeDataProvider("loglens.tools", new Tools()));
  add("loglens.refresh", () => errors.load());
  add("loglens.openError", openError);
  add("loglens.install", install);
  // The language server has a command loglens.markFixed for the code; this one is for the list.
  add("loglens.fixedInList", async (item) => {
    if (client && item) await client.sendRequest("workspace/executeCommand", { command: "loglens.markFixed", arguments: [item.app, item.fingerprint] });
    await errors.load();
  });
  const timer = setInterval(() => { if (vscode.window.state.focused) errors.load(); }, 15000);
  context.subscriptions.push({ dispose: () => clearInterval(timer) });
  context.subscriptions.push(vscode.workspace.onDidChangeConfiguration((e) => { if (e.affectsConfiguration("loglens.path")) start(); }));
  return start();
}

function deactivate() { return client ? client.stop() : undefined; }

module.exports = { activate, deactivate, candidates, quote, locate, debugFileCommand };
