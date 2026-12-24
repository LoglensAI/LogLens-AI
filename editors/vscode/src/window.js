// The LogLens window and the launcher in the side bar. Both show the same state; what a person does
// in them comes back here, and only what is named here can be done.
"use strict";
const vscode = require("vscode");
const path = require("path");
const { execFile, spawn } = require("child_process");
const { html, options } = require("./page");
const plans = require("./plans");
const { argumentsFor } = require("./load");
const { reader } = require("./live");
const { places } = require("./replay");
const { Demo } = require("./demo");

const SCRIPTS = ["app.js", ...["overview", "live", "containers", "load", "errors", "demo", "replay", "blame", "review"].map((p) => `pages/${p}.js`)];
const BODY = `<div class="shell"><nav class="menu" id="menu" aria-label="Tools"></nav><main class="page" id="page"></main></div>`;
/** Commands that a page may start by name. */
const ALLOWED = new Set(["loglens.install", "loglens.replayFile", "loglens.replay.open", "loglens.explainLog", "loglens.dev", "loglens.rewind", "loglens.refresh", "loglens.undo", "loglens.live.start", "loglens.live.stop", "loglens.demo", "loglens.demo.stop"]);
const TOOLS = {
  review: () => ["review", "--json"],
  ship: () => ["ship", "check", "--json"],
  blame: (c) => ["blame", "--yes", "--json", c],
  tests: (c) => ["prove", "--yes", "--json", c],
};

class Window {
  constructor(context, api) {
    Object.assign(this, { context, api, panel: null, side: null, running: {}, results: {}, load: null, wanted: "overview" });
    this.demo = new Demo(context, (message) => this.both(message), api);
    context.subscriptions.push(
      vscode.commands.registerCommand("loglens.demo", () => this.startDemo()), vscode.commands.registerCommand("loglens.demo.stop", () => this.stopDemo()),
      vscode.window.onDidChangeActiveTextEditor(() => this.context_()), vscode.workspace.onDidSaveTextDocument(() => this.context_()),
      vscode.window.registerWebviewViewProvider("loglens.home", { resolveWebviewView: (view) => this.sidebar(view) }, { webviewOptions: { retainContextWhenHidden: true } }),
      { dispose: () => { this.stopLoad(); for (const c of Object.values(this.running)) c.kill(); } });
  }
  open(page = "overview", column) {
    this.wanted = page;
    if (this.panel) { this.panel.reveal(undefined, false); return void this.panel.webview.postMessage({ page }); }
    const editor = vscode.window.activeTextEditor;
    this.panel = vscode.window.createWebviewPanel("loglens.window", "LogLens", { viewColumn: column || (editor && page === "live" ? vscode.ViewColumn.Beside : vscode.ViewColumn.Active) }, { ...options(this.context), retainContextWhenHidden: true });
    this.panel.iconPath = vscode.Uri.joinPath(this.context.extensionUri, "icon.png");
    this.panel.webview.onDidReceiveMessage((m) => this.heard(m, this.panel));
    this.panel.webview.html = html(this.panel.webview, this.context, "app", SCRIPTS, BODY);
    this.panel.onDidDispose(() => { this.panel = null; this.stopLoad(); });
  }
  sidebar(view) {
    this.side = view; view.webview.options = options(this.context);
    view.webview.onDidReceiveMessage((m) => this.heard(m, view));
    view.webview.html = html(view.webview, this.context, "side", ["pages.js", "pages/overview.js", "side.js"], `<main id="side"></main>`);
    view.onDidDispose(() => { this.side = null; });
  }
  post(message) { if (this.panel) this.panel.webview.postMessage(message); }
  both(message) { this.post(message); if (this.side) this.side.webview.postMessage(message); }

  /** What the pages have to know about the project and the open file. */
  about() {
    const editor = vscode.window.activeTextEditor && vscode.window.activeTextEditor.document.uri.scheme === "file" ? vscode.window.activeTextEditor : vscode.window.visibleTextEditors.find((e) => e.document.uri.scheme === "file") || this.last, settings = vscode.workspace.getConfiguration("loglens"), doc = editor && editor.document;
    if (editor) this.last = editor;
    const python = Boolean(doc && doc.languageId === "python");
    return { ready: Boolean(this.api.command()), folder: this.api.folder() || "", project: path.basename(this.api.folder() || ""), file: doc ? doc.fileName : "", python, tests: python ? places(doc.getText(), doc.fileName) : [],
      testCommand: settings.get("testCommand") || this.api.guessTests(), addresses: settings.get("live.addresses") || [] };
  }
  context_() { if (!this.demo.on) this.both({ context: this.about() }); }
  startDemo() {
    this.context.globalState.update("demoSeen", true);
    this.demo.start(); this.wanted = "live";
    for (const target of [this.panel, this.side]) if (target) this.all(target);
    this.open("live", vscode.ViewColumn.Active);
  }
  stopDemo() {
    this.demo.stop(); this.wanted = "overview";
    for (const target of [this.panel, this.side]) if (target) this.all(target);
  }
  all(target) {
    if (this.demo.on) {
      target.webview.postMessage({ reset: true, plans: { SCOPE: plans.SCOPE, LIMITS: plans.LIMITS, PLANS: plans.PLANS, WHY: plans.WHY }, ...this.demo.all() });
      for (const [tool, r] of Object.entries(this.demo.results)) target.webview.postMessage({ result: { tool, ...r } });
      if (target === this.panel) target.webview.postMessage({ page: this.wanted });
      return;
    }
    target.webview.postMessage({ reset: true, demo: null, seen: this.context.globalState.get("demoSeen", false), plans: { SCOPE: plans.SCOPE, LIMITS: plans.LIMITS, PLANS: plans.PLANS, WHY: plans.WHY }, context: this.about(), errors: this.api.errors(), runs: this.api.runs.list(), ...this.api.live.snapshot() });
    for (const [tool, r] of Object.entries(this.results)) target.webview.postMessage({ result: { tool, ...r } });
    if (target === this.panel) target.webview.postMessage({ page: this.wanted });
  }
  live(e) {
    if (this.demo.on && e.type === "started") this.stopDemo(); // somebody started the real thing
    if (this.demo.on) return undefined; // the project goes on; it is shown again after the demo
    if (["started", "ended", "hello"].includes(e.type)) return this.both(this.api.live.snapshot());
    if (e.type === "problem" || e.type === "error") {
      const { problems } = this.api.live.state;
      this.post({ problems }); if (this.load) this.post({ load: problems[problems.length - 1] });
      return this.calm();
    }
    this.post({ event: e });
    if (e.type !== "lines" && e.type !== "tick") this.calm();
    return undefined;
  }
  /** The side bar gets the whole state, but not more often than once in two seconds. */
  calm() { if (!this.timer && !this.demo.on) this.timer = setTimeout(() => { this.timer = null; if (this.side && !this.demo.on) this.side.webview.postMessage(this.api.live.snapshot(false)); }, 2000); }
  errors() { if (!this.demo.on) this.both({ errors: this.api.errors() }); }

  async heard(m, from) {
    const { live, runs } = this.api;
    if (m.do === "ready") return this.all(from);
    if (m.do === "seen") { this.wanted = m.page; return undefined; }
    if (m.do === "page") return this.open(String(m.page));
    if (m.do === "command" && ["loglens.demo", "loglens.demo.stop", "loglens.install"].includes(m.command)) { if (m.command === "loglens.install" && this.demo.on) this.stopDemo(); return vscode.commands.executeCommand(m.command); }
    if (m.do === "own" && ALLOWED.has(m.command)) { this.stopDemo(); return vscode.commands.executeCommand(m.command); }
    if (m.do === "demodebug") { this.stopDemo(); return this.demo.debug(); }
    if (m.do === "link" && plans.LINKS[m.to]) return vscode.env.openExternal(vscode.Uri.parse(plans.LINKS[m.to]));
    if (this.demo.on) return this.demo.heard(m);
    if (m.do === "command" && ALLOWED.has(m.command)) return vscode.commands.executeCommand(m.command);
    if (m.do === "open") return this.api.open({ file: String(m.file), line: Number(m.line) || 1 });
    if (m.do === "fixed") return vscode.commands.executeCommand("loglens.fixedInList", { app: String(m.app), fingerprint: String(m.fingerprint) });
    if (m.do === "address") return vscode.commands.executeCommand("loglens.live.address");
    if (m.do === "detail") return live.detail(Number(m.index));
    if (m.do === "container") return vscode.commands.executeCommand(`loglens.container.${["logs", "start", "stop", "restart"].includes(m.what) ? m.what : "logs"}`, { name: String(m.name) });
    if (m.do === "replay") return vscode.commands.executeCommand("loglens.replayAt", String(m.file), String(m.test));
    if (m.do === "run") return runs.open(String(m.id));
    if (m.do === "tool" && TOOLS[m.tool]) return this.tool(m.tool, String(m.command || ""));
    if (m.do === "cancel" && this.running[m.tool]) return this.running[m.tool].kill();
    if (m.do === "load") return this.startLoad(m);
    if (m.do === "loadstop") { this.stopLoad(); return this.post({ load: { stopped: true } }); }
    if (m.do === "loadterminal") { const args = argumentsFor(m, Infinity).filter((a) => a !== "--json"); return this.api.run(args); }
    return undefined;
  }

  tell(tool, result) { this.results[tool] = result; if (!this.demo.on) this.both({ result: { tool, ...result } }); }
  async tool(tool, typed) {
    if (!this.api.command()) return this.api.install();
    if (this.running[tool]) return undefined;
    if (tool === "blame" || tool === "tests") {
      if (!typed.trim()) return this.tell(tool, { state: "failed", text: "Name the command first, such as: python -m pytest -q" });
      const settings = vscode.workspace.getConfiguration("loglens");
      if (settings.get("testCommand") !== typed) await settings.update("testCommand", typed, vscode.ConfigurationTarget.Workspace);
    }
    await vscode.workspace.saveAll(false);
    this.tell(tool, { state: "running" });
    return new Promise((done) => {
      const child = this.running[tool] = execFile(this.api.command(), TOOLS[tool](typed), { cwd: this.api.folder(), maxBuffer: 50 << 20, timeout: 30 * 60000, env: { ...process.env, NO_COLOR: "1" } }, (error, stdout, stderr) => {
        delete this.running[tool];
        // Exit code 1 is an answer ("there are findings"); a missing answer is an error.
        let data = null; const start = stdout.lastIndexOf("\n{") + 1;
        try { data = JSON.parse(stdout.slice(stdout[start] === "{" ? start : stdout.indexOf("{"))); } catch { /* no answer */ }
        this.tell(tool, data ? { state: "done", data, time: Date.now() / 1000 } : child.killed ? { state: "" } : { state: "failed", text: stderr.replace(/\[LogLens\] /g, "").trim().split("\n").slice(-4).join(" ") || (error && error.message) || "There was no answer." });
        done();
      });
    });
  }

  stopLoad() { if (this.load) { const c = this.load; this.load = null; c.kill(); } }
  startLoad(m) {
    if (!this.api.command()) return this.api.install();
    this.stopLoad();
    let args, said = "";
    try { args = argumentsFor(m); } catch (e) { return this.post({ load: { trouble: e.message } }); }
    const child = this.load = spawn(this.api.command(), args, { cwd: this.api.folder(), env: { ...process.env, NO_COLOR: "1" } });
    this.post({ load: { start: true, limit: Boolean(m.limit) } });
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", reader((e) => { if (child === this.load) this.post({ load: e }); }));
    child.stderr.on("data", (t) => { said = (said + t).slice(-2000); });
    const over = (text) => { if (child !== this.load) return; this.load = null; this.post({ load: text ? { trouble: text } : { done: true } }); };
    child.on("error", (e) => over(e.message));
    child.on("close", (code) => over(code === 2 ? said.replace("[LogLens] ", "").trim() || "It did not start." : ""));
    return undefined;
  }
}

function register(context, api) {
  const w = new Window(context, api);
  const add = (name, page) => context.subscriptions.push(vscode.commands.registerCommand(name, () => w.open(page)));
  for (const [name, page] of [["loglens.open", "overview"], ["loglens.live.show", "live"], ["loglens.review", "review"], ["loglens.shipCheck", "ship"], ["loglens.blame", "blame"], ["loglens.prove", "tests"], ["loglens.plans", "premium"], ["loglens.showErrors", "errors"], ["loglens.showContainers", "containers"], ["loglens.showReplay", "replay"]]) add(name, page);
  context.subscriptions.push(vscode.commands.registerCommand("loglens.load", (address) => { w.open("load"); if (typeof address === "string") w.post({ load: { address } }); }));
  return w;
}

module.exports = { register, Window, SCRIPTS, ALLOWED, TOOLS };
