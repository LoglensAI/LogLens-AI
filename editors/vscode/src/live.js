// The running application: what `loglens live --json` tells, kept for the views and the page.
"use strict";
const vscode = require("vscode");
const path = require("path");
const { spawn, execFile } = require("child_process");
const { Panel } = require("./page");

const KEEP = 300; // seconds

/** Everything that is known about the running application. No editor in here, so it can be tested. */
class State {
  constructor() { this.clear(); }
  clear() {
    this.apps = {}; this.checks = {}; this.containers = []; this.docker = { available: null, why: "" };
    this.changes = []; this.problems = []; this.programs = {}; this.lines = []; this.usage = {}; this.since = 0;
  }
  /** The same error again is counted. What the log and the program say about one error is one problem. */
  problem(p) {
    const error = (x) => (/\b\w+(?:Error|Exception|Warning|Fault)\b.*/.exec(x.text) || [x.text])[0];
    const same = this.problems.findLast((x) => x.app === p.app && error(x) === error(p) && p.time - x.time < 300);
    if (!same) return void this.problems.push(p);
    const twice = same.exact !== p.exact && p.time - same.time < 4; // both spoke of the same moment
    this.problems.splice(this.problems.indexOf(same), 1);
    const best = same.exact || !p.exact ? same : p;
    this.problems.push({ ...best, time: p.time, first: same.first || same.time, after: same.after, detail: same.detail || p.detail, count: twice ? Math.max(same.count, p.count) : same.count + p.count });
  }
  take(e) {
    const last = (list, n) => { if (list.length > n) list.splice(0, list.length - n); };
    if (e.type === "hello") { this.clear(); this.since = e.time; }
    else if (e.type === "tick") {
      for (const a of e.apps) {
        const app = this.apps[a.name] || (this.apps[a.name] = { kind: a.kind, history: [], problems: 0 });
        app.kind = a.kind; app.problems = a.problems;
        app.history.push([e.time, a.lines, a.errors, a.warnings, a.unread]);
        last(app.history, KEEP);
      }
    } else if (e.type === "lines") { for (const text of e.lines) this.lines.push([e.app, text]); last(this.lines, 1000); }
    else if (e.type === "change") { this.changes.push(e); last(this.changes, 200); }
    else if (e.type === "problem") { this.problem({ ...e, count: 1 }); last(this.problems, 200); }
    else if (e.type === "error") {
      const d = e.found, place = d.cause || d.broke;
      this.problem({ type: "problem", time: e.time, app: e.app, source: "program", level: "ERROR", text: d.error, detail: "", exact: true, count: e.count || 1,
        why: [d.why].filter(Boolean), places: place ? [place] : [], after: e.after });
      last(this.problems, 200);
    } else if (e.type === "program") this.programs[e.name] = e;
    else if (e.type === "check") {
      const c = this.checks[e.address] || (this.checks[e.address] = { history: [] });
      Object.assign(c, e); c.history.push([e.time, e.state === "down" ? null : e.ms]); last(c.history, KEEP);
    } else if (e.type === "containers") {
      this.docker = { available: e.available, why: e.why }; this.containers = e.containers;
      const names = new Set(e.containers.map((c) => c.id));
      for (const id of Object.keys(this.usage)) if (!names.has(id)) delete this.usage[id];
      for (const c of e.containers) if (c.memory !== undefined) {
        const u = this.usage[c.id] || (this.usage[c.id] = []);
        u.push([e.time, c.cpu === undefined ? null : c.cpu, c.memory]); last(u, KEEP / 3);
      }
    }
  }
}

/** Newline-separated JSON, however the pieces arrive. */
function reader(give) {
  let rest = "";
  return (data) => {
    const lines = (rest + data).split("\n");
    rest = lines.pop();
    for (const line of lines) { let e; try { e = JSON.parse(line); } catch { continue; } if (e && e.type) give(e); }
  };
}

function after(change) {
  if (!change) return "";
  const name = change.what === "saved" ? change.name.split(/[\\/]/).pop() : change.name;
  const said = { saved: `you saved ${name}`, started: `${name} started`, ended: `${name} ended`, restarted: `${name} restarted` }[change.what] || `${name} changed`;
  return `${Math.round(change.seconds)} s after ${said}`;
}

function size(n) {
  for (const unit of ["B", "KB", "MB"]) { if (n < 1024) return `${Math.round(n)} ${unit}`; n /= 1024; }
  return `${n.toFixed(1)} GB`;
}

const BODY = `<header><div class="grow"><h1 id="say" aria-live="polite">Not started</h1><p id="sub"></p></div>
<div class="row"><button id="address" class="quiet">Watch a web address</button><button id="load" class="quiet">Load check</button><button id="toggle">Start</button></div></header>
<main class="live"><section class="found"><h2>Problems</h2><ol id="problems"></ol></section>
<section class="time"><h2 id="span">The last minutes</h2><div id="chart"></div></section>
<section class="said"><div class="row"><h2 class="grow">Log</h2><input id="filter" type="search" placeholder="Filter" aria-label="Filter the log"><label><input id="follow" type="checkbox" checked> Follow</label></div><pre id="log" tabindex="0"></pre></section></main><div id="tip" role="tooltip" hidden></div>`;

class Live {
  constructor(context, api) {
    this.api = api; this.state = new State(); this.child = null; this.said = "";
    this.changed = new vscode.EventEmitter();
    this.listeners = new Set();
    this.panel = new Panel(context, "live", "LogLens Live", BODY, (m) => this.onMessage(m));
    context.subscriptions.push(this.changed, { dispose: () => this.stop() },
      vscode.workspace.onDidSaveTextDocument((d) => { if (d.uri.scheme === "file" && !/[\\/]\.(?:vscode|git|idea)[\\/]/.test(d.uri.fsPath)) this.order({ do: "saved", file: d.uri.fsPath }); }));
  }
  get running() { return Boolean(this.child); }
  order(order) { if (this.child && this.child.stdin.writable) this.child.stdin.write(JSON.stringify(order) + "\n"); }

  start(commandLine) {
    if (!this.api.command()) return this.api.install();
    this.stop();
    const settings = vscode.workspace.getConfiguration("loglens");
    const args = ["live", "--json"];
    for (const u of settings.get("live.addresses") || []) args.push("--url", u);
    for (const l of settings.get("live.logs") || []) args.push("--log", l);
    if (settings.get("live.containers") === false) args.push("--no-docker");
    if (commandLine) args.push("--", commandLine);
    this.state.clear(); this.said = "";
    const child = this.child = spawn(this.api.command(), args, { cwd: this.api.folder(), env: { ...process.env, NO_COLOR: "1" } });
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", reader((e) => { if (child === this.child) this.take(e); }));
    child.stderr.on("data", (t) => { this.said = (this.said + t).slice(-2000); });
    child.stdin.on("error", () => {});
    const over = (text) => {
      if (child !== this.child) return;
      this.child = null;
      if (text) vscode.window.showErrorMessage(/No such command/.test(text) ? "LogLens Live needs a newer LogLens command. Run: LogLens: Install or Update the LogLens Command" : `LogLens Live ended: ${text.trim().slice(0, 300)}`);
      this.tell({ type: "ended" });
    };
    child.on("error", (e) => over(e.message));
    child.on("close", (code) => over(code ? this.said || `code ${code}` : ""));
    this.show();
    this.tell({ type: "started" });
  }
  stop() {
    const child = this.child;
    if (!child) return;
    this.child = null;
    child.stdin.end(JSON.stringify({ do: "stop" }) + "\n"); // it stops the program it started, then itself
    const timer = setTimeout(() => child.kill(), 12000);
    child.on("close", () => clearTimeout(timer));
    this.tell({ type: "ended" });
  }
  take(e) {
    this.state.take(e);
    if (e.type === "problem" || e.type === "error") this.notify(this.state.problems[this.state.problems.length - 1]);
    this.tell(e);
  }
  tell(e) {
    const news = e.type === "problem" || e.type === "error";
    if (["started", "ended"].includes(e.type)) this.changed.fire();
    this.panel.post(["started", "ended", "hello"].includes(e.type) ? this.snapshot() : news ? { problems: this.state.problems } : { event: e });
    for (const f of this.listeners) f(e);
    this.soon();
  }
  /** The lists in the side bar once a second at most, however much happens. */
  soon() {
    if (this.waiting) return;
    this.waiting = setTimeout(() => { this.waiting = null; this.changed.fire(); }, 1000);
    if (this.waiting.unref) this.waiting.unref();
  }
  snapshot() { const { apps, checks, containers, changes, problems, programs, lines, usage, since, docker } = this.state;
    return { state: { apps, checks, containers, changes, problems, programs, lines, usage, since, docker, running: this.running } }; }
  show() { this.panel.show(); }

  /** A message only for what the person can connect with what they just did, unless they want more. */
  async notify(p) {
    const wanted = vscode.workspace.getConfiguration("loglens").get("live.notify") || "after my changes";
    const mine = p.after && p.after.what === "saved" && p.after.seconds < 60;
    if (wanted === "never" || !/ERROR|CRITICAL|FATAL/.test(p.level) || (wanted === "after my changes" && !mine)) return;
    if (Date.now() - (this.notified || 0) < 10000) return; // the page has them all
    this.notified = Date.now();
    const place = p.places[p.places.length - 1];
    const chosen = await vscode.window.showWarningMessage([p.text.slice(0, 200), after(p.after)].filter(Boolean).join(", "), ...(place ? ["Go to the Line"] : []), "Show Live");
    if (chosen === "Go to the Line") this.api.open(place);
    if (chosen === "Show Live") this.show();
  }

  async onMessage(m) {
    if (m.do === "ready") this.panel.post(this.snapshot());
    else if (m.do === "toggle") { if (this.running) this.stop(); else await vscode.commands.executeCommand("loglens.live.start"); }
    else if (m.do === "open") this.api.open({ file: String(m.file), line: Number(m.line) || 1 });
    else if (m.do === "address") await this.addAddress();
    else if (m.do === "load") await vscode.commands.executeCommand("loglens.load", m.address);
    else if (m.do === "forget") await this.setAddresses((l) => l.filter((x) => x !== m.address), { do: "no url", url: m.address });
    else if (m.do === "detail") {
      const p = this.state.problems[m.index];
      if (p) await vscode.window.showTextDocument(await vscode.workspace.openTextDocument({ language: "log", content: [p.text, after(p.after), ...p.why, "", p.detail].join("\n") }), { preview: true });
    }
  }
  async setAddresses(change, order) {
    const settings = vscode.workspace.getConfiguration("loglens");
    await settings.update("live.addresses", change(settings.get("live.addresses") || []), vscode.ConfigurationTarget.Workspace);
    this.order(order);
    if (order.do === "no url") delete this.state.checks[order.url];
    this.panel.post(this.snapshot());
  }
  async addAddress() {
    const url = await vscode.window.showInputBox({ prompt: "Web address that should answer", value: "http://localhost:3000/", ignoreFocusOut: true,
      validateInput: (t) => (/^https?:\/\/\S+$/.test(t) ? undefined : "Write it as http://localhost:3000/") });
    if (url) await this.setAddresses((l) => [...new Set([...l, url])], { do: "url", url });
  }
}

/** The list "Live" in the side bar. */
class LiveTree {
  constructor(live) { this.live = live; this.onDidChangeTreeData = live.changed.event; }
  getChildren() {
    const s = this.live.state;
    if (!this.live.running) return [];
    const rate = (h) => { const last = h.slice(-10); return last.reduce((n, x) => n + x[1], 0) / Math.max(1, last.length); };
    return [
      ...Object.values(s.programs).map((p) => ({ label: p.name, description: p.state === "running" ? "running" : `ended${p.code === null ? "" : ` with ${p.code}`}`, icon: p.state === "running" ? "play" : "debug-stop" })),
      ...Object.entries(s.apps).map(([name, a]) => ({ label: name, description: `${Math.round(rate(a.history) * 10) / 10} lines/s${a.problems ? `, ${a.problems} problem${a.problems === 1 ? "" : "s"}` : ""}`, icon: a.problems ? "warning" : a.kind === "container" ? "package" : "output" })),
      ...Object.values(s.checks).map((c) => ({ label: c.address, description: c.said || `${c.ms} ms`, icon: c.state === "ok" ? "globe" : "error" })),
    ];
  }
  getTreeItem(i) {
    const t = new vscode.TreeItem(i.label, vscode.TreeItemCollapsibleState.None);
    t.description = i.description; t.iconPath = new vscode.ThemeIcon(i.icon); t.command = { command: "loglens.live.show", title: "Show" };
    return t;
  }
}

class ContainerTree {
  constructor(live) { this.live = live; this.onDidChangeTreeData = live.changed.event; }
  getChildren(item) {
    const s = this.live.state;
    if (item) return item.problem ? [{ text: item.problem }, { text: item.advice, icon: "lightbulb" }] : [];
    if (!this.live.running) return [];
    if (!s.docker.available) return s.docker.why ? [{ text: s.docker.why }] : [];
    return s.containers;
  }
  getTreeItem(c) {
    if (c.text !== undefined) { const t = new vscode.TreeItem(c.text, 0); t.tooltip = c.text; t.iconPath = new vscode.ThemeIcon(c.icon || "info"); return t; }
    const t = new vscode.TreeItem(c.name, c.problem ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None);
    const use = c.memory === undefined ? "" : `${c.cpu === undefined ? "" : `${c.cpu}% CPU, `}${size(c.memory)}`;
    t.id = c.id; t.description = [c.state === "running" && !c.problem ? "" : c.health || c.state, use, c.ports.length ? `:${c.ports.join(" :")}` : ""].filter(Boolean).join("  ");
    t.tooltip = [c.image, c.project && `Compose project ${c.project}`, c.problem, c.advice].filter(Boolean).join("\n");
    t.iconPath = c.problem ? new vscode.ThemeIcon("error", new vscode.ThemeColor("list.errorForeground")) : new vscode.ThemeIcon(c.state === "running" ? "vm-running" : "vm-outline");
    t.contextValue = c.state === "running" ? "container.running" : "container.stopped";
    return t;
  }
}

function docker(args) {
  return new Promise((resolve, reject) => execFile("docker", args, { timeout: 60000 }, (e, _o, err) => (e ? reject(new Error((err || e.message).trim())) : resolve())));
}

function register(context, api) {
  const live = new Live(context, api), containers = new ContainerTree(live);
  const add = (name, f) => context.subscriptions.push(vscode.commands.registerCommand(name, f));
  context.subscriptions.push(vscode.window.registerTreeDataProvider("loglens.live", new LiveTree(live)), vscode.window.registerTreeDataProvider("loglens.containers", containers));
  add("loglens.live.start", async () => {
    const settings = vscode.workspace.getConfiguration("loglens"), known = settings.get("devCommand");
    const given = await vscode.window.showInputBox({ title: "LogLens Live", prompt: "How does your application start? Leave it empty if it runs already: its log files and containers are watched.", value: known || "", placeHolder: "npm run dev", ignoreFocusOut: true });
    if (given === undefined) return;
    if (given && given !== known) await settings.update("devCommand", given, vscode.ConfigurationTarget.Workspace);
    live.start(given);
  });
  add("loglens.live.stop", () => live.stop());
  add("loglens.live.show", () => live.show());
  add("loglens.live.address", async () => { await live.addAddress(); if (!live.running) await vscode.commands.executeCommand("loglens.live.start"); });
  for (const what of ["start", "stop", "restart"]) add(`loglens.container.${what}`, async (c) => {
    if (!c || !/^[\w.-]+$/.test(c.name)) return;
    if (what !== "start" && (await vscode.window.showWarningMessage(`${what === "stop" ? "Stop" : "Restart"} the container ${c.name}?`, { modal: true }, "Yes")) !== "Yes") return;
    try { await docker([what, c.name]); } catch (e) { vscode.window.showErrorMessage(`Docker: ${e.message}`); }
  });
  add("loglens.container.logs", (c) => { if (c && /^[\w.-]+$/.test(c.name)) { const t = vscode.window.createTerminal({ name: `Log of ${c.name}` }); t.show(); t.sendText(`docker logs --tail 200 -f ${c.name}`); } });
  live.changed.event(() => vscode.commands.executeCommand("setContext", "loglens.live", live.running));
  return live;
}

module.exports = { register, State, reader, after, size, Live, ContainerTree };
