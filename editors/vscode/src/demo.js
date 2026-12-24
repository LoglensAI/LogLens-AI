// The demo: a small shop, a typing mistake, and what every tool says about it. The answers were
// recorded from LogLens (demo/record.py) and are played back here, so it needs neither the command
// nor Python nor a folder, and it starts nothing and changes nothing on this computer.
"use strict";
const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { State } = require("./live");

const SCHEME = "loglens-demo";
const STEPS = [
  ["live", "All is well. Watch what happens.", "This shop runs: its page, a log file and its containers. In a few seconds somebody saves prices.py with a typing mistake. Look for the dotted line, and for the red dots right after it."],
  ["errors", "Where does it come from?", "The program stopped in line 12, but nothing is wrong there. LogLens followed the empty value back to line 5: the price of the cup was not found."],
  ["replay", "Walk backwards", "You stand at the error. Press Step back a few times, or drag through the bar, and watch the values. Then press Go to the cause."],
  ["blame", "Which change was it?", "Three things changed that afternoon. Press Find the change: LogLens tries them one by one in a copy, and proves which one it was. Then take it out."],
  ["containers", "Why did the mail stop?", "One container has ended. Docker only says 137. Here you read why, and what helps."],
  ["load", "How many visitors can come?", "Press Start for 20 users. Then tick Find the limit and press Start again."],
  ["review", "Before you push", "Press Review my change. It says what to read first, and finds the password that somebody left in the code."],
  ["tests", "Do the tests look at it?", "Press Check my edits. Two edits, all tests pass. But for one of them no test would notice if it were wrong."],
  ["ship", "May it go out?", "Press Check now. One answer from everything above."],
  ["overview", "That was the demo. Now your own project.", "The ring shows the same six things for your project. Nothing of the demo stays behind."],
];
const WELL = ["live", "The shop is well again", "You took the change out. The first dotted line is the mistake, the second one your repair: after it, no red dots come any more."];
const NAMES = { blame: "blame", review: "review", tests: "tests", ship: "ship" };

class Demo {
  constructor(context, send, api) {
    Object.assign(this, { context, send, api, on: false, state: new State(), results: {}, timers: new Set(), step: 0, errors: [], fixed: false });
    context.subscriptions.push({ dispose: () => this.quiet() }, vscode.workspace.registerTextDocumentContentProvider(SCHEME, { provideTextDocumentContent: (uri) => this.text(path.posix.basename(uri.path)) }));
  }
  get data() {
    if (!this.kept) this.kept = JSON.parse(fs.readFileSync(path.join(this.context.extensionPath || path.join(__dirname, ".."), "media", "demo.json"), "utf8"));
    return this.kept;
  }
  text(name) { const t = this.data.files[name] || ""; return name === "prices.py" && !this.fixed ? t.replace(...this.data.mistake) : t; }
  wait(seconds, then) { const t = setTimeout(() => { this.timers.delete(t); then(); }, seconds * 1000); this.timers.add(t); return t; }
  quiet() { for (const t of this.timers) clearTimeout(t); this.timers.clear(); }

  start() {
    this.quiet();
    Object.assign(this, { on: true, state: new State(), results: {}, step: 0, errors: [], fixed: false });
    this.state.since = Date.now() / 1000;
    this.play(this.data.live, 0);
  }
  stop() { this.quiet(); this.on = false; }

  /** One recorded piece, moved to now. When it is over, its quiet part goes on for as long as the demo is open. */
  play(events, from) {
    const begin = Date.now() / 1000 - from, last = events[events.length - 1].at;
    for (const e of events) if (e.at >= from) this.wait(e.at - from, () => this.tell({ ...e, at: undefined, time: begin + e.at }));
    this.wait(last - from + 1, () => this.again());
  }
  again() {
    const { live, broken } = this.data, well = this.fixed;
    // Before the mistake, or long after it; what begins only once (a change, a new problem) does not come again.
    const part = live.filter((e) => (well ? e.at < broken - 2 : e.at > broken + 6) && !["change", "problem", "containers"].includes(e.type));
    const low = part[0].at, begin = Date.now() / 1000 - low;
    for (const e of part) this.wait(e.at - low, () => this.tell({ ...e, at: undefined, time: begin + e.at }));
    this.wait(part[part.length - 1].at - low + 1, () => this.again());
  }
  tell(e) {
    this.state.take(e);
    if (e.type === "error" && !this.errors.length) { this.errors = this.data.errors.map((x) => ({ ...x, last: Date.now() / 1000 })); this.send({ errors: this.errors }); }
    if (e.type === "problem" || e.type === "error") this.send({ problems: this.state.problems }); else this.send({ event: e });
  }

  snapshot() { const { apps, checks, containers, changes, problems, programs, lines, usage, since, docker } = this.state; return { apps, checks, containers, changes, problems, programs: { ...programs, "web.py": { name: "web.py", state: "running" } }, lines, usage, since, docker, running: true }; }
  /** Everything a page needs to show the demo instead of the project. */
  all() {
    return { context: { ready: true, folder: "", project: "the shop of the demo", file: "order.py", python: true, tests: [], testCommand: "python -m pytest -q", addresses: ["http://localhost:8155/"] }, errors: this.errors, runs: [], state: this.snapshot(),
      demo: { step: this.step, steps: this.fixed ? [WELL, ...STEPS.slice(1)] : STEPS, ready: Boolean(this.api.command()), run: this.data.run, files: Object.fromEntries(Object.keys(this.data.files).map((f) => [f, this.text(f)])) } };
  }

  /** What a person does in the pages while the demo is on. */
  heard(m) {
    if (m.do === "demostep") { this.step = Math.max(0, Math.min(STEPS.length - 1, Number(m.step) || 0)); return this.send({ demo: this.all().demo, page: STEPS[this.step][0] }); }
    if (m.do === "open") return this.open(String(m.file), Number(m.line) || 1);
    if (m.do === "tool" && NAMES[m.tool]) return this.tool(m.tool);
    if (m.do === "cancel" || m.do === "loadstop") { if (m.do === "loadstop") { clearTimeout(this.loading); this.send({ load: { stopped: true } }); } return undefined; }
    if (m.do === "load") return this.load(Boolean(m.limit));
    if (m.do === "command" && m.command === "loglens.undo") return this.repair();
    if (m.do === "command" && m.command === "loglens.refresh") return undefined;
    if (m.do === "fixed") { this.errors = []; return this.send({ errors: [] }); }
    if (m.do === "detail") { const p = this.state.problems[Number(m.index)]; return p && this.show(`${p.text}\n\n${p.detail}`); }
    return this.outside(m);
  }
  async open(file, line) {
    const name = path.posix.basename(file); if (!this.data.files[name]) return;
    const document = await vscode.workspace.openTextDocument(vscode.Uri.parse(`${SCHEME}:/shop/${name}`)), at = Math.max(0, Math.min(document.lineCount - 1, line - 1));
    await vscode.languages.setTextDocumentLanguage(document, "python");
    await vscode.window.showTextDocument(document, { selection: document.lineAt(at).range, viewColumn: vscode.ViewColumn.Beside, preview: true });
  }
  async show(content) { await vscode.window.showTextDocument(await vscode.workspace.openTextDocument({ language: "log", content }), { preview: true, viewColumn: vscode.ViewColumn.Beside }); }
  tool(tool) {
    const answer = (r) => { this.results[tool] = r; this.send({ result: { tool, ...r } }); };
    answer({ state: "running" });
    this.wait(1.4, () => answer({ state: "done", data: this.data.results[tool], time: Date.now() / 1000 }));
  }
  load(limit) {
    clearTimeout(this.loading);
    const events = [...this.data.load[limit ? "limit" : "users"]], next = () => { const e = events.shift(); if (!e) return this.send({ load: { done: true } }); this.send({ load: e }); this.loading = this.wait(e.type === "stage" ? 0.05 : 0.5, next); return undefined; };
    this.send({ load: { start: true, limit } });
    this.loading = this.wait(0.5, next);
  }
  /** Taking the change out: the shop is well again. */
  repair() {
    if (this.fixed) return;
    this.fixed = true; this.errors = []; this.quiet();
    const time = Date.now() / 1000;
    this.state.take({ type: "change", what: "saved", name: "prices.py", time });
    this.send({ event: { type: "change", what: "saved", name: "prices.py", time }, errors: [] }); this.send({ errors: [], demo: this.all().demo });
    this.results.blame = { state: "undone" }; this.send({ result: { tool: "blame", state: "undone" } });
    this.again();
  }
  /** Things that would touch the computer. Nothing of that happens in the demo. */
  async outside(m) {
    if (!["command", "container", "address", "replay", "run", "loadterminal"].includes(m.do)) return;
    const own = m.do === "command", chosen = await vscode.window.showInformationMessage(`This is the demo, so nothing is started or changed.${own ? " Do you want to do this with your own project?" : ""}`, ...(own ? ["End the Demo and Do It"] : ["End the Demo"]));
    if (chosen) { await vscode.commands.executeCommand("loglens.demo.stop"); if (own) await vscode.commands.executeCommand(m.command); }
  }

  /** The same mistake in the real debugger, when the command is there. The files are ours, in our own folder. */
  async debug() {
    const folder = path.join(this.context.globalStorageUri.fsPath, "demo-shop");
    fs.mkdirSync(folder, { recursive: true });
    for (const name of ["prices.py", "order.py"]) fs.writeFileSync(path.join(folder, name), name === "prices.py" ? this.data.files[name].replace(...this.data.mistake) : this.data.files[name]);
    const file = path.join(folder, "order.py");
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(file));
    await vscode.commands.executeCommand("loglens.replayFile");
  }
}

module.exports = { Demo, STEPS, SCHEME };
