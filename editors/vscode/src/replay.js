// The debugger that also goes backwards. The adapter is `loglens replay --dap`; this adds what the
// editor has no place for: the time line, the values at the line, and the way to the cause.
"use strict";
const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { html, options } = require("./page");
const { LIMITS } = require("./plans");

const TYPE = "loglens";

const isTest = (file) => /^(?:test_.*|.*_test)\.py$/.test(path.basename(file));

/** Tests and the start of a program in the text: what can be recorded with one click. */
function places(text, file) {
  const out = [], test = isTest(file);
  let klass = "", depth = -1;
  text.split(/\r?\n/).forEach((line, i) => {
    const c = /^(\s*)class\s+(\w+)/.exec(line), t = /^(\s*)(?:async\s+)?def\s+(test\w*)\s*\(/.exec(line);
    if (c) { klass = c[2]; depth = c[1].length; }
    else if (test && t) out.push({ line: i, test: t[1].length > depth && depth >= 0 && t[1].length ? `${klass}::${t[2]}` : t[2] });
    else if (/^if\s+__name__\s*==\s*["']__main__["']/.test(line)) out.push({ line: i, test: "" });
  });
  return out;
}

async function python(root) {
  try {
    const found = await vscode.commands.executeCommand("python.interpreterPath", { workspaceFolder: root });
    if (typeof found === "string" && found) return found;
  } catch { /* the Python extension is not there */ }
  const inside = process.platform === "win32" ? ["Scripts", "python.exe"] : ["bin", "python"];
  for (const venv of [".venv", "venv", "env"]) { const p = path.join(root || "", venv, ...inside); if (fs.existsSync(p)) return p; }
  return process.platform === "win32" ? "python" : "python3";
}

async function configuration(root, file, test) {
  const base = { type: TYPE, request: "launch", name: test ? `Replay ${test}` : `Replay ${path.basename(file)}`, cwd: root || path.dirname(file), internalConsoleOptions: "neverOpen" };
  const exe = await python(root);
  return test !== undefined && isTest(file) ? { ...base, command: [exe, "-m", "pytest", "-q", "-p", "no:cacheprovider", test ? `${file}::${test}` : file] } : { ...base, python: exe, program: file };
}

const BODY = `<div class="row" id="acts"></div><div id="strip" role="slider" tabindex="0" aria-label="Step of the run" aria-valuemin="1"></div><p id="where" class="dim" aria-live="polite"></p><ul id="errors"></ul><div id="values"></div>`;

/** The last runs, so that one can be looked at again. They hold values, so only this user may read them. */
class Runs {
  constructor(context, changed) {
    this.folder = path.join((context.globalStorageUri || { fsPath: "" }).fsPath || require("os").tmpdir(), "runs");
    this.state = context.workspaceState; this.changed = changed;
  }
  list() { return (this.state ? this.state.get("runs", []) : []).filter((r) => fs.existsSync(r.file)); }
  place(name) {
    fs.mkdirSync(this.folder, { recursive: true, mode: 0o700 });
    const id = `${Date.now().toString(36)}`;
    this.next = { id, name, file: path.join(this.folder, `${id}.json`), time: Date.now() / 1000 };
    return this.next.file;
  }
  async keep(at) {
    const r = this.next;
    if (!r || !fs.existsSync(r.file)) return;
    this.next = null;
    const all = [{ ...r, error: at.errors.length ? at.errors[at.errors.length - 1].error : "" }, ...this.list()];
    for (const old of all.splice(LIMITS.runs)) fs.rmSync(old.file, { force: true });
    await this.state.update("runs", all);
    this.changed();
  }
  async open(id) {
    const r = this.list().find((x) => x.id === id);
    if (r) await vscode.debug.startDebugging((vscode.workspace.workspaceFolders || [])[0], { type: TYPE, request: "attach", name: r.name, recording: r.file });
  }
}

class Replay {
  constructor(context, api) {
    this.context = context; this.api = api; this.view = null; this.at = null; this.followed = new Map();
    this.here = vscode.window.createTextEditorDecorationType({ after: { color: new vscode.ThemeColor("editorCodeLens.foreground"), margin: "0 0 0 3em", fontStyle: "italic" } });
    this.cause = vscode.window.createTextEditorDecorationType({ isWholeLine: true, backgroundColor: new vscode.ThemeColor("diffEditor.insertedLineBackground"), overviewRulerColor: new vscode.ThemeColor("charts.green"), after: { contentText: "  ⚑ the wrong value comes from here", color: new vscode.ThemeColor("editorCodeLens.foreground") } });
    context.subscriptions.push(this.here, this.cause);
  }
  get session() { const s = vscode.debug.activeDebugSession; return s && s.type === TYPE ? s : null; }
  async ask(name, args) { if (this.session) try { return await this.session.customRequest(name, args); } catch (e) { vscode.window.showInformationMessage(e.message); } }

  resolveWebviewView(view) {
    this.view = view;
    view.webview.options = options(this.context);
    view.webview.onDidReceiveMessage((m) => this.onMessage(m));
    view.webview.html = html(view.webview, this.context, "timeline", ["timeline.js"], BODY);
    view.onDidDispose(() => { this.view = null; });
  }
  async onMessage(m) {
    if (m.do === "ready") return this.refresh(true);
    if (m.do === "go") await this.ask("goto", { threadId: 1, targetId: Number(m.step) + 1 });
    if (m.do === "back") await this.ask("reverseContinue", { threadId: 1 });
    if (m.do === "cause") await this.ask("loglens/cause", {});
    if (m.do === "record") await vscode.commands.executeCommand("loglens.replayFile");
    if (m.do === "premium") await vscode.commands.executeCommand("loglens.plans");
    if (m.do === "save") await vscode.commands.executeCommand("loglens.replay.save");
    if (m.do === "forget") { this.followed.delete(m.name); await this.refresh(); }
  }
  async stopped(at) {
    const fresh = !this.at || this.at.steps !== at.steps;
    this.at = at;
    if (fresh) await this.api.runs.keep(at);
    this.decorate();
    if (fresh) { // bring the time line up once, and leave the cursor in the code
      await vscode.commands.executeCommand("loglens.timeline.focus");
      await vscode.commands.executeCommand("workbench.action.focusActiveEditorGroup");
    }
    await this.refresh(fresh);
  }
  async refresh(whole) {
    if (!this.view || !this.session || !this.at) return;
    const message = { at: this.at };
    if (whole) message.overview = await this.ask("loglens/overview", { pieces: 240 });
    message.values = [];
    for (const [name, frameId] of this.followed) { const h = await this.ask("loglens/history", { name, frameId }); if (h) message.values.push({ name, values: h.values }); }
    if (this.view) this.view.webview.postMessage(message);
  }
  ended() { this.at = null; this.followed.clear(); this.decorate(); if (this.view) this.view.webview.postMessage({ ended: true }); }

  decorate() {
    const at = this.at;
    for (const editor of vscode.window.visibleTextEditors) {
      const mine = at && samePath(editor.document.fileName, at.file) && at.line <= editor.document.lineCount;
      const changed = at ? Object.entries(at.changed).map(([k, v]) => `${k} = ${v}`).join(", ").slice(0, 200) : "";
      const times = at && at.visits > 1 ? `${at.visit} of ${at.visits} times` : "";
      const text = at && !at.error && [changed && `now ${changed}`, times].filter(Boolean).join("  ·  ");
      editor.setDecorations(this.here, mine && text ? [{ range: editor.document.lineAt(at.line - 1).range, renderOptions: { after: { contentText: text } } }] : []);
      const c = at && at.causeAt;
      editor.setDecorations(this.cause, c && samePath(editor.document.fileName, c.file) && c.line <= editor.document.lineCount ? [editor.document.lineAt(c.line - 1).range] : []);
    }
  }
}

function samePath(a, b) {
  const n = (p) => { const x = path.normalize(p); return process.platform === "linux" ? x : x.toLowerCase(); };
  return n(a) === n(b);
}

/** Shows the values next to the lines above, as other debuggers do. */
const inlineValues = {
  provideInlineValues(document, viewPort, context) {
    const s = vscode.debug.activeDebugSession, out = [];
    if (!s || s.type !== TYPE) return out;
    const end = context.stoppedLocation.end.line;
    let start = end;
    while (start > 0 && start > end - 60 && !/^\s*(?:async\s+)?def\s/.test(document.lineAt(start).text)) start--;
    const skip = new Set("and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return self True try while with yield print len range str int".split(" "));
    for (let l = Math.max(start, viewPort.start.line); l <= end; l++) {
      const text = document.lineAt(l).text.replace(/#.*$/, "").replace(/(["'])(?:\\.|(?!\1).)*\1/g, (x) => " ".repeat(x.length));
      const seen = new Set();
      for (const m of text.matchAll(/(?<![\w.])[A-Za-z_]\w*(?!\w|\s*\()/g)) if (!skip.has(m[0]) && !seen.has(m[0])) {
        seen.add(m[0]);
        out.push(new vscode.InlineValueVariableLookup(new vscode.Range(l, m.index, l, m.index + m[0].length), m[0], true));
      }
    }
    return out;
  },
};

function register(context, api) {
  const replay = new Replay(context, api);
  const add = (name, f) => context.subscriptions.push(vscode.commands.registerCommand(name, f));
  const run = async (file, test) => {
    if (!api.command()) return api.install();
    const folder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(file));
    await vscode.workspace.saveAll(false);
    await vscode.debug.startDebugging(folder, await configuration(folder ? folder.uri.fsPath : "", file, test));
  };
  context.subscriptions.push(
    vscode.debug.registerDebugAdapterDescriptorFactory(TYPE, { createDebugAdapterDescriptor(s) {
      if (!api.command()) { api.install(); return undefined; }
      return new vscode.DebugAdapterExecutable(api.command(), ["replay", "--dap"], { cwd: s.workspaceFolder ? s.workspaceFolder.uri.fsPath : undefined, env: { LOGLENS_DAEMON: "0" } });
    } }),
    vscode.debug.registerDebugConfigurationProvider(TYPE, {
      provideDebugConfigurations: () => [
        { type: TYPE, request: "launch", name: "Replay the open file", program: "${file}", cwd: "${workspaceFolder}" },
        { type: TYPE, request: "launch", name: "Replay the tests", command: "python -m pytest -q", cwd: "${workspaceFolder}" }],
      async resolveDebugConfiguration(folder, config) {
        const editor = vscode.window.activeTextEditor, root = folder ? folder.uri.fsPath : "";
        if (!config.type && !config.request) {
          if (!editor || editor.document.languageId !== "python") { vscode.window.showInformationMessage("Open a Python file to record and replay it."); return undefined; }
          return configuration(root, editor.document.fileName, isTest(editor.document.fileName) ? "" : undefined);
        }
        config.internalConsoleOptions = config.internalConsoleOptions || "neverOpen"; // the time line comes up instead
        if (config.request === "launch") {
          if (config.program && !config.python) config.python = await python(root);
          if (!config.save) config.save = api.runs.place(config.name || "Run");
          config.maxSteps = Math.min(Number(config.maxSteps) || LIMITS.steps, LIMITS.steps);
        }
        return config;
      },
    }),
    vscode.window.registerWebviewViewProvider("loglens.timeline", replay, { webviewOptions: { retainContextWhenHidden: true } }),
    vscode.debug.onDidReceiveDebugSessionCustomEvent((e) => { if (e.session.type === TYPE && e.event === "loglens/at") replay.stopped(e.body); }),
    vscode.debug.onDidTerminateDebugSession((s) => { if (s.type === TYPE) replay.ended(); }),
    vscode.window.onDidChangeVisibleTextEditors(() => replay.decorate()),
    vscode.languages.registerInlineValuesProvider({ language: "python", scheme: "file" }, inlineValues),
    vscode.languages.registerCodeLensProvider({ language: "python", scheme: "file" }, { provideCodeLenses(document) {
      if (vscode.workspace.getConfiguration("loglens").get("codeLens") === false) return [];
      return places(document.getText(), document.fileName).map((p) => new vscode.CodeLens(new vscode.Range(p.line, 0, p.line, 0),
        { title: "$(history) Record and replay", tooltip: "Runs this once, then you walk through it forwards and backwards", command: "loglens.replayAt", arguments: [document.fileName, p.test] }));
    } }));
  add("loglens.replayAt", run);
  add("loglens.replayFile", async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.document.languageId !== "python") return vscode.window.showInformationMessage("Open a Python file to record and replay it.");
    await run(editor.document.fileName, isTest(editor.document.fileName) ? "" : undefined);
  });
  add("loglens.replay.open", async () => {
    const [file] = await vscode.window.showOpenDialog({ title: "Open a recorded run", filters: { "Recorded run": ["json"] } }) || [];
    if (file) await vscode.debug.startDebugging((vscode.workspace.workspaceFolders || [])[0], { type: TYPE, request: "attach", name: `Run ${path.basename(file.fsPath)}`, recording: file.fsPath });
  });
  add("loglens.replay.save", async () => {
    if (!replay.session) return;
    const file = await vscode.window.showSaveDialog({ title: "Save this run, to look at it later or on another computer", defaultUri: vscode.Uri.file(path.join(api.folder() || "", "run.loglens.json")), filters: { "Recorded run": ["json"] } });
    if (file) await replay.ask("loglens/save", { path: file.fsPath });
  });
  add("loglens.replay.cause", () => replay.ask("loglens/cause", {}));
  add("loglens.replay.follow", async (item) => {
    const name = item && item.variable ? item.variable.name : await vscode.window.showInputBox({ prompt: "Every value of which variable?" });
    if (!name || !replay.session) return;
    const frame = vscode.debug.activeStackItem && vscode.debug.activeStackItem.frameId;
    replay.followed.set(name, frame || 0);
    await vscode.commands.executeCommand("loglens.timeline.focus");
    await replay.refresh();
  });
  return replay;
}

module.exports = { register, Runs, places, isTest, configuration, inlineValues, samePath };
