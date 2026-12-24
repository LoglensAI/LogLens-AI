"use strict";
// Every page with nothing, with a lot, and with text that tries to be HTML.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");
const Module = require("node:module");
const load = Module._load;
Module._load = (name, ...rest) => (name === "vscode" ? { workspace: { registerTextDocumentContentProvider: () => ({ dispose() {} }) }, window: { showInformationMessage: async () => undefined }, Uri: {} } : load(name, ...rest));
const { SCRIPTS, ALLOWED, TOOLS } = require("../src/window");
const plans = require("../src/plans");
const { Demo, STEPS } = require("../src/demo");
const { State } = require("../src/live");
const EVIL = '<img src=x onerror="window.hacked=1">';

function open(scripts, body) {
  const dom = new JSDOM(`<body>${body}<div id="tip" hidden></div></body>`, { runScripts: "outside-only", pretendToBeVisual: true }), w = dom.window, sent = [];
  w.acquireVsCodeApi = () => ({ postMessage: (m) => sent.push(m), getState: () => undefined, setState() {} });
  w.ResizeObserver = class { observe() {} };
  w.eval(["ui.js", ...scripts].map((s) => fs.readFileSync(path.join(__dirname, "..", "media", s), "utf8").replace('"use strict";', "")).join("\n") + "\nwindow.api = { go: typeof go === 'function' ? go : null, PAGES: typeof PAGES === 'object' ? PAGES : null };");
  w.document.dispatchEvent(new w.Event("DOMContentLoaded"));
  return { w, sent, tell: (data) => w.dispatchEvent(new w.MessageEvent("message", { origin: w.origin, data: JSON.parse(JSON.stringify(data)) })), text: () => w.document.body.textContent };
}
const now = Date.now() / 1000;
const context = { ready: true, folder: "/w", project: "w", file: "/w/test_a.py", python: true, tests: [{ line: 1, test: "test_a" }], testCommand: "pytest -q", addresses: [] };
const problem = { type: "problem", time: now, app: EVIL, source: "program", level: "ERROR", text: EVIL, why: [EVIL], places: [{ file: "/w/a.py", line: 3 }], after: { what: "saved", name: "/w/a.py", seconds: 2 }, detail: "x", count: 3 };
const box = (more) => ({ id: "1", name: "db", app: "db", image: EVIL, state: "running", health: "", ports: [80], restarts: 0, problem: "", advice: "", memory: 5e7, cpu: 3, limit: 6e7, memory_limit: 6e7, since: 0, ...more });
const state = { running: true, since: now - 60, apps: [["web", { kind: "program", history: [[now, 5, 1, 0, 0]] }], [EVIL, { kind: "file", history: [[now, 5, 0, 1, 0]] }]], checks: [["http://a/", { address: "http://a/", state: "down", ms: 1, said: "does not answer", history: [[now, null]] }]],
  containers: [box(), box({ id: "2", name: "mail", state: "exited", problem: EVIL, advice: "x", memory: undefined })], changes: [{ time: now, what: "saved", name: "/w/a.py" }], problems: [problem], programs: [["web", { name: "web", state: "running" }]], lines: [["web", EVIL]], docker: { available: true, why: "" } };
const error = { app: "w", fingerprint: "f", error: EVIL, why: EVIL, count: 2, last: now, broke: { file: "/w/a.py", line: 3 }, cause: null, steps: [{ what: EVIL, place: { file: "/w/a.py", line: 2 } }], values: { x: EVIL } };
const RESULTS = {
  review: { files: [{ path: EVIL, added: 1, removed: 2, risk: 50, why: ["1 finding"], skim: "" }], findings: [{ severity: "high", message: EVIL, fix: EVIL, file: "a.py", line: 2 }] },
  ship: { go: false, rows: [{ state: "no", title: EVIL, detail: EVIL }, { state: "yes", title: "Review", detail: "" }] },
  blame: { verdict: "found", culprits: [{ what: EVIL, diff: `- a\n+ ${EVIL}` }], changes_considered: 4, adding_it_breaks: true, removing_it_fixes: true, error: EVIL, runs: 3, seconds: 1, compared_with: "the last good run", command: ["x"] },
  tests: { verdict: "done", tested: ["prices.py line 5"], untested: [{ what: EVIL, diff: "" }], runs: 4 },
};
const shared = { plans: { SCOPE: plans.SCOPE, LIMITS: plans.LIMITS, PLANS: plans.PLANS, WHY: plans.WHY }, context };

test("every page, empty and full, and nothing in it is run", async () => {
  const { w, sent, tell, text } = open(SCRIPTS, '<nav id="menu"></nav><main id="page"></main>');
  assert.equal(sent[0].do, "ready");
  const pages = Object.keys(w.api.PAGES);
  assert.deepEqual([...pages].sort(), [...Object.keys(plans.SCOPE), "premium"].sort());
  const round = (needs) => { for (const name of pages) { w.api.go(name); assert(w.document.querySelector(name === "overview" ? ".hero h1" : "#title").textContent, name); if (name !== "premium") assert(w.document.querySelector(".scope"), `${name} does not say what is free`); if (needs) assert(w.document.querySelector("#page").textContent.length > 80, name); } };
  tell(shared); round();
  tell({ context: { ...context, ready: false, python: false, tests: [] } }); round();
  tell({ context, state, errors: [error], runs: [{ id: "1", name: EVIL, error: EVIL, time: now }] });
  for (const tool of Object.keys(TOOLS)) tell({ result: { tool, state: "running" } });
  round(true);
  for (const [tool, data] of Object.entries(RESULTS)) tell({ result: { tool, state: "done", data } });
  round(true);
  w.api.go("errors"); assert(text().includes(EVIL)); // shown as it is
  for (const verdict of ["no-baseline", "passes", "outside", "no-change", "differs", "cannot-copy", "budget", "narrowed"]) { tell({ result: { tool: "blame", state: "done", data: { verdict, error: "", command: ["pytest"] } } }); w.api.go("blame"); }
  tell({ result: { tool: "tests", state: "done", data: { verdict: "fails", error: "E", tested: [], untested: [] } } }); w.api.go("tests"); assert(text().includes("Your tests fail right now"));
  for (const tool of Object.keys(TOOLS)) tell({ result: { tool, state: "failed", text: EVIL } });
  round();
  w.api.go("load");
  for (const e of [{ start: true }, { type: "second", at: 1, users: 5, per_second: 10, p95: 3, failed: 2 }, { type: "stage", users: 5, per_second: 9, p50: 1, p95: 2, failed_share: 0, ok: true }, problem, { type: "result", per_second: 5, p50: 1, p95: 2, p99: 3, failed: 1, failed_share: 0.1, problems: { [EVIL]: 1 }, codes: { 500: 1 }, before: { p95: 1 } }, { done: true }]) tell({ load: e });
  assert(text().includes("slower")); tell({ load: { start: true } }); tell({ load: { trouble: "not yours" } }); assert(text().includes("not yours"));
  tell({ event: { type: "tick", time: now, apps: [] } }); tell({ event: { type: "containers", available: false, why: "No Docker", containers: [] } }); w.api.go("containers"); assert(text().includes("No Docker"));
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(w.document.querySelectorAll("img").length, 0); assert.equal(w.hacked, undefined);
  for (const m of sent) if (m.do === "command") assert(ALLOWED.has(m.command));
  w.close();
});

test("buttons ask only for what the extension allows", () => {
  const { w, sent, tell } = open(SCRIPTS, '<nav id="menu"></nav><main id="page"></main>');
  tell({ ...shared, state, errors: [error], runs: [] });
  for (const name of Object.keys(w.api.PAGES)) { w.api.go(name); for (const b of [...w.document.querySelectorAll("#page button")]) if (b.type === "button" && b.onclick) { w.api.go(name); } }
  for (const name of Object.keys(w.api.PAGES)) { w.api.go(name); const n = w.document.querySelectorAll("#page button").length; for (let i = 0; i < n; i++) { w.api.go(name); const b = w.document.querySelectorAll("#page button")[i]; if (b && b.type === "button") b.click(); } }
  const known = new Set(["ready", "seen", "page", "command", "open", "link", "fixed", "address", "detail", "container", "replay", "run", "tool", "cancel", "load", "loadstop", "loadterminal"]);
  for (const m of sent) { assert(known.has(m.do), m.do); if (m.do === "command") assert(ALLOWED.has(m.command), m.command); if (m.do === "link") assert(plans.LINKS[m.to], m.to); }
  assert(sent.some((m) => m.do === "container" && m.what === "restart"));
  w.close();
});

test("the side bar shows every tool and what is wrong", async () => {
  const { w, tell, text } = open(["pages.js", "pages/overview.js", "side.js"], '<main id="side"></main>');
  tell({ ...shared, state, errors: [error] });
  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(w.document.querySelectorAll(".tiles button").length, 9);
  assert(text().includes("problems") && text().includes("See Premium"));
  w.close();
});

test("the time line, before and during a run", () => {
  const { w, sent, tell, text } = open(["timeline.js"], '<div id="acts"></div><div id="strip"></div><p id="where"></p><ul id="errors"></ul><div id="values"></div>');
  assert(text().includes("Record and replay this file"));
  const at = { step: 5, steps: 10, file: "/w/a.py", line: 3, function: "f", visit: 1, visits: 2, cause: 2, errors: [{ step: 5, error: EVIL }], changed: {} };
  tell({ at, overview: { steps: 10, size: 1, pieces: [[0, 0, "f", false]] }, values: [{ name: "x", values: [{ step: 1, line: 2, value: EVIL }, { step: 7, line: 2, value: "2" }] }] });
  assert.equal(w.document.querySelectorAll(".chip").length, 2); assert.equal(w.document.querySelectorAll("img").length, 0);
  w.document.querySelectorAll(".chip")[1].click(); assert.deepEqual(sent.at(-1), { do: "go", step: 7 });
  tell({ ended: true }); assert(text().includes("Record and replay this file"));
  w.close();
});

test("the demo goes from the first page to the last without the command", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_800_000_000_000 });
  const pass = (seconds) => { for (let i = 0; i < seconds * 10; i++) t.mock.timers.tick(100); };
  const { w, tell, text } = open(SCRIPTS, '<nav id="menu"></nav><main id="page"></main>');
  const demo = new Demo({ subscriptions: [], extensionPath: path.join(__dirname, "..") }, tell, { command: () => "" });
  const raw = fs.readFileSync(path.join(__dirname, "..", "media", "demo.json"), "utf8");
  assert(!/\/(?:home|tmp|root|Users)\//.test(raw), "a folder of whoever recorded it is in the demo");
  demo.start(); tell({ reset: true, ...shared, ...demo.all(), page: "live" });
  assert(text().includes("All is well") && text().includes("1 of 10"));
  pass(11); assert.equal(demo.state.problems.length, 0);
  pass(9); assert.equal(demo.state.problems.length, 2);
  assert.equal(demo.state.problems.find((p) => p.app === "web.py").after.name, "prices.py");
  pass(60); assert(demo.state.apps.get("web.py").history.length > 60, "it goes on after the recording ends"); assert.equal(demo.state.problems.length, 2);
  const seen = [];
  for (let i = 0; i < STEPS.length; i++) { // as a person does, with the buttons
    const [page, title] = STEPS[i]; seen.push(page); assert(w.api.PAGES[page]); assert.equal(w.document.querySelector(".tour h2").textContent, title);
    if (["blame", "review", "tests", "ship"].includes(page)) { demo.heard({ do: "tool", tool: page }); pass(2); assert(w.document.querySelectorAll("#body .panel").length > 1, page); }
    if (page === "blame") { assert(text().includes("This change broke it")); demo.heard({ do: "command", command: "loglens.undo" }); assert(text().includes("The shop is well again")); assert(!demo.text("prices.py").includes("cuo")); const before = demo.state.problems[0].count; pass(30); assert.equal(demo.state.problems[0].count, before); }
    if (page === "load") { for (const limit of [false, true]) { demo.heard({ do: "load", limit }); pass(20); } assert(text().includes("It takes about")); }
    if (page === "replay") { const on = () => w.document.querySelector("#bars").getAttribute("aria-valuenow"), press = (name) => [...w.document.querySelectorAll("#body button")].find((b) => b.textContent === name).click(), first = on(); press("Step back"); assert.equal(Number(on()), first - 1); press("Go to the cause"); assert(w.document.querySelector(".code .here").textContent.includes("PRICES.get(name)")); }
    if (i < STEPS.length - 1) demo.heard({ do: "demostep", step: i + 1 });
  }
  assert.deepEqual([...new Set(seen)].sort(), Object.keys(plans.SCOPE).sort(), "every tool is in the demo");
  assert(text().includes("Install the command")); // there is none here
  demo.stop(); const n = demo.state.lines.length; pass(30); assert.equal(demo.state.lines.length, n);
  tell({ reset: true, demo: null, ...shared, errors: [] }); w.api.go("overview"); assert.equal(w.document.querySelector(".tour"), null);
  w.close();
});

test("a click is not lost while the application goes on", async () => {
  const { w, tell, sent } = open(SCRIPTS, '<nav id="menu"></nav><main id="page"></main>');
  // jsdom says by itself that the page is ready, a moment after open() did, and the page is drawn once more
  if (w.document.readyState !== "complete") await new Promise((r) => w.addEventListener("load", r, { once: true }));
  tell({ ...shared, state, errors: [error] }); w.api.go("containers");
  const button = () => [...w.document.querySelectorAll("#body button")].find((b) => b.title === "Restart db"), wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const first = button(), entry = w.document.querySelector(".menu button.go");
  tell({ event: { type: "containers", available: true, why: "", containers: state.containers } }); await wait(900);
  assert.equal(button(), first, "the same content is not drawn again"); assert.equal(w.document.querySelector(".menu button.go"), entry);
  first.dispatchEvent(new w.Event("pointerdown", { bubbles: true }));
  tell({ event: { type: "containers", available: true, why: "", containers: [box({ memory: 5.9e7 })] } }); await wait(900);
  assert.equal(button(), first, "nothing changes under a finger");
  first.click(); assert(sent.some((m) => m.do === "container" && m.what === "restart"));
  first.dispatchEvent(new w.Event("pointerup", { bubbles: true })); await wait(200);
  assert.notEqual(button(), first); assert(w.document.querySelector("#body").textContent.includes("56 MB"));
  w.close();
});

test("names like __proto__ are only names, and only the editor is listened to", () => {
  const names = ["__proto__", "constructor", "toString"], host = new State();
  const events = names.flatMap((name) => [
    { type: "tick", time: now, apps: [{ name, kind: "program", lines: 3, errors: 0, warnings: 0, unread: 0, problems: 0 }] },
    { type: "check", time: now, address: name, state: "ok", ms: 5, said: "" }, { type: "program", time: now, name, state: "running" }]);
  events.forEach((e) => host.take(e));
  const { w, tell, text } = open(SCRIPTS, '<nav id="menu"></nav><main id="page"></main>');
  tell({ ...shared, state: { ...host.plain(), running: true, since: now - 60 }, errors: [] }); w.api.go("live");
  for (const event of events) tell({ event });
  w.api.go("overview"); w.api.go("live"); // draws what the events brought
  for (const name of names) assert(w.document.querySelector(`#lanes .name[title="${name}"]`), name);
  for (const o of [{}, w.eval("({})")]) assert.deepEqual([o.history, o.kind, o.state], [undefined, undefined, undefined]);
  w.dispatchEvent(new w.MessageEvent("message", { origin: "https://example.com", data: { errors: [{ ...error, error: "from somebody else" }], page: "errors" } }));
  w.api.go("errors"); assert(!text().includes("from somebody else"));
  w.close();
});
