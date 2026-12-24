"use strict";
// The parts that need no editor.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const Module = require("node:module");
const load = Module._load;
Module._load = (name, ...rest) => (name === "vscode" ? { InlineValueVariableLookup: class { constructor(_r, name) { this.name = name; } }, Range: class {}, debug: { activeDebugSession: { type: "loglens" } }, commands: { executeCommand: async () => { throw new Error("not there"); } } } : load(name, ...rest));
const { State, reader, after, size } = require("../src/live");
const { places, configuration, inlineValues } = require("../src/replay");
const { argumentsFor } = require("../src/load");
const plans = require("../src/plans");
const manifest = require("../package.json");

const problem = (more) => ({ type: "problem", time: 10, app: "web", level: "ERROR", text: "x", why: [], places: [], after: null, ...more });

test("reads events however the pieces arrive", () => {
  const got = [], take = reader((e) => got.push(e.type));
  for (const part of ['{"type":"he', 'llo"}\nnoise\n{"type":"tick","apps":[]}\n{"a":1}\n[1]\n', '{"type":"x"}']) take(part);
  assert.deepEqual(got, ["hello", "tick"]);
});

test("one error is one problem, whoever speaks of it", () => {
  const s = new State();
  s.take({ type: "hello", time: 1 });
  s.take(problem({ text: "request failed: KeyError: 'id'", detail: "all", places: [{ file: "a.py", line: 9 }], after: { what: "saved", name: "/w/a.py", seconds: 2 } }));
  const found = { error: "KeyError: 'id'", why: "`d` has no 'id'.", broke: { file: "a.py", line: 9 }, cause: { file: "b.py", line: 3 } };
  s.take({ type: "error", time: 11, app: "web", count: 1, found, after: null });
  assert.equal(s.problems.length, 1);
  assert.deepEqual([s.problems[0].count, s.problems[0].places[0].file, s.problems[0].detail, s.problems[0].after.seconds], [1, "b.py", "all", 2]);
  s.take({ type: "error", time: 30, app: "web", count: 500, found, after: null });
  assert.deepEqual([s.problems.length, s.problems[0].count, s.problems[0].time], [1, 501, 30]);
  s.take(problem({ app: "other", text: "KeyError: 'id'" }));
  assert.equal(s.problems.length, 2);
});

test("keeps no more than it shows", () => {
  const s = new State();
  for (let i = 0; i < 2000; i++) {
    s.take({ type: "tick", time: i, apps: [{ name: "a", kind: "file", lines: 1, errors: 0, warnings: 0, unread: 0, problems: 0 }] });
    s.take({ type: "lines", app: "a", lines: ["x", "y"] });
    s.take({ type: "change", time: i, what: "saved", name: "f" });
    s.take(problem({ time: i * 1000, text: `problem ${i}` }));
    s.take({ type: "check", time: i, address: "http://a/", state: i % 2 ? "ok" : "down", ms: 5 });
  }
  assert.deepEqual([s.apps.get("a").history.length, s.lines.length, s.changes.length, s.problems.length, s.checks.get("http://a/").history.length], [300, 1000, 200, 200, 300]);
});

test("says what came before, and how much", () => {
  assert.equal(after({ what: "saved", name: "C:\\w\\cart.py", seconds: 3.6 }), "4 s after you saved cart.py");
  assert.equal(after(null), "");
  assert.deepEqual([size(500), size(3 << 20), size(5 * 2 ** 30)], ["500 B", "3 MB", "5.0 GB"]);
});

test("finds the tests that can be recorded", () => {
  const text = "import x\n\ndef test_a():\n    pass\n\nclass TestB:\n    async def test_c(self):\n        pass\n\ndef helper():\n    pass\n\ndef test_d(): pass\n";
  assert.deepEqual(places(text, "/w/test_a.py"), [{ line: 2, test: "test_a" }, { line: 6, test: "TestB::test_c" }, { line: 12, test: "test_d" }]);
  assert.deepEqual(places(`${text}if __name__ == "__main__":\n`, "/w/app.py"), [{ line: 13, test: "" }]);
});

test("runs a test with pytest and a program with Python", async () => {
  assert.deepEqual((await configuration("/w", "/w/test_a.py", "TestB::test_c")).command.slice(1), ["-m", "pytest", "-q", "-p", "no:cacheprovider", "/w/test_a.py::TestB::test_c"]);
  assert.equal((await configuration("/w", "/w/app.py", "")).program, "/w/app.py");
});

test("shows values of names, not of words in texts and calls", () => {
  const lines = ["def total(items):", '    x = "cost of" + price(item)  # note', "    return x"];
  const document = { lineAt: (i) => ({ text: lines[i] }) };
  const got = inlineValues.provideInlineValues(document, { start: { line: 0 } }, { stoppedLocation: { end: { line: 2 } } });
  assert.deepEqual(got.map((v) => v.name), ["items", "x", "item", "x"]);
});

test("asks the load check for what was typed, within the limits, and for nothing else", () => {
  assert.deepEqual(argumentsFor({ url: "http://localhost/", users: "9999", seconds: "-4" }), ["load", "http://localhost/", "--json", "--for", "1s", "--users", "100"]);
  assert.deepEqual(argumentsFor({ url: "http://a/", seconds: 500, limit: true, mine: true }), ["load", "http://a/", "--json", "--for", "60s", "--find-limit", "--most", "100", "--mine"]);
  assert.deepEqual(argumentsFor({ url: "http://a/", users: 500, seconds: 500 }, Infinity).slice(-4), ["--for", "500s", "--users", "500"]); // the terminal has no limit
  for (const url of ["--mine", "file:///etc/passwd", "http://a/ --body x"]) assert.throws(() => argumentsFor({ url }));
});

test("the manifest and the files fit together", () => {
  const c = manifest.contributes, names = new Set(c.commands.map((x) => x.command));
  for (const items of Object.values(c.menus)) for (const i of items) assert(names.has(i.command), i.command);
  for (const step of c.walkthroughs[0].steps) {
    assert(fs.existsSync(path.join(__dirname, "..", step.media.markdown)), step.media.markdown);
    for (const m of step.description.matchAll(/command:([\w.]+)/g)) assert(names.has(m[1]), m[1]);
  }
  for (const file of [...require("../src/window").SCRIPTS, "ui.js", "ui.css", "side.js", "timeline.js", "fonts/HankenGrotesk.woff2"]) assert(fs.existsSync(path.join(__dirname, "..", "media", file)), file);
});

test("pages show text only as text", () => {
  const media = path.join(__dirname, "..", "media");
  for (const f of fs.readdirSync(media, { recursive: true }).filter((x) => x.endsWith(".js"))) assert(!/innerHTML|insertAdjacentHTML|document\.write|\beval\b/.test(fs.readFileSync(path.join(media, f), "utf8")), f);
});

test("every tool says what is free and what is planned", () => {
  assert.equal(plans.PLANS.length, 4);
  for (const [name, s] of Object.entries(plans.SCOPE)) {
    assert(s.free && s.adds.length, name);
    for (const [what, plan, state] of s.adds) assert(what && ["Solo", "Team", "Business"].includes(plan) && ["In testing", "Planned"].includes(state), `${name}: ${what}`);
  }
});
