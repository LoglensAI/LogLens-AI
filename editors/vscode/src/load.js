// How much does the application take? Runs `loglens load --json` and shows it while it runs.
"use strict";
const vscode = require("vscode");
const { spawn } = require("child_process");
const { Panel } = require("./page");
const { reader } = require("./live");

const BODY = `<header><div class="grow"><h1 id="say" aria-live="polite">Load check</h1><p id="sub">How many users does your application take before it gets slow or fails?</p></div></header>
<main><form id="form"><label>Address <input id="url" type="url" required value="http://localhost:3000/"></label><label>Users <input id="users" type="number" min="1" max="2000" value="20"></label>
<label>Seconds <input id="seconds" type="number" min="1" max="600" value="10"></label><label class="check"><input id="limit" type="checkbox"> Find the limit: more and more users</label>
<label class="check"><input id="mine" type="checkbox"> This server is mine (needed for other computers)</label><button id="go">Start</button></form>
<section id="result" hidden></section><section id="charts" class="two" hidden></section><section><table id="stages" hidden></table></section><section id="during" hidden><h2>New in your application during the check</h2><ol id="problems"></ol></section></main><div id="tip" role="tooltip" hidden></div>`;

function argumentsFor(m) {
  const url = String(m.url || "");
  if (!/^https?:\/\/[^\s]+$/.test(url)) throw new Error("Write the address as http://localhost:3000/");
  const number = (x, low, high) => String(Math.min(high, Math.max(low, Math.round(Number(x)) || low)));
  const args = ["load", url, "--json", "--for", `${number(m.seconds, 1, 600)}s`];
  if (m.limit) args.push("--find-limit"); else args.push("--users", number(m.users, 1, 2000));
  if (m.mine) args.push("--mine");
  return args;
}

function register(context, api, live) {
  let child = null, wanted = "";
  const stop = () => { if (child) { const c = child; child = null; c.kill(); } };
  const heard = (e) => { if (child && (e.type === "problem" || e.type === "error")) panel.post({ event: live.state.problems[live.state.problems.length - 1] }); };
  const panel = new Panel(context, "load", "Load Check", BODY, (m) => {
    if (m.do === "ready") return panel.post({ address: wanted || (vscode.workspace.getConfiguration("loglens").get("live.addresses") || [])[0] });
    if (m.do === "open") return api.open({ file: String(m.file), line: Number(m.line) || 1 });
    if (m.do === "stop") { stop(); return panel.post({ stopped: true }); }
    if (m.do !== "go") return undefined;
    if (!api.command()) return api.install();
    stop();
    let args, said = "";
    try { args = argumentsFor(m); } catch (e) { return panel.post({ failed: e.message }); }
    const mine = child = spawn(api.command(), args, { cwd: api.folder(), env: { ...process.env, NO_COLOR: "1" } });
    mine.stdout.setEncoding("utf8"); mine.stderr.setEncoding("utf8");
    mine.stdout.on("data", reader((e) => { if (mine === child) panel.post({ event: e }); }));
    mine.stderr.on("data", (t) => { said = (said + t).slice(-2000); });
    const over = (text) => { if (mine !== child) return; child = null; panel.post(text ? { failed: text } : { done: true }); };
    mine.on("error", (e) => over(e.message));
    mine.on("close", (code) => over(code === 2 ? said.replace("[LogLens] ", "").trim() || "It did not start." : ""));
    return undefined;
  });
  live.listeners.add(heard);
  context.subscriptions.push({ dispose: stop }, vscode.commands.registerCommand("loglens.load", (address) => {
    wanted = typeof address === "string" ? address : "";
    panel.show();
    if (wanted) panel.post({ address: wanted });
  }));
}

module.exports = { register, argumentsFor };
