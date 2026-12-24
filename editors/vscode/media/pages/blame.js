"use strict";
function diff(text) { return el("div.diff", String(text).split("\n").map((l) => el(`div${l.startsWith("+") ? ".add" : l.startsWith("-") ? ".del" : ""}`, l || " "))); }
/** A page around one command: what to run, a button, and its result. */
function tool(S, root, name, { ask, start, wait, first, result }) {
  const r = S.results[name] || {}, value = S.context.testCommand || "";
  const input = ask && el("input.mono.grow", { id: `ask-${name}`, value, spellcheck: "false", "aria-label": ask }), run = () => post({ do: "tool", tool: name, command: input ? input.value : "" });
  root.append(el("section.panel", el("form.in.row", { onsubmit: (e) => { e.preventDefault(); if (r.state === "running") post({ do: "cancel", tool: name }); else run(); } }, ask && el("label.dim", { for: `ask-${name}` }, ask), input, !ask && el("span.dim.grow", first), el(`button.btn${r.state === "running" ? "" : ".main"}`, { type: "submit" }, icon(r.state === "running" ? "stop" : "play"), r.state === "running" ? "Stop" : start))));
  if (r.state === "running") root.append(el("div.panel", el("div.wait", wait)));
  else if (r.state === "failed") root.append(el("div.panel", el("div.empty", el("h2", "It did not work"), el("p", r.text))));
  else if (r.state === "undone") root.append(el("div.panel", el("div.empty", el("h2", "Taken out. The shop is well again."), el("p", "Only that one change is gone, the other two stay. Look at Live: no new errors."), button("Look at Live", () => go("live"), { image: "pulse" }))));
  else if (r.state === "done") result(r.data, root);
  else if (ask) root.append(el("div.panel", el("div.empty", first)));
}
const WHY_NOT = {
  "no-baseline": ["There is no working version to compare with", "Run it once like this while it works. After that, one click finds the change."],
  passes: ["It works in a clean copy", "Either it fails only sometimes, or it depends on a file in the folder that is not part of the project."],
  outside: ["The cause is outside your code", "The version that used to work fails now too: a service, the network, the date, or the system."],
  "no-change": ["Nothing changed since it last worked", "Not the files, not the packages, not the settings."],
  differs: ["In a clean copy it fails in another way", "A file or cache that was left over in your folder may be the reason."],
  "cannot-copy": ["The working version could not be rebuilt", "So there is nothing to compare with."],
  budget: ["Not found in time", "Try it in the terminal with more runs: loglens blame --max-runs 200"],
};
PAGES.blame = {
  title: "What broke it", say: "It worked before. LogLens tries your changes one by one, in a copy, until it knows which one it was.", icon: "cut",
  show(S, root) {
    tool(S, root, "blame", {
      ask: "What fails?", start: "Find the change", wait: "Trying your changes in a private copy. Your files are not touched.",
      first: [el("h2", "Name the command that fails"), el("p", "It has to have worked once under loglens run, or in a commit. Then one click finds the change, also when it is a package or a setting.")],
      result(d, out) {
        if (d.verdict !== "found") return void out.append(el("div.panel", el("div.empty", el("h2", WHY_NOT[d.verdict] ? WHY_NOT[d.verdict][0] : "No single change explains it"), el("p", WHY_NOT[d.verdict] ? WHY_NOT[d.verdict][1] : d.error), d.verdict === "no-baseline" && el("code.mono", `loglens run ${d.command.join(" ")}`))));
        out.append(el("div.split", el("section.panel", el("div.top", el("h2.grow", d.culprits.length === 1 ? "This change broke it" : "These changes together broke it"), tag(`1 of ${d.changes_considered}`)), el("div.in.stack", d.culprits.map((c) => el("div.stack", el("b", c.what), c.diff && diff(c.diff))), el("div.row", button("Take this change out", () => post({ do: "command", command: "loglens.undo" }), { main: true, image: "undo" }), el("span.dim.small", "All your other work stays.")))),
          el("section.panel", el("div.top", el("h2", "Proof")), el("ul.list", [["The old version with only this change", d.adding_it_breaks, "fails the same way", "was not tried"], ["Your version without only this change", d.removing_it_fixes, "works", "was not tried"]].map(([a, ok, yes, no]) => el("li", icon(ok ? "check" : "info", ok ? "good" : ""), el("div.grow", a, el("div.dim", ok ? yes : no)))), el("li", icon("bug", "bad"), el("div.grow.mono", d.error)), el("li", icon("clock"), el("div.grow.dim", `${many(d.runs, "run")} in ${d.seconds} s, compared with ${d.compared_with}`))))));
      },
    });
  },
};
PAGES.tests = {
  title: "Test check", say: "Takes each of your edits out and looks whether a test notices. If none does, that edit is not tested.", icon: "flask",
  show(S, root) {
    tool(S, root, "tests", {
      ask: "How do your tests run?", start: "Check my edits", wait: "Running your tests many times in private copies.",
      first: [el("h2", "Do your tests really check this change?"), el("p", "Tests that pass prove little if they never look at what you edited. This finds the edits that could be wrong without anyone noticing.")],
      result(d, out) {
        const row = (x, ok) => el("li", icon(ok ? "check" : "warn", ok ? "good" : "warn"), el("div.grow.stack", el("b", typeof x === "string" ? x : x.what), x.diff && diff(x.diff)));
        const all = d.tested.length + d.untested.length;
        if (!all) return void out.append(el("div.panel", el("div.empty", ...(d.verdict === "fails" ? [el("h2", "Your tests fail right now"), el("p", "They have to pass first. Otherwise nobody can tell which edit they notice."), el("p.mono", d.error), button("Which change broke it?", () => go("blame"), { main: true })] : [el("h2", d.verdict === "no-change" ? "Nothing changed" : "There is nothing to check"), el("p", "No edit was found that a test could notice.")]))));
        out.append(el("dl.facts", el("div", el("dt", "Edits that a test notices"), el("dd", `${d.tested.length} `, el("small", `of ${all}`))), el("div", el("dt", "Edits that no test notices"), el(`dd${d.untested.length ? ".warn" : ".good"}`, String(d.untested.length))), el("div", el("dt", "Test runs"), el("dd", String(d.runs)))));
        if (d.untested.length) out.append(el("section.panel", el("div.top", el("h2", "Not tested")), el("ul.list", d.untested.map((x) => row(x, false)))));
        if (d.tested.length) out.append(el("section.panel", el("div.top", el("h2", "Tested")), el("ul.list", d.tested.map((x) => row(x, true)))));
      },
    });
  },
};
