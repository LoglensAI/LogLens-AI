"use strict";
PAGES.replay = {
  title: "Replay debugger", say: "Record a Python run once. Then start at the error and walk through it in both directions.", icon: "replay",
  acts: (S) => S.demo ? [] : [button("Open a run", () => post({ do: "command", command: "loglens.replay.open" }), { image: "file" })],
  show(S, root) {
    if (S.demo) return void demoReplay(S, root);
    const { file, python, tests } = S.context, runs = S.runs || [];
    root.append(el("div.split", el("div.stack",
      el("section.panel", el("div.top", el("h2", "Record a run")), python
        ? el("ul.list", el("li", icon("file"), el("div.grow", el("b", base(file)), el("div.dim.small", tests.length && /test/.test(base(file)) ? "All tests in this file" : "Runs this file")), button("Record and replay", () => post({ do: "command", command: "loglens.replayFile" }), { main: true, image: "replay" })),
          tests.filter((t) => t.test).slice(0, 12).map((t) => el("li", icon("flask"), el("span.grow.mono", t.test), button("Record", () => post({ do: "replay", file, test: t.test })))))
        : el("div.empty", el("h2", "Open a Python file"), el("p", "Then you can record it, or one of its tests, from here. For other languages, Errors shows the line in your code that the stack trace names."))),
      el("section.panel", el("div.top", el("h2.grow", "Recent runs"), el("span.dim.small", `${runs.length} of ${S.plans.LIMITS.runs} kept`)), runs.length
        ? el("ul.list", runs.map((r) => el("li", icon(r.error ? "bug" : "check", r.error ? "bad" : "good"), el("div.grow", el("b", r.name), el("div.dim.small", `${r.error || "No error"}, ${ago(r.time)}`)), button("Open", () => post({ do: "run", id: r.id })))))
        : el("div.empty", el("p", "The runs you record are kept here, so that you can look at them again.")))),
      el("section.panel", el("div.top", el("h2", "What you can do in a run")), el("ul.list",
        [["replay", "Go back a line", "With all values of that moment."], ["cut", "Go to the cause", "The line that gave the wrong value."], ["clock", "See every value a variable had", "Right-click it. Click a value to go there."], ["stop", "Break when a value changes", "Works forwards and backwards."], ["pulse", "Drag through the time line", "The whole run, with the errors in red."], ["save", "Save the run", "Open it on another computer with the same files."]].map(([i, a, b]) => el("li", icon(i), el("div.grow", el("b", a), el("div.dim", b))))))));
  },
};
