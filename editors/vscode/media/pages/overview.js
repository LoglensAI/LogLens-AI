"use strict";
const WAYS = [
  ["Something fails", [["replay", "Record and replay this file", "Start at the error and step backwards", { do: "command", command: "loglens.replayFile" }], ["blame", "Find the change that broke it", "Proves it, and takes only that one out", { page: "blame" }], ["errors", "See all known errors", "Each one once, with its cause", { page: "errors" }], ["file", "Explain a log file", "Any format, also compressed", { do: "command", command: "loglens.explainLog" }]]],
  ["While it runs", [["live", "Watch my application", "Program, logs, containers and addresses", { page: "live" }], ["containers", "Look at my containers", "Memory, health, and why one ended", { page: "containers" }], ["load", "Find out how many users it takes", "And whether it got slower", { page: "load" }], ["term", "Start the dev server", "With each error explained in the terminal", { do: "command", command: "loglens.dev" }]]],
  ["Before you push", [["review", "Review my change", "What to read first, and what is wrong", { page: "review" }], ["tests", "Check my tests", "Which edits does no test notice?", { page: "tests" }], ["ship", "Can this go out?", "One answer from everything", { page: "ship" }], ["undo", "Go back to a state that worked", "Your present files are kept", { do: "command", command: "loglens.rewind" }]]],
];
/** The six things the ring shows. */
function health(S) {
  const l = S.live, on = l && l.running, apps = on ? Object.values(l.apps).filter((a) => a.kind === "file") : [], programs = on ? Object.values(l.programs) : [];
  const recent = on ? l.problems.filter((p) => serious(p) && p.time > Date.now() / 1000 - 300) : [], from = (kind) => recent.filter((p) => p.source === kind).length;
  const ended = programs.find((p) => p.state !== "running"), boxes = on ? l.containers : [], ill = boxes.filter((c) => c.problem), checks = on ? Object.values(l.checks) : [], down = checks.filter((c) => c.state !== "ok"), review = S.results.review && S.results.review.data;
  const high = review ? review.findings.filter((f) => f.severity === "high").length : 0;
  return [
    ["Program", !programs.length ? "" : ended || from("program") ? "bad" : "good", !programs.length ? "Not started from here" : ended ? `${ended.name} ended${ended.code ? ` with code ${ended.code}` : ""}` : from("program") ? `${programs[0].name} runs, ${many(from("program"), "problem")}` : `${programs[0].name} runs`, "live"],
    ["Log files", !apps.length ? "" : from("file") ? "bad" : "good", !apps.length ? "None followed yet" : from("file") ? many(from("file"), "problem") : `${many(apps.length, "file")}, nothing unusual`, "live"],
    ["Containers", !boxes.length ? "" : ill.length ? "bad" : "good", !boxes.length ? (on && l.docker.available === false ? "Docker does not run" : on ? "None" : "Not looked at yet") : ill.length ? `${ill[0].name}: ${ill[0].problem.split(". ")[0]}` : `${many(boxes.length, "container")}, all well`, "containers"],
    ["Web addresses", !checks.length ? "" : down.length ? (down[0].state === "slow" ? "warn" : "bad") : "good", !checks.length ? "None watched" : down.length ? `${down[0].address} ${down[0].said}` : `${many(checks.length, "address", "addresses")} ${checks.length === 1 ? "answers" : "answer"}`, "live"],
    ["Errors", S.errors.length ? "warn" : "good", S.errors.length ? `${many(S.errors.length, "known error")} not fixed` : "No known errors", "errors"],
    ["Your change", !review ? "" : high ? "bad" : review.findings.length ? "warn" : "good", !review ? "Not reviewed yet" : review.findings.length ? many(review.findings.length, "finding") : "Reviewed, nothing found", "review"],
  ];
}
function mood(S) {
  const h = health(S), bad = h.filter((x) => x[1] === "bad").length, warn = h.filter((x) => x[1] === "warn").length, on = S.live && S.live.running;
  if (!S.context.ready) return ["Off", "", "See what it does in the demo", "Nothing to set up. For your own project it needs the loglens command, which does all the work on this computer."];
  if (bad) return [String(bad), bad === 1 ? "problem" : "problems", bad === 1 ? h.find((x) => x[1] === "bad")[2] : `${bad} things need you`, ""];
  if (warn) return [String(warn), "to look at", h.find((x) => x[1] === "warn")[2], on ? "Your application itself runs without problems." : "Nothing is being watched right now."];
  return on ? ["All well", "", "Your application is well", "A new problem shows up here when it begins."] : ["Ready", "", "Ready when you are", "Watch your application while you work, or start with an error."];
}
PAGES.overview = {
  title: "Overview", say: "", icon: "home",
  show(S, root) {
    const [a, b, title, text] = mood(S), on = S.live && S.live.running;
    const act = !S.context.ready ? [button("Try the demo", () => post({ do: "command", command: "loglens.demo" }), { main: true, image: "cap" }), button("Install the command", () => post({ do: "command", command: "loglens.install" }), { image: "term" })]
      : [on ? button("Open Live", () => go("live"), { main: true, image: "pulse" }) : button("Watch my application", () => post({ do: "command", command: "loglens.live.start" }), { main: true, image: "play" }), button("Record and replay this file", () => post({ do: "command", command: "loglens.replayFile" }), { image: "replay" }), !S.demo && !on && button("Try the demo", () => post({ do: "command", command: "loglens.demo" }), { image: "cap" })];
    root.append(el("div.hero", ring(health(S).map((x) => x[1]), [a, b]), el("div.stack", el("div", el("h1", title), text && el("p.dim", text)), el("div.row", act),
      el("ul.list.parts", health(S).map(([name, state, said, page], i) => { const d = el("span.dot"); d.style.background = state === "bad" ? "var(--bad)" : state === "warn" ? "var(--warn)" : state === "good" ? LIT[i] : "var(--s3)"; return el("li", d, el("b", name), el(`span.grow${state === "bad" ? ".bad" : ""}`, said), link("Open", () => go(page), `Open ${name}`)); })))));
    root.append(el("div.ways", WAYS.map(([name, items]) => el("section.panel", el("div.top", el("h2", name)), items.map(([image, label, more, to]) => el("button", { type: "button", onclick: () => (to.page ? go(to.page) : post(to)) }, icon((PAGES[image] || {}).icon || image), el("span", label, el("span", more))))))));
  },
};
