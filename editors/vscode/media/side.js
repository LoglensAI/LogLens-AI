// The side bar: every tool in one look, nothing to scroll for.
"use strict";
const TILES = [["live", "Live", "pulse"], ["replay", "Replay", "replay"], ["errors", "Errors", "bug"], ["containers", "Containers", "box"], ["load", "Load", "gauge"], ["blame", "What broke", "cut"], ["review", "Review", "list"], ["tests", "Tests", "flask"], ["ship", "Ship", "rocket"]];
const S = { context: { ready: true }, live: null, errors: [], results: {} };
const go = (page) => post({ do: "page", page });
const demo = (where) => el(`button.demo${where ? `.${where}` : ""}`, { type: "button", onclick: () => post({ do: "command", command: S.demo ? "loglens.demo.stop" : "loglens.demo" }) }, icon("cap"), el("span", el("strong", S.demo ? "End the demo" : "Try the demo"), el("span", S.demo ? "Back to your own project" : "Learn it in five minutes, nothing to set up")));
function paint() {
  const [a, b, title, text] = mood(S), l = S.live && S.live.running ? S.live : null, count = { errors: S.errors.length, containers: l ? l.containers.filter((c) => c.problem).length : 0, live: l ? l.problems.filter((p) => serious(p) && p.time > Date.now() / 1000 - 300).length : 0, review: S.results.review && S.results.review.data ? S.results.review.data.findings.length : 0 };
  swap($("side"), el("button.mood", { type: "button", onclick: () => go("overview"), title: "Open LogLens" }, ring(health(S).map((x) => x[1]), [/^\d+$/.test(a) ? a : "", ""]), el("span", el("strong", /^\d+$/.test(a) ? `${a} ${b}` : title), el("span", /^\d+$/.test(a) ? title : text))),
    ...(S.context.ready ? [] : [el("div.side-install", button("Install the command", () => post({ do: "command", command: "loglens.install" }), { image: "term" }))]),
    ...(S.seen || S.demo ? [] : [demo("first")]),
    el("div.tiles", TILES.map(([page, name, image]) => el("button", { type: "button", onclick: () => go(page) }, icon(image), name, count[page] ? tag(String(count[page]), page === "review" || page === "errors" ? "warn" : "bad") : ""))),
    ...(S.seen || S.demo ? [demo("")] : []),
    el("div.stack.low", S.demo || !S.context.ready ? "" : l ? button("Stop watching", () => post({ do: "command", command: "loglens.live.stop" }), { image: "stop" }) : button("Watch my application", () => post({ do: "command", command: "loglens.live.start" }), { image: "play" }), el("button.gem", { type: "button", onclick: () => go("premium") }, icon("gem"), "See Premium")));
}
const soon = later(calmly(paint), 900);
/** In the demo the side bar follows piece by piece; for a project it gets the whole state now and then. */
function sideEvent(e) { if (e.type === "containers") S.live.containers = e.containers; else if (e.type === "check") S.live.checks.set(e.address, e); else if (e.type === "tick") for (const a of e.apps) if (!S.live.apps.has(a.name)) S.live.apps.set(a.name, { kind: a.kind, history: [] }); }
hear((data) => { if (data.reset) Object.assign(S, { live: null, errors: [], results: {} }); if ("demo" in data) S.demo = data.demo; if ("seen" in data) S.seen = data.seen; if (data.event && S.demo && S.live) sideEvent(data.event); if (data.problems && S.live) S.live.problems = data.problems; for (const k of ["context", "errors"]) if (data[k]) S[k] = data[k]; if (data.state) S.live = running(data.state); if (data.result && data.result.tool === "review") S.results.review = data.result; soon(); });
document.addEventListener("DOMContentLoaded", () => { paint(); post({ do: "ready" }); });
