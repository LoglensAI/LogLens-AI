// The side bar: every tool in one look, nothing to scroll for.
"use strict";
const TILES = [["live", "Live", "pulse"], ["replay", "Replay", "replay"], ["errors", "Errors", "bug"], ["containers", "Containers", "box"], ["load", "Load", "gauge"], ["blame", "What broke", "cut"], ["review", "Review", "list"], ["tests", "Tests", "flask"], ["ship", "Ship", "rocket"]];
const S = { context: { ready: true }, live: null, errors: [], results: {} };
const go = (page) => post({ do: "page", page });
function paint() {
  const [a, b, title, text] = mood(S), l = S.live && S.live.running ? S.live : null, count = { errors: S.errors.length, containers: l ? l.containers.filter((c) => c.problem).length : 0, live: l ? l.problems.filter((p) => serious(p) && p.time > Date.now() / 1000 - 300).length : 0, review: S.results.review && S.results.review.data ? S.results.review.data.findings.length : 0 };
  $("side").replaceChildren(el("button.mood", { type: "button", onclick: () => go("overview"), title: "Open LogLens" }, ring(health(S).map((x) => x[1]), [/^\d+$/.test(a) ? a : "", ""]), el("span", el("strong", /^\d+$/.test(a) ? `${a} ${b}` : title), el("span", /^\d+$/.test(a) ? title : text))),
    ...(S.context.ready ? [] : [button("Install the command", () => post({ do: "command", command: "loglens.install" }), { main: true })]),
    el("div.tiles", TILES.map(([page, name, image]) => el("button", { type: "button", onclick: () => go(page) }, icon(image), name, count[page] ? tag(String(count[page]), page === "review" || page === "errors" ? "warn" : "bad") : ""))),
    el("div.stack", l ? button("Stop watching", () => post({ do: "command", command: "loglens.live.stop" }), { image: "stop" }) : button("Watch my application", () => post({ do: "command", command: "loglens.live.start" }), { image: "play" }), el("button.gem", { type: "button", onclick: () => go("premium") }, icon("gem"), "See Premium")));
}
const soon = later(paint, 900);
window.addEventListener("message", ({ data }) => { for (const k of ["context", "errors"]) if (data[k]) S[k] = data[k]; if (data.state) S.live = data.state; if (data.result) S.results[data.result.tool] = data.result; soon(); });
document.addEventListener("DOMContentLoaded", () => { paint(); post({ do: "ready" }); });
