// The LogLens window: a menu that always shows every tool, and one page for each.
"use strict";
const PAGES = {};
const S = { context: { ready: true, tests: [], folder: "" }, live: null, errors: [], results: {}, runs: [], load: { seconds: [], stages: [], state: "" }, plans: { SCOPE: {}, LIMITS: {}, PLANS: [], WHY: [] } };
const MENU = [["", ["overview"]], ["Something fails", ["replay", "errors", "blame"]], ["While it runs", ["live", "containers", "load"]], ["Before you push", ["review", "tests", "ship"]]];
let page = (vs.getState() || {}).page || "overview", mounted = null;

function go(name, tell = true) {
  if (!PAGES[name]) return;
  if (mounted && mounted.leave) mounted.leave();
  mounted = null; page = name;
  if (S.demo) { const i = S.demo.steps.findIndex((s) => s[0] === name); if (i >= 0) S.demo.step = i; }
  vs.setState({ page }); tip(null, ""); menu(); paint();
  $("page").scrollTop = 0;
  if (tell) post({ do: "seen", page });
}
function menu() {
  const item = (name) => { const p = PAGES[name], n = p.count && p.count(S); return el("button.go", { type: "button", onclick: () => go(name), title: p.title, "aria-current": name === page ? "page" : undefined }, icon(p.icon), el("span.text", p.title), n ? tag(String(n), p.countKind ? p.countKind(S) : "bad") : ""); };
  const sign = ring(["good", "good", "good", "good", "good", "good"], []); sign.setAttribute("aria-hidden", "true");
  swap($("menu"), el("div.brand", sign, el("span.text", "LogLens")), ...MENU.flatMap(([title, names]) => [title && el("h3", title), ...names.map(item)]).filter(Boolean),
    el("div.plan", el("p", "Core, free. No account."), el("button.gem", { type: "button", onclick: () => go("premium"), title: "LogLens Premium", "aria-current": page === "premium" ? "page" : undefined }, icon("gem"), el("span.text", "See Premium"))));
}
function paint() {
  const p = PAGES[page], root = $("page");
  if (mounted === p && p.update) return p.update(S);
  const held = document.activeElement && document.activeElement.id, typed = held && $(held) && "value" in $(held) ? [$(held).value, $(held).selectionStart] : null, at = root.scrollTop;
  const acts = p.acts ? p.acts(S) : [], body = el("div.stack", { id: "body" });
  root.replaceChildren(...(S.demo ? [tour(S)] : []), ...(page === "overview" ? [el("div", { style: "" })] : [el("header.head", el("div.grow", el("h1", { id: "title" }, p.title), el("p", { id: "say" }, p.say)), el("div.row", { id: "acts" }, acts))]), ...(page === "premium" || S.demo ? [] : [page === "overview" ? body : scope(page, S.plans, p.meter && p.meter(S))].filter(Boolean)), body);
  p.show(S, body);
  if (page === "overview" || (S.demo && page !== "premium")) body.append(scope(page, S.plans)); // in the demo, the tool comes first
  mounted = p; root.scrollTop = at;
  if (typed && $(held)) { $(held).value = typed[0]; $(held).focus(); if ($(held).setSelectionRange && $(held).type === "text") $(held).setSelectionRange(typed[1], typed[1]); }
  if (p.update) p.update(S);
}
/** News from the running application: only the pages that show it are drawn again. */
const soon = later(calmly(() => {
  menu();
  const p = PAGES[page];
  if (p.update) return void p.update(S);
  if (!["overview", "containers"].includes(page) || mounted !== p) return;
  const next = el("div.stack", { id: "body" }); p.show(S, next);
  if (page === "overview" || S.demo) next.append(scope(page, S.plans));
  if (next.outerHTML !== $("body").outerHTML) $("body").replaceWith(next);
}), 700);
window.addEventListener("theme", () => { if (mounted && !mounted.update) mounted = null; paint(); });
hear((data) => {
  if (data.reset) { Object.assign(S, { results: {}, errors: [], runs: [], load: { seconds: [], stages: [], state: "" } }); if (mounted && mounted.leave) mounted.leave(); mounted = null; demoAt = null; }
  if ("demo" in data) S.demo = data.demo;
  if ("seen" in data) S.seen = data.seen;
  for (const key of ["context", "errors", "runs", "plans"]) if (data[key]) S[key] = data[key];
  if (data.state) S.live = running(data.state);
  if (data.problems && S.live) S.live.problems = data.problems;
  for (const tool of ["blame", "review", "tests", "ship"]) if (data.result && data.result.tool === tool) S.results[tool] = data.result;
  if (data.load) loadEvent(data.load);
  if (data.event) return void (liveEvent(data.event), soon());
  if (data.page && data.page !== page) return void go(data.page, false);
  if (data.problems) return void soon();
  if (mounted && !mounted.update) mounted = mounted; // the same page with new data
  menu(); paint();
});
document.addEventListener("DOMContentLoaded", () => { menu(); paint(); post({ do: "ready" }); });
