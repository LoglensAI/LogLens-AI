"use strict";
let at = null, overview = null, going = null, sent = -1;
const canvas = document.createElement("canvas"), strip = $("strip"); strip.append(canvas);
function show() {
  if (!at || !overview) return;
  const { steps, pieces } = overview, deep = Math.max(1, ...pieces.map((p) => p[1]));
  draw(canvas, (c, w, h) => {
    const x = (step) => (step / Math.max(1, steps - 1)) * w, wide = Math.max(1, w / pieces.length);
    for (const [step, depth, , bad] of pieces) { const high = 6 + (depth / deep) * (h - 14); c.globalAlpha = bad ? 1 : 0.45; c.fillStyle = color(bad ? "--bad" : "--dim"); c.fillRect((step / steps) * w, h - high, Math.max(1, wide - 0.5), high); }
    c.globalAlpha = 1;
    if (at.cause !== null && at.cause !== undefined) { c.fillStyle = color("--good"); const p = x(at.cause); c.fillRect(p - 1, 0, 2, h); c.beginPath(); c.moveTo(p + 1, 0); c.lineTo(p + 9, 4); c.lineTo(p + 1, 8); c.fill(); }
    c.fillStyle = color("--vscode-focusBorder"); const p = x(at.step); c.fillRect(p - 1.5, 0, 3, h); c.beginPath(); c.arc(p, 5, 5, 0, 7); c.fill();
  });
  strip.setAttribute("aria-valuemax", steps); strip.setAttribute("aria-valuenow", at.step + 1); strip.setAttribute("aria-valuetext", $("where").textContent);
}
function words() {
  $("where").textContent = at ? `Step ${(at.step + 1).toLocaleString()} of ${at.steps.toLocaleString()}: ${at.function}, line ${at.line}${at.visits > 1 ? `, ${at.visit} of ${at.visits} times` : ""}` : "Record and replay a Python file: its run appears here, and you can drag through it.";
  for (const id of ["back", "save"]) $(id).disabled = !at;
  $("cause").disabled = !at || at.cause === null || at.cause === undefined; strip.hidden = !at;
  $("errors").replaceChildren(...(at ? at.errors : []).map((e) => { const li = make("li"), b = make("button", `✕ ${e.error.slice(0, 160)}`, "link"); b.onclick = () => vs.postMessage({ do: "go", step: e.step }); li.append(b); return li; }));
}
function values(list) {
  $("values").replaceChildren(...list.map(({ name, values: all }) => {
    const row = make("div", undefined, "lane"), steps = make("div", undefined, "steps"), off = make("button", "✕", "link");
    let on = null;
    for (const v of all.slice(-200)) { const b = make("button", v.value, "chip"); b.title = `${v.value}\nset in line ${v.line}`; b.onclick = () => vs.postMessage({ do: "go", step: v.step }); if (v.step <= at.step) on = b; steps.append(b); }
    if (on) { on.classList.add("on"); requestAnimationFrame(() => on.scrollIntoView({ block: "nearest" })); }
    off.setAttribute("aria-label", `Do not follow ${name}`); off.onclick = () => vs.postMessage({ do: "forget", name });
    row.append(make("div", name, "name"), steps, off); return row;
  }));
}
const stepAt = (e) => { const b = strip.getBoundingClientRect(); return Math.round(Math.max(0, Math.min(1, (e.clientX - b.left) / b.width)) * (overview.steps - 1)); };
/** While dragging: one request at a time, always the newest place. */
function go(step) { going = step; if (sent < 0) next(); }
function next() { if (going === null) return; sent = going; going = null; vs.postMessage({ do: "go", step: sent }); setTimeout(() => { if (sent >= 0) { sent = -1; next(); } }, 400); }
strip.onpointerdown = (e) => { if (!overview) return; strip.setPointerCapture(e.pointerId); go(stepAt(e)); };
strip.onpointermove = (e) => { if (!overview) return; const s = stepAt(e), p = overview.pieces[Math.min(overview.pieces.length - 1, Math.floor(s / overview.size))]; tip(e, `Step ${(s + 1).toLocaleString()}\n${p[2]}`); if (e.buttons) go(s); };
strip.onpointerleave = () => tip(null, "");
strip.onkeydown = (e) => { const by = { ArrowLeft: -1, ArrowRight: 1, PageUp: -50, PageDown: 50 }[e.key]; if (by && at) { e.preventDefault(); go(Math.max(0, Math.min(at.steps - 1, at.step + by))); } };
for (const id of ["back", "cause", "save"]) $(id).onclick = () => vs.postMessage({ do: id });
window.addEventListener("message", ({ data }) => {
  if (data.ended) { at = overview = null; words(); values([]); return; }
  at = data.at; if (data.overview) overview = data.overview;
  words(); values(data.values || []); show();
  if (sent >= 0) { sent = -1; next(); }
});
new ResizeObserver(show).observe(strip); words(); vs.postMessage({ do: "ready" });
