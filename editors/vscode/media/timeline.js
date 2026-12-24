"use strict";
let at = null, overview = null, going = null, sent = -1;
const canvas = document.createElement("canvas"), strip = $("strip"); strip.append(canvas);
function show() {
  if (!at || !overview) return;
  const { steps, pieces } = overview, deep = Math.max(1, ...pieces.map((p) => p[1]));
  draw(canvas, (c, w, h) => {
    const x = (step) => (step / Math.max(1, steps - 1)) * w, wide = Math.max(1, w / pieces.length);
    for (const [step, depth, , bad] of pieces) { const high = 6 + (depth / deep) * (h - 14); c.globalAlpha = bad ? 1 : 0.4; c.fillStyle = ink(bad ? "--bad" : "--accent"); c.fillRect((step / steps) * w, h - high, Math.max(1, wide - 0.5), high); }
    c.globalAlpha = 1;
    if (at.cause !== null && at.cause !== undefined) { c.fillStyle = ink("--good"); const p = x(at.cause); c.fillRect(p - 1, 0, 2, h); c.beginPath(); c.moveTo(p + 1, 0); c.lineTo(p + 9, 4); c.lineTo(p + 1, 8); c.fill(); }
    c.fillStyle = ink("--ink"); const p = x(at.step); c.fillRect(p - 1.5, 0, 3, h); c.beginPath(); c.arc(p, 5, 5, 0, 7); c.fill();
  });
  strip.setAttribute("aria-valuemax", steps); strip.setAttribute("aria-valuenow", at.step + 1); strip.setAttribute("aria-valuetext", $("where").textContent);
}
function words() {
  $("where").textContent = at ? `Step ${(at.step + 1).toLocaleString()} of ${at.steps.toLocaleString()}: ${at.function}, line ${at.line}${at.visits > 1 ? `, ${at.visit} of ${at.visits} times` : ""}` : "Record a Python run, and it appears here. Then you can drag through it.";
  $("acts").replaceChildren(...(at ? [button("Run back", () => post({ do: "back" }), { image: "replay", title: "To the last breakpoint or error before" }), button("Go to the cause", () => post({ do: "cause" }), { main: true, image: "cut", disabled: at.cause === null || at.cause === undefined }), button("Save the run", () => post({ do: "save" }), { image: "save" }), el("span.grow"), link("Premium: share this run with your team. Planned.", () => post({ do: "premium" }))] : [button("Record and replay this file", () => post({ do: "record" }), { main: true, image: "replay" })]));
  strip.hidden = !at;
  $("errors").replaceChildren(...(at ? at.errors : []).map((e) => el("li", link(e.error.slice(0, 200), () => post({ do: "go", step: e.step }), "Go to this error"))));
}
function values(list) {
  $("values").replaceChildren(...list.map(({ name, values: all }) => {
    let on = null;
    const steps = el("div.steps", all.slice(-200).map((v) => { const b = el("button.chip", { type: "button", title: `${v.value}\nset in line ${v.line}`, onclick: () => post({ do: "go", step: v.step }) }, v.value); if (v.step <= at.step) on = b; return b; }));
    if (on) { on.classList.add("on"); requestAnimationFrame(() => on.scrollIntoView({ block: "nearest" })); }
    return el("div.follow", el("b.mono", name), steps, el("button.link", { type: "button", "aria-label": `Do not follow ${name}`, onclick: () => post({ do: "forget", name }) }, icon("close")));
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
window.addEventListener("message", ({ data }) => {
  if (data.ended) { at = overview = null; words(); values([]); return; }
  at = data.at; if (data.overview) overview = data.overview;
  words(); values(data.values || []); show();
  if (sent >= 0) { sent = -1; next(); }
});
new ResizeObserver(show).observe(strip); words(); vs.postMessage({ do: "ready" });
