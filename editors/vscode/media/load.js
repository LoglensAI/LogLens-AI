"use strict";
let seconds = [], stages = [], running = false, limit = false;
const charts = {};
function chart(key, title, unit) {
  const box = make("div"), canvas = document.createElement("canvas"); canvas.setAttribute("role", "img");
  box.append(make("h2", title), canvas); $("charts").append(box);
  canvas.onpointermove = (e) => { const b = canvas.getBoundingClientRect(), i = Math.round(((e.clientX - b.left - 44) / (b.width - 50)) * (seconds.length - 1)), x = seconds[Math.max(0, Math.min(seconds.length - 1, i))]; if (x) tip(e, `Second ${Math.round(x.at)}, ${x.users} users\n${short(x[key])} ${unit}\n${x.failed} failed`); };
  canvas.onpointerleave = () => tip(null, "");
  charts[key] = { canvas, title, unit };
}
chart("per_second", "Requests per second", "per second"); chart("p95", "95 of 100 are answered within (ms)", "ms");
function show() {
  for (const [key, { canvas, title, unit }] of Object.entries(charts)) draw(canvas, (c, w, h) => {
    if (!seconds.length) return;
    const most = Math.max(1, ...seconds.map((x) => x[key])) * 1.1, x = (i) => 44 + (i / Math.max(1, seconds.length - 1)) * (w - 50), y = (v) => h - 6 - (v / most) * (h - 16);
    c.font = `11px ${color("--vscode-font-family")}`; c.fillStyle = color("--dim"); c.strokeStyle = color("--line"); c.lineWidth = 1; c.textAlign = "right";
    for (const v of [0, most / 2.2, most / 1.1]) { c.fillText(short(v), 38, y(v) + 4); c.beginPath(); c.moveTo(44, y(v)); c.lineTo(w - 6, y(v)); c.stroke(); }
    c.strokeStyle = color("--mark"); c.lineWidth = 2; c.lineJoin = "round"; c.beginPath(); seconds.forEach((s, i) => (i ? c.lineTo(x(i), y(s[key])) : c.moveTo(x(i), y(s[key])))); c.stroke();
    c.fillStyle = color("--bad"); seconds.forEach((s, i) => { if (s.failed) { c.beginPath(); c.arc(x(i), y(s[key]), 4, 0, 7); c.fill(); } });
    canvas.setAttribute("aria-label", `${title}: last ${short(seconds[seconds.length - 1][key])} ${unit}`);
  });
}
function table() {
  const t = $("stages"); t.hidden = !stages.length; if (!stages.length) return;
  const head = make("tr"); for (const x of ["Users", "Requests per second", "Half within", "95 of 100 within", "Failed"]) head.append(make("th", x));
  t.replaceChildren(head, ...stages.map((s) => { const r = make("tr"); for (const x of [s.users, short(s.per_second), `${short(s.p50)} ms`, `${short(s.p95)} ms`, `${s.ok ? "" : "✕ "}${(s.failed_share * 100).toFixed(1)}%`]) r.append(make("td", String(x))); return r; }));
}
function answer(big, ...lines) { const r = $("result"); r.hidden = false; r.replaceChildren(make("div", big, "big"), ...lines.filter(Boolean).map((x) => make("p", x))); }
function state(on) { running = on; $("go").textContent = on ? "Stop" : "Start"; $("say").textContent = on ? "Checking…" : "Load check"; }
$("form").onsubmit = (e) => {
  e.preventDefault(); if (running) return vs.postMessage({ do: "stop" });
  seconds = []; stages = []; limit = $("limit").checked; table(); $("result").hidden = true; $("during").hidden = true; $("problems").replaceChildren(); $("charts").hidden = false; state(true);
  return vs.postMessage({ do: "go", url: $("url").value, users: $("users").value, seconds: $("seconds").value, limit, mine: $("mine").checked });
};
$("limit").onchange = () => { $("users").disabled = $("limit").checked; };
window.addEventListener("message", ({ data }) => {
  if (data.address) $("url").value = data.address;
  if (data.failed) { state(false); $("charts").hidden = true; answer("It did not run", data.failed); }
  if (data.done || data.stopped) state(false);
  const e = data.event; if (!e) return;
  if (e.type === "second") { seconds.push(e); show(); }
  else if (e.type === "stage") { stages.push(e); table(); }
  else if (e.type === "limit") { state(false); if (e.best) answer(`It takes about ${short(e.best.per_second)} requests per second`, `With ${e.best.users} users at once; 95 of 100 are answered within ${short(e.best.p95)} ms.`, `Then: ${e.why}.`); else answer("It does not take one user", e.why); }
  else if (e.type === "result") {
    state(false);
    const b = e.before, change = b && b.p95 ? Math.round((e.p95 / b.p95 - 1) * 100) : null, failed = Object.entries(e.problems).map(([k, n]) => `${n} times ${k}`).concat(Object.entries(e.codes).filter(([k]) => k >= 500 || k === "429").map(([k, n]) => `${n} times status ${k}`)).join(", ");
    answer(`${short(e.per_second)} requests per second`, e.p50 ? `Half were answered within ${short(e.p50)} ms, 95 of 100 within ${short(e.p95)} ms, 99 within ${short(e.p99)} ms.` : "",
      e.failed ? `✕ ${(e.failed_share * 100).toFixed(1)}% failed: ${failed}` : "✓ None failed.", change === null ? "" : Math.abs(change) < 10 ? "As fast as last time." : `${e.slower ? "⚠ " : ""}${Math.abs(change)}% ${change > 0 ? "slower" : "faster"} than last time.`);
  } else if (e.level) { $("during").hidden = false; $("problems").prepend(problem(e)); }
});
new ResizeObserver(show).observe($("charts")); vs.postMessage({ do: "ready" });
