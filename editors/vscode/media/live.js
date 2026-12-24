"use strict";
const KEEP = 300;
let SPAN = 60, s = null, hover = null, dirty = true, logged = 0;
const lanes = new Map();

function lane(key, name) {
  let l = lanes.get(key);
  if (!l) {
    const row = make("div", undefined, "lane");
    l = { row, name: make("div", name, "name"), canvas: document.createElement("canvas"), now: make("div", "", "now"), seen: 0 };
    l.name.title = name; l.canvas.setAttribute("role", "img");
    l.canvas.onpointermove = (e) => { const b = l.canvas.getBoundingClientRect(); hover = { x: (e.clientX - b.left) / b.width, key, event: e }; dirty = true; };
    l.canvas.onpointerleave = () => { hover = null; tip(null, ""); dirty = true; };
    row.append(l.name, l.canvas, l.now); $("chart").append(row); lanes.set(key, l);
  }
  return l;
}
/** Bars for each second, errors as their own marks above: one error among ten thousand lines must be seen. */
function bars(c, w, h, history, end) {
  const most = Math.max(1, ...history.map((x) => x[1])), step = w / SPAN, base = h - 1, room = h - 11;
  c.fillStyle = color("--dim"); c.globalAlpha = 0.55;
  for (const [t, n] of history) { const x = w - (end - t) * step; if (x >= 0 && n) { const high = Math.max(1, (n / most) * room); c.fillRect(x - step, base - high, Math.max(1, step - 0.6), high); } }
  c.globalAlpha = 1;
  for (const [t, , bad, warn] of history) { const x = w - (end - t) * step - step / 2; if (x < 0 || !(bad || warn)) continue; c.fillStyle = color(bad ? "--bad" : "--warn"); c.beginPath(); if (bad) c.arc(x, 5, 3.5, 0, 7); else { c.moveTo(x, 1.5); c.lineTo(x + 4, 8.5); c.lineTo(x - 4, 8.5); } c.fill(); }
}
function curve(c, w, h, points, end, low) {
  const values = points.map((p) => p[1]).filter((v) => v !== null), most = Math.max(low, ...values) * 1.1;
  c.strokeStyle = color("--mark"); c.lineWidth = 2; c.lineJoin = "round"; c.beginPath(); let pen = false;
  for (const [t, v] of points) { const x = w - ((end - t) / SPAN) * w; if (x < 0) continue; if (v === null) { pen = false; c.save(); c.fillStyle = color("--bad"); c.fillRect(x - 3, 2, 5, h - 4); c.restore(); continue; } const y = h - 3 - (v / most) * (h - 8); if (pen) c.lineTo(x, y); else c.moveTo(x, y); pen = true; }
  c.stroke();
}
function shared(c, w, h, end) {
  c.strokeStyle = color("--mark"); c.lineWidth = 1; c.setLineDash([2, 3]);
  for (const x of s.changes) if (x.what === "saved") { const at = w - ((end - x.time) / SPAN) * w; if (at >= 0) { c.beginPath(); c.moveTo(at, 0); c.lineTo(at, h); c.stroke(); } }
  c.setLineDash([]);
  if (hover) { c.strokeStyle = color("--dim"); c.beginPath(); c.moveTo(hover.x * w, 0); c.lineTo(hover.x * w, h); c.stroke(); }
}
const near = (list, t, within = 1.5) => list.reduce((best, x) => (Math.abs(x[0] - t) <= within && (!best || Math.abs(x[0] - t) < Math.abs(best[0] - t)) ? x : best), null);

function show() {
  dirty = false;
  if (!s) return;
  const end = Date.now() / 1000;
  SPAN = Math.min(KEEP, Math.max(60, s.since ? end - s.since : 60));
  $("span").textContent = SPAN < KEEP ? "Since the start" : "The last five minutes";
  const at = hover ? end - (1 - hover.x) * SPAN : 0, live = new Set(); // lanes
  const put = (key, name, now, bad, label, paint, told) => {
    const l = lane(key, name); live.add(key); l.now.textContent = now; l.now.className = bad ? "now bad" : "now"; l.canvas.setAttribute("aria-label", label);
    draw(l.canvas, (c, w, h) => { paint(c, w, h); shared(c, w, h, end); });
    if (hover && hover.key === key) tip(hover.event, `${clock(at)}\n${told() || "nothing"}${s.changes.filter((x) => Math.abs(x.time - at) < 3).map((x) => `\n${x.name.split(/[\\/]/).pop()} ${x.what}`).join("")}`);
  };
  if (s.running || s.changes.length) put("changes", "What changed", s.changes.length ? String(s.changes.length) : "", false, `${s.changes.length} changes`, (c, w, h) => {
    for (const x of s.changes) { const p = w - ((end - x.time) / SPAN) * w; if (p < 0) continue; c.fillStyle = color(x.what === "saved" ? "--mark" : "--dim"); c.beginPath(); c.moveTo(p, h - 4); c.lineTo(p + 5, h - 13); c.lineTo(p - 5, h - 13); c.fill(); }
    const last = s.changes[s.changes.length - 1], p = last && w - ((end - last.time) / SPAN) * w;
    if (last && p > 0) { c.fillStyle = color("--vscode-foreground"); c.font = `11px ${color("--vscode-font-family")}`; const text = `${last.name.split(/[\\/]/).pop()} ${last.what}`, wide = c.measureText(text).width; c.fillText(text, Math.max(0, Math.min(p - wide / 2, w - wide)), 13); }
  }, () => "");
  for (const [name, a] of Object.entries(s.apps)) {
    const h = a.history, part = h.slice(-10), rate = part.reduce((n, x) => n + x[1], 0) / Math.max(1, part.length), bad = h.reduce((n, x) => n + x[2], 0);
    put(`app ${name}`, name, bad ? `✕ ${short(bad)} errors` : `${short(rate)} lines/s`, bad > 0, `${name}: ${short(rate)} lines per second, ${bad} errors in five minutes`, (c, w, hh) => bars(c, w, hh, h, end),
      () => { const x = near(h, at); return x && `${x[1]} lines, ${x[2]} errors, ${x[3]} warnings${x[4] ? `, ${x[4]} not checked` : ""}`; });
  }
  for (const [key, k] of Object.entries(s.checks)) put(`check ${key}`, key.replace(/^https?:\/\//, ""), k.state === "down" ? "✕ down" : `${short(k.ms)} ms`, k.state === "down", `${key}: ${k.said || `${k.ms} ms`}`, (c, w, h) => curve(c, w, h, k.history, end, 20),
    () => { const x = near(k.history, at, 4); return x && (x[1] === null ? "did not answer" : `answered in ${x[1]} ms`); });
  for (const c of s.containers) {
    const u = s.usage[c.id]; if (c.state !== "running" && c.state !== "restarting" && c.since < s.since) continue; // an old story: the list has it
    const limit = c.memory_limit;
    put(`box ${c.id}`, `▣ ${c.name}`, c.state === "running" ? size(c.memory || 0) : `✕ ${c.state}`, Boolean(c.problem), `${c.name}: ${c.problem || `memory ${size(c.memory || 0)}`}`, (x, w, h) => curve(x, w, h, (u || []).map((p) => [p[0], p[2]]), end, limit && limit < 64 * 2 ** 30 && c.memory > limit / 4 ? limit : 8 << 20),
      () => { const x = near(u || [], at, 4); return [x && `memory ${size(x[2])}${x[1] === null ? "" : `, ${x[1]}% CPU`}`, c.problem].filter(Boolean).join("\n"); });
  }
  for (const [key, l] of lanes) if (!live.has(key)) { l.row.remove(); lanes.delete(key); }
}
function words() {
  const recent = s.problems.filter((p) => p.time > Date.now() / 1000 - KEEP), bad = recent.filter((p) => /ERROR|CRITICAL|FATAL/.test(p.level)), last = bad[bad.length - 1];
  const busy = Object.keys(s.apps).length + Object.keys(s.checks).length + s.containers.length;
  $("say").textContent = !s.running ? (s.since ? "Stopped" : "Not started") : last ? `${bad.length} ${bad.length === 1 ? "problem" : "problems"}${last.after ? `, the last began ${afterText(last.after)}` : ""}` : busy ? "No problems" : "Listening";
  $("sub").textContent = !s.running ? "Start your application here, or start this alone to watch the log files and containers of the project." : !busy ? "Nothing has written a line yet." : s.docker.available === false ? s.docker.why : "Dotted lines show when you saved a file.";
  $("toggle").textContent = s.running ? "Stop" : "Start"; $("toggle").className = s.running ? "quiet" : "";
}
function problems() {
  const list = $("problems"); list.replaceChildren(...s.problems.map((p, i) => [p, i]).slice(-60).reverse().map(([p, i]) => problem(p, i)));
  if (!s.problems.length) list.append(make("li", s.running ? "None. New ones show up here when they begin." : "", "dim"));
}
function addLines(lines) {
  const log = $("log"), wanted = $("filter").value.toLowerCase(), part = document.createDocumentFragment();
  for (const [app, text] of lines) { if (wanted && !`${app} ${text}`.toLowerCase().includes(wanted)) continue; const d = make("div", undefined, /\b(?:ERROR|CRITICAL|FATAL|Traceback|\w+(?:Error|Exception):)/.test(text) ? "bad" : ""); d.append(make("b", `${app}  `), text); part.append(d); logged++; }
  log.append(part);
  while (logged > 1000 && log.firstChild) { log.firstChild.remove(); logged--; }
  if ($("follow").checked) log.scrollTop = log.scrollHeight;
}
function allLines() { $("log").replaceChildren(); logged = 0; addLines(s.lines); }

window.addEventListener("message", ({ data }) => {
  if (data.state) { s = data.state; words(); problems(); allLines(); dirty = true; return; }
  if (data.problems && s) { s.problems = data.problems; problems(); words(); return; }
  const e = data.event; if (!e || !s) return;
  const keep = (l, n) => { if (l.length > n) l.splice(0, l.length - n); };
  if (e.type === "tick") for (const a of e.apps) { const x = s.apps[a.name] || (s.apps[a.name] = { kind: a.kind, history: [] }); x.history.push([e.time, a.lines, a.errors, a.warnings, a.unread]); keep(x.history, KEEP); }
  else if (e.type === "lines") { const l = e.lines.map((t) => [e.app, t]); s.lines.push(...l); keep(s.lines, 1000); addLines(l); }
  else if (e.type === "change") { s.changes.push(e); keep(s.changes, 200); }
  else if (e.type === "check") { const c = s.checks[e.address] || (s.checks[e.address] = { history: [] }); Object.assign(c, e); c.history.push([e.time, e.state === "down" ? null : e.ms]); keep(c.history, KEEP); }
  else if (e.type === "containers") { s.docker = { available: e.available, why: e.why }; s.containers = e.containers; for (const c of e.containers) if (c.memory !== undefined) { const u = s.usage[c.id] || (s.usage[c.id] = []); u.push([e.time, c.cpu === undefined ? null : c.cpu, c.memory]); keep(u, 100); } }
  words(); dirty = true;
});
$("toggle").onclick = () => vs.postMessage({ do: "toggle" }); $("address").onclick = () => vs.postMessage({ do: "address" }); $("load").onclick = () => vs.postMessage({ do: "load", address: Object.keys((s && s.checks) || {})[0] });
$("filter").oninput = allLines; $("log").onwheel = (e) => { if (e.deltaY < 0) $("follow").checked = false; };
new ResizeObserver(() => { dirty = true; }).observe(document.body);
setInterval(() => { dirty = true; }, 1000);
(function loop() { if (dirty && !document.hidden) show(); requestAnimationFrame(loop); })();
vs.postMessage({ do: "ready" });
