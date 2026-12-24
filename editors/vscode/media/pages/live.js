"use strict";
const KEEP = 300;
let hover = null, dirty = true, logged = 0, tick = 0;
const lanes = new Map();
const keep = (l, n) => { if (l.length > n) l.splice(0, l.length - n); };

function liveEvent(e) {
  const s = S.live; if (!s) return;
  if (e.type === "tick") for (const a of e.apps) { const x = s.apps[a.name] || (s.apps[a.name] = { kind: a.kind, history: [] }); x.kind = a.kind; x.history.push([e.time, a.lines, a.errors, a.warnings, a.unread]); keep(x.history, KEEP); }
  else if (e.type === "lines") { const l = e.lines.map((t) => [e.app, t]); s.lines.push(...l); keep(s.lines, 1000); if (page === "live") addLines(l); }
  else if (e.type === "change") { s.changes.push(e); keep(s.changes, 200); }
  else if (e.type === "program") s.programs[e.name] = e;
  else if (e.type === "check") { const c = s.checks[e.address] || (s.checks[e.address] = { history: [] }); Object.assign(c, e); c.history.push([e.time, e.state === "down" ? null : e.ms]); keep(c.history, KEEP); }
  else if (e.type === "containers") { s.docker = { available: e.available, why: e.why }; s.containers = e.containers; for (const c of e.containers) if (c.memory !== undefined) { const u = s.usage[c.id] || (s.usage[c.id] = []); u.push([e.time, c.cpu === undefined ? null : c.cpu, c.memory]); keep(u, 100); } }
  dirty = true;
}
const span = (s) => Math.min(KEEP, Math.max(60, s.since ? Date.now() / 1000 - s.since : 60));

function lane(key, name, image) {
  let l = lanes.get(key);
  if (!l) {
    const canvas = el("canvas", { role: "img" });
    l = { canvas, now: el("div.now"), row: null }; l.row = el("div.lane", el("div.name", { title: name }, icon(image), el("span", name)), canvas, l.now);
    canvas.onpointermove = (e) => { const b = canvas.getBoundingClientRect(); hover = { x: (e.clientX - b.left) / b.width, key, event: e }; dirty = true; };
    canvas.onpointerleave = () => { hover = null; tip(null, ""); dirty = true; };
    $("lanes").append(l.row); lanes.set(key, l);
  }
  return l;
}
/** Bars for each second, errors as their own marks above: one error among ten thousand lines must be seen. */
function bars(c, w, h, history, end, long) {
  const most = Math.max(1, ...history.map((x) => x[1])), step = w / long, foot = h - 1, room = h - 12;
  c.fillStyle = ink("--accent"); c.globalAlpha = 0.5;
  for (const [t, n] of history) { const x = w - (end - t) * step; if (x >= 0 && n) { const high = Math.max(1.5, (n / most) * room); c.fillRect(x - step, foot - high, Math.max(1, step - 0.8), high); } }
  c.globalAlpha = 1;
  for (const [t, , bad, warn] of history) { const x = w - (end - t) * step - step / 2; if (x < 0 || !(bad || warn)) continue; c.fillStyle = ink(bad ? "--bad" : "--warn"); c.beginPath(); if (bad) c.arc(x, 5, 3.5, 0, 7); else { c.moveTo(x, 1.5); c.lineTo(x + 4, 8.5); c.lineTo(x - 4, 8.5); } c.fill(); }
}
function curve(c, w, h, points, end, long, low) {
  const values = points.map((p) => p[1]).filter((v) => v !== null), most = Math.max(low, ...values) * 1.1, parts = [[]];
  for (const [t, v] of points) { const x = w - ((end - t) / long) * w; if (x < 0) continue; if (v === null) { c.fillStyle = ink("--bad"); c.fillRect(x - 3, 2, 5, h - 4); parts.push([]); } else parts[parts.length - 1].push([x, h - 3 - (v / most) * (h - 8)]); }
  for (const p of parts) if (p.length) {
    const line = () => { c.beginPath(); p.forEach(([x, y], i) => (i ? c.lineTo(x, y) : c.moveTo(x, y))); };
    line(); c.lineTo(p[p.length - 1][0], h); c.lineTo(p[0][0], h); c.fillStyle = ink("--accent"); c.globalAlpha = 0.12; c.fill(); c.globalAlpha = 1;
    line(); c.strokeStyle = ink("--accent"); c.lineWidth = 2; c.lineJoin = "round"; c.stroke();
  }
}
const near = (list, t, within = 1.5) => list.reduce((best, x) => (Math.abs(x[0] - t) <= within && (!best || Math.abs(x[0] - t) < Math.abs(best[0] - t)) ? x : best), null);

function chart(s) {
  dirty = false;
  const end = Date.now() / 1000, long = span(s), at = hover ? end - (1 - hover.x) * long : 0, live = new Set();
  const put = (key, name, image, now, bad, label, paintLane, told) => {
    const l = lane(key, name, image); live.add(key); l.now.textContent = now; l.now.className = bad ? "now bad" : "now"; l.canvas.setAttribute("aria-label", label);
    draw(l.canvas, (c, w, h) => {
      paintLane(c, w, h); c.strokeStyle = ink("--ink2"); c.lineWidth = 1; c.setLineDash([2, 3]);
      for (const x of s.changes) if (x.what === "saved") { const p = w - ((end - x.time) / long) * w; if (p >= 0) { c.beginPath(); c.moveTo(p, 0); c.lineTo(p, h); c.stroke(); } }
      c.setLineDash([]); if (hover) { c.strokeStyle = ink("--line2"); c.beginPath(); c.moveTo(hover.x * w, 0); c.lineTo(hover.x * w, h); c.stroke(); }
    });
    if (hover && hover.key === key) tip(hover.event, `${clock(at)}\n${told() || "nothing"}${s.changes.filter((x) => Math.abs(x.time - at) < 3).map((x) => `\n${base(x.name)} ${x.what}`).join("")}`);
  };
  if (s.changes.length || s.running) put("changes", "What changed", "file", s.changes.length ? String(s.changes.length) : "", false, many(s.changes.length, "change"), (c, w, h) => {
    for (const x of s.changes) { const p = w - ((end - x.time) / long) * w; if (p < 0) continue; c.fillStyle = ink(x.what === "saved" ? "--accent" : "--ink3"); c.beginPath(); c.moveTo(p, h - 4); c.lineTo(p + 5, h - 13); c.lineTo(p - 5, h - 13); c.fill(); }
    const last = s.changes[s.changes.length - 1], p = last && w - ((end - last.time) / long) * w;
    if (last && p > 0) { c.fillStyle = ink("--ink"); c.font = `12px ${css("--font")}`; const text = `${base(last.name)} ${last.what}`, wide = c.measureText(text).width; c.fillText(text, Math.max(0, Math.min(p - wide / 2, w - wide)), 14); }
  }, () => "");
  for (const [name, a] of Object.entries(s.apps)) {
    const h = a.history, part = h.slice(-10), rate = part.reduce((n, x) => n + x[1], 0) / Math.max(1, part.length), bad = h.reduce((n, x) => n + x[2], 0);
    put(`app ${name}`, name, a.kind === "program" ? "play" : a.kind === "container" ? "box" : "file", bad ? many(bad, "error") : `${short(rate)} lines/s`, bad > 0, `${name}: ${short(rate)} lines per second, ${bad} errors`, (c, w, hh) => bars(c, w, hh, h, end, long),
      () => { const x = near(h, at); return x && `${x[1]} lines, ${x[2]} errors, ${x[3]} warnings${x[4] ? `, ${x[4]} not checked` : ""}`; });
  }
  for (const [key, k] of Object.entries(s.checks)) put(`check ${key}`, key.replace(/^https?:\/\//, ""), "globe", k.state === "down" ? "down" : `${short(k.ms)} ms`, k.state === "down", `${key}: ${k.said || `${k.ms} ms`}`, (c, w, h) => curve(c, w, h, k.history, end, long, 20),
    () => { const x = near(k.history, at, 4); return x && (x[1] === null ? "did not answer" : `answered in ${x[1]} ms`); });
  for (const [key, l] of lanes) if (!live.has(key)) { l.row.remove(); lanes.delete(key); }
}
function issue(p, index) {
  const at = p.places[p.places.length - 1];
  return el("li", icon(serious(p) ? "bug" : "warn", serious(p) ? "bad" : "warn"), el("div.issue", el("div.what", p.text.slice(0, 500)), el("div.dim.small", `${p.app}, ${p.count > 1 ? `${many(p.count, "time")}, last ` : ""}${clock(p.time)}`), p.why[0] && el("div.dim", p.why[0]),
    el("div.row", p.after && el("span.after", afterText(p.after)), at && place(at.file, at.line, p.exact ? "The line that caused it" : "The line it names"), p.detail && index !== undefined && link("Everything it said", () => post({ do: "detail", index })))));
}
function addLines(lines) {
  const log = $("log"); if (!log) return;
  const wanted = $("filter").value.toLowerCase(), part = document.createDocumentFragment();
  for (const [app, text] of lines) { if (wanted && !`${app} ${text}`.toLowerCase().includes(wanted)) continue; part.append(el(`div${/\b(?:ERROR|CRITICAL|FATAL|Traceback|\w+(?:Error|Exception):)/.test(text) ? ".bad" : ""}`, el("b", `${app}  `), text)); logged++; }
  log.append(part); while (logged > 1000 && log.firstChild) { log.firstChild.remove(); logged--; }
  if ($("follow").checked) log.scrollTop = log.scrollHeight;
}
const allLines = () => { $("log").replaceChildren(); logged = 0; addLines(S.live ? S.live.lines : []); };

PAGES.live = {
  title: "Live", say: "What does your last change do to the running application?", icon: "pulse",
  count: (S) => (S.live && S.live.running ? S.live.problems.filter((p) => serious(p) && p.time > Date.now() / 1000 - KEEP).length || "" : ""),
  leave() { clearInterval(tick); lanes.clear(); },
  show(S, root) {
    lanes.clear(); clearInterval(tick);
    root.append(el("div.stack", { id: "on" }, el("dl.facts", { id: "facts" }), el("div.split", el("div.stack", el("section.panel", el("div.top", el("h2.grow", { id: "span" }), el("span.dim.small", "A dotted line: you saved a file")), el("div", { id: "lanes" })),
      el("section.panel", el("div.top", el("h2.grow", "Log"), el("input", { id: "filter", type: "search", placeholder: "Filter", "aria-label": "Filter the log", oninput: allLines }), el("label.tick.small", el("input", { id: "follow", type: "checkbox", checked: true }), "Follow")), el("pre", { id: "log", tabindex: "0", onwheel: (e) => { if (e.deltaY < 0) $("follow").checked = false; } }))),
      el("section.panel.first", el("div.top", el("h2", "Problems")), el("ol.list.found", { id: "problems" })))),
      el("div.panel", { id: "off" }, el("div.empty", el("h2", { id: "offsay" }), el("p", "Start your program here, or only watch what runs already: the log files of this project and the containers of this computer. When something breaks, LogLens names the file you saved just before."), el("div.row", button("Watch my application", () => post({ do: "command", command: "loglens.live.start" }), { main: true, image: "play" }), button("Add a web address", () => post({ do: "address" }), { image: "globe" })))));
    allLines(); tick = setInterval(() => { if (dirty || !hover) this.update(S); }, 1000);
    const loop = () => { if (page !== "live") return; if (dirty && S.live && S.live.running && !document.hidden) chart(S.live); requestAnimationFrame(loop); }; loop();
  },
  update(S) {
    const s = S.live, on = s && s.running; $("on").hidden = !on; $("off").hidden = Boolean(on);
    $("acts").replaceChildren(...(on ? [button("Add a web address", () => post({ do: "address" }), { image: "plus" }), button("Load check", () => go("load"), { image: "gauge" }), button("Stop", () => post({ do: "command", command: "loglens.live.stop" }), { image: "stop" })] : []));
    $("offsay").textContent = s && s.since ? "Stopped" : "Nothing is being watched"; $("say").textContent = this.say;
    if (!on) return;
    const now = Date.now() / 1000, recent = s.problems.filter((p) => p.time > now - KEEP), bad = recent.filter(serious), last = bad[bad.length - 1], apps = Object.values(s.apps), rate = apps.reduce((n, a) => n + a.history.slice(-10).reduce((m, x) => m + x[1], 0) / Math.max(1, Math.min(10, a.history.length)), 0), checks = Object.values(s.checks), slow = checks.reduce((m, c) => (c.state === "down" ? m : Math.max(m, c.ms || 0)), 0), run = s.containers.filter((c) => c.state === "running").length;
    if (last) $("say").textContent = `${many(bad.length, "problem")}${last.after ? `, the last began ${afterText(last.after)}` : ""}.`;
    const fact = (name, value, more, kind) => el("div", el("dt", name), el(`dd${kind ? `.${kind}` : ""}`, value, more && el("small", ` ${more}`)));
    $("facts").replaceChildren(fact("Problems", String(bad.length), "in 5 min", bad.length ? "bad" : "good"), fact("Lines", short(rate), "per second"), fact("Slowest address", checks.length ? (checks.some((c) => c.state === "down") ? "down" : short(slow)) : "–", checks.length && !checks.some((c) => c.state === "down") ? "ms" : "", checks.some((c) => c.state === "down") ? "bad" : ""), fact("Containers", s.docker.available === false ? "–" : String(run), s.docker.available === false ? "no Docker" : "running"));
    $("span").textContent = span(s) < KEEP ? "Since the start" : "The last five minutes";
    const sign = s.problems.map((p) => `${p.time}${p.count}`).join();
    if (this.sign !== sign || !$("problems").firstChild) { this.sign = sign; $("problems").replaceChildren(...(s.problems.length ? s.problems.map((p, i) => [p, i]).slice(-60).reverse().map(([p, i]) => issue(p, i)) : [el("li", icon("check", "good"), el("span.dim", "None. A new one shows up here when it begins."))])); }
    chart(s);
  },
};
new ResizeObserver(() => { dirty = true; }).observe(document.body);
