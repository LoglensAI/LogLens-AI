"use strict";
const vs = acquireVsCodeApi(), $ = (id) => document.getElementById(id);
const make = (tag, text, name) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (name) e.className = name; return e; };
const color = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#888";
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false });
const short = (n) => (n >= 10000 ? `${Math.round(n / 1000)}k` : n >= 100 ? Math.round(n).toLocaleString() : String(Math.round(n * 10) / 10));
const size = (n) => { for (const u of ["B", "KB", "MB"]) { if (n < 1024) return `${Math.round(n)} ${u}`; n /= 1024; } return `${n.toFixed(1)} GB`; };
const afterText = (c) => { if (!c) return ""; const n = c.what === "saved" ? c.name.split(/[\\/]/).pop() : c.name; return `${Math.round(c.seconds)} s after ${{ saved: `you saved ${n}`, started: `${n} started`, ended: `${n} ended`, restarted: `${n} restarted` }[c.what] || `${n} changed`}`; };

/** A canvas in the size it has on the screen, sharp on every display. */
function draw(canvas, paint) {
  const w = canvas.clientWidth, h = canvas.clientHeight, r = window.devicePixelRatio || 1;
  if (!w || !h) return;
  if (canvas.width !== Math.round(w * r) || canvas.height !== Math.round(h * r)) { canvas.width = Math.round(w * r); canvas.height = Math.round(h * r); }
  const c = canvas.getContext("2d"); c.setTransform(r, 0, 0, r, 0, 0); c.clearRect(0, 0, w, h); paint(c, w, h);
}
function tip(event, text) {
  const t = $("tip"); t.hidden = !text; if (!text) return;
  t.textContent = text;
  t.style.left = `${Math.max(4, Math.min(event.clientX + 12, innerWidth - t.offsetWidth - 8))}px`;
  t.style.top = `${event.clientY + 16 + t.offsetHeight > innerHeight ? event.clientY - t.offsetHeight - 10 : event.clientY + 16}px`;
}
function problem(p, index) {
  const li = make("li"), bad = /ERROR|CRITICAL|FATAL|ALERT|EMERG/.test(p.level), top = make("div");
  top.append(make("span", `${bad ? "✕" : "⚠"} ${p.level}`, `level ${bad ? "bad" : "warn"}`), make("span", ` ${p.app}, ${p.count > 1 ? `${p.count} times, last ` : ""}${clock(p.time)}`, "dim"));
  li.append(top, make("div", p.text.slice(0, 600)));
  if (p.after) li.append(make("span", afterText(p.after), "after"));
  for (const w of p.why.slice(0, 1)) if (w) li.append(make("div", w, "dim"));
  const row = make("div", undefined, "row"), place = p.places[p.places.length - 1];
  if (place) { const b = make("button", `${place.file.split(/[\\/]/).pop()}:${place.line}`, "link"); b.title = p.exact ? "The line that caused it" : "The line it names"; b.onclick = () => vs.postMessage({ do: "open", file: place.file, line: place.line }); row.append(b); }
  if (p.detail && index !== undefined) { const b = make("button", "Everything it said", "link"); b.onclick = () => vs.postMessage({ do: "detail", index }); row.append(b); }
  if (row.childNodes.length) li.append(row);
  return li;
}
