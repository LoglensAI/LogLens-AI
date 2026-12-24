// What all pages share. Text of logs and programs is only ever set as text, never as HTML.
"use strict";
const vs = acquireVsCodeApi(), $ = (id) => document.getElementById(id);
const post = (message) => vs.postMessage(message);
/** The editor speaks from the origin of this page. Nobody else is listened to. */
const hear = (f) => window.addEventListener("message", (e) => { if (e.origin === window.origin) f(e.data); });
/** Names come from programs, files and addresses, so they are keys of a Map: "constructor" is a name like any other. */
const running = (state) => ({ ...state, apps: new Map(state.apps), checks: new Map(state.checks), programs: new Map(state.programs) });

/** el("div.panel", { onclick }, child, "text", …) */
function el(spec, ...rest) {
  const [tag, ...names] = spec.split("."), e = document.createElement(tag || "div");
  if (names.length) e.className = names.join(" ");
  const first = rest[0];
  if (first && typeof first === "object" && !first.nodeType && !Array.isArray(first)) { rest.shift(); for (const [k, v] of Object.entries(first)) if (v === undefined || v === null || v === false) continue; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else if (k === "style") e.style.cssText = v; else e.setAttribute(k, v === true ? "" : v); }
  e.append(...rest.flat(3).filter((x) => x !== null && x !== undefined && x !== false && x !== ""));
  return e;
}
const PATHS = {
  cap: "M2.5 9L12 4.5 21.5 9 12 13.5zM6.5 11v4.5c3 2.4 8 2.4 11 0V11M21.5 9v5", home: "M4 11l8-7 8 7M6 9.5V20h12V9.5", replay: "M11 6l-7 6 7 6zM20 6l-7 6 7 6z", bug: "M8 9a4 4 0 018 0v5a4 4 0 01-8 0zM12 9v9M4 13h4m8 0h4M5 7l3 2m11-2l-3 2M5 19l3-2m11 2l-3-2", cut: "M12 3v5m0 8v5M8 8h8v8H8zM3 12h5m8 0h5",
  pulse: "M3 12h4l3-8 4 16 3-8h4", box: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9", gauge: "M4 18a9 9 0 1116 0M12 15l4-5", check: "M5 12.5l4.5 4.5L19 7", list: "M9 6h11M9 12h11M9 18h11M4 6l1 1 2-2M4 12l1 1 2-2M4 18l1 1 2-2",
  flask: "M9 3h6M10 3v6l-5 9a2 2 0 002 3h10a2 2 0 002-3l-5-9V3M7.5 15h9", rocket: "M12 3c4 3 5 7 4 12H8C7 10 8 6 12 3zM8 12l-3 4 3 1m8-5l3 4-3 1M10.5 19.5L12 22l1.5-2.5", gem: "M7 4h10l4 6-9 10L3 10zM3 10h18M9.5 4L8 10l4 10 4-10-1.5-6",
  globe: "M3 12a9 9 0 1018 0 9 9 0 10-18 0M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18", file: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6", play: "M7 4.5l12 7.5-12 7.5z", stop: "M6.5 6.5h11v11h-11z", close: "M6 6l12 12M18 6L6 18", warn: "M12 4l9 16H3zM12 10v4M12 17.2v.1",
  info: "M3 12a9 9 0 1018 0 9 9 0 10-18 0M12 11v5M12 8v.1", clock: "M3 12a9 9 0 1018 0 9 9 0 10-18 0M12 7v5l3.5 2", undo: "M9 7L4 12l5 5M4 12h10a6 6 0 010 12", gear: "M4 7h9m5 0h2M4 17h2m5 0h9M13 5v4M6 15v4M11 15v4M18 5v4", term: "M4 5h16v14H4zM7.5 9.5L10 12l-2.5 2.5M12.5 15H16", plus: "M12 5v14M5 12h14", save: "M5 4h11l3 3v13H5zM8 4v5h7V4M8 20v-6h8v6", redo: "M19 8a8 8 0 10.5 6M19.5 3.5V8H15",
};
const NS = "http://www.w3.org/2000/svg";
function svg(tag, attributes, ...children) { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attributes)) if (k === "style") e.style.cssText = v; else e.setAttribute(k, v); e.append(...children); return e; }
const icon = (name, kind) => svg("svg", { class: `i${kind ? ` ${kind}` : ""}`, viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: PATHS[name] || PATHS.info }));
const button = (text, onclick, { main, bad, image, disabled, title } = {}) => el(`button.btn${main ? ".main" : ""}${bad ? ".bad" : ""}`, { type: "button", onclick, disabled, title }, image && icon(image), text);
const link = (text, onclick, title) => el("button.link", { type: "button", onclick, title }, text);
const tag = (text, kind) => el(`span.tag${kind ? `.${kind}` : ""}`, text);
const css = (name) => getComputedStyle(document.body).getPropertyValue(name).trim() || "#888";
/** Canvas knows no color-mix, so let the browser work it out once per theme. */
const inks = new Map();
function ink(name) {
  if (!inks.has(name)) { const e = el("i", { hidden: true }); e.style.color = `var(${name})`; document.body.append(e); inks.set(name, getComputedStyle(e).color); e.remove(); }
  return inks.get(name);
}
new MutationObserver(() => { inks.clear(); window.dispatchEvent(new Event("theme")); }).observe(document.body, { attributes: true, attributeFilter: ["class"] });

const base = (file) => String(file).split(/[\\/]/).pop();
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour12: false });
const ago = (t) => { const s = Math.max(0, Date.now() / 1000 - t); return s < 60 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : new Date(t * 1000).toLocaleDateString(); };
const short = (n) => (n >= 10000 ? `${(n / 1000).toFixed(n >= 100000 ? 0 : 1)}k` : n >= 100 ? Math.round(n).toLocaleString("en-US") : String(Math.round(n * 10) / 10));
const size = (n) => { for (const u of ["B", "KB", "MB"]) { if (n < 1024) return `${Math.round(n)} ${u}`; n /= 1024; } return `${n.toFixed(1)} GB`; };
const many = (n, one, more = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : more}`;
const serious = (p) => /ERROR|CRITICAL|FATAL|ALERT|EMERG/.test(p.level);
function afterText(c) {
  if (!c) return "";
  const n = c.what === "saved" ? base(c.name) : c.name, s = Math.round(c.seconds);
  return `${s ? `${s} s` : "right"} after ${{ saved: `you saved ${n}`, started: `${n} started`, ended: `${n} ended`, restarted: `${n} restarted` }[c.what] || `${n} changed`}`;
}
const place = (file, line, why) => link(`${base(file)}:${line}`, () => post({ do: "open", file, line }), why || `${file}, line ${line}`);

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
/** A button that is replaced between pressing and letting go never hears the click. So nothing is
 *  redrawn while a button of the mouse is down, and nothing that looks the same as before. */
let pressed = false, waiting = null;
addEventListener("pointerdown", () => { pressed = true; }, true);
for (const over of ["pointerup", "pointercancel", "blur"]) addEventListener(over, () => { pressed = false; setTimeout(() => { const f = waiting; waiting = null; if (f && !pressed) f(); }, 60); }, true);
const calmly = (f) => () => { if (pressed) waiting = f; else f(); };
function swap(old, ...nodes) { const next = old.cloneNode(false); next.append(...nodes); if (next.outerHTML !== old.outerHTML) old.replaceChildren(...next.childNodes); }
const later = (f, wait) => { let timer = 0; return () => { if (!timer) timer = setTimeout(() => { timer = 0; f(); }, wait); }; };

/** The sign of LogLens: a ring of six parts around a lens. Each part stands for one thing that is
 *  watched; it is lit in its own colour when that is well. */
const LIT = ["#38bdf8", "#4f7bf5", "#8b5cf6", "#6366f1", "#14b8a6", "#22d3ee"];
function ring(states, middle) {
  const out = svg("svg", { class: "ring", viewBox: "0 0 200 200", role: "img", "aria-label": middle.join(" ") });
  const at = (a, r) => `${(100 + r * Math.sin((a * Math.PI) / 180)).toFixed(2)} ${(100 - r * Math.cos((a * Math.PI) / 180)).toFixed(2)}`;
  states.forEach((state, i) => {
    const from = i * 60 + 9, to = i * 60 + 51, p = svg("path", { d: `M${at(from, 84)}A84 84 0 0 1 ${at(to, 84)}`, fill: "none", "stroke-width": 17, "stroke-linecap": "round" });
    p.style.stroke = state === "bad" ? "var(--bad)" : state === "warn" ? "var(--warn)" : state === "good" ? LIT[i] : "var(--s3)";
    out.append(p);
  });
  out.append(svg("circle", { cx: 100, cy: 100, r: 64, style: "fill: var(--s1); stroke: var(--line)" }));
  if (middle[0]) { const a = svg("text", { x: 100, y: middle[1] ? 107 : 109, style: `font-size: ${middle[0].length > 4 ? 25 : 42}px; font-weight: 600; letter-spacing: -.02em` }), b = svg("text", { x: 100, y: 129, style: "font-size: 13.5px; opacity: .72" }); a.textContent = middle[0]; b.textContent = middle[1] || ""; out.append(a, b); }
  return out;
}

/** What is free here and what the paid version adds. On every page, in the same place. */
function scope(name, data, meter) {
  const s = data.SCOPE[name]; if (!s) return "";
  return el("div.scope", el("span", el("b", "Free: "), s.free, meter ? ` ${meter}` : ""),
    el("span.adds", s.adds.slice(0, 2).map(([what, plan, state]) => el("span.what", icon("gem", "violet"), el("span", what, " ", tag(state === "Planned" ? `${plan}, planned` : `${plan}, in testing`, "violet"))))),
    button("Why Premium?", () => post({ do: "page", page: "premium" })));
}
