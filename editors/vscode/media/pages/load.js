"use strict";
let form = { url: "", users: 20, seconds: 10, limit: false, mine: false };
function loadEvent(e) {
  const l = S.load;
  if (e.start) S.load = { seconds: [], stages: [], during: [], state: "running", limit: e.limit };
  else if (e.address) { form.url = e.address; mounted = null; }
  else if (e.trouble) Object.assign(l, { state: "failed", text: e.trouble });
  else if (e.stopped || e.done) { if (l.state === "running") l.state = "stopped"; }
  else if (e.type === "second") l.seconds.push(e);
  else if (e.type === "stage") l.stages.push(e);
  else if (e.type === "result" || e.type === "limit") Object.assign(l, { state: "done", result: e });
  else if (e.level) (l.during || (l.during = [])).push(e);
}
function loadChart(canvas, list, key, unit) {
  canvas.style.height = "150px";
  canvas.onpointermove = (e) => { const b = canvas.getBoundingClientRect(), i = Math.round(((e.clientX - b.left - 48) / (b.width - 56)) * (list.length - 1)), x = list[Math.max(0, Math.min(list.length - 1, i))]; if (x) tip(e, `Second ${Math.round(x.at)}, ${many(x.users, "user")}\n${short(x[key])} ${unit}\n${x.failed} failed`); };
  canvas.onpointerleave = () => tip(null, "");
  requestAnimationFrame(() => draw(canvas, (c, w, h) => {
    if (!list.length) return;
    const most = Math.max(1, ...list.map((x) => x[key])) * 1.1, x = (i) => 48 + (i / Math.max(1, list.length - 1)) * (w - 56), y = (v) => h - 8 - (v / most) * (h - 20);
    c.font = `12px ${css("--font")}`; c.fillStyle = ink("--ink2"); c.strokeStyle = ink("--line"); c.lineWidth = 1; c.textAlign = "right";
    for (const v of [0, most / 2.2, most / 1.1]) { c.fillText(short(v), 40, y(v) + 4); c.beginPath(); c.moveTo(48, y(v)); c.lineTo(w - 8, y(v)); c.stroke(); }
    const line = () => { c.beginPath(); list.forEach((s, i) => (i ? c.lineTo(x(i), y(s[key])) : c.moveTo(x(i), y(s[key])))); };
    line(); c.lineTo(x(list.length - 1), y(0)); c.lineTo(x(0), y(0)); c.fillStyle = ink("--accent"); c.globalAlpha = 0.12; c.fill(); c.globalAlpha = 1;
    line(); c.strokeStyle = ink("--accent"); c.lineWidth = 2; c.lineJoin = "round"; c.stroke();
    c.fillStyle = ink("--bad"); list.forEach((s, i) => { if (s.failed) { c.beginPath(); c.arc(x(i), y(s[key]), 4, 0, 7); c.fill(); } });
  }));
}
PAGES.load = {
  title: "Load check", say: "How many users does your application take before it gets slow or fails?", icon: "gauge",
  show(S, root) {
    const l = S.load, on = l.state === "running", L = S.plans.LIMITS, set = (k, f = (x) => x) => (e) => { form[k] = f(e.target.type === "checkbox" ? e.target.checked : e.target.value); if (k === "limit") paint(); };
    if (!form.url) form.url = (S.context.addresses || [])[0] || "http://localhost:3000/";
    const over = !form.limit && (form.users > L.loadUsers || form.seconds > L.loadSeconds);
    root.append(el("section.panel", el("form.in.row", { onsubmit: (e) => { e.preventDefault(); post(on ? { do: "loadstop" } : { do: "load", ...form }); }, style: "align-items: flex-end" },
      el("label.field.wide", "Address", el("input", { id: "url", type: "url", required: true, value: form.url, oninput: set("url") })), el("label.field", `Users, up to ${L.loadUsers}`, el("input", { id: "users", type: "number", min: "1", value: String(form.users), disabled: form.limit, onchange: (e) => { set("users", Number)(e); paint(); } })), el("label.field", `Seconds, up to ${L.loadSeconds}`, el("input", { id: "seconds", type: "number", min: "1", value: String(form.seconds), onchange: (e) => { set("seconds", Number)(e); paint(); } })),
      el(`button.btn${on ? "" : ".main"}`, { type: "submit", disabled: over && !on }, icon(on ? "stop" : "play"), on ? "Stop" : "Start")),
      el("div.in.row", { style: "" }, el("label.tick", el("input", { type: "checkbox", checked: form.limit, onchange: set("limit") }), "Find the limit: more and more users"), el("label.tick", el("input", { type: "checkbox", checked: form.mine, onchange: set("mine") }), "This server is mine (needed for other computers)"))));
    if (over) root.append(el("div.panel", el("div.in.row", icon("gem"), el("div.grow", el("b", `The free extension goes to ${L.loadUsers} users and ${L.loadSeconds} seconds.`), el("div.dim", "Premium plays more users from several computers. That is planned. In the terminal there is no limit:"), el("code.mono", `loglens load ${form.url} --users ${form.users} --for ${form.seconds}s`)), button("Run it in the terminal", () => post({ do: "loadterminal", ...form }), { image: "term" }), button("Why Premium?", () => go("premium")))));
    if (l.state === "failed") root.append(el("div.panel", el("div.empty", el("h2", "It did not run"), el("p", l.text))));
    if (!l.state) return void root.append(el("div.panel", el("div.empty", el("h2", "Start with your own computer"), el("p", "Each user asks again as soon as it has its answer, so 50 users here are many more people. The result is compared with your last check of the same address. Load on a server of somebody else is an attack."))));
    const r = l.result, best = r && r.best, last = l.seconds[l.seconds.length - 1], fact = (n, v, more, kind) => el("div", el("dt", n), el(`dd${kind ? `.${kind}` : ""}`, v, more && el("small", ` ${more}`)));
    if (r && r.type === "limit") root.append(el("section.panel", el("div.in", el("h1", best ? `It takes about ${short(best.per_second)} requests per second` : "It does not take one user"), el("p.dim", best ? `With ${many(best.users, "user")} at once. Then: ${r.why}.` : r.why))));
    else if (r) { const b = r.before, change = b && b.p95 ? Math.round((r.p95 / b.p95 - 1) * 100) : null, said = Object.entries(r.problems).map(([k, n]) => `${n} times ${k}`).concat(Object.entries(r.codes).filter(([k]) => k >= 500 || k === "429").map(([k, n]) => `${n} times status ${k}`)).join(", ");
      root.append(el("dl.facts", fact("Requests per second", short(r.per_second)), fact("Half answered within", r.p50 ? short(r.p50) : "–", r.p50 ? "ms" : ""), fact("95 of 100 within", r.p50 ? short(r.p95) : "–", r.p50 ? "ms" : ""), fact("Failed", `${(r.failed_share * 100).toFixed(1)}%`, said, r.failed ? "bad" : "good"), fact("Since last time", change === null ? "first check" : Math.abs(change) < 10 ? "the same" : `${Math.abs(change)}%`, change === null || Math.abs(change) < 10 ? "" : change > 0 ? "slower" : "faster", change > 30 ? "bad" : change < -9 ? "good" : "")));
    } else if (last) root.append(el("dl.facts", fact("Requests per second", short(last.per_second)), fact("95 of 100 within", short(last.p95), "ms"), fact("Users", String(last.users)), fact("Failed", String(last.failed), "", last.failed ? "bad" : "")));
    if (l.seconds.length) { const a = el("canvas"), b = el("canvas"); root.append(el("div.split", { style: "" }, el("section.panel", el("div.top", el("h2", "Requests per second")), el("div.in", a)), el("section.panel", el("div.top", el("h2", "95 of 100 are answered within")), el("div.in", b)))); loadChart(a, l.seconds, "per_second", "per second"); loadChart(b, l.seconds, "p95", "ms"); }
    else if (on) root.append(el("div.panel", el("div.wait", "Starting the first users.")));
    if (l.stages.length) root.append(el("section.panel.scroll", el("table", el("tr", ["Users", "Requests per second", "Half within", "95 of 100 within", "Failed"].map((x, i) => el(`th${i ? ".r" : ""}`, x))), l.stages.map((s) => el("tr", el("td", String(s.users)), el("td.r", short(s.per_second)), el("td.r", `${short(s.p50)} ms`), el("td.r", `${short(s.p95)} ms`), el(`td.r${s.ok ? "" : ".bad"}`, `${(s.failed_share * 100).toFixed(1)}%`))))));
    if ((l.during || []).length) root.append(el("section.panel", el("div.top", el("h2", "New in your application during this check")), el("ol.list", l.during.slice(-20).reverse().map((p) => issue(p)))));
  },
};
