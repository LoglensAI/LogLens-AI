"use strict";
PAGES.containers = {
  title: "Containers", say: "What each one uses, how it is, and why one ended.", icon: "box",
  count: (S) => (S.live && S.live.running ? S.live.containers.filter((c) => c.problem).length || "" : ""),
  show(S, root) {
    const s = S.live;
    if (!s || !s.running) return void root.append(el("div.panel", el("div.empty", el("h2", "Not looked at yet"), el("p", "Watching starts together with Live. You need not start a program for it."), button("Watch my containers", () => post({ do: "command", command: "loglens.live.start" }), { main: true, image: "play" }))));
    if (s.docker.available === false) return void root.append(el("div.panel", el("div.empty", el("h2", "Docker cannot be reached"), el("p", s.docker.why))));
    if (!s.containers.length) return void root.append(el("div.panel", el("div.empty", el("h2", s.docker.available === null ? "Looking…" : "There are no containers"), el("p", "New ones show up here by themselves."))));
    const run = s.containers.filter((c) => c.state === "running"), ill = s.containers.filter((c) => c.problem), used = run.reduce((n, c) => n + (c.memory || 0), 0);
    root.append(el("dl.facts", el("div", el("dt", "Running"), el("dd", `${run.length} `, el("small", `of ${s.containers.length}`))), el("div", el("dt", "With a problem"), el(`dd${ill.length ? ".bad" : ".good"}`, String(ill.length))), el("div", el("dt", "Memory of all"), el("dd", size(used))), el("div", el("dt", "Processor of all"), el("dd", `${short(run.reduce((n, c) => n + (c.cpu || 0), 0))} `, el("small", "%")))));
    if (ill.length) root.append(el("section.panel", el("div.top", el("h2", "What is wrong")), el("ul.list", ill.map((c) => el("li", icon("warn", "bad"), el("div.grow", el("b", c.name), el("div", c.problem), el("div.dim", c.advice)), button("Log", () => post({ do: "container", what: "logs", name: c.name })))))));
    const act = (c, what, image, text) => { const b = button("", () => post({ do: "container", what, name: c.name }), { image, title: `${text} ${c.name}` }); b.setAttribute("aria-label", `${text} ${c.name}`); return b; };
    root.append(el("section.panel.scroll", el("table", el("tr", ["Container", "State", "Memory", "", "Processor", "Restarts", ""].map((x, i) => el(`th${i === 4 || i === 5 ? ".r" : ""}`, x))), s.containers.map((c) => {
      const own = c.limit && c.memory !== undefined, share = own ? c.memory / c.limit : 0, bar = el("i"); bar.style.width = `${Math.min(100, Math.max(1, share * 100))}%`;
      return el("tr", el("td", el("b", c.name), el("div.dim.small", `${c.image}${c.ports.length ? `, port ${c.ports.join(", ")}` : ""}`)), el("td", tag(c.health && c.state === "running" ? c.health : c.state, c.problem ? "bad" : c.state === "running" ? "good" : "")), el("td.num", c.memory === undefined ? "" : own ? `${size(c.memory)} of ${size(c.limit)}` : size(c.memory)), el("td", own && el(`div.meter${share > 0.9 ? ".bad" : share > 0.75 ? ".warn" : ""}`, bar)), el("td.r", c.cpu === undefined ? "" : `${c.cpu}%`), el("td.r", c.restarts ? String(c.restarts) : ""),
        el("td.r", el("div.row", { style: "" }, act(c, "logs", "file", "Log of"), c.state === "running" ? [act(c, "restart", "redo", "Restart"), act(c, "stop", "stop", "Stop")] : act(c, "start", "play", "Start"))));
    }))));
  },
};
