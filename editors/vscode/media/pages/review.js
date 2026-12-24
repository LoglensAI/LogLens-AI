"use strict";
PAGES.review = {
  title: "Review", say: "What to read first in your change, and what is wrong with it.", icon: "list",
  count: (S) => { const d = S.results.review && S.results.review.data; return d && d.findings.length ? d.findings.length : ""; },
  show(S, root) {
    tool(S, root, "review", {
      start: "Review my change", first: "Everything you changed since the last commit, or since the main branch.", wait: "Reading your change.",
      result(d, out) {
        const by = (s) => d.findings.filter((f) => f.severity === s).length, read = d.files.filter((f) => !f.skim), most = Math.max(1, ...read.map((f) => f.risk)), full = (p) => `${S.context.folder}/${p}`;
        out.append(el("dl.facts", el("div", el("dt", "Serious"), el(`dd${by("high") ? ".bad" : ""}`, String(by("high")))), el("div", el("dt", "Worth a look"), el(`dd${by("medium") ? ".warn" : ""}`, String(by("medium")))), el("div", el("dt", "Small"), el("dd", String(by("low")))), el("div", el("dt", "Files changed"), el("dd", `${d.files.length} `, el("small", `${read.length} to read`)))));
        out.append(el("div.split", el("section.panel", el("div.top", el("h2", "Findings")), d.findings.length ? el("ul.list", d.findings.map((f) => el("li", icon(f.severity === "high" ? "bug" : f.severity === "medium" ? "warn" : "info", { high: "bad", medium: "warn" }[f.severity]), el("div.grow", el("b", f.message), f.fix && el("div.dim", f.fix), place(full(f.file), f.line))))) : el("div.empty", el("p", "Nothing found."))),
          el("section.panel", el("div.top", el("h2", "Read in this order")), read.length ? el("ul.list", read.slice(0, 12).map((f) => { const bar = el("i"); bar.style.width = `${Math.max(3, (f.risk / most) * 100)}%`; return el("li", el("div.grow", link(f.path, () => post({ do: "open", file: full(f.path), line: 1 })), el("div.dim.small", [`+${f.added} −${f.removed}`, ...f.why].join(", ")), el(`div.meter${f.risk > 40 ? ".bad" : f.risk > 15 ? ".warn" : ""}`, bar))); })) : el("div.empty", el("p", "No file needs close reading.")))));
      },
    });
  },
};
PAGES.ship = {
  title: "Ship check", say: "May this go out? One answer from everything LogLens knows about the project.", icon: "rocket",
  show(S, root) {
    tool(S, root, "ship", {
      start: "Check now", first: "Looks at git, your checks, the review and open errors.", wait: "Running your checks.",
      result(d, out) {
        const no = d.rows.filter((r) => r.state === "no").length;
        out.append(el("section.panel", el("div.in.row", icon(d.go ? "check" : "close", d.go ? "good" : "bad"), el("h1.grow", d.go ? "Yes, this can go out" : `Not yet: ${many(no, "thing")} to do first`)),
          el("ul.list", [...d.rows].sort((a, b) => ["no", "maybe", "yes"].indexOf(a.state) - ["no", "maybe", "yes"].indexOf(b.state)).map((r) => el("li", icon({ yes: "check", no: "close", maybe: "warn" }[r.state], { yes: "good", no: "bad", maybe: "warn" }[r.state]), el("div.grow", r.title, r.detail && el("div.dim", r.detail)), tag({ yes: "done", no: "do this", maybe: "your choice" }[r.state], { yes: "good", no: "bad", maybe: "warn" }[r.state]))))));
      },
    });
  },
};
PAGES.premium = {
  title: "LogLens Premium", say: "The paid version is called Apex. It runs on your own servers, for the systems your customers use.", icon: "gem",
  acts: () => [button("Request access", () => post({ do: "link", to: "access" }), { main: true }), button("Compare the plans", () => post({ do: "link", to: "prices" }))],
  show(S, root) {
    const { PLANS, WHY, SCOPE } = S.plans;
    root.append(el("div.panel", el("div.in.row", icon("info"), el("span.grow", "You cannot buy it yet. What is marked “in testing” runs with test users, what is marked “planned” is not built. You pay for nothing that is not there."))),
      el("section", el("h2", "What Premium takes off your hands"), el("ul.why", WHY.map(([a, b, state]) => el("li", el("b", a), el("p.dim", b), tag(state, state === "Planned" ? "" : "violet"))))),
      el("section.prices", PLANS.map((p) => el(`div${p.main ? ".main" : ""}`, el("div.row", el("h2", p.name), p.name !== "Core" && tag("In testing", "violet")), el("div.row", el("strong", p.price), p.per && el("span.dim", p.per)), el("p.dim.small", p.who), el("ul", p.items.map((i) => el(/planned/.test(i) ? "li.soon" : "li", icon(/planned/.test(i) ? "clock" : "check"), i))), p.name === "Core" ? tag("You have this", "good") : button("Request access", () => post({ do: "link", to: { Solo: "access", Team: "team", Business: "business" }[p.name] }), { main: p.main })))),
      el("section.panel", el("div.top", el("h2", "Tool by tool")), el("div.scroll", el("table", el("tr", ["Tool", "Free, today", "Premium adds", ""].map((x) => el("th", x))), Object.entries(SCOPE).filter(([k]) => k !== "overview").flatMap(([k, s]) => s.adds.map(([what, plan, state], i) => el("tr", el("td", i ? "" : link(PAGES[k].title, () => go(k))), el("td.dim", i ? "" : s.free), el("td", what), el("td.r", tag(`${plan}, ${state.toLowerCase()}`, state === "Planned" ? "" : "violet")))))))),
      el("p.dim.small", "Prices in US dollars, without tax. The limits of the free version are those of this extension. The loglens command in the terminal has none."));
  },
};
