"use strict";
let openError = "";
PAGES.errors = {
  title: "Errors", say: "Every mistake of your programs once, with the line it comes from.", icon: "bug", count: (S) => S.errors.length || "",
  acts: () => [button("Refresh", () => post({ do: "command", command: "loglens.refresh" }), { image: "redo" })],
  show(S, root) {
    if (!S.errors.length) return void root.append(el("div.panel", el("div.empty", el("h2", "No known errors"), el("p", "Errors show up here from programs that run under Live or the debugger, and from programs with loglens.init() in them."), button("Record and replay this file", () => post({ do: "command", command: "loglens.replayFile" }), { image: "replay" }))));
    const e = S.errors.find((x) => x.fingerprint === openError) || S.errors[0], at = e.cause || e.broke;
    root.append(el("div.split",
      el("section.panel", el("ul.list", S.errors.map((x) => el("li", icon("bug", "bad"), el("div.grow", link(x.error, () => { openError = x.fingerprint; paint(); }), el("div.dim.small", `${x.cause || x.broke ? `${base((x.cause || x.broke).file)}:${(x.cause || x.broke).line}, ` : ""}${many(x.count || 1, "time")}, ${ago(x.last)}`)), x === e && tag("open", "blue"), x.came_back && tag("came back", "warn"))))),
      el("section.panel", el("div.top", el("h2.grow", "How it happened"), button("It is fixed", () => post({ do: "fixed", app: e.app, fingerprint: e.fingerprint }), { image: "check" })),
        el("div.in.stack", el("div", el("p.mono", e.error), e.why && el("p.dim", e.why)),
          at && el("div.row", button("Go to the line", () => post({ do: "open", file: at.file, line: at.line }), { main: true }), button("Which change broke it?", () => go("blame"))),
          (e.steps || []).length > 0 && el("div", el("h2", "The way of the wrong value"), el("ol.list", e.steps.map((s) => el("li", place(s.place.file, s.place.line), el("span.grow", s.what))))),
          e.values && Object.keys(e.values).length > 0 && el("div", el("h2", "Values at the error"), el("div.scroll", el("table", Object.entries(e.values).slice(0, 12).map(([k, v]) => el("tr", el("td.mono", k), el("td.mono", String(v)))))))))));
  },
};
