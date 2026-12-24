// What the pages show while the demo is on: the way through it, and the recorded run.
"use strict";
let demoAt = null;
function tour(S) {
  const { step, steps, ready } = S.demo, [, title, text] = steps[step], last = step === steps.length - 1, to = (n) => post({ do: "demostep", step: n }), own = (command) => post({ do: "own", command });
  return el("section.tour", { "aria-label": "Demo" }, el("div.grow", el("div.row", tag("Demo", "blue"), el("span.dim.small", `${step + 1} of ${steps.length}`), el("ol.dots", { "aria-hidden": "true" }, steps.map((_s, i) => el(`li${i <= step ? ".on" : ""}`)))), el("h2", title), el("p", text),
    last && el("div.row", ready ? [button("Watch my application", () => own("loglens.live.start"), { main: true, image: "play" }), button("Record and replay this file", () => own("loglens.replayFile"), { image: "replay" })] : [button("Install the command", () => own("loglens.install"), { main: true, image: "term" }), el("span.dim.small", "One line in the terminal. It needs Python 3.10 or newer.")])),
  el("div.row", step > 0 && button("Back", () => to(step - 1)), !last && button("Next", () => to(step + 1), { main: true }), button("End the demo", () => post({ do: "command", command: "loglens.demo.stop" }))));
}
function demoReplay(S, root) {
  const { run, files, ready } = S.demo, all = run.steps;
  if (demoAt === null) demoAt = run.error;
  const s = all[demoAt], deep = Math.max(1, ...all.map((x) => x.depth)), to = (n) => { demoAt = Math.max(0, Math.min(all.length - 1, n)); mounted = null; paint(); }, code = files[s.file].replace(/\n$/, "").split("\n"), cause = all[run.cause];
  const strip = el("div.bars", { id: "bars", role: "slider", tabindex: "0", "aria-label": "Step of the run", "aria-valuemin": "1", "aria-valuemax": String(all.length), "aria-valuenow": String(demoAt + 1), "aria-valuetext": `${s.function}, line ${s.line}` }, all.map((x, i) => { const b = el(`i${x.error ? ".bad" : i === run.cause ? ".good" : ""}${i === demoAt ? ".on" : ""}`); b.style.height = `${30 + (x.depth / deep) * 70}%`; return b; }));
  const at = (e) => { const b = strip.getBoundingClientRect(); return Math.floor(Math.max(0, Math.min(0.999, (e.clientX - b.left) / b.width)) * all.length); };
  strip.onpointerdown = (e) => to(at(e)); strip.onpointermove = (e) => { const i = at(e); if (e.buttons) { if (i !== demoAt) to(i); } else tip(e, `Step ${i + 1}\n${all[i].function}, line ${all[i].line}`); }; strip.onpointerleave = () => tip(null, "");
  strip.onkeydown = (e) => { const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (by) { e.preventDefault(); to(demoAt + by); } };
  root.append(el("section.panel", el("div.in.stack", el("div.row", button("Step back", () => to(demoAt - 1), { image: "replay", disabled: demoAt === 0 }), button("Step forward", () => to(demoAt + 1), { image: "play", disabled: demoAt === all.length - 1 }), button("Go to the cause", () => to(run.cause), { main: demoAt !== run.cause, image: "cut" }), button("To the error", () => to(run.error), { image: "bug" }), el("span.dim.num", `Step ${demoAt + 1} of ${all.length}`)), strip)),
    el("div.split", el("section.panel", el("div.top", el("h2.grow", s.file), el("span.dim", s.function === "<module>" ? "outside of functions" : `in ${s.function}()`)), s.error && el("div.in.fault", el("p.bad.mono", run.said), el("p", run.why), el("ol", run.way.map((w) => el("li.dim", `${w.file}:${w.line}  ${w.what}`)))), el("div.code", { id: "code" }, code.map((line, i) => {
      const here = i + 1 === s.line, flag = s.file === cause.file && i + 1 === cause.line;
      return el(`div${here ? ".here" : ""}${here && s.error ? ".bad" : ""}`, el("span.no", String(i + 1)), el("span", line || " "), flag && el("span.flag", icon("cut"), "the wrong value comes from here"));
    }))),
      el("div.stack", el("section.panel", el("div.top", el("h2", "Values at this moment")), Object.keys(s.values).length ? el("table", Object.entries(s.values).map(([k, v]) => el("tr", el("td.mono", k), el("td.mono", v, " ", s.changed.includes(k) && tag("new", "blue"))))) : el("div.empty", el("p", "None yet."))),
        el("section.panel", el("div.top", el("h2", "Who called this")), el("ul.list", s.stack.map(([name, file, line]) => el("li", el("span.grow.mono", name), el("span.dim", `${file}:${line}`))))))),
    el("section.panel", el("div.in.row", icon("replay"), el("span.grow", ready ? "The real debugger does this inside your editor, with breakpoints in both directions." : "With the command installed, this is a real debugger inside your editor, with breakpoints in both directions."), ready && button("Open this run in the debugger", () => post({ do: "demodebug" })))));
  const box = $("code"), here = box.querySelector(".here");
  if (here) box.scrollTop = here.offsetTop - box.offsetTop - 110;
}
