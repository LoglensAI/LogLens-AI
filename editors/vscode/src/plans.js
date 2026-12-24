// What is free and what is planned for paying customers. Says "planned" for everything that is not
// built, as the web page does: nothing in this extension is locked or looks ready when it is not.
"use strict";
const vscode = require("vscode");
const { Panel } = require("./page");

const FREE = [
  ["Debugger that goes backwards", "Record a Python run once, then step back, run back to a breakpoint, jump to the cause."],
  ["Live", "Your program, log files, containers and web addresses while you work, with the change that came before each problem."],
  ["Containers", "State, memory, restarts, and why one ended, in one sentence."],
  ["Load check", "How many users it takes, where the limit is, and slower than last time or not."],
  ["Errors in the code", "Each error at the line that caused it, with its values."],
  ["Which change broke it", "Finds the change, proves it, and takes only that one out."],
  ["Review and ship check", "What to read first, mistakes of AI assistants, and one answer before you push."],
];
const PLANNED = [
  ["Runs shared with your team", "A colleague opens the run you recorded, with your notes at the steps.", "Team"],
  ["Recorded runs from production", "The seconds before an error on your server, opened here like a run of your own.", "Solo"],
  ["Live for servers", "The same page for staging and production, with the deployment that came before a problem.", "Solo"],
  ["Load checks from several computers, with history", "More users than one computer can play, and how the limit changes from week to week.", "Team"],
  ["Early warning before a limit is reached", "Memory, disk or connections that will run out, before they do.", "Solo"],
  ["Which service failed first", "In a system of many containers.", "Solo"],
  ["Incident report as a PDF", "Written from what was recorded.", "Solo"],
  ["Single sign-on and roles", "Who may see which project.", "Business"],
];

const esc = (t) => t.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const list = (rows, tag) => `<ul class="plans">${rows.map(([name, text, plan]) => `<li><strong>${esc(name)}</strong> <span class="tag">${tag(plan)}</span><br>${esc(text)}</li>`).join("")}</ul>`;
const BODY = `<main class="read"><h1>Free now, and planned</h1><p>Everything in this extension today is free, also at work. No account, no limit, nothing sent anywhere.</p>
<h2>Free and ready</h2>${list(FREE, () => "Free")}
<h2>Planned for LogLens Apex, the paid plans</h2><p>Not built yet, and without a date. You pay for nothing that is not there. Tell us which one you need most: that decides the order.</p>${list(PLANNED, (p) => `Planned, from ${p}`)}
<p class="row"><button id="tell">Tell us what you need</button><button id="prices" class="quiet">See the plans</button></p></main>`;

function register(context) {
  const panel = new Panel(context, "plans", "Free and Planned", BODY, (m) => {
    const to = { tell: "https://loglensai.com/#/community/premium/solo", prices: "https://loglensai.com/#/pricing" }[m.do];
    if (to) vscode.env.openExternal(vscode.Uri.parse(to));
  });
  context.subscriptions.push(vscode.commands.registerCommand("loglens.plans", () => panel.show(vscode.ViewColumn.Active)));
}

module.exports = { register, FREE, PLANNED };
