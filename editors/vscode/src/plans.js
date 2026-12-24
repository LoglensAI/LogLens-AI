// What is free, where the free version ends, and what the paid version adds, for every tool.
// Used by all pages, so that it is written in one place only.
//
// Honest by rule: `state` says "In testing" or "Planned" for everything that is not on sale yet.
// The limits below are those of this extension. The `loglens` command has none, as the web page
// promises, and a page that stops at a limit says so.
"use strict";

const LIMITS = {
  loadUsers: 100, // users at the same time in a load check
  loadSeconds: 60,
  addresses: 5, // web addresses that Live asks
  runs: 5, // recorded runs that are kept
  steps: 100000, // lines of a recorded run
  minutes: 5, // of history in Live
};

const T = "In testing", P = "Planned";

// free: one sentence. adds: [what, smallest plan, state].
const SCOPE = {
  overview: { free: "Every tool here is free, also at work.", adds: [["The likely causes in order, with proof for and against", "Solo", T], ["A warning before a limit is reached", "Solo", P]] },
  replay: { free: `Runs of up to ${LIMITS.steps.toLocaleString("en-US")} steps, the last ${LIMITS.runs} are kept.`, adds: [["Runs recorded in production, seconds before the error", "Solo", P], ["Runs shared with your team, with notes at the steps", "Team", P]] },
  errors: { free: "All errors of this project, with their cause.", adds: [["The likely causes in order, with proof for and against", "Solo", T], ["Which service failed first", "Solo", P]] },
  blame: { free: "Finds the change that broke it, and takes it out.", adds: [["The fix as a drafted pull request or Jira story", "Solo", P], ["The deployment that broke production", "Solo", P]] },
  live: { free: `This computer, the last ${LIMITS.minutes} minutes, ${LIMITS.addresses} web addresses.`, adds: [["Staging and production on the same page", "Solo", P], ["Every line kept, encrypted and searchable, and less sent to your log vendor", "Solo", T], ["On-call plan: no answer, next person", "Team", P]] },
  containers: { free: "All containers of this computer, and why one ended.", adds: [["Memory or disk that will run out, before it does", "Solo", P], ["Which service failed first", "Solo", P]] },
  load: { free: `Up to ${LIMITS.loadUsers} users for ${LIMITS.loadSeconds} seconds, compared with the last check.`, adds: [["More users, played by several computers", "Team", P], ["How the limit changes from week to week", "Team", P]] },
  review: { free: "Finds mistakes and security holes in your change.", adds: [["Drafted fixes that wait for your yes", "Solo", P], ["Rules for the whole team, and a weekly report", "Team", P]] },
  tests: { free: "Shows which of your edits no test notices.", adds: [["The missing test, drafted for you", "Solo", P]] },
  ship: { free: "One answer from git, checks, review and open errors.", adds: [["Watches every server after a release, and says if it got worse", "Solo", P], ["Proof for your auditor: who released what, and what was checked", "Business", P]] },
};

const PLANS = [
  { name: "Core", price: "$0", who: "Everybody, also in a company.", items: ["Every tool in this extension", "Every command, without limits", "As many people and computers as you like", "Help from the community"] },
  { name: "Solo", price: "$5", per: "a month", who: "One person who runs a product.", items: ["Causes in order, with proof", "Send your log vendor less, keep every line", "Encrypted store on 1 server", "Answer by email in 3 working days"] },
  { name: "Team", price: "$19", per: "a month", who: "A team that shares one system.", main: true, items: ["Everything in Solo, for 10 people", "3 servers, 5 tenants with their own keys", "On-call plan and a page for each incident, planned", "Answer in 2 working days"] },
  { name: "Business", price: "$59", per: "a month", who: "Several teams, many customers.", items: ["Everything in Team, no limit of people", "10 servers, 50 tenants", "Single sign-on and auditor proof, planned", "Answer in 1 working day"] },
];

// Why somebody would pay: the job it takes over.
const WHY = [
  ["Core shows every problem. Premium puts the causes in order.", "Each likely cause shows the log lines that speak for it, and those that speak against it.", T],
  ["Core watches this computer. Premium watches your servers too.", "The same page for staging and production, with the deployment that came just before a problem.", P],
  ["You pay your log vendor for every line. Premium sends only what matters.", "Every line stays on your own disk, encrypted, with proof of what was held back.", T],
  ["You write the report at night. Premium writes it for you.", "What happened, when, why, and what solved it, with the log lines as proof.", P],
];

const LINKS = {
  prices: "https://loglensai.com/#/pricing", access: "https://loglensai.com/#/community/premium/solo", team: "https://loglensai.com/#/community/premium/team",
  business: "https://loglensai.com/#/community/premium/business", docs: "https://github.com/LoglensAI/LogLens-AI/blob/main/docs/EDITOR.md", issue: "https://github.com/LoglensAI/LogLens-AI/issues",
};

module.exports = { LIMITS, SCOPE, PLANS, WHY, LINKS };
