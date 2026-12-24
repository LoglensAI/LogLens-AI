// What the page of the load check may ask the `loglens load` command for.
"use strict";
const { LIMITS } = require("./plans");

function argumentsFor(m, users = LIMITS.loadUsers) {
  const url = String(m.url || "");
  if (!/^https?:\/\/[^\s]+$/.test(url)) throw new Error("Write the address as http://localhost:3000/");
  const number = (x, low, high) => String(Math.min(high, Math.max(low, Math.round(Number(x)) || low)));
  const seconds = users === LIMITS.loadUsers ? LIMITS.loadSeconds : 3600;
  const args = ["load", url, "--json", "--for", `${number(m.seconds, 1, seconds)}s`];
  if (m.limit) args.push("--find-limit", "--most", number(users, 1, 2000)); else args.push("--users", number(m.users, 1, Math.min(users, 2000)));
  if (m.mine) args.push("--mine");
  return args;
}

module.exports = { argumentsFor };
