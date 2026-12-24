// The tools for every day, by the question they answer, so that nobody has to know the commands.
"use strict";
const vscode = require("vscode");

const TOOLS = [
  ["Something fails", [
    ["Record and replay this file", "step backwards from the error", "history", "loglens.replayFile"],
    ["Find the cause of the error in this file", "", "debug-alt", "loglens.debugFile"],
    ["Which change broke it?", "tests worked before", "git-commit", "loglens.blame"],
    ["Take out the change that broke it", "keeps your other work", "discard", "loglens.undo"],
    ["Go back to a state that worked", "", "debug-restart", "loglens.rewind"],
    ["Explain a log file", "", "file-text", "loglens.explainLog"],
  ]],
  ["While it runs", [
    ["Watch my application", "program, logs, containers", "pulse", "loglens.live.start"],
    ["How much load does it take?", "", "dashboard", "loglens.load"],
    ["Start the dev server with explanations", "", "server-process", "loglens.dev"],
  ]],
  ["Before you push", [
    ["Review my change", "", "checklist", "loglens.review"],
    ["Which of my changes do the tests check?", "", "beaker", "loglens.prove"],
    ["Can this go out?", "", "rocket", "loglens.shipCheck"],
    ["Does this code write good logs?", "", "output", "loglens.logcheck"],
  ]],
  ["LogLens", [
    ["Open a recorded run", "", "folder-opened", "loglens.replay.open"],
    ["Free now, and planned", "", "star-empty", "loglens.plans"],
  ]],
];

class Tools {
  getChildren(item) { return item ? item[1] : TOOLS; }
  getTreeItem(item) {
    if (Array.isArray(item[1])) { const t = new vscode.TreeItem(item[0], vscode.TreeItemCollapsibleState.Expanded); return t; }
    const [label, description, icon, command] = item, t = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
    Object.assign(t, { description, iconPath: new vscode.ThemeIcon(icon), command: { command, title: label } });
    return t;
  }
}

module.exports = { Tools, TOOLS };
