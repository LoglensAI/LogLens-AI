// What all pages of the extension share. Text of logs and programs reaches a page only as data
// and is shown with textContent, never as HTML.
"use strict";
const vscode = require("vscode");
const crypto = require("crypto");

function html(webview, context, name, body) {
  const at = (file) => webview.asWebviewUri(vscode.Uri.joinPath(context.extensionUri, "media", file));
  const nonce = crypto.randomBytes(16).toString("hex");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; script-src 'nonce-${nonce}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="${at("page.css")}"><title>LogLens</title></head>
<body data-page="${name}">${body}<script nonce="${nonce}" src="${at("page.js")}"></script><script nonce="${nonce}" src="${at(`${name}.js`)}"></script></body></html>`;
}

const options = (context) => ({ enableScripts: true, localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, "media")] });

/** One panel that is made when it is first needed and shown again after that. */
class Panel {
  constructor(context, name, title, body, onMessage) {
    Object.assign(this, { context, name, title, body, onMessage, panel: null });
  }
  show(column = vscode.ViewColumn.Beside) {
    if (this.panel) return this.panel.reveal(undefined, true);
    this.panel = vscode.window.createWebviewPanel(`loglens.${this.name}`, this.title, { viewColumn: column, preserveFocus: true },
      { ...options(this.context), retainContextWhenHidden: true });
    this.panel.iconPath = vscode.Uri.joinPath(this.context.extensionUri, "icon.png");
    this.panel.webview.onDidReceiveMessage((m) => this.onMessage(m));
    this.panel.webview.html = html(this.panel.webview, this.context, this.name, this.body);
    this.panel.onDidDispose(() => { this.panel = null; });
  }
  post(message) { if (this.panel) this.panel.webview.postMessage(message); }
}

module.exports = { html, options, Panel };
