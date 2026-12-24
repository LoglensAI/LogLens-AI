// How a page gets into the editor: only our own files, no network, a fresh word of permission for
// the scripts each time. Text of logs and programs reaches a page as data and is shown as text.
"use strict";
const vscode = require("vscode");
const crypto = require("crypto");

function html(webview, context, name, scripts, body) {
  const at = (file) => webview.asWebviewUri(vscode.Uri.joinPath(context.extensionUri, "media", ...file.split("/")));
  const nonce = crypto.randomBytes(16).toString("hex");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; font-src ${webview.cspSource}; script-src 'nonce-${nonce}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="${at("ui.css")}"><title>LogLens</title></head>
<body data-page="${name}">${body}<div id="tip" role="tooltip" hidden></div>${["ui.js", ...scripts].map((s) => `<script nonce="${nonce}" src="${at(s)}"></script>`).join("")}</body></html>`;
}

const options = (context) => ({ enableScripts: true, localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, "media")] });

module.exports = { html, options };
