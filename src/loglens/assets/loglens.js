/* LogLens for JavaScript: sends errors to a LogLens server. No dependencies.
 *
 * Node:     const loglens = require("./loglens.js"); loglens.init({ url, token, app });
 * Browser:  <script src="https://your-loglens/loglens.js"></script>
 *           <script>loglens.init({ url: "https://your-loglens", token, app: "shop-web" })</script>
 *
 * The token in a web page can be read by everyone who opens it. Use LOGLENS_SEND_TOKEN of the
 * server there: it may send errors but read nothing.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.loglens = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var settings = null, context = {}, crumbs = [], sent = {}, inNode = typeof process === "object" && !!(process.versions && process.versions.node);

  function frames(stack) {
    var out = [];
    String(stack || "").split("\n").forEach(function (line) {
      // Chrome, Edge, Node: "at f (file:1:2)"; Firefox, Safari: "f@file:1:2"
      var m = /^\s*at (?:(?:async )?(.+?) \()?(.+?):(\d+):\d+\)?\s*$/.exec(line) || /^(.*?)@(.+?):(\d+):\d+$/.exec(line);
      if (m && !/node_modules|^node:|<anonymous>/.test(m[2])) out.push({ file: m[2].replace(/^file:\/\//, ""), line: Number(m[3]), func: m[1] || "" });
    });
    return out.reverse();
  }

  function toEvent(error, how) {
    var first = error, why = "", depth = 0;
    while (first && first.cause instanceof Error && depth++ < 10) first = first.cause;
    var is = error instanceof Error, stack = frames(is ? first.stack : "");
    if (first !== error) why = "It began with " + first.name + ": " + first.message;
    return {
      app: settings.app, release: settings.release, environment: settings.environment, language: "javascript",
      error: is ? error.name + ": " + error.message : "Error: " + String(error), kind: is ? error.name : "Error",
      message: is ? error.message : String(error), why: why, how: how, stack: stack, broke: stack[stack.length - 1],
      context: Object.assign({}, context, inNode ? {} : { page: location.origin + location.pathname }),
      breadcrumbs: crumbs.slice(-20), time: Date.now() / 1000
    };
  }

  function capture(error, how) {
    if (!settings) return Promise.resolve(false);
    try {
      var event = toEvent(error, how || "caught"), key = event.error + JSON.stringify(event.broke || ""), now = Date.now();
      if (sent[key] && now - sent[key] < 5000) return Promise.resolve(false); // a loop must not flood the server
      if (Object.keys(sent).length > 500) sent = {};
      sent[key] = now;
      return fetch(settings.url + "/v1/events", {
        method: "POST", keepalive: !inNode, body: JSON.stringify(event),
        headers: Object.assign({ "Content-Type": "application/json" }, settings.token ? { Authorization: "Bearer " + settings.token } : {})
      }).then(function (r) { return r.ok; }, function () { return false; });
    } catch (e) { return Promise.resolve(false); } // never add an error to an error
  }

  function init(options) {
    if (!options || !options.url) throw new Error("loglens.init needs the address of a LogLens server: { url }");
    var again = settings !== null;
    settings = { url: String(options.url).replace(/\/+$/, ""), token: options.token || "", app: options.app || "app", release: options.release || "", environment: options.environment || "" };
    if (again) return;
    if (inNode) {
      process.on("uncaughtException", function (e) {
        // With a handler, Node does not end by itself any more; do what it would have done.
        var end = function () { console.error(e); process.exit(1); };
        var others = process.listenerCount("uncaughtException") > 1;
        Promise.race([capture(e, "crash"), new Promise(function (r) { setTimeout(r, 2000); })]).then(others ? function () {} : end);
      });
      process.on("unhandledRejection", function (e) {
        if (process.listenerCount("unhandledRejection") > 1) return void capture(e, "unhandled rejection");
        throw e;
      });
    } else {
      window.addEventListener("error", function (e) { if (e.error) capture(e.error, "crash"); });
      window.addEventListener("unhandledrejection", function (e) { capture(e.reason, "unhandled rejection"); });
    }
  }

  return {
    init: init, capture: capture,
    context: function (values) { context = Object.assign({}, context, values); },
    note: function (text) { crumbs.push(new Date().toISOString() + " " + String(text).slice(0, 300)); if (crumbs.length > 50) crumbs.shift(); }
  };
});
