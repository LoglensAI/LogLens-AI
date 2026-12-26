"""``loglens teach --web``: the same questions, one at a time, in the browser.

The page is served to this computer only, under an address that nobody else knows, and it loads
nothing from anywhere. When you are done it shows what your answers changed, and the command ends.
"""

from __future__ import annotations

import json
import secrets
import threading
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from rich.markup import escape

from loglens.application.lesson import FAMILY, FINE, RIGHT, SKIP, Lesson, Question
from loglens.interface import ui
from loglens.interface.report import clean, essence, spoken

_MOST = 4_096  # bytes of a request


def _question(q: Question | None) -> dict[str, Any] | None:
    if q is None:
        return None
    return {
        "text": essence(clean(q.sample)), "level": q.level.upper(), "app": q.app, "count": q.count,
        "family": spoken(q.family), "relatives": q.relatives, "relativesCount": q.relatives_count,
    }  # fmt: skip


class _Sitting:
    """What the page shows, and what its buttons do."""

    def __init__(self, lesson: Lesson, name: str, check: Callable[[], dict[str, Any]]):
        self.lesson, self.name, self.check = lesson, name, check
        self.lock, self.done = threading.Lock(), threading.Event()
        self.result: dict[str, Any] = {}

    def state(self, fewer: int = 0, said: str = "") -> dict[str, Any]:
        lesson = self.lesson
        return {
            "name": self.name, "start": lesson.start, "told": lesson.told, "left": lesson.left,
            "answered": lesson.answered, "steps": len(lesson.steps), "fewer": fewer, "said": said,
            "question": _question(lesson.next()),
        }  # fmt: skip

    def act(self, what: str, steps: int) -> dict[str, Any]:
        with self.lock:
            if what == "state" or steps != len(self.lesson.steps):  # a second click on an old card
                return self.state()
            if what == "undo":
                self.lesson.undo()
                return self.state(said="undo")
            if what == "done":
                if not self.result:
                    self.result = self.check()
                return {"result": self.result}
            q = self.lesson.next()
            if q is None or what not in (RIGHT, FINE, FAMILY, SKIP) or (what == FAMILY and not q.family):  # fmt: skip
                return self.state()
            return self.state(self.lesson.answer(q, what), what)


def _handler(sitting: _Sitting, token: str) -> type[BaseHTTPRequestHandler]:
    class Page(BaseHTTPRequestHandler):
        def log_message(self, *_: Any) -> None:
            pass

        def _send(self, code: int, kind: str, body: bytes, policy: str = "default-src 'none'") -> None:  # fmt: skip
            self.send_response(code)
            for name, value in (
                ("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                ("Content-Security-Policy", policy), ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
            ):  # fmt: skip
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _is_ours(self) -> bool:
            # Another site can make the browser ask here, but only under its own name.
            port = self.connection.getsockname()[1]
            return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def do_GET(self) -> None:
            if not self._is_ours() or not secrets.compare_digest(self.path.encode(), f"/{token}".encode()):  # fmt: skip
                return self._send(404, "text/plain", b"not found")
            nonce = secrets.token_urlsafe(16)
            policy = f"default-src 'none'; connect-src 'self'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"  # fmt: skip
            self._send(200, "text/html; charset=utf-8", PAGE.replace("NONCE", nonce).encode(), policy)  # fmt: skip

        def do_POST(self) -> None:
            size = self.headers.get("Content-Length", "")
            if (
                not self._is_ours() or not size.isdigit() or int(size) > _MOST
                or not secrets.compare_digest(self.path.encode(), f"/{token}".encode())
                or self.headers.get("Content-Type") != "application/json"
            ):  # fmt: skip
                return self._send(404, "text/plain", b"not found")
            try:
                asked = json.loads(self.rfile.read(int(size)))
                what, steps = str(asked["what"]), int(asked["steps"])
            except (ValueError, KeyError, TypeError):
                return self._send(400, "text/plain", b"not understood")
            answer = sitting.act(what, steps)
            self._send(200, "application/json", json.dumps(answer).encode())
            if "result" in answer:
                sitting.done.set()

    return Page


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A closed tab is no error."""


def serve(lesson: Lesson, name: str, check: Callable[[], dict[str, Any]], *, look: bool = True) -> dict[str, Any]:  # fmt: skip
    """Opens the page and waits until the person is done (or presses Ctrl-C here)."""
    sitting, token = _Sitting(lesson, name, check), secrets.token_urlsafe(24)
    server = _Server(("127.0.0.1", 0), _handler(sitting, token))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_address[1]}/{token}"
    ui.out.print(f"Answer in the browser: [cyan]{address}[/cyan]\nOnly this computer can open it. Ctrl-C here ends it.", highlight=False, soft_wrap=True)  # fmt: skip
    if look:
        try:
            webbrowser.open(address)
        except Exception:  # noqa: BLE001 — no browser here: the address is on the screen
            pass
    try:
        while not sitting.done.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    if lesson.answered:
        done = sitting.result or {"before": lesson.start, "now": lesson.told}
        ui.out.print(f"\n[green]Remembered {lesson.answered:,} answer{'s' * (lesson.answered != 1)}.[/green] {escape(name)}: {done['before']:,} lines were told as problems, now {done['now']:,}.", highlight=False)  # fmt: skip
    else:
        ui.out.print("\nNothing changed.")
    return sitting.result


PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Teach LogLens</title>
<style nonce="NONCE">
:root{--paper:#eef1f4;--card:#fff;--ink:#17212b;--soft:#5b6976;--line:#cfd7df;--told:#d98324;--fine:#1c7c54;--bad:#b3352c;--ring:#2563c9}
@media (prefers-color-scheme:dark){:root{--paper:#11171d;--card:#1a222b;--ink:#e8edf2;--soft:#9aa8b5;--line:#33404c;--told:#e79a45;--fine:#55c08f;--bad:#ef7a70;--ring:#7fb0ff}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--paper);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;display:grid;grid-template-rows:auto 1fr auto}
header,main,footer{width:100%;min-width:0;max-width:760px;margin:0 auto;padding:0 20px}
header{padding-top:28px}
h1{font-size:16px;font-weight:600;margin:0 0 14px}
.meter{display:flex;align-items:baseline;gap:10px}
.meter b{font-size:44px;line-height:1;font-weight:650;font-variant-numeric:tabular-nums}
.meter span{color:var(--soft)}
.track{height:10px;background:var(--line);border-radius:5px;margin-top:12px;overflow:hidden}
.track i{display:block;height:100%;background:var(--told);width:100%;transition:width .45s ease}
.said{min-height:24px;margin-top:8px;color:var(--soft)}
main{display:flex;flex-direction:column;justify-content:center;padding-top:20px;padding-bottom:20px}
.about{color:var(--soft);margin:0 0 8px}
.text{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--told);border-radius:4px;padding:22px;margin:0;font:17px/1.5 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:38vh;overflow:auto}
h2{font-size:22px;margin:24px 0 12px}
.keys{display:flex;flex-wrap:wrap;gap:12px}
button{font:inherit;font-weight:600;cursor:pointer;border-radius:8px;border:2px solid transparent;padding:14px 20px;min-height:52px;color:var(--ink);background:none}
button:focus-visible{outline:3px solid var(--ring);outline-offset:2px}
button kbd{font:600 13px/1 ui-monospace,Consolas,monospace;border:1px solid currentColor;border-radius:4px;padding:2px 6px;margin-left:10px;opacity:.7}
.bad{border-color:var(--bad);color:var(--bad)}.fine{border-color:var(--fine);color:var(--fine)}
.all{border:2px dashed var(--fine);color:var(--fine);text-align:left;flex:1 1 100%}
.all small{display:block;font-weight:400;color:var(--soft)}
footer{display:flex;flex-wrap:wrap;gap:6px;padding-bottom:22px;align-items:center}
footer button{padding:8px 12px;min-height:40px;font-weight:500;color:var(--soft)}
footer .end{margin-left:auto;color:var(--ink);border-color:var(--line)}
button:disabled{opacity:.4;cursor:default}
.row{display:grid;grid-template-columns:70px 1fr;gap:4px 12px;align-items:center;margin:14px 0}
.row .track{margin:0;height:22px}
.row p{grid-column:2;margin:0;color:var(--soft)}
.now i{background:var(--fine)}
[hidden]{display:none!important}
@media (prefers-reduced-motion:reduce){.track i{transition:none}}
@media (max-width:520px){.bad,.fine{flex:1 1 100%}button kbd{display:none}}
</style>
<header id="top"><h1 id="name"></h1>
<div class="meter"><b id="told"></b><span id="of"></span></div>
<div class="track" aria-hidden="true"><i id="bar"></i></div>
<div class="said" id="said" aria-live="polite"></div></header>
<main>
<section id="ask" hidden>
<p class="about" id="about"></p><pre class="text" id="text" tabindex="0"></pre>
<h2>Is this a problem?</h2>
<div class="keys">
<button class="bad" data-do="problem">Yes, a problem<kbd>Y</kbd></button>
<button class="fine" data-do="fine">No, fine here<kbd>N</kbd></button>
<button class="all" data-do="family" id="family"><span id="familyName"></span><kbd>A</kbd><small id="familyMore"></small></button>
</div></section>
<section id="end" hidden><h2 id="endTitle"></h2><div id="effect"></div><p id="endMore"></p></section>
</main>
<footer id="foot"><button data-do="skip">Skip<kbd>S</kbd></button><button data-do="undo" id="undo">Undo<kbd>U</kbd></button><button class="end" data-do="done" id="done">Done, show the effect</button></footer>
<script nonce="NONCE">
const $=id=>document.getElementById(id),n=x=>Number(x).toLocaleString(),many=(x,w)=>n(x)+" "+w+(x==1?"":"s");
let state={steps:0},busy=false,over=false;
function show(s){
  if(s.result)return end(s.result);
  state=s;const q=s.question;
  $("name").textContent=s.name;
  $("told").textContent=n(s.told);
  $("of").textContent="of "+many(s.start,"line")+" told as problems";
  $("bar").style.width=(s.start?100*s.told/s.start:0)+"%";
  $("said").textContent={problem:"A problem. It is always told from now on.",fine:"Fine here. "+(s.fewer>0?many(s.fewer,"line")+" fewer.":""),family:"All fine here. "+(s.fewer>0?many(s.fewer,"line")+" fewer.":""),skip:"Skipped.",undo:"Taken back."}[s.said]||"";
  $("undo").disabled=!s.steps;
  if(!q)return act("done");
  $("ask").hidden=false;
  $("about").textContent=[q.level,q.count>1?n(q.count)+" times":"once",q.app&&"in "+q.app,many(s.left,"question")+" left"].filter(Boolean).join(", ");
  $("text").textContent=q.text;
  $("family").hidden=!q.family;
  $("familyName").textContent="Everything from \\u201c"+q.family+"\\u201d is fine";
  $("familyMore").textContent="It says "+n(q.relatives)+" other things, on "+many(q.relativesCount,"line")+".";
}
function end(r){
  over=true;$("ask").hidden=$("top").hidden=$("foot").hidden=true;$("end").hidden=false;
  $("endTitle").textContent=r.answers?"Remembered "+many(r.answers,"answer")+".":"Nothing changed.";
  if(r.answers){
    const row=(label,x,kinds,cls)=>{const d=document.createElement("div");d.className="row "+cls;const l=document.createElement("span"),t=document.createElement("div"),i=document.createElement("i"),p=document.createElement("p");
      l.textContent=label;t.className="track";i.style.width=(r.before?100*x/r.before:0)+"%";t.append(i);p.textContent=many(x,"line")+" told as problems"+(kinds===undefined?"":", "+many(kinds,"kind"));d.append(l,t,p);$("effect").append(d)};
    row("Before",r.before,r.kinds_before,"");row("Now",r.now,r.kinds_now,"now");
    $("endMore").textContent=(r.log?"LogLens looked at "+r.log+" again to check this. ":"")+"What you called a problem is always told. You can close this page.";
  }else $("endMore").textContent="You can close this page.";
}
async function act(what){
  if(busy||over)return;busy=true;
  if(what==="done"){$("said").textContent="Looking at the log again, with your answers\\u2026";$("done").disabled=true}
  try{
    const r=await fetch(location.pathname,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({what,steps:state.steps})});
    if(!r.ok)throw 0;const s=await r.json();busy=false;show(s);
  }catch(e){busy=false;$("said").textContent="LogLens does not answer any more. Start it again: loglens teach --web"}
}
document.addEventListener("click",e=>{const b=e.target.closest("[data-do]");if(b&&!b.disabled)act(b.dataset.do)});
document.addEventListener("keydown",e=>{if(e.ctrlKey||e.metaKey||e.altKey||e.repeat)return;const w={y:"problem",n:"fine",a:"family",s:"skip",u:"undo"}[e.key.toLowerCase()];if(!w||(w==="family"&&$("family").hidden)||(w==="undo"&&$("undo").disabled))return;e.preventDefault();act(w)});
act("state");
</script></html>
"""
