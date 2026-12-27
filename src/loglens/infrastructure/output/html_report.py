"""The report to share: one page without any script, that says what the terminal says.

The same problems in the same order and words, and above them one time axis for all of them: what
began first, and what went on at the same moment.
"""

from __future__ import annotations

import html as _html
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone

from loglens.domain.models import LogEntry
from loglens.domain.severity import get_severity

SLOTS = 180  # places on the time axis
MOST = 200  # problems on one page


@dataclass
class Row:
    """One problem, ready to be read."""

    level: str
    text: str
    service: str = ""
    when: str = ""  # "83 times in 3 minutes, last 19:29:53"
    why: list[str] = field(default_factory=list)
    what: str = ""  # the failure in plain words
    look: str = ""
    error: str = ""
    place: str = ""
    code: str = ""
    callers: str = ""
    new: bool = False
    times: Sequence[float] = ()  # seconds since 1970


def _esc(s: object) -> str:
    return _html.escape(str(s), quote=True)


def _md_to_html(md: str) -> str:
    out, in_list = [], False
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("- ") or s.startswith("* "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_esc(s[2:])}</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if s.startswith("#"):
            out.append(f"<h3>{_esc(s.lstrip('#').strip())}</h3>")
        elif s:
            out.append(f"<p>{_esc(s)}</p>")
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


def _kind(level: str) -> str:
    severity = get_severity(level)
    return "fatal" if severity <= 2 else "error" if severity == 3 else "warn" if severity == 4 else "info"  # fmt: skip


def _word(level: str) -> str:
    return {"CRITICAL": "FATAL", "EMERGENCY": "FATAL", "ALERT": "FATAL", "WARNING": "WARN"}.get(level.upper(), level.upper())  # fmt: skip


def _clock(seconds: float, how: str = "%d %b %H:%M") -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(how)


def _axis(rows: Sequence[Row], begin: float, end: float) -> str:
    """One lane for each problem over the time of the whole log."""
    seen = [(i, r) for i, r in enumerate(rows, 1) if r.times]
    if not seen or end - begin < 1:
        return ""
    left, width, lane = 300, 1000, 26
    plot, height = width - left - 10, lane * len(seen) + 30
    out = []
    took = end - begin
    how = "%d %b %H:%M" if took > 1.5 * 86_400 else "%H:%M" if took > 900 else "%H:%M:%S"
    for k in range(5):
        x = left + plot * k / 4
        anchor = "end" if k == 4 else "start" if k == 0 else "middle"
        out.append(f"<line class='grid' x1='{x:.1f}' x2='{x:.1f}' y1='0' y2='{height - 26}'/>")
        out.append(f"<text class='tick' x='{x:.1f}' y='{height - 8}' text-anchor='{anchor}'>{_clock(begin + (end - begin) * k / 4, how)}</text>")  # fmt: skip
    step = plot / SLOTS
    for n, (i, r) in enumerate(seen):
        y = n * lane
        name = f"{r.service + ': ' if r.service else ''}{r.text}"
        name = name if len(name) <= 42 else name[:41] + "…"
        out.append(f"<text class='lane' x='0' y='{y + 17}'>{i}  {_esc(name)}</text>")
        filled = sorted({min(SLOTS - 1, max(0, int((t - begin) / (end - begin) * SLOTS))) for t in r.times})  # fmt: skip
        while filled:  # neighbours are one bar
            a = b = filled.pop(0)
            while filled and filled[0] == b + 1:
                b = filled.pop(0)
            wide = max(4.0, (b - a + 1) * step - 0.5)
            x = min(left + a * step, left + plot - wide)
            out.append(f"<rect class='{_kind(r.level)}' x='{x:.1f}' y='{y + 5}' width='{wide:.1f}' height='16' rx='2'/>")  # fmt: skip
    return (
        f"<figure><figcaption>When it happened, in the time of the log</figcaption><div class='wide'><svg viewBox='0 0 {width} {height}' role='img' "
        f"aria-label='The problems on one time axis' xmlns='http://www.w3.org/2000/svg'>{''.join(out)}</svg></div></figure>"
    )


def _problem(i: int, r: Row) -> str:
    more = []
    if r.error:
        more.append(f"<p class='err'>{_esc(r.error)}</p>")
    if r.what:
        more.append(f"<p>{_esc(r.what)}</p>")
    if r.place:
        code = f"<pre>{_esc(r.code)}</pre>" if r.code else ""
        called = f"<p class='dim'>called from {_esc(r.callers)}</p>" if r.callers else ""
        more.append(f"<p>at <b>{_esc(r.place)}</b></p>{code}{called}")
    if r.look:
        more.append(f"<p class='look'><b>Look first:</b> {_esc(r.look)}</p>")
    said = "; ".join(x for x in (r.when, *r.why) if x)
    new = "<span class='new'>new</span> " if r.new else ""
    service = f"<span class='who'>{_esc(r.service)}</span>" if r.service else ""
    return (
        f"<li id='p{i}'><h2><span class='lvl {_kind(r.level)}'>{_esc(_word(r.level))}</span>{service}"
        f"<span class='msg'>{_esc(r.text[:600])}</span></h2><p class='dim'>{new}{_esc(said)}</p>{''.join(more)}</li>"
    )


def _simple(anomalies: Sequence[LogEntry]) -> list[Row]:
    """Without the problems: the lines, each text once."""
    rows: dict[tuple[str, str, str], tuple[Row, list[int]]] = {}
    for a in anomalies:
        key = (a.level.upper(), a.service, a.message)
        known = rows.setdefault(key, (Row(a.level, a.message, "" if a.service == "unknown" else a.service), [0]))  # fmt: skip
        known[1][0] += 1
    for row, count in rows.values():
        row.when = "once" if count[0] == 1 else f"{count[0]:,} times"
    return [row for row, _count in rows.values()]


_CSS = """
:root { color-scheme: light dark; --page:#fff; --ink:#14181f; --dim:#5b6472; --rule:#dfe3e8; --soft:#f4f6f8;
  --fatal:#9f1239; --error:#c62828; --warn:#8a5a00; --info:#1d5fa8; --good:#1b6e3c; }
@media (prefers-color-scheme: dark) { :root { --page:#10141a; --ink:#e8ebef; --dim:#9aa4b2; --rule:#2a313b; --soft:#191f27;
  --fatal:#ff7a9c; --error:#ff8078; --warn:#e6b04c; --info:#7ab8ff; --good:#6fcf97; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--page); color:var(--ink); font:16px/1.5 system-ui, "Segoe UI", Roboto, sans-serif; }
main { max-width:1000px; margin:0 auto; padding:40px 24px 64px; }
h1 { font-size:34px; line-height:1.2; font-weight:650; margin:0 0 6px; text-wrap:balance; }
h1 .good { color:var(--good); }
.dim { color:var(--dim); margin:4px 0; }
.note { font-weight:600; margin:14px 0 0; }
figure { margin:32px 0 8px; } figcaption { color:var(--dim); margin-bottom:8px; }
.wide { overflow-x:auto; } svg { display:block; width:100%; min-width:680px; }
.grid { stroke:var(--rule); } .tick, .lane { font-size:13px; fill:var(--dim); } .lane { fill:var(--ink); }
rect.fatal { fill:var(--fatal); } rect.error { fill:var(--error); } rect.warn { fill:var(--warn); } rect.info { fill:var(--info); }
ol { list-style:none; margin:24px 0 0; padding:0; counter-reset:p; }
li[id] { counter-increment:p; border-top:1px solid var(--rule); padding:18px 0 18px 44px; position:relative; break-inside:avoid; }
li[id]::before { content:counter(p); position:absolute; left:0; top:18px; color:var(--dim); font-size:18px; font-variant-numeric:tabular-nums; }
h2 { font-size:17px; font-weight:600; margin:0; line-height:1.45; overflow-wrap:anywhere; }
h3 { font-size:17px; margin:18px 0 4px; }
.lvl { display:inline-block; min-width:52px; margin-right:12px; font-weight:700; } .who { color:var(--dim); font-weight:500; margin-right:10px; }
.lvl.fatal, .err { color:var(--fatal); } .lvl.error { color:var(--error); } .lvl.warn { color:var(--warn); } .lvl.info { color:var(--info); }
li p { margin:6px 0 0; max-width:78ch; overflow-wrap:anywhere; } .look b { color:var(--good); } .new { color:var(--warn); font-weight:700; }
pre { background:var(--soft); margin:8px 0 0; padding:10px 14px; border-radius:6px; overflow-x:auto; font:14px/1.5 ui-monospace, Consolas, monospace; }
section { border-top:1px solid var(--rule); margin-top:24px; padding-top:18px; } section > h2 { font-size:20px; margin-bottom:6px; }
table { border-collapse:collapse; } td { padding:3px 16px 3px 0; vertical-align:top; } td:first-child { text-align:right; font-variant-numeric:tabular-nums; }
footer { color:var(--dim); margin-top:36px; font-size:14px; }
@media print { main { max-width:none; padding:0; } }
"""


def render_html_report(
    source: str,
    total_lines: int,
    anomalies: Sequence[LogEntry] = (),
    level_counts: dict[str, int] | None = None,
    rca_markdown: str | None = None,
    rca_meta: dict | None = None,
    scores: Sequence[float] | None = None,
    *,
    problems: Sequence[Row] | None = None,
    usual: Sequence[tuple[int, str]] = (),
    note: str = "",
    span: tuple[float, float] | None = None,
) -> str:
    """``problems``: as the terminal lists them. ``usual``: failures that are not in that list,
    with how often they came. ``span``: first and last second of the log. ``level_counts`` and
    ``scores`` are not shown any more."""
    rows = list(problems) if problems is not None else _simple(anomalies)
    n = len(rows)
    lines = f"{total_lines:,} line{'' if total_lines == 1 else 's'}"
    if n:
        title = f"{n:,} problem{'' if n == 1 else 's'} in {lines}"
    elif usual:
        title = f"Nothing new in {lines}, but failures that are usual here"
    else:
        title = f"<span class='good'>Nothing unusual</span> in {lines}"
    about = [f"Log: {_esc(source)}"]
    if span is not None:
        about.append(f"{_clock(span[0])} to {_clock(span[1])}")
    about.append(f"report made {datetime.now(timezone.utc):%d %b %Y, %H:%M} UTC")
    first = min((min(r.times) for r in rows if r.times), default=0.0)
    last = max((max(r.times) for r in rows if r.times), default=0.0)
    axis = _axis(rows[:40], *(span or (first, last)))
    listed = "".join(_problem(i, r) for i, r in enumerate(rows[:MOST], 1))
    more = f"<p class='dim'>{n - MOST:,} more problems are not on this page.</p>" if n > MOST else ""  # fmt: skip
    always = ""
    if usual:
        cells = "".join(f"<tr><td>{count:,} times</td><td>{_esc(text[:300])}</td></tr>" for count, text in usual[:30])  # fmt: skip
        always = f"<section><h2>Failures that are usual in this log</h2><p class='dim'>They come again and again, so they are not in the list above. Worth a look when there is time.</p><table>{cells}</table></section>"
    rca = ""
    if rca_markdown:
        meta = ", ".join(f"{_esc(k)}: {_esc(v)}" for k, v in (rca_meta or {}).items())
        rca = f"<section><h2>AI Root-Cause Analysis</h2><p class='dim'>Written by a language model: check it. {meta}</p>{_md_to_html(rca_markdown)}</section>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{n:,} problem{"" if n == 1 else "s"} in {_esc(source)}</title>
<style>{_CSS}</style>
</head>
<body><main>
<h1>{title}</h1>
<p class="dim">{"; ".join(about)}</p>
{f'<p class="note">{_esc(note)}</p>' if note else ""}
{axis}
{f"<ol>{listed}</ol>" if n else ""}
{more}{always}{rca}
<footer>Made by LogLens on the computer where the log is. Nothing was uploaded.</footer>
</main></body>
</html>"""
