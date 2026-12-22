"""The shareable card of ``loglens wrapped``: one HTML file, no outside resources."""

from __future__ import annotations

from html import escape
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from loglens.application.machine import YearCard

_SANS = "Inter, 'Segoe UI', system-ui, -apple-system, Helvetica, Arial, sans-serif"
_MONO = "ui-monospace, 'Cascadia Code', Consolas, Menlo, monospace"


def _hour(hour: int) -> str:
    return f"{hour % 12 or 12} {'am' if hour < 12 else 'pm'}"


def rows(card: YearCard) -> list[tuple[str, str]]:
    """(big value, what it means), only for what was really measured."""
    out = [(f"{card.crashes:,}", "crash survived" if card.crashes == 1 else "crashes survived")]
    if card.calm_days:
        out.append((f"{card.calm_days} days", "longest stretch without one"))
    if card.top_crasher:
        name, n = card.top_crasher
        out.append((name, f"fell over most: {n} time{'s' if n != 1 else ''}"))
    if card.worst_hour is not None:
        out.append((_hour(card.worst_hour), "the hour things go wrong most"))
    if card.noisiest:
        name, n = card.noisiest
        out.append((name, f"complained most: {n:,} warnings"))
    if card.runs:
        fixed = f", {card.fixed} fixed" if card.fixed else ""
        out.append((f"{card.runs:,} runs", f"with loglens run: {card.failed:,} failed{fixed}"))
    if card.blamed:
        out.append((f"{card.blamed}", "bugs traced to the exact change"))
    return out[:6]


def svg(card: YearCard) -> str:
    items = rows(card)
    step = 128
    height = 420 + step * len(items) + 110
    body = []
    for i, (big, small) in enumerate(items):
        y = 420 + i * step
        size = 60 if len(big) <= 16 else 44 if len(big) <= 24 else 34
        body.append(
            f'<rect x="80" y="{y - 46}" width="6" height="84" rx="3" fill="url(#a)"/>'
            f'<text x="116" y="{y}" font-size="{size}" font-weight="700" fill="#F4F7FB">{escape(big)}</text>'
            f'<text x="116" y="{y + 40}" font-size="28" fill="#93A1B5">{escape(small)}</text>'
        )
    days = f"{card.days} day{'s' if card.days != 1 else ''}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1080 {height}" width="1080" height="{height}" role="img" aria-label="My computer in {card.year}: {escape(card.title)}" font-family="{_SANS}">
<defs><linearGradient id="a" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#22D3EE"/><stop offset="1" stop-color="#6366F1"/></linearGradient></defs>
<rect width="1080" height="{height}" fill="#0B0E14"/>
<text x="80" y="120" font-size="30" fill="#93A1B5">My computer in {card.year}</text>
<text x="80" y="220" font-size="80" font-weight="800" fill="url(#a)">{escape(card.title)}</text>
<text x="80" y="280" font-size="28" fill="#93A1B5">From {days} of its own logs</text>
{"".join(body)}
<text x="80" y="{height - 56}" font-size="28" font-family="{_MONO}" fill="#22D3EE">loglens wrapped</text>
</svg>"""


def page(card: YearCard) -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogLens Wrapped {card.year}</title>
<style>
body{{margin:0;background:#05070B;color:#C8D2E0;font:16px/1.5 {_SANS};display:grid;justify-items:center;gap:20px;padding:24px 16px}}
svg{{width:min(540px,100%);height:auto;border-radius:20px}}
button{{font:600 16px {_SANS};color:#05070B;background:#22D3EE;border:0;border-radius:10px;padding:12px 22px;cursor:pointer}}
button:focus-visible{{outline:3px solid #F4F7FB;outline-offset:3px}}
p{{margin:0;max-width:540px;text-align:center}}
</style></head><body>
{svg(card)}
<button type="button" id="save">Save as image</button>
<p>Made on this computer. Nothing was uploaded. Check the names on it before you share it.</p>
<script>
document.getElementById('save').onclick = () => {{
  const el = document.querySelector('svg'), img = new Image();
  const w = el.viewBox.baseVal.width, h = el.viewBox.baseVal.height;
  img.onload = () => {{
    const c = document.createElement('canvas'); c.width = w; c.height = h;
    c.getContext('2d').drawImage(img, 0, 0, w, h);
    const a = document.createElement('a');
    a.download = 'loglens-wrapped-{card.year}.png'; a.href = c.toDataURL('image/png'); a.click();
  }};
  img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(el));
}};
</script></body></html>
"""
