"""JSON from other programs."""

from __future__ import annotations

import json
from typing import Any


def read_json(data: bytes | str) -> Any:
    """Like ``json.loads``, but all text in it can be stored. A program that cuts a text to a
    length can cut an emoji in two, and then sends half a character: ``"\\ud83d"``. That is
    valid JSON, but no file and no database takes it. It becomes a "?"."""
    out = json.loads(data)
    if (b"\\u" if isinstance(data, bytes) else "\\u") in data:  # type: ignore[operator]
        text = json.dumps(out, ensure_ascii=False)
        try:
            text.encode()
        except UnicodeEncodeError:
            return json.loads(text.encode("utf-8", "replace"))
    return out
