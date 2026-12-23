"""How LogLens starts itself again as another process."""

from __future__ import annotations

import sys

# With -c and -m, Python looks for modules in the current folder first. That may be a folder
# where somebody else put a json.py, so it is taken off the list before anything is loaded.
_SAFE = "import sys; sys.path[:1] == [''] and sys.path.pop(0); "


def command(*args: str) -> list[str]:
    """The command line of ``loglens ARGS``."""
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, "-c", _SAFE + "from loglens.interface.cli import main; main()", *args]
