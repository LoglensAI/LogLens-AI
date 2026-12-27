"""Applies the project's ``.loglens.toml`` to the command line."""

from __future__ import annotations

import os
from typing import Any

import typer
from typer.core import TyperGroup

from loglens.application.settings import SettingsError, load_settings, option_defaults

# These must work when the file is broken, or are what you use to repair it.
_WITHOUT_FILE = {"version", "help", "config", "check"}


_ENV = {
    "max_cluster_groups": "LOGLENS_MAX_CLUSTER_GROUPS",
    "max_synonym_vocab": "LOGLENS_MAX_SYNONYM_VOCAB",
}


# The first screen of a new user: what is needed most, at the top. Hidden commands work as before.
PANELS = {
    "Look into logs": ("analyze", "explain", "watch", "live", "logs", "ask", "analyze-multi", "cluster", "timeline", "explore", "demo"),
    "Watch all the time": ("agent", "serve", "alerts", "grafana", "setup", "setup-js", "ship", "why", "guard"),
    "While you write code": ("run", "blame", "undo", "fixes", "debug", "replay", "load", "errors", "dev", "prove", "rewind", "review", "logcheck", "lsp", "mcp"),
    "Teach it your logs": ("teach", "train", "models"),
    "For a team": ("check", "same", "flow", "autopilot", "fleet"),
    "Safety": ("seal", "audit", "vault"),
    "LogLens itself": ("doctor", "version", "config", "daemon", "feedback"),
}  # fmt: skip
# Hidden ones work, and are in docs/MACHINE.md or for those who develop LogLens.
_HIDDEN = {
    "verdict",
    "wrapped",
    "help",
    "bench",
    "benchmark",
    "bench-suite",
    "bench-fetch",
    "bench-routineness",
}


def arrange(app: typer.Typer) -> None:
    panel = {name: title for title, names in PANELS.items() for name in names}
    for c in app.registered_commands:
        name = c.name or (c.callback.__name__.replace("_", "-") if c.callback else "")
        c.rich_help_panel, c.hidden = panel.get(name, "More"), name in _HIDDEN
    for g in app.registered_groups:
        g.rich_help_panel = panel.get(str(g.name), "More")


class SettingsGroup(TyperGroup):
    def list_commands(self, ctx: Any) -> list[str]:
        order = [name for names in PANELS.values() for name in names]
        return sorted(self.commands, key=lambda n: order.index(n) if n in order else len(order))

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        command = args[0] if args else ""
        if command in self.commands and command not in _WITHOUT_FILE:
            defaults = self._from_file(command)
            if defaults:
                extra.setdefault("default_map", {command: defaults})
        return super().make_context(info_name, args, parent, **extra)

    def known_options(self) -> dict[str, dict[str, Any]]:
        return {
            name: {
                o.lstrip("-").replace("-", "_"): p
                for p in c.params
                if p.param_type_name == "option"
                for o in p.opts
            }
            for name, c in self.commands.items()
        }

    def _from_file(self, command: str) -> dict[str, Any]:
        try:
            settings = load_settings(os.getcwd())
            defaults = option_defaults(settings, self.known_options()).get(command, {})
        except SettingsError as exc:
            raise typer.BadParameter(str(exc)) from None
        except OSError:  # the current folder is gone
            return {}
        # Where LogLens reads an environment variable for an option, that wins over the file.
        return {k: v for k, v in defaults.items() if _ENV.get(k, "") not in os.environ}
