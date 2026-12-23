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


class SettingsGroup(TyperGroup):
    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        command = args[0] if args else ""
        if command in self.commands and command not in _WITHOUT_FILE:
            defaults = self._from_file(command)
            if defaults:
                extra.setdefault("default_map", {command: defaults})
        return super().make_context(info_name, args, parent, **extra)

    def _from_file(self, command: str) -> dict[str, Any]:
        known = {
            name: {
                o.lstrip("-").replace("-", "_"): p
                for p in c.params
                if p.param_type_name == "option"
                for o in p.opts
            }
            for name, c in self.commands.items()
        }
        try:
            settings = load_settings(os.getcwd())
            defaults = option_defaults(settings, known).get(command, {})
        except SettingsError as exc:
            raise typer.BadParameter(str(exc)) from None
        except OSError:  # the current folder is gone
            return {}
        # Where LogLens reads an environment variable for an option, that wins over the file.
        return {k: v for k, v in defaults.items() if _ENV.get(k, "") not in os.environ}
