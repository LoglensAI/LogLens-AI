"""Trained models: every training is kept as a version, and a worse one does not take over.

A model has a name, such as ``checkout``, and versions 1, 2, 3 ... in one folder. One version is
in use. A new one takes over when it is at least as good as that, both measured on the same
later part of the new data. Files are encrypted like everything learned from your logs, written
in one step, and hold numbers and words only, no code.
"""

from __future__ import annotations

import io
import json
import os
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from loglens import _vault
from loglens.application.audit import _Lock
from loglens.detection.log_model import LogModel, ModelInfo, measure, some_lines
from loglens.domain.errors import LogLensError
from loglens.domain.models import LogEntry

_NAME = re.compile(r"[A-Za-z0-9][\w.-]{0,63}")
STRANGE = 0.2  # with more lines of unknown kinds, a model should be trained again


def models_folder() -> Path:
    return _vault.home() / "trained"


@dataclass
class Trained:
    version: int
    model: LogModel
    used: bool  # took over
    why: str


def _write(model: LogModel, path: Path, *, plain: bool = False) -> None:
    out = io.BytesIO()
    np.savez_compressed(out, **model.to_arrays())
    if plain:
        path.write_bytes(out.getvalue())
    else:
        _vault.save(path, out.getvalue(), "model")


def read(path: str | os.PathLike) -> LogModel:
    try:
        data = _vault.load(path, "model")
        if not data.startswith(b"PK"):  # NumPy would try its other formats
            raise ValueError
        with np.load(io.BytesIO(data), allow_pickle=False) as z:
            return LogModel.from_arrays({k: z[k] for k in z.files})
    except (_vault.VaultError, FileNotFoundError):
        raise
    except Exception:  # noqa: BLE001 — a damaged archive fails in many ways
        raise LogLensError(
            f"{path} is not a model of this version of LogLens. Make one with `loglens train`."
        ) from None


def reason(sure: float, new: bool = False) -> str:
    if new:
        return "of a kind that the model never saw"
    return f"trained model: {min(99, round(100 * sure))}%"


class Registry:
    def __init__(self, folder: Path | None = None):
        self.folder = folder or models_folder()

    def _dir(self, name: str) -> Path:
        if not _NAME.fullmatch(name):
            raise LogLensError(f"{name!r} is not a name for a model. Use letters, digits, - and _.")
        return self.folder / name

    def names(self) -> list[str]:
        if not self.folder.is_dir():
            return []
        return sorted(p.name for p in self.folder.iterdir() if any(p.glob("v*.model")))

    def versions(self, name: str) -> list[int]:
        return sorted(int(p.stem[1:]) for p in self._dir(name).glob("v*.model"))

    def current(self, name: str) -> int:
        """The version in use, 0 if there is none."""
        try:
            n = int((self._dir(name) / "current").read_text())
        except (OSError, ValueError):
            n = 0
        return n if n in self.versions(name) else 0

    def path(self, name: str, version: int = 0) -> Path:
        version = version or self.current(name)
        path = self._dir(name) / f"v{version:04d}.model"
        if not version and (there := self.versions(name)):
            raise LogLensError(
                f"The model {name} is not switched on: in its test it did not help. "
                f"To use it anyway: loglens models use {name} {there[-1]}"
            )
        if not path.is_file():
            known = ", ".join(self.names()) or "none"
            raise LogLensError(f"There is no model {name!r} here. Known: {known}.")
        return path

    def load(self, name: str, version: int = 0) -> LogModel:
        return read(self.path(name, version))

    def info(self, name: str, version: int = 0) -> ModelInfo:
        return self.load(name, version).info

    def use(self, name: str, version: int) -> None:
        self.path(name, version)
        with _Lock(self._dir(name) / "models"):
            _vault.write_private(self._dir(name) / "current", str(version).encode())
            self._note(name, "use", version)

    def rollback(self, name: str) -> int:
        """Use the version that was in use before this one."""
        now = self.current(name)
        before = [h["version"] for h in self.history(name) if h["did"] == "use" and h["version"] != now]  # fmt: skip
        known = self.versions(name)
        back = next((v for v in reversed(before) if v in known), 0) or max((v for v in known if v < now), default=0)  # fmt: skip
        if not back:
            raise LogLensError(f"{name} has no earlier version to go back to.")
        self.use(name, back)
        return back

    def history(self, name: str) -> list[dict]:
        try:
            lines = (self._dir(name) / "history.jsonl").read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def _note(self, name: str, did: str, version: int, **more: object) -> None:
        row = {"time": time.time(), "did": did, "version": version, **more}
        path = self._dir(name) / "history.jsonl"
        with open(path, "a", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)) as fh:
            fh.write(json.dumps(row) + "\n")

    def add(
        self, name: str, model: LogModel, entries: Sequence[LogEntry] = (),
        labels: np.ndarray | None = None, *, force: bool = False,
    ) -> Trained:  # fmt: skip
        """Keep a new version. It is used if it does better in the test than LogLens without any
        training, and not worse than the version in use."""
        folder = Path(_vault.private_dir(self._dir(name)))
        now = self.current(name)
        used, why = True, "the first version"
        i = model.info
        worse = i.f1 is not None and i.before is not None and i.f1 < i.before - 0.001
        if now:
            why = "asked for" if force else "at least as good as the version before"
            tested = self.info(name, now).f1 is not None
            if not force and model.info.f1 is None and tested:
                used, why = False, f"it could not be tested, and version {now} was"
            if not force and entries and labels is not None and model.info.f1 is not None:
                old = self._on_later_part(self.load(name, now), model, entries, labels)
                if old is not None and model.info.f1 < old - 0.005:
                    used = False
                    why = f"version {now} is better on the same lines (F1 {old:.3f} and {model.info.f1:.3f})"  # fmt: skip
        if worse and not force:
            used = False
            why = f"LogLens does better on this log without it (F1 {i.before:.3f} and {i.f1:.3f})"
        with _Lock(folder / "models"):
            version = max([0, *self.versions(name)]) + 1
            _write(model, folder / f"v{version:04d}.model")
            self._note(name, "train", version, f1=i.f1, lines=i.lines, data=i.data)
        if used:
            self.use(name, version)
        return Trained(version, model, used, why)

    @staticmethod
    def _on_later_part(
        old: LogModel, new: LogModel, entries: Sequence[LogEntry], y: np.ndarray
    ) -> float | None:
        """How the version in use does on the lines that the new one was tested on. None: it learned
        from some of them, so its answers there would say nothing."""
        if old.info.data == new.info.data:
            return old.info.f1  # tested on the very same lines
        for share in (0.3, 0.4, 0.5, 0.2):  # the parts that training tests on
            cut = int(len(entries) * (1 - share))
            if min(y[:cut].sum(), y[cut:].sum()) >= 5:
                marks = some_lines(entries[cut:]).values()
                if len(set(old.info.lines_seen).intersection(marks)) > 0.02 * len(marks):
                    return None
                return measure(old, entries[cut:], y[cut:]).f1
        return None

    def export(self, name: str, target: Path, version: int = 0, *, plain: bool = False) -> None:
        """A copy to give away: encrypted with this computer's key, or plain."""
        _write(self.load(name, version), target, plain=plain)

    def take_in(self, name: str, source: Path) -> Trained:
        return self.add(name, read(source), force=True)

    def delete(self, name: str, version: int = 0) -> int:
        """One version, or the whole model."""
        folder = self._dir(name)
        if version:
            if version == self.current(name):
                raise LogLensError(f"Version {version} is in use. Use another one first.")
            self.path(name, version).unlink()
            self._note(name, "delete", version)
            return 1
        gone = 0
        for path in sorted(folder.glob("*")):
            path.unlink()
            gone += path.suffix == ".model"
        if folder.is_dir():
            folder.rmdir()
        return gone


def newest() -> str:
    """The model that was trained last: what ``--model auto`` uses. "" if there is none."""
    registry = Registry()
    named = [(registry.path(n).stat().st_mtime, n) for n in registry.names() if registry.current(n)]
    return max(named)[1] if named else ""


_NONE = (None, None, None)


class Follower:
    """The trained models of programs that run for a long time, always in the version in use.

    ``choice``: names or files, for all programs, or ``app=name`` for one. A program without a
    choice uses the model that has its own name, if there is one. ``get`` looks every few seconds
    whether another version is in use (after a training, a rollback or an import) and takes it
    without a restart. What can't be read changes nothing: the version before stays.
    """

    def __init__(self, choice: Sequence[str] = (), *, by_name: bool = True, every: float = 10.0):
        self.every, self.by_name = every, by_name
        self.for_all, self.for_one = "", {}  # type: str, dict[str, str]
        for one in choice:
            app, found, name = one.partition("=")
            if found and not os.path.isfile(one):
                self.for_one[app] = name
            else:
                self.for_all = one
        self.notes: list[str] = []  # what happened, for the user; the caller empties it
        # name -> (state when we last looked, the model, state of that model)
        self._models: dict[str, tuple[object, LogModel | None, object]] = {}
        self._looked: dict[str, float] = {}
        self._used: dict[str, tuple[str, object]] = {}  # app -> (name, state)

    def check(self) -> None:
        """Say now what can't be used, and not when the first line comes."""
        for name in {self.for_all, *self.for_one.values()} - {""}:
            find(name)

    def name_for(self, app: str) -> str:
        name = self.for_one.get(app) or self.for_all
        if name:
            return newest() if name == "auto" else name
        own = self.by_name and _NAME.fullmatch(app) and Registry().current(app)
        return app if own else ""

    @staticmethod
    def _state(name: str) -> object:
        """Changes when another version is in use, or the file is another one."""
        if os.path.isfile(name):
            info = os.stat(name)
            return info.st_mtime_ns, info.st_size
        plain, _, version = name.partition("@")
        return int(version) if version.isdigit() else Registry().current(plain)

    def get(self, app: str) -> LogModel | None:
        now = time.monotonic()
        if app in self._used and now - self._looked.get(app, -1e9) < self.every:
            return self._models.get(self._used[app][0], _NONE)[1]
        self._looked[app] = now
        try:
            name = self.name_for(app)
            state = self._state(name) if name else None
        except (OSError, LogLensError):
            name, state = self._used.get(app, ("", None))
        if name:
            self._take(name, state)
        model = self._models.get(name, _NONE)[1]
        chosen = self.for_one.get(app) or self.for_all
        if model is not None and not chosen and (model.info.f1 or 0) < (model.info.before or 0):
            if app not in self._used:
                self.notes.append(f"{app}: its model did worse in the test than no model, so it is not used. --model {app}={name} uses it")  # fmt: skip
            name, model = "", None
        have = self._models[name][2] if model is not None else None
        if self._used.get(app, ("", None)) != (name, have):
            before = self._used.get(app)
            if model is not None:
                of = f"version {have}" if isinstance(have, int) else "the new file"
                self.notes.append(f"{app}: the model {name} is used" if before is None and not isinstance(have, int)
                                  else f"{app}: {of} of the model {name} is used")  # fmt: skip
            elif before and before[0]:
                self.notes.append(f"{app}: no model is used any more")
        self._used[app] = (name, have)
        return model

    def _take(self, name: str, state: object) -> None:
        known = self._models.get(name)
        if known is not None and known[0] == state:
            return
        try:
            self._models[name] = (state, find(name), state)
        except (OSError, LogLensError, _vault.VaultError) as exc:
            if known is None or known[1] is None:
                self._models[name] = (state, None, None)
            else:  # do not try again before the state changes once more
                self._models[name] = (state, *known[1:])
            stays = "the version before stays" if known and known[1] else "it works without"
            self.notes.append(f"the model {name} can't be read ({exc}); {stays}")


def find(name_or_path: str) -> LogModel:
    """What ``--model`` means: a file, or the name of a trained model (``name@3``: version 3),
    or ``auto``: the one trained last."""
    name_or_path = newest() if name_or_path == "auto" else name_or_path
    if os.path.isfile(name_or_path):
        return read(name_or_path)
    name, _, version = name_or_path.partition("@")
    if _NAME.fullmatch(name) and name in Registry().names():
        return Registry().load(name, int(version) if version.isdigit() else 0)
    raise FileNotFoundError(name_or_path)
