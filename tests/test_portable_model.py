"""Models are stored as plain arrays, so a new scikit-learn can't break them.

scikit-learn 1.10 could not unpickle the bundled model, and `loglens analyze`
exited 1 on every fresh install.
"""

from __future__ import annotations

import pathlib

import joblib
import numpy as np
import pytest
from typer.testing import CliRunner

from loglens.detection.benchmark import SupervisedHead
from loglens.detection.portable_model import load_portable
from loglens.domain.errors import LogLensError
from loglens.interface import cli

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASSETS = ROOT / "src" / "loglens" / "assets"


def _data(n=600, f=12, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, f)).astype(np.float32)
    y = ((X[:, 0] + X[:, 1] * X[:, 2]) > 0.3).astype(int)
    return X, y


@pytest.mark.parametrize("kind", ["rf", "logreg"])
def test_saved_model_gives_the_same_answers(tmp_path, kind):
    X, y = _data()
    head = SupervisedHead(model=kind, n_estimators=40).fit(X, y)
    path = str(tmp_path / "m.pkl")
    head.save(path)
    again = SupervisedHead.load(path)
    Xt, _ = _data(seed=1)
    assert (again.predict(Xt) == head.predict(Xt)).all()
    assert np.allclose(again.predict_proba(Xt), head.predict_proba(Xt), atol=1e-12)


def test_saved_model_contains_no_pickle(tmp_path):
    X, y = _data()
    path = str(tmp_path / "m.pkl")
    SupervisedHead(n_estimators=5).fit(X, y).save(path)
    load_portable(path)  # np.load(allow_pickle=False): raises on any object array


def test_bundled_model_is_portable_and_no_pickle_ships():
    model = load_portable(str(ASSETS / "default_model.npz"))
    assert model.kind == "forest"
    assert not list(ASSETS.glob("*.pkl"))


def test_old_pickled_models_load_only_when_asked(tmp_path, monkeypatch):
    X, y = _data()
    head = SupervisedHead(n_estimators=5).fit(X, y)
    path = str(tmp_path / "old.pkl")
    joblib.dump({"clf": head.clf, "version": 1}, path)
    with pytest.raises(LogLensError, match="run any code"):
        SupervisedHead.load(path)
    monkeypatch.setenv("LOGLENS_ALLOW_PICKLE", "1")
    assert (SupervisedHead.load(path).predict(X) == head.predict(X)).all()


def test_autotrain_replaces_an_old_pickled_model(tmp_path):
    from loglens.application import autotrain
    from loglens.detection.portable_model import is_portable

    X, y = _data()
    path = pathlib.Path(autotrain.auto_model_path("k", str(tmp_path)))
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"clf": "from another scikit-learn"}, path)
    out, ok = autotrain.record_and_maybe_fit("k", X, y, state_dir=str(tmp_path))
    assert ok and is_portable(out)


@pytest.mark.parametrize("extra", [[], ["--max-exact-lines", "1"]], ids=["exact", "scan"])
def test_unreadable_bundled_model_does_not_stop_analyze(tmp_path, monkeypatch, extra):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOGLENS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOGLENS_DAEMON", "0")

    def broken(path):
        raise TypeError("__cinit__() takes exactly 4 positional arguments (3 given)")

    monkeypatch.setattr(SupervisedHead, "load", staticmethod(broken))
    # BGL layout, the format the bundled model applies to
    node = "R02-M1-N0-C:J12-U11"
    log = tmp_path / "bgl.log"
    log.write_text(
        "".join(
            f"- {1117838570 + i} 2005.06.03 {node} 2005-06-03-15.{i // 60:02d}.{i % 60:02d}.675872 "
            f"{node} RAS KERNEL INFO instruction cache parity error corrected\n"
            for i in range(300)
        ),
        encoding="utf-8",
    )
    r = CliRunner().invoke(cli.app, ["analyze", str(log), "--no-learn", *extra])
    assert r.exit_code == 0, r.output
    assert "could not be loaded" in " ".join(r.output.split())
