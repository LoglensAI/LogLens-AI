"""Without the neural model, --deep says how to get it, and says it right for each way to install."""

import sys

import pytest

from loglens.detection import deep_embeddings


@pytest.fixture(autouse=True)
def no_neural_packages(monkeypatch):
    monkeypatch.setitem(sys.modules, "sentence_transformers", None)
    monkeypatch.setattr(deep_embeddings, "_model", None)


def test_the_python_package():
    with pytest.raises(ImportError, match=r'pip install "loglensai\[deep\]"'):
        deep_embeddings._load_model()


def test_the_installed_program(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    with pytest.raises(ImportError, match="comes without the neural model"):
        deep_embeddings._load_model()
