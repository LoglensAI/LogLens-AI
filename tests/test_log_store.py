"""The log store with hundreds of programs."""

from loglens.infrastructure import log_store


def test_many_programs_do_not_fill_the_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(log_store, "MAX_OPEN", 200_000)
    store = log_store.LogStore(tmp_path)
    for i in range(400):
        lines = [b"order %d saved, all is well with it" % (i * 100 + k) for k in range(50)]
        store.append(f"app-{i % 40}", lines, 1_766_620_800 + i)
        assert sum(j.bytes for j in store._journals.values()) < 200_000 + 33 * 50 * 60
    assert store.seal() > 0
    again = log_store.LogStore(tmp_path)
    assert sum(sum(again.count(app=f"app-{i}").values()) for i in range(40)) == 20_000
