from loglens.detection.sequence import extract_session_key, sequence_anomaly_scores
from loglens.domain.models import LogEntry

NORMAL = ["allocate", "write", "replicate", "confirm", "close"]


def _session(blk, steps):
    return [LogEntry(level="INFO", service="hdfs", message=f"{s} for block {blk}") for s in steps]


def test_extract_block_id():
    assert extract_session_key("Receiving block blk_-8391 from /10.0.0.1") == "blk_-8391"


def test_extract_uuid():
    key = extract_session_key("start req 2f1c9e0a-4b3d-11ee-be56-0242ac120002 done")
    assert key == "2f1c9e0a-4b3d-11ee-be56-0242ac120002"


def test_extract_named_id():
    assert extract_session_key("handled request_id=abc123 ok") == "abc123"


def test_no_key_for_plain_numbers():
    # a bare "job 5" / "process 42" must NOT be treated as a session key
    assert extract_session_key("background job 5 finished") is None
    assert extract_session_key("out of memory: killing process 42") is None


def _corpus(n_normal=30):
    entries = []
    for k in range(n_normal):
        entries += _session(f"blk_{k}", NORMAL)
    return entries


def test_normal_sessions_not_flagged():
    entries = _corpus()
    scores, reasons, note = sequence_anomaly_scores(entries, flag_at=0.70)
    assert (scores < 0.70).all()
    assert "0 with an anomalous order" in note


def test_of_a_reordered_session_the_two_steps_are_flagged():
    entries = _corpus()
    start = len(entries)
    entries += _session("blk_9990001", ["allocate", "confirm", "write", "close"])
    scores, reasons, note = sequence_anomaly_scores(entries, flag_at=0.70)
    bad_idx = range(start, len(entries))
    # allocate and close were at their place: only what tells the story is marked
    assert [entries[i].message.split()[0] for i in bad_idx if scores[i] >= 0.70] == [
        "confirm",
        "write",
    ]
    assert any("anomalous session blk_9990001" in r for i in bad_idx for r in reasons[i])


def test_truncated_session_flagged():
    entries = _corpus()
    start = len(entries)
    entries += _session("blk_9990002", ["allocate", "write"])  # never finished
    end = len(entries)
    entries += _corpus(5)
    scores, reasons, _note = sequence_anomaly_scores(entries, flag_at=0.70)
    assert any(scores[i] >= 0.70 for i in range(start, end))
    assert not any(scores[i] >= 0.70 for i in range(end, len(entries)))
    assert any("always come together" in r for i in range(start, end) for r in reasons[i])


def test_session_cut_off_by_the_end_of_the_log_is_not_flagged():
    entries = _corpus() + _session("blk_9990002", ["allocate", "write"])  # still running
    scores, _reasons, _note = sequence_anomaly_scores(entries)
    assert (scores < 0.70).all()


def test_parallel_steps_in_any_order_are_normal():
    import itertools

    middles = list(itertools.permutations(["write a", "write b", "write c"]))
    entries = []
    for k in range(120):
        entries += _session(f"blk_{k}", ["allocate", *middles[k % 6], "close"])
    scores, _reasons, _note = sequence_anomaly_scores(entries)
    assert (scores < 0.70).all()


def test_sessions_with_nothing_in_common_are_not_compared():
    entries = []
    for k in range(60):
        entries += _session(f"blk_{k}", [f"step {chr(97 + (k * j) % 26)}x" for j in (3, 5, 7, 11)])
    scores, _reasons, note = sequence_anomaly_scores(entries)
    assert (scores < 0.70).all()
    assert "too different" in note


def test_skips_when_not_session_structured():
    entries = [LogEntry(level="INFO", service="api", message=f"request {i} ok") for i in range(50)]
    scores, reasons, note = sequence_anomaly_scores(entries)
    assert (scores == 0).all()
    assert "skipped" in note


def test_detector_integration_flags_broken_session():

    from loglens.detection.detector import DetectorConfig, detect
    from loglens.detection.embeddings import EmbeddingEngine
    from loglens.detection.templates import TemplateRegistry

    entries = _corpus(40)
    start = len(entries)
    entries += _session("blk_9990003", ["allocate", "close", "write", "replicate", "confirm"])

    eng = EmbeddingEngine()
    eng.fit(entries)
    reg = TemplateRegistry(entries)
    emb = eng.embed_templates(entries, reg)

    cfg = DetectorConfig.from_sensitivity("normal")
    result = detect(entries, emb, cfg)
    flagged = {i for i, f in enumerate(result.flagged) if f}
    assert any(i in flagged for i in range(start, len(entries)))
    assert "sequence_note" in result.meta


def test_the_trace_is_the_session_and_not_the_user():
    line = "TraceID: 8b51e36eaee3265bec099d0c5c63fd37 cart of userId=76b7c639-12b4-4952-a6af-2168a9a4eb1d"
    assert extract_session_key(line) == "8b51e36eaee3265bec099d0c5c63fd37"
    assert extract_session_key("cart of userId=76b7c639-12b4-4952-a6af-2168a9a4eb1d") is None
    assert extract_session_key("trace_id=00000000000000000000000000000000 no trace") is None


def test_the_id_of_a_structured_line_is_found_in_its_field():
    from loglens.detection.parser import parse_line
    from loglens.detection.sequence import session_of

    line = '{"level":"info","msg":"cart read","trace_id":"8b51e36eaee3265b"}'
    entry = parse_line(line, "JSON")
    assert entry is not None and session_of(entry) == "8b51e36eaee3265b"


def test_a_rarer_kind_of_request_is_not_a_request_that_went_wrong():
    """A checkout is seldom among page views, and all its steps are healthy."""
    entries = []
    for k in range(400):
        steps = ["open page", "read cart", "render page"]
        if k % 100 == 7:
            steps += ["charge card", "send receipt"]
        elif k % 25 == 3:
            steps += [f"export {chr(97 + k // 25)}x report", "store file"]
        entries += _session(f"blk_{k}", steps)
    scores, _reasons, _note = sequence_anomaly_scores(entries)
    assert (scores < 0.70).all()
    entries[1201:1201] = _session("blk_77777", ["open page", "read cart", "payment failed"])
    scores, _reasons, _note = sequence_anomaly_scores(entries)
    assert [entries[i].message for i in range(len(entries)) if scores[i] >= 0.70] == [
        "payment failed for block blk_77777"
    ]


def test_a_flagged_step_counts_for_its_session_when_the_labels_are_about_sessions():
    import numpy as np

    from loglens.detection.benchmark import as_labelled

    entries, labels = [], []
    for k in range(60):
        entries += _session(f"blk_{k}", NORMAL)
        labels += [int(k in (7, 21))] * len(NORMAL)
    flagged = np.zeros(len(entries), dtype=bool)
    flagged[[7 * 5 + 2, 30 * 5]] = True
    whole = as_labelled(entries, labels, flagged)
    assert np.flatnonzero(whole).tolist() == [*range(35, 40), *range(150, 155)]
    lines = [int(i % 25 == 3) for i in range(len(entries))]  # labels of lines stay labels of lines
    assert (as_labelled(entries, lines, flagged) == flagged).all()
