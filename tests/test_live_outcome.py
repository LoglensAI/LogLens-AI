"""Live detection learns from how requests end, without labels."""

import json

from loglens.application.stream import StreamWatch
from loglens.detection.normal import Normal
from tests.test_outcome import shop


def run(lines, normal=None):
    now = [0.0]
    watch = StreamWatch(lambda: now[0], taught=None, app="shop", deeper=False, normal=normal)
    start, batch, last, out = json.loads(lines[0])["timestamp"], [], 0.0, []
    for x in lines:
        t = json.loads(x)["timestamp"] - start
        if t - last > 5 and batch:
            now[0] = last
            out += [(last, a) for a in watch.feed("\n".join(batch).encode())]
            out += [(last, a) for a in watch.idle()]
            batch = []
        batch.append(x)
        last = t
    return watch, out


def test_a_harmless_looking_line_that_requests_fail_with_is_told():
    watch, out = run(shop(requests=2500, hours=16, fail=0.02, often=0.02))
    signs = [a for _t, a in out if any("requests with it failed" in r for r in a.reasons)]
    assert signs, [a.message for _t, a in out]
    assert len({a.message for a in signs}) == len(signs)  # each sign once
    assert watch.judge.proved
    kept = Normal.from_dict(json.loads(json.dumps(watch.normal("x").to_dict())))
    again = StreamWatch(lambda: 0.0, taught=None, normal=kept)
    assert set(again.judge.proved) == set(watch.judge.proved)
