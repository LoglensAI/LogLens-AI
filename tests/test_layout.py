"""Logs whose format nobody described: the order of the fields is learned from the lines."""

import random

import pytest

from loglens.detection.layout import learn, read
from loglens.detection.parser import parse_line, sniff_format
from loglens.detection.run import in_time, run
from loglens.detection.templates import plain

RNG = random.Random(5)
IDS = [f"{RNG.getrandbits(64):016x}" for _ in range(8)]
SAID = [("INFO", "order 41 saved"), ("INFO", "cart opened"), ("ERROR", "payment lost"), ("WARN", "slow answer")]  # fmt: skip
SERVICES = ["shop-orders", "shop-carts", "shop-payments"]


def lines(shape, n=60):
    out = []
    for i in range(n):
        level, text = SAID[i % 4]
        out.append(shape.format(t=f"2026-12-25 10:{i // 60:02d}:{i % 60:02d}.{i:03d}", l=level, s=SERVICES[i % 3], r=IDS[i % 8], m=text))  # fmt: skip
    return out


@pytest.mark.parametrize(
    "shape",
    [
        "{t} [{s},{r},{r}] [exec-1] {l}  a.b.Orders -{m}",
        "{l} | {t} | {s} | {r} | {m}",
        "[{t}] <{s}> ({l}) {m}",
        "{t} [ctx:[{s},{r}]] {l} {m}",
        "{s} {t} {l}: {m}",
    ],
)
def test_it_reads_formats_that_it_never_saw(shape):
    made = lines(shape)
    fmt, _sure, layout = sniff_format(made)
    entries = [parse_line(x, fmt, layout) for x in made]
    assert [e.level for e in entries[:4]] == ["INFO", "INFO", "ERROR", "WARN"]
    assert all(e.message.endswith(SAID[i % 4][1]) for i, e in enumerate(entries))


def test_it_finds_the_program_and_the_request():
    made = lines("{t} [{s},{r},x] [exec-1] {l}  a.b.Orders -{m}")
    fmt, _sure, layout = sniff_format(made)
    e = parse_line(made[2], fmt, layout)
    assert e.service == "shop-payments" and e.metadata["request"] == IDS[2]


def test_prose_is_no_layout():
    assert learn(["the error was found in line 3", "all is well"] * 20) is None
    assert learn([]) is None


def test_another_line_is_not_forced_into_it():
    layout = learn(lines("{t} [{s}] {l} {m}"))
    assert layout and read("Traceback (most recent call last):", layout) is None


def test_colours_are_not_a_part_of_the_line():
    line = "2026-12-25T05:04:31.000Z \x1b[31mERROR\x1b[0m \x1b[2mapi\x1b[0m: pool closed"
    assert plain(line) == "2026-12-25T05:04:31.000Z ERROR api: pool closed"
    fmt, _sure, layout = sniff_format([line, line.replace("31mERROR", "32mINFO")] * 5)
    e = parse_line(line, fmt, layout)
    assert e.level == "ERROR" and "\x1b" not in e.message


def test_a_log_with_the_newest_line_first_is_judged_in_the_order_of_time():
    made = lines("{t} {l} {s} {m}", 60)
    fmt, _sure, layout = sniff_format(made)
    entries = [parse_line(x, fmt, layout) for x in made]
    assert in_time(entries) is None
    turned = [parse_line(x, fmt, layout) for x in reversed(made)]
    order = in_time(turned)
    assert order is not None and [turned[i].raw for i in order] == made
    there, back = run(entries), run(turned)
    assert there.flagged.tolist() == back.flagged.tolist()[::-1]
    assert [e.raw for e in back.entries] == made[::-1]


@pytest.mark.parametrize(
    ("line", "level"),
    [
        ("1 15 10.0.0.1 TCP_MISS/503 322 GET http://x/ - HIER_NONE/- -", "CRITICAL"),
        ("1 15 10.0.0.1 TCP_MEM_HIT/200 322 GET http://x/ - HIER_NONE/- -", "INFO"),
        ("  type = fail-over", "INFO"),
        ("fail-over to replica 2 failed", "ERROR"),
        ("  key_direction = not set", "INFO"),
    ],
)
def test_the_level_of_lines_of_real_servers(line, level):
    assert parse_line(line, "PLAINTEXT").level == level
