"""Accuracy on real, labelled logs that are too big (or not ours) to ship.

    python scripts/real_accuracy.py            # downloads about 55 MB once, then measures

* BGL: 100,000 lines of a supercomputer log, labelled per line. In two halves: the first
  was used while developing the detector; the second was only looked at to check it.
* HDFS: 104,815 lines of 7,940 blocks, labelled per block. In 138 of the 313 bad blocks
  the lines are the same as in a good block, so nothing can reach a recall over 0.56.

"Trained" is a model that learned from the first 70% of the lines and was tested on the last
30%, as `loglens train` does it.

Exits 1 when a result falls below its floor.
"""

from __future__ import annotations

import csv
import re
import sys
import time
import urllib.request
from pathlib import Path

import numpy as np

from loglens.detection.benchmark import Metrics, load_labeled, score_prf1, train_supervised
from loglens.detection.parser import detect_format, parse_line
from loglens.detection.run import run

RAW = "https://raw.githubusercontent.com/"
FILES = {
    "bgl2_100k": "donglee-afar/logdeep/master/data/sampling_example/bgl/bgl2_100k",
    "HDFS_100k.csv": "logpai/loglizer/master/data/HDFS/HDFS_100k.log_structured.csv",
    "anomaly_label.csv": "logpai/loglizer/master/data/HDFS/anomaly_label.csv",
}
FLOORS = {
    "BGL first half": 0.90, "BGL second half": 0.75, "HDFS blocks": 0.62,
    "BGL, trained": 0.98, "HDFS, trained": 0.58,
}  # fmt: skip


def fetch(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, path in FILES.items():
        if not (folder / name).exists():
            print(f"Downloading {path}")
            urllib.request.urlretrieve(RAW + path, folder / f"{name}.part")
            (folder / f"{name}.part").rename(folder / name)


def bgl(folder: Path) -> dict:
    lines = (folder / "bgl2_100k").read_text(errors="replace").splitlines()
    half, out = len(lines) // 2, {}
    for name, part in (("BGL first half", lines[:half]), ("BGL second half", lines[half:])):
        file = folder / "part.log"
        file.write_text("\n".join(part) + "\n")
        entries, labels = load_labeled(str(file), "bgl")
        out[name] = score_prf1(labels, run(entries).flagged)
    out["BGL, trained"] = trained(*load_labeled(str(folder / "bgl2_100k"), "bgl"))
    return out


def trained(entries: list, labels: np.ndarray) -> Metrics:
    """Learns from the first 70% and is tested on the last 30%."""
    _model, metrics = train_supervised(entries, labels)
    return metrics


def hdfs(folder: Path) -> dict:
    with open(folder / "anomaly_label.csv") as fh:
        bad = {r["BlockId"] for r in csv.DictReader(fh) if r["Label"] == "Anomaly"}
    lines, blocks = [], []
    with open(folder / "HDFS_100k.csv") as fh:
        for r in csv.DictReader(fh):
            found = re.search(r"blk_-?\d+", r["Content"])
            assert found
            blocks.append(found[0])
            head = " ".join(r[k] for k in ("Date", "Time", "Pid", "Level", "Component"))
            lines.append(f"{head}: {r['Content']}")
    fmt = detect_format(lines[0])
    entries = [e for line in lines if (e := parse_line(line, fmt)) is not None]
    result = run(entries)
    flagged = {b for b, f in zip(blocks, np.asarray(result.flagged), strict=True) if f}
    names = list(dict.fromkeys(blocks))
    return {
        "HDFS blocks": score_prf1([b in bad for b in names], [b in flagged for b in names]),
        "HDFS, trained": trained(entries, np.array([b in bad for b in blocks], dtype=int)),
    }


def main() -> int:
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "benchmarks/real")
    fetch(folder)
    started = time.perf_counter()
    results = bgl(folder) | hdfs(folder)
    for name, m in results.items():
        print(f"{name:16} P {m.precision:.3f}  R {m.recall:.3f}  F1 {m.f1:.3f}")
    print(f"{time.perf_counter() - started:.1f} s")
    low = [n for n, m in results.items() if m.f1 < FLOORS[n]]
    if low:
        print("Below the floor: " + ", ".join(low))
    return 1 if low else 0


if __name__ == "__main__":
    sys.exit(main())
