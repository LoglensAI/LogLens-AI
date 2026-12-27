#!/usr/bin/env bash
set -euo pipefail

DEST="benchmarks/BGL_2k.log"
# Freeze the reference fixture: the accuracy gate must compare the same bytes on every run.
URL="https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033/BGL/BGL_2k.log"
SHA256="2a819ea540909db682005c9cf948387a40729b5c2e9f19d430e29ce704825496"

verify_dataset() {
  python3 - "$1" "$SHA256" <<'PY'
import hashlib
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
digest = hashlib.sha256(data).hexdigest()
records = len(data.splitlines())  # the upstream sample has no final newline
if digest != sys.argv[2] or records != 2000:
    print(f"Invalid BGL sample: {records} records, sha256={digest}; expected 2000 pinned records.", file=sys.stderr)
    sys.exit(1)
print(f"Verified BGL sample: {records} records, sha256={digest}")
PY
}

mkdir -p benchmarks
if [ -f "$DEST" ] && verify_dataset "$DEST"; then
  echo "Dataset already present: $DEST"
else
  # Download to a temporary sibling; only a verified, complete fixture
  # may replace the benchmark input. Retry even on HTTP 200 with corrupt content.
  tmp="$(mktemp "${DEST}.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  for attempt in 1 2 3; do
    echo "Downloading BGL sample (attempt $attempt/3)..."
    if curl -fsSL --connect-timeout 15 --max-time 60 "$URL" -o "$tmp" && verify_dataset "$tmp"; then
      mv -f "$tmp" "$DEST"
      echo "Saved verified dataset to $DEST"
      break
    fi
    if [ "$attempt" -eq 3 ]; then
      echo "ERROR: unable to obtain the verified BGL fixture; accuracy gate cannot run." >&2
      exit 1
    fi
    sleep "$attempt"
  done
fi

echo "Run: loglens benchmark $DEST --format bgl --grid --supervised"
