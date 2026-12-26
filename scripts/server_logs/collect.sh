#!/bin/bash
# Real log lines of real servers, for the default model: they are started, used and broken in a
# container without a network, and what they write is reduced to one example of each kind.
#
#   bash scripts/server_logs/collect.sh servers.jsonl      (needs Docker, 5 GB, about 20 minutes)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?Usage: collect.sh servers.jsonl}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker build -q -t loglens-servers "$here"
mkdir -p "$work/broken" "$work/load"
docker run --rm --network none --memory 3g -v "$here/run.sh:/run.sh:ro" -v "$work/broken:/out" loglens-servers bash /run.sh
docker run --rm --network none --memory 3g -e S="${SECONDS_OF_LOAD:-60}" -v "$here/load.sh:/run.sh:ro" -v "$work/load:/out" loglens-servers bash /run.sh
python3 "$here/label.py" "$out" "$work"/broken/* "$work"/load/*
