#!/usr/bin/env bash
# Runs two LogLens servers in a Kubernetes cluster as deploy/kubernetes/pair.yaml says, kills one of
# them while lines come in, and checks that both have all lines in the end.
#
#   scripts/pair_check.sh loglensai/loglens:check
#
# Everything is in the namespace loglens-pair-check, which it deletes at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:?"Usage: scripts/pair_check.sh IMAGE"}
K="${KUBECTL:-kubectl} -n loglens-pair-check"

clean() { $K delete namespace loglens-pair-check --ignore-not-found --wait=false > /dev/null 2>&1 || true; }
failed() {
  echo "FAILED: $1" >&2
  $K get pods -o wide >&2 || true
  $K logs loglens-0 --tail=40 >&2 || true
  $K logs loglens-1 --tail=40 >&2 || true
  exit 1
}
count() { $K exec "loglens-$1" -- loglens logs --app shop --count 2> /dev/null | tr -dc 0-9; }
both_have() { # number of lines
  local a b
  for _ in $(seq 60); do
    a=$(count 0) b=$(count 1)
    # A sender that got no answer because the server was killed sends that line again.
    if [ "${a:-0}" -ge "$1" ] && [ "${b:-0}" -ge "$1" ] && [ $((a + b)) -le $((2 * $1 + 6)) ]; then
      echo "ok: both have all $1 lines"
      return
    fi
    sleep 2
  done
  failed "both have $1 lines, but there are $(count 0) and $(count 1)"
}
send() { # pod that sends, first number, how many: to the service, as a program would
  $K exec "loglens-$1" -- python -c "
import os, time, urllib.request
for i in range($2, $2 + $3):
    body = f'INFO order {i} saved'.encode()
    head = {'Authorization': 'Bearer ' + os.environ['LOGLENS_TOKEN'], 'Content-Type': 'text/plain'}
    for _ in range(100):
        try:
            urllib.request.urlopen(urllib.request.Request('http://loglens:9464/v1/lines?app=shop', body, head), timeout=5).read()
            break
        except OSError:
            time.sleep(0.2)
    else:
        raise SystemExit('nobody takes the lines')
"
}

trap clean EXIT
$K create namespace loglens-pair-check
$K create secret generic loglens \
  --from-literal=token="$(openssl rand -hex 24)" --from-literal=key="$(openssl rand -base64 32)"
sed -e "s#loglensai/loglens:latest#$IMAGE#" deploy/kubernetes/pair.yaml | $K apply -f -
$K rollout status statefulset/loglens --timeout=180s || failed "both servers start"
echo "ok: both servers start"
send 1 0 300
both_have 300
$K delete pod loglens-0 --grace-period=0 --force --wait=false
send 1 300 300 || failed "lines are taken while one server is away"
echo "ok: lines are taken while one server is away"
$K rollout status statefulset/loglens --timeout=180s || failed "the killed server is back"
both_have 600
echo "Two servers work in this cluster."
