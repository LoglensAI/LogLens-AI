#!/usr/bin/env bash
# Runs LogLens in a Kubernetes cluster as deploy/kubernetes says, breaks a program there, and
# checks that LogLens says so. CI does this with kind; it works with any test cluster:
#
#   kind create cluster
#   docker build -t loglensai/loglens:check . && kind load docker-image loglensai/loglens:check
#   scripts/cluster_check.sh loglensai/loglens:check
#
# Everything is in the namespaces loglens-check and loglens-check-shop, which it deletes at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:?"Usage: scripts/cluster_check.sh IMAGE"}
K=${KUBECTL:-kubectl}
NS=loglens-check
SHOP=loglens-check-shop
STORAGE=${STORAGE:-claim}   # "memory" for a cluster without volumes

clean() { $K delete namespace "$NS" "$SHOP" --ignore-not-found --wait=false > /dev/null 2>&1 || true; }
failed() {
  echo "FAILED: $1" >&2
  $K -n "$NS" get pods -o wide >&2 || true
  $K -n "$NS" describe pods >&2 | tail -40 >&2 || true
  $K -n "$NS" logs deploy/loglens --tail=50 >&2 || true
  $K -n "$NS" logs ds/loglens-agent --tail=50 >&2 || true
  exit 1
}
wait_for() { # seconds, what, command...
  local until=$((SECONDS + $1)) what=$2
  shift 2
  until "$@" > /dev/null 2>&1; do
    [ "$SECONDS" -lt "$until" ] || failed "$what"
    sleep 3
  done
  echo "ok: $what"
}
# Not "grep -q": it stops at the first line, and then pipefail takes the end of "kubectl logs" for a failure.
told() { $K -n "$NS" logs deploy/loglens | grep -E "$1" > /dev/null; }
found() { $K -n "$NS" exec deploy/loglens -- loglens logs "$1" --count 2> /dev/null | grep -E "[1-9]" > /dev/null; }

trap clean EXIT
$K create namespace "$NS"
$K create namespace "$SHOP"
$K -n "$NS" create secret generic loglens \
  --from-literal=token="$(openssl rand -hex 24)" --from-literal=key="$(openssl rand -base64 32)"
$K -n "$NS" create secret generic loglens-send --from-literal=token="$(openssl rand -hex 24)"
manifest() {
  sed -e "s#loglensai/loglens:latest#$IMAGE#" -e "s#loglens\.loglens:#loglens.$NS:#g" "$1" |
    if [ "$STORAGE" = memory ]; then
      sed -e 's#persistentVolumeClaim: {claimName: loglens}#emptyDir: {}#'
    else cat; fi
}
manifest deploy/kubernetes/loglens.yaml | $K -n "$NS" apply -f -
$K -n "$NS" rollout status deploy/loglens --timeout=180s || failed "the server starts"
manifest deploy/kubernetes/agent.yaml | $K -n "$NS" apply -f -
$K -n "$NS" rollout status ds/loglens-agent --timeout=180s || failed "the agent starts"

# A shop that works, then loses its bank, and a worker that is killed again and again.
$K -n "$SHOP" apply -f - << YAML
apiVersion: v1
kind: Pod
metadata: {name: shop}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: shop
      image: $IMAGE
      imagePullPolicy: IfNotPresent
      command: ["python", "-u", "-c"]
      args:
        - |
          import itertools, time
          for i in itertools.count():
              print(f"INFO shop order {i} paid in {20 + i % 7} ms")
              if 900 < i < 1100:
                  print(f"ERROR shop order {i} failed: connection to the bank refused")
              time.sleep(0.05)
---
apiVersion: v1
kind: Pod
metadata: {name: worker}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: worker
      image: $IMAGE
      imagePullPolicy: IfNotPresent
      command: ["python", "-u", "-c"]
      args:
        - |
          import os, signal, time
          print("INFO worker begins"); time.sleep(20); os.kill(os.getpid(), signal.SIGABRT)
YAML
$K -n "$SHOP" wait --for=condition=Ready pod/shop pod/worker --timeout=120s

wait_for 120 "lines of the shop can be searched" found '"paid in"'
wait_for 180 "the lost bank is told" told 'shop: ERROR .*connection to the bank refused'
wait_for 180 "the worker that was killed is told" told 'worker: ERROR container worker of pod worker ended and was started again'
if told 'paid in'; then failed "healthy lines stay quiet"; fi
echo "ok: healthy lines stay quiet"

# The server restarts: what it kept is still there, and the agent goes on.
if [ "$STORAGE" != memory ]; then
  $K -n "$NS" rollout restart deploy/loglens
  $K -n "$NS" rollout status deploy/loglens --timeout=180s || failed "the server starts again"
  wait_for 60 "what was kept is still there" found '"connection to the bank refused"'
fi
echo "All good."
