#!/usr/bin/env bash
# Runs the Docker image as DOCKER.md says and checks what comes out of it.
#
#   docker build -t loglensai/loglens:check . && scripts/image_check.sh loglensai/loglens:check
set -euo pipefail
IMAGE=${1:?"Usage: scripts/image_check.sh IMAGE"}
D=$(mktemp -d)
NAME=loglens-check-$$
clean() {
  docker rm -f "$NAME" "$NAME-shop" > /dev/null 2>&1 || true
  docker volume rm "$NAME" > /dev/null 2>&1 || true
  docker rmi "$NAME-shop" > /dev/null 2>&1 || true
  rm -rf "$D"
}
trap clean EXIT
failed() {
  echo "FAILED: $1" >&2
  docker logs "$NAME" 2>&1 | tail -30 >&2 || true
  exit 1
}
ok() { echo "ok: $1"; }

for i in $(seq 1 300); do echo "INFO shop order $i paid in $((20 + i % 7)) ms"; done > "$D/app.log"
echo "ERROR shop order 301 failed: no space left on device" >> "$D/app.log"
chmod -R a+rX "$D"

[ "$(docker run --rm --entrypoint id "$IMAGE" -u)" != 0 ] || failed "it does not run as root"
ok "it does not run as root"

hard=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none)
out=$(docker run --rm "${hard[@]}" -v "$D:/logs:ro" "$IMAGE" analyze /logs/app.log)
grep -q "no space left on device" <<< "$out" || failed "analyze finds the problem, with a folder that it can only read"
ok "analyze finds the problem, with a folder that it can only read, no network and no rights"

docker run --rm -v "$D:/logs:ro" "$IMAGE" analyze /logs/app.log --fail-on ERROR > /dev/null && failed "--fail-on gives an exit code" || ok "--fail-on gives an exit code"

docker run -d --name "$NAME" -e LOGLENS_TOKEN=only-for-this-check-0123456789 -v "$NAME:/data" \
  -v /var/run/docker.sock:/var/run/docker.sock --group-add "$(stat -c %g /var/run/docker.sock)" \
  "$IMAGE" serve --host 0.0.0.0 --docker > /dev/null
for _ in $(seq 60); do
  docker logs "$NAME" 2>&1 | grep "LogLens listens" > /dev/null && break || sleep 1
done
docker logs "$NAME" 2>&1 | grep "LogLens listens" > /dev/null || failed "the server starts"
ok "the server starts"
docker tag "$IMAGE" "$NAME-shop"  # LogLens never reads its own containers, so this needs another name
docker run -d --name "$NAME-shop" --memory 64m --entrypoint python "$NAME-shop" -u -c '
import time
for i in range(700):
    print(f"INFO shop order {i} paid in {20 + i % 7} ms")
    if 500 < i < 560: print(f"ERROR shop order {i} failed: connection to the bank refused")
    time.sleep(0.02)
raise SystemExit(3)' > /dev/null
# Not "grep -q": it stops at the first line, and then pipefail takes the end of "docker logs" for a failure.
told() { docker logs "$NAME" 2>&1 | grep -E "$1" > /dev/null; }
for _ in $(seq 90); do told "ended, exit code 3" && break || sleep 1; done
told "ERROR .*connection to the bank refused" || failed "it tells what goes wrong in another container"
ok "it tells what goes wrong in another container"
told "ended, exit code 3" || failed "it tells that a container ended"
ok "it tells that a container ended"
if told "paid in"; then failed "healthy lines stay quiet"; fi
ok "healthy lines stay quiet"
began=$SECONDS
docker stop "$NAME" > /dev/null
[ $((SECONDS - began)) -lt 9 ] || failed "it stops when it is asked to"
ok "it stops when it is asked to"
echo "All good."
