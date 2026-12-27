#!/usr/bin/env bash
# Starts a real Grafana with what `loglens grafana` writes, sends logs to a LogLens server, and asks
# Grafana for them. Needs docker and curl. Usage: scripts/grafana_check.sh [tag of Grafana]
set -euo pipefail
tag="${1:-latest}"
token="grafana-check-token-0123456789"
work="$(mktemp -d)"
name="loglens-grafana-check"
server=""
finish() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    # The server can still write its database/state during shutdown.
    wait "$server" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap finish EXIT

export LOGLENS_STATE_DIR="$work/state" LOGLENS_TOKEN="$token"
loglens serve --host 0.0.0.0 --port 19464 >"$work/serve.log" 2>&1 &
server=$!
for _ in $(seq 60); do curl -fs http://127.0.0.1:19464/healthz >/dev/null && break; sleep 1; done
for i in $(seq 60); do echo "$(date -u +"%Y-%m-%d %H:%M:%S") INFO shop.orders order $i saved"; done >"$work/lines"
echo "$(date -u +"%Y-%m-%d %H:%M:%S") ERROR shop.orders could not price the order" >>"$work/lines"
curl -fsS -H "Authorization: Bearer $token" -H "Content-Type: text/plain" \
  --data-binary "@$work/lines" "http://127.0.0.1:19464/v1/lines?app=shop"
echo

loglens grafana --dir "$work/files" --source http://127.0.0.1:19464 >/dev/null
chmod -R a+rX "$work"
docker run -d --name "$name" --network host \
  -e GF_SERVER_HTTP_PORT=13000 -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin \
  -e LOGLENS_TOKEN="$token" \
  -v "$work/files/provisioning:/etc/grafana/provisioning:ro" \
  -v "$work/files/dashboards:/var/lib/grafana/dashboards:ro" \
  "grafana/grafana-oss:$tag" >/dev/null
for _ in $(seq 90); do curl -fs http://127.0.0.1:13000/api/health >/dev/null && break; sleep 1; done

failed=0
want() { # what, pattern, address
  local text
  text="$(curl -fsS "http://127.0.0.1:13000$3" || true)"
  if grep -qE "$2" <<<"$text"; then echo "ok    $1"; else echo "FAIL  $1"; head -c 600 <<<"$text"; echo; failed=1; fi
}
want "the dashboard is there" '"title": ?"LogLens"' "/api/dashboards/uid/loglens-overview"
want "metrics" '"status": ?"success"' "/api/datasources/proxy/uid/loglens/api/v1/query?query=vector(1)"
want "logs" 'could not price' "/api/datasources/proxy/uid/loglens-logs/loki/api/v1/query_range?query=%7Bapp%3D%22shop%22%7D&limit=100"
if [ "$failed" = 1 ]; then docker logs "$name" 2>&1 | grep -iE "error" | tail -30; fi
exit "$failed"
