#!/usr/bin/env bash
# Starts a real Grafana with what `loglens grafana` writes, sends logs to a LogLens server, and asks
# Grafana for them. Needs docker and curl. Usage: scripts/grafana_check.sh [tag of Grafana]
set -euo pipefail
tag="${1:-latest}"
token="grafana-check-token-0123456789"
work="$(mktemp -d)"
name="loglens-grafana-check-${work##*.}"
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

# Every API operation has a bounded request timeout and the readiness checks
# have a deadline. Keep checking real content, not just a listening HTTP port.
ready_timeout="${LOGLENS_GRAFANA_CHECK_TIMEOUT_SECONDS:-120}"
if [[ ! "$ready_timeout" =~ ^[1-9][0-9]*$ ]]; then
  echo "LOGLENS_GRAFANA_CHECK_TIMEOUT_SECONDS must be a positive integer" >&2
  exit 2
fi
request() {
  curl --fail-with-body --silent --show-error --connect-timeout 2 --max-time 5 "$@"
}
wait_for() { # label, expected response pattern, full URL
  local label="$1" pattern="$2" url="$3" text
  local deadline=$((SECONDS + ready_timeout))
  while :; do
    # A 404 or 500 during provisioning is not a success, even if its error
    # body happens to match the pattern. A healthy server may not yet have
    # committed its provisioned dashboard/data sources.
    if text="$(request "$url" 2>&1)" && grep -qE "$pattern" <<<"$text"; then
      echo "ok    $label"
      return 0
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "FAIL  $label (not ready within ${ready_timeout}s)"
      head -c 600 <<<"$text"
      echo
      return 1
    fi
    sleep 1
  done
}
grafana_logs() {
  docker logs --tail 100 "$name" 2>&1 || true
}

export LOGLENS_STATE_DIR="$work/state" LOGLENS_TOKEN="$token"
loglens serve --host 0.0.0.0 --port 19464 >"$work/serve.log" 2>&1 &
server=$!
if ! wait_for "LogLens health" '' "http://127.0.0.1:19464/healthz"; then
  tail -100 "$work/serve.log"
  exit 1
fi
for i in $(seq 60); do echo "$(date -u +"%Y-%m-%d %H:%M:%S") INFO shop.orders order $i saved"; done >"$work/lines"
echo "$(date -u +"%Y-%m-%d %H:%M:%S") ERROR shop.orders could not price the order" >>"$work/lines"
request -H "Authorization: Bearer $token" -H "Content-Type: text/plain" \
  --data-binary "@$work/lines" "http://127.0.0.1:19464/v1/lines?app=shop"
echo

loglens grafana --dir "$work/files" --source http://127.0.0.1:19464 >/dev/null
# The bind mount replaces Grafana's full provisioning directory. Supply the
# usual empty directories as well, so older Grafana releases don't log
# provisioning errors for directories that are intentionally unused.
mkdir -p "$work/files/provisioning/plugins" "$work/files/provisioning/alerting"
chmod a+x "$work"
chmod -R a+rX "$work/files"
docker run -d --name "$name" --network host \
  -e GF_SERVER_HTTP_PORT=13000 -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin \
  -e LOGLENS_TOKEN="$token" \
  -e GF_DATABASE_WAL=true -e GF_DATABASE_QUERY_RETRIES=5 \
  -v "$work/files/provisioning:/etc/grafana/provisioning:ro" \
  -v "$work/files/dashboards:/var/lib/grafana/dashboards:ro" \
  "grafana/grafana-oss:$tag" >/dev/null
if ! wait_for "Grafana health" '"database"[[:space:]]*:[[:space:]]*"ok"' \
  "http://127.0.0.1:13000/api/health"; then
  grafana_logs
  exit 1
fi

failed=0
want() { # what, pattern, address
  if ! wait_for "$1" "$2" "http://127.0.0.1:13000$3"; then
    failed=1
  fi
}
want "the dashboard is there" '"title": ?"LogLens"' "/api/dashboards/uid/loglens-overview"
want "metrics" '"status": ?"success"' "/api/datasources/proxy/uid/loglens/api/v1/query?query=vector(1)"
want "logs" 'could not price' "/api/datasources/proxy/uid/loglens-logs/loki/api/v1/query_range?query=%7Bapp%3D%22shop%22%7D&limit=100"
if [ "$failed" = 1 ]; then grafana_logs; fi
exit "$failed"
