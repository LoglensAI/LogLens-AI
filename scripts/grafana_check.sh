#!/usr/bin/env bash
# Starts a real Grafana with the LogLens app from this folder, sends logs to a LogLens server, and
# looks at what Grafana shows. Needs docker, curl and Chrome. Usage: scripts/grafana_check.sh [tag]
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:-latest}"
token="grafana-check-token-0123456789"
work="$(mktemp -d)"
name="loglens-grafana-check"
server=""
finish() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap finish EXIT

export LOGLENS_STATE_DIR="$work/state" LOGLENS_TOKEN="$token"
loglens serve --host 0.0.0.0 --port 19464 >"$work/serve.log" 2>&1 &
server=$!
for _ in $(seq 60); do curl -fs http://127.0.0.1:19464/healthz >/dev/null && break; sleep 1; done
stamp() { date -u +"%Y-%m-%d %H:%M:%S"; }
for i in $(seq 60); do echo "$(stamp) INFO shop.orders order $i saved"; done >"$work/lines"
cat >>"$work/lines" <<END
$(stamp) ERROR shop.orders could not price the order
Traceback (most recent call last):
  File "/srv/shop/pricing.py", line 31, in price
    return stock[item.sku].price
KeyError: 'SKU-7'
END
curl -fsS -H "Authorization: Bearer $token" -H "Content-Type: text/plain" \
  --data-binary "@$work/lines" "http://127.0.0.1:19464/v1/lines?app=shop"
echo

loglens grafana --dir "$work/files" --source http://127.0.0.1:19464 >/dev/null
chmod -R a+rX "$work"
docker run -d --name "$name" --network host \
  -e GF_SERVER_HTTP_PORT=13000 -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin \
  -e GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=loglensai-loglens-app,loglensai-loglens-datasource \
  -e LOGLENS_TOKEN="$token" \
  -v "$work/files/provisioning:/etc/grafana/provisioning:ro" \
  -v "$work/files/dashboards:/var/lib/grafana/dashboards:ro" \
  -v "$work/files/plugins/loglensai-loglens-app:/var/lib/grafana/plugins/loglensai-loglens-app:ro" \
  "grafana/grafana-oss:$tag" >/dev/null
for _ in $(seq 90); do curl -fs http://127.0.0.1:13000/api/health >/dev/null && break; sleep 1; done

ask() { curl -fsS "http://127.0.0.1:13000$1"; }
failed=0
want() { # what, pattern, text
  if grep -qE "$2" <<<"$3"; then echo "ok    $1"; else echo "FAIL  $1"; head -c 600 <<<"$3"; echo; failed=1; fi
}
want "Grafana knows the app and it is on" '"enabled": ?true' "$(ask /api/plugins/loglensai-loglens-app/settings || true)"
want "the data source gets answers" '"app": ?"shop"' "$(ask '/api/datasources/proxy/uid/loglens-app/v1/overview?span=3600' || true)"
for chrome in google-chrome chromium chromium-browser; do command -v "$chrome" >/dev/null && break; done
page() {
  timeout 90 "$chrome" --headless=new --no-sandbox --disable-gpu --virtual-time-budget=30000 \
    --dump-dom "http://127.0.0.1:13000/a/loglensai-loglens-app/$1" 2>/dev/null || true
}
want "the page Now is drawn" 'needs? you|runs? fine|to look at' "$(page now)"
want "the page Logs shows the line" 'could not price' "$(page logs)"
want "the page In the pipeline is drawn" 'Service map' "$(page pipeline)"
if [ "$failed" = 1 ]; then docker logs "$name" 2>&1 | grep -iE "plugin|loglens|error" | tail -30; fi
exit "$failed"
