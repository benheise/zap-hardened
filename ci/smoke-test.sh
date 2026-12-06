#!/usr/bin/env bash
# Smoke test for the zap-hardened image, run with the same hardening as the
# Portainer stack (read-only root, no capabilities, no-new-privileges, tmpfs
# /tmp). Fully offline: a local target container (ci/target) serves HTTP and
# HTTPS, so nothing here needs the internet.
#
#   ci/smoke-test.sh IMAGE
#
#   READY_TIMEOUT=240   seconds to wait for ZAP to become healthy
#   HELPER_IMAGE        image with a shell for inspecting the volume
#                       (default cgr.dev/chainguard/busybox:latest)
set -euo pipefail

image=${1:?usage: smoke-test.sh IMAGE}
ready_timeout=${READY_TIMEOUT:-240}
helper=${HELPER_IMAGE:-cgr.dev/chainguard/busybox:latest}
root=$(cd "$(dirname "$0")/.." && pwd)

suffix="$$-$RANDOM"
net="zap-smoke-$suffix"
target="target"            # the name ZAP resolves on the test network
target_ctr="zap-smoke-target-$suffix"
main="zap-smoke-$suffix"
vol="zap-smoke-$suffix"
tmp=$(mktemp -d)
failures=0

cleanup() {
  docker rm -f "$main" "$main-b" "$main-c" "$target_ctr" >/dev/null 2>&1 || true
  docker volume rm "$vol" "$vol-b" "$vol-c" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
# shellcheck disable=SC2054 # the commas are tmpfs mount options
hardened=(--read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256
  --memory 2g --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777)

# curl through ZAP's published proxy port. -x overrides any proxy in the
# environment; --noproxy '' makes sure it is used even for local names.
port=""
pcurl() { curl -sS --noproxy '' --max-time 30 -x "http://127.0.0.1:$port" "$@"; }
api() { pcurl -H "X-ZAP-API-Key: $key" "http://zap$1"; }

wait_healthy() { # container -> 0 when healthy
  local c=$1 deadline=$((SECONDS + ready_timeout)) s
  while (( SECONDS < deadline )); do
    s=$(docker inspect "$c" --format '{{if .State.Health}}{{.State.Health.Status}}{{end}} {{.State.Status}}' 2>/dev/null || echo "gone")
    case $s in
      "healthy running") return 0 ;;
      *exited*|*dead*|gone) return 1 ;;
    esac
    sleep 3
  done
  return 1
}

# --- image metadata -----------------------------------------------------------
user=$(docker image inspect "$image" --format '{{.Config.User}}')
check "image user is 65532:65532 (got '$user')" test "$user" = "65532:65532"

if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "image contains a working /bin/sh"
else
  pass "no shell in the image"
fi

label=$(docker image inspect "$image" --format '{{index .Config.Labels "dev.zap-hardened.zap.version"}}')
ver=$(docker run --rm "$image" version 2>/dev/null | sed -n 's/^ZAP //p')
check "ZAP version label '$label' matches the image ($ver)" test -n "$label" -a "$label" = "$ver"

# Readers here drain their input (sed -n 1p, not head -1): under pipefail an
# early-exiting reader can kill the writer with SIGPIPE and fail the script.
runtime=$(docker run --rm --entrypoint /usr/bin/java "$image" -version 2>&1 | sed -n 1p)
pass "runtime: $runtime"

# --- test network and target --------------------------------------------------
docker network create "$net" >/dev/null
docker build -q -t zap-smoke-target "$root/ci/target" >/dev/null
docker run -d --name "$target_ctr" --network "$net" --network-alias "$target" zap-smoke-target >/dev/null

# --- run A: generated API key, default allowlist, one pass-through host --------
if ! docker run -d --name "$main" "${hardened[@]}" --network "$net" -p 127.0.0.1::8090 \
     -e ZAP_PASSTHROUGH='re:^target:9443$' -v "$vol:/home/zap" "$image" >/dev/null; then
  fail "container did not start"; exit 1
fi
if wait_healthy "$main"; then
  pass "healthy within ${ready_timeout}s on a read-only root with no capabilities ($(docker exec "$main" /usr/bin/zap-launcher healthcheck))"
else
  fail "not healthy within ${ready_timeout}s"; docker logs --tail 40 "$main" || true; exit 1
fi
port=$(docker port "$main" 8090/tcp | sed -n '1s/.*://p')

top=$(docker top "$main" -o pid,user,args)
check "zap-launcher and java run as UID 65532" bash -c '[[ $(awk "NR>1 && \$2 != 65532" <<<"$1" | wc -l) -eq 0 ]] && grep -q zap-launcher <<<"$1" && grep -q java <<<"$1"' _ "$top"
check "API key is not on the java command line" bash -c '! grep -q "api.key" <<<"$1"' _ "$top"

key=$(docker exec "$main" /usr/bin/zap-launcher api-key)
check "generated API key is 64 hex characters" bash -c '[[ $1 =~ ^[0-9a-f]{64}$ ]]' _ "$key"

modes=$(docker run --rm -u 65532 --entrypoint /bin/sh -v "$vol:/h" "$helper" -c 'stat -c "%a %u %n" /h /h/api-key /h/ca/zap-root-ca.pem /h/ca/zap-root-ca.crt' 2>&1)
check "volume, key and CA private key are 0700/0600 and owned by 65532" bash -c 'grep -q "^700 65532 /h$" <<<"$1" && grep -q "^600 65532 /h/api-key$" <<<"$1" && grep -q "^600 65532 /h/ca/zap-root-ca.pem$" <<<"$1"' _ "$modes"

nokey=$(pcurl -o /dev/null -w '%{http_code}' http://zap/JSON/core/view/version/ 2>/dev/null || true)
check "API refuses a request without the key (got '$nokey')" test "$nokey" != 200
apiver=$(api /JSON/core/view/version/ | jq -r .version)
check "API with the key reports ZAP $apiver" test "$apiver" = "$label"

docker exec "$main" /usr/bin/zap-launcher ca > "$tmp/ca.crt"
casubj=$(openssl x509 -in "$tmp/ca.crt" -noout -subject 2>/dev/null || true)
cadays=$(( ( $(date -d "$(openssl x509 -in "$tmp/ca.crt" -noout -enddate | cut -d= -f2)" +%s) - $(date +%s) ) / 86400 ))
check "root CA exported ($casubj), valid ${cadays} days" test "$cadays" -ge 1800
served=$(pcurl -H "X-ZAP-API-Key: $key" http://zap/OTHER/network/other/rootCaCert/ | openssl x509 -noout -fingerprint -sha256)
check "ZAP serves the same CA as the volume" test "$served" = "$(openssl x509 -in "$tmp/ca.crt" -noout -fingerprint -sha256)"

# --- proxying -----------------------------------------------------------------
check "HTTP through the proxy" test "$(pcurl -o /dev/null -w '%{http_code}' "http://$target:8080/")" = 200
check "HTTP (script) through the proxy" test "$(pcurl -o /dev/null -w '%{http_code}' "http://$target:8080/js/jquery-1.8.1.min.js")" = 200
check "HTTP (image) through the proxy" test "$(pcurl -o /dev/null -w '%{http_code}' "http://$target:8080/img/photo.jpg")" = 200
check "HTTP (error page) through the proxy" test "$(pcurl -o /dev/null -w '%{http_code}' "http://$target:8080/error")" = 500
https=$(pcurl --cacert "$tmp/ca.crt" -o /dev/null -w '%{http_code} %{ssl_verify_result}' "https://$target:8443/" || true)
check "HTTPS intercepted and trusted via the exported CA (status, verify: $https)" test "$https" = "200 0"
issuer=$(pcurl --cacert "$tmp/ca.crt" -v -o /dev/null "https://$target:8443/" 2>&1 | sed -n 's/^\*  issuer: //p')
check "intercepted certificate is issued by the ZAP root CA ($issuer)" bash -c '[[ $1 == *"Zed Attack Proxy Root CA"* ]]' _ "$issuer"
# ZAP offers clients HTTP/1.1 only (its default), so a browser asking for h2
# falls back; the upstream side may still use HTTP/2.
h2=$(pcurl --http2 --cacert "$tmp/ca.crt" -o /dev/null -w '%{http_code} HTTP/%{http_version}' "https://$target:8443/js/jquery-1.8.1.min.js" || true)
check "client asking for HTTP/2 falls back cleanly ($h2)" test "$h2" = "200 HTTP/1.1"
pt=$(pcurl -k -v -o /dev/null "https://$target:9443/" 2>&1 | sed -n 's/^\*  issuer: //p')
check "pass-through host is not intercepted (issuer: $pt)" test "$pt" = "CN=target"

# --- passive scan results -----------------------------------------------------
deadline=$((SECONDS + 60))
until [[ "$(api /JSON/pscan/view/recordsToScan/ | jq -r .recordsToScan)" == 0 ]] || (( SECONDS >= deadline )); do sleep 2; done
api '/JSON/alert/view/alerts/?count=1000' > "$tmp/alerts.json"
ids=$(jq -r '[.alerts[].pluginId] | unique | join(",")' "$tmp/alerts.json")
for want in 10021 10010 10036 10037 10003; do
  check "passive rule $want raised an alert (HTTP)" bash -c 'jq -e --arg p "$2" ".alerts[] | select(.pluginId == \$p and (.url | startswith(\"http://\")))" "$1" >/dev/null' _ "$tmp/alerts.json" "$want"
done
check "Technology Detection identified jQuery and WordPress (10004)" bash -c 'jq -e "[.alerts[] | select(.pluginId == \"10004\") | .alert] | (any(test(\"jQuery\")) and any(test(\"WordPress\")))" "$1" >/dev/null' _ "$tmp/alerts.json"
check "Image Location and Privacy Scanner flagged the GPS photo (10103)" bash -c 'jq -e ".alerts[] | select(.pluginId == \"10103\" and (.url | endswith(\"/img/photo.jpg\")))" "$1" >/dev/null' _ "$tmp/alerts.json"
check "Full Path Disclosure flagged the error page (110009)" bash -c 'jq -e ".alerts[] | select(.pluginId == \"110009\" and (.url | endswith(\"/error\")))" "$1" >/dev/null' _ "$tmp/alerts.json"
check "rules disabled by default raised nothing (10094 Base64, 90005 Fetch Metadata)" bash -c '! jq -e ".alerts[] | select(.pluginId == \"10094\" or .pluginId == \"90005\")" "$1" >/dev/null' _ "$tmp/alerts.json"
api /JSON/pscan/view/scanners/ > "$tmp/scanners.json"
check "rule states: 10094 and 90005 off, 110009 and 10103 on" bash -c 'jq -e "[.scanners[] | select(.id == \"10094\" or .id == \"90005\") | .enabled] == [\"false\",\"false\"] and ([.scanners[] | select(.id == \"110009\" or .id == \"10103\") | .enabled] | length == 2 and all(. == \"true\"))" "$1" >/dev/null' _ "$tmp/scanners.json"
tech=$(api "/JSON/wappalyzer/view/listSite/?site=http://$target:8080" | jq -r '.[][] | select(.name == "jQuery") | .version')
check "Technology Detection API lists jQuery $tech for the site" test "$tech" = "1.8.1"
check "passive rules ran on decrypted HTTPS (10035 HSTS missing)" bash -c 'jq -e ".alerts[] | select(.pluginId == \"10035\" and (.url | contains(\":8443\")))" "$1" >/dev/null' _ "$tmp/alerts.json"
check "no alerts for the pass-through host" bash -c '! jq -e ".alerts[] | select(.url | contains(\":9443\"))" "$1" >/dev/null' _ "$tmp/alerts.json"
echo "      alert rule IDs: $ids"
report=$(pcurl -H "X-ZAP-API-Key: $key" http://zap/OTHER/core/other/htmlreport/ | grep -c 'Vulnerable JS Library' || true)
check "HTML report served by the API lists the Retire.js finding" test "$report" -ge 1
alerts_before=$(api /JSON/alert/view/numberOfAlerts/ | jq -r .numberOfAlerts)

# --- graceful stop and restart -------------------------------------------------
t0=$(date +%s%N)
docker stop -t 60 "$main" >/dev/null
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
code=$(docker inspect "$main" --format '{{.State.ExitCode}}')
logs=$(docker logs "$main" 2>&1 | tail -5)
check "SIGTERM becomes ZAP's API shutdown: exit $code in ${ms} ms" bash -c '[[ $1 == 0 && $2 -lt 45000 ]] && grep -q "terminated" <<<"$3"' _ "$code" "$ms" "$logs"

docker start "$main" >/dev/null
if wait_healthy "$main"; then
  port=$(docker port "$main" 8090/tcp | sed -n '1s/.*://p')
  check "same API key after restart" test "$(docker exec "$main" /usr/bin/zap-launcher api-key)" = "$key"
  check "same root CA after restart" test "$(docker exec "$main" /usr/bin/zap-launcher ca | openssl x509 -noout -fingerprint -sha256)" = "$(openssl x509 -in "$tmp/ca.crt" -noout -fingerprint -sha256)"
  after=$(api /JSON/alert/view/numberOfAlerts/ | jq -r .numberOfAlerts)
  check "alerts kept in the session across restart ($alerts_before -> $after)" test "$after" = "$alerts_before"
else
  fail "restart on the existing volume"; docker logs --tail 30 "$main" || true
fi

# A kill without a clean shutdown must not lose the CA either.
docker kill "$main" >/dev/null
docker start "$main" >/dev/null
if wait_healthy "$main"; then
  check "same root CA after SIGKILL and restart" test "$(docker exec "$main" /usr/bin/zap-launcher ca | openssl x509 -noout -fingerprint -sha256)" = "$(openssl x509 -in "$tmp/ca.crt" -noout -fingerprint -sha256)"
else
  fail "restart after SIGKILL"; docker logs --tail 30 "$main" || true
fi
docker stop -t 60 "$main" >/dev/null

# --- run B: explicit key, allowlist that excludes the test client --------------
bkey="smoke-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
docker run -d --name "$main-b" "${hardened[@]}" --network "$net" -p 127.0.0.1::8090 \
  -e ZAP_API_KEY="$bkey" -e ZAP_API_ALLOW="203.0.113.0/24" -e ZAP_PSCAN_DISABLE= -v "$vol-b:/home/zap" "$image" >/dev/null
if wait_healthy "$main-b"; then
  port=$(docker port "$main-b" 8090/tcp | sed -n '1s/.*://p')
  denied=$(pcurl -H "X-ZAP-API-Key: $bkey" -o /dev/null -w '%{http_code}' http://zap/JSON/core/view/version/ 2>/dev/null || true)
  check "API refused for a client outside ZAP_API_ALLOW, even with the key (got '$denied')" test "$denied" != 200
  check "proxying still works for that client" test "$(pcurl -o /dev/null -w '%{http_code}' "http://$target:8080/")" = 200
  check "healthcheck (loopback) still passes" bash -c 'docker exec "$1" /usr/bin/zap-launcher healthcheck >/dev/null' _ "$main-b"
  check "an empty ZAP_PSCAN_DISABLE leaves every rule on (launcher log)" bash -c '! grep -q "passive rules disabled" <<<"$(docker logs "$1" 2>&1)"' _ "$main-b"
  check "no generated key file when ZAP_API_KEY is set" bash -c '! docker run --rm -u 65532 --entrypoint /bin/sh -v "$1:/h" "$2" -c "test -e /h/api-key"' _ "$vol-b" "$helper"
else
  fail "run B not healthy"; docker logs --tail 30 "$main-b" || true
fi
docker rm -f "$main-b" >/dev/null

# --- fail closed on bad configuration ------------------------------------------
refuses() { # description, expected log text, docker run options... [-- container args...]
  local what=$1 text=$2; shift 2
  local opts=() args=()
  while (( $# )); do
    if [[ $1 == -- ]]; then shift; args=("$@"); break; fi
    opts+=("$1"); shift
  done
  docker rm -f "$main-c" >/dev/null 2>&1 || true
  docker volume rm "$vol-c" >/dev/null 2>&1 || true
  docker run -d --name "$main-c" "${opts[@]}" -v "$vol-c:/home/zap" "$image" "${args[@]}" >/dev/null
  local code
  code=$(timeout 120 docker wait "$main-c" 2>/dev/null || echo timeout)
  if [[ "$code" != 0 && "$code" != timeout ]] && grep -q "$text" <<<"$(docker logs "$main-c" 2>&1)"; then
    pass "refuses to start: $what (exit $code)"
  else
    fail "should refuse to start: $what (exit $code)"; docker logs --tail 10 "$main-c" 2>&1 || true
  fi
}
refuses "API key shorter than 16 characters" "at least 16" "${hardened[@]}" -e ZAP_API_KEY=short
refuses "allowlist that matches every address" "every address" "${hardened[@]}" -e ZAP_API_ALLOW='re:.*'
refuses "extra argument that disables the API key" "set by the launcher" "${hardened[@]}" -- run -config api.disablekey=true
refuses "ZAP_PSCAN_DISABLE that is not a list of rule IDs" "not a passive rule ID" "${hardened[@]}" -e ZAP_PSCAN_DISABLE=base64
refuses "read-only root without a tmpfs on /tmp" "not writable" --read-only --cap-drop ALL --security-opt no-new-privileges

echo
if (( failures )); then echo "smoke test: $failures check(s) failed"; exit 1; fi
echo "smoke test: all checks passed"
